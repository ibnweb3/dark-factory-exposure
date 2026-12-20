"""HTTP-level tests for server.py (auth, order, idempotency, restart, transfer)."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
PORT = 18931
CFG = {"teams": [{"team_id": "t1", "token": "T1"}, {"team_id": "t2", "token": "T2"}],
       "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                       {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}],
       "feed_token": "F", "scanner_token": "S", "ops_token": "O"}


def call(method, path, body=None, token=None, key=None, raw=None, port=PORT):
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if key:
        req.add_header("Idempotency-Key", key)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            text = r.read()
            return r.status, json.loads(text) if text else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class ServerTest(unittest.TestCase):
    def start(self):
        env = dict(os.environ, PORT=str(PORT), DATA_DIR=self.data)
        self.proc = subprocess.Popen([sys.executable, "server.py"], cwd=SRC, env=env)
        for _ in range(100):
            try:
                if call("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("server did not start")

    def kill(self):
        self.proc.send_signal(signal.SIGKILL if hasattr(signal, "SIGKILL") else signal.SIGTERM)
        self.proc.wait()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data = self._tmp.name
        self.start()
        self.assertEqual(call("POST", "/_test/reset", CFG)[0], 204)

    def tearDown(self):
        self.kill()
        self._tmp.cleanup()

    def test_auth_order(self):
        self.assertEqual(call("POST", "/releases", {})[0], 401)
        self.assertEqual(call("POST", "/releases", {}, "nope")[0], 401)
        self.assertEqual(call("POST", "/releases", {}, "O")[0], 403)  # role before body
        self.assertEqual(call("GET", "/deployments/zzz", token="T1")[0], 404)
        self.assertEqual(call("GET", "/deployments/d2", token="T1")[0], 404)  # not 403
        self.assertEqual(call("GET", "/summary", token="T1")[0], 403)
        self.assertEqual(call("POST", "/releases", {"package": "a"}, "F")[0], 422)

    def test_validation_before_key_and_malformed(self):
        good = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(call("POST", "/releases", raw=b"{nope", token="F", key="k")[0], 422)
        self.assertEqual(call("POST", "/releases", raw=b"[]", token="F", key="k")[0], 422)
        self.assertEqual(call("POST", "/releases", dict(good, extra=1), "F", "k")[0], 422)
        self.assertEqual(call("POST", "/releases", good, "F")[0], 422)  # missing key
        self.assertEqual(call("POST", "/releases", good, "F", "x" * 201)[0], 422)
        self.assertEqual(call("POST", "/releases", good, "F", "x" * 200)[0], 201)

    def test_idempotency_and_refusals(self):
        rel = {"package": "libz", "version": "1.0.0", "day": 5}
        first = call("POST", "/releases", rel, "F", "k1")
        self.assertEqual(first[0], 201)
        self.assertEqual(call("POST", "/releases", rel, "F", "k1"), first)
        self.assertEqual(call("POST", "/releases", rel, "F", "k2")[0], 409)  # already_released
        again = call("POST", "/releases", rel, "F", "k2")
        self.assertEqual(again[1]["error"]["code"], "already_released")
        self.assertEqual(call("POST", "/releases", dict(rel, version="1.0.1"), "F", "k1")[1]["error"]["code"],
                         "idempotency_key_reuse")
        stale = {"package": "libz", "version": "2.0.0", "day": 1}
        self.assertEqual(call("POST", "/releases", stale, "F", "k3")[1]["error"]["code"], "stale_time")
        self.assertEqual(call("POST", "/releases", rel, "F", "k1"), first)  # replay beats stale

    def test_token_rotation(self):
        body = {"team_id": "t1", "token": "T1b", "day": 2}
        self.assertEqual(call("POST", "/tokens", body, "O", "a"), (200, {"token": {"team_id": "t1", "day": 2}}))
        self.assertEqual(call("GET", "/deployments/d1", token="T1")[0], 401)
        self.assertEqual(call("GET", "/deployments/d1", token="T1b")[0], 200)
        taken = call("POST", "/tokens", {"team_id": "t2", "token": "T1", "day": 2}, "O", "b")
        self.assertEqual(taken[1]["error"]["code"], "token_taken")
        self.assertEqual(call("POST", "/tokens", {"team_id": "zz", "token": "n", "day": 2}, "O", "c")[0], 404)
        self.assertEqual(call("POST", "/tokens", dict(body, token="n", feed=True, scanner=True), "O", "d")[0], 422)
        self.assertEqual(call("POST", "/tokens", {"team_id": "t1", "token": "F2", "day": 3, "feed": True},
                              "O", "e")[0], 200)
        self.assertEqual(call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 3}, "F", "r")[0], 401)
        self.assertEqual(call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 3}, "F2", "r")[0], 201)
        self.assertEqual(call("POST", "/releases", {"package": "p", "version": "1.0.1", "day": 2}, "F2", "s")[0], 409)

    def test_restart_after_kill(self):
        call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")
        call("POST", "/tokens", {"team_id": "t1", "token": "T1b", "day": 6}, "O", "k2")
        self.kill()
        self.start()
        self.assertEqual(call("GET", "/deployments/d1", token="T1")[0], 401)
        self.assertEqual(call("GET", "/deployments/d1", token="T1b")[0], 200)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")[0], 201)
        self.assertEqual(call("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 5}, "F", "k9")[0], 409)

    def test_torn_journal_tail(self):
        call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")
        self.kill()
        with open(os.path.join(self.data, "journal.jsonl"), "ab") as fh:
            fh.write(b'{"op":"req","rou')
        self.start()
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")[0], 201)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.1", "day": 4}, "F", "k5")[0], 201)

    def test_export_import(self):
        call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")
        status, doc = call("GET", "/_test/export")
        self.assertEqual(status, 200)
        call("POST", "/_test/reset", CFG)
        self.assertEqual(call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")[0], 201)
        self.assertEqual(call("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 3}, "F", "k7")[0], 409)
        bad = dict(doc, entries=doc["entries"][:1])
        self.assertEqual(call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(call("POST", "/_test/import", {"x": 1})[0], 422)
        self.assertEqual(call("POST", "/_test/import", raw=b"zzz")[0], 422)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "F", "k1")[0], 201)
        self.assertEqual(call("POST", "/_test/reset", {"teams": 1})[0], 422)
        self.assertEqual(call("GET", "/deployments/d1", token="T1")[0], 200)  # unchanged

    def test_dashboard_page(self):
        with urllib.request.urlopen("http://127.0.0.1:%d/dashboard" % PORT, timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("text/html", r.headers["Content-Type"])
            page = r.read().decode()
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                       "summary-day", "summary-open-exposures", "summary-overdue",
                       "summary-exploited-open", "summary-risk", "exposures-ecosystem", "exposures"):
            self.assertIn('data-testid="%s"' % testid, page)
        for host in ("http://", "https://", "//cdn"):
            self.assertNotIn(host, page)

    def test_exposures_ecosystem_query(self):
        self.assertEqual(call("GET", "/exposures?ecosystem=wren", token="O")[0], 200)
        self.assertEqual(call("GET", "/exposures?ecosystem=nope", token="O")[0], 422)
        self.assertEqual(call("GET", "/exposures?ecosystem=", token="O")[0], 422)

    def test_yank_and_freeze_routes(self):
        rel = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}
        self.assertEqual(call("POST", "/releases", rel, "F", "r1")[0], 201)
        self.assertEqual(call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                              "O", "y0")[0], 403)
        status, body = call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                            "F", "y1")
        self.assertEqual((status, body["yank"]["version"]), (200, "2.0"))
        again = call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}, "F", "y2")
        self.assertEqual(again[1]["error"]["code"], "already_yanked")
        freeze = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        self.assertEqual(call("POST", "/freezes", freeze, "T1", "f1")[0], 201)
        self.assertEqual(call("POST", "/freezes", freeze, "T1", "f1")[0], 201)
        self.assertEqual(call("POST", "/freezes", dict(freeze, deployment_id="d2"), "T1", "f2")[0], 404)
        self.assertEqual(call("POST", "/freezes", dict(freeze, deployment_id="zz"), "O", "f3")[0], 404)
        self.assertEqual(call("POST", "/freezes", freeze, "F", "f4")[0], 403)
        self.assertEqual(call("POST", "/freezes", dict(freeze, until=11), "O", "f5")[0], 422)

    def export_from(self, stage):
        """Run an earlier stage's service, make some history in it, return (export doc, responses)."""
        folder = os.path.join(os.path.dirname(SRC), stage)
        env = dict(os.environ, PORT=str(PORT + 1), DATA_DIR=tempfile.mkdtemp())
        old = subprocess.Popen([sys.executable, "server.py"], cwd=folder, env=env)
        try:
            def old_call(method, path, body=None, token=None, key=None):
                return call(method, path, body, token, key, port=PORT + 1)
            for _ in range(100):
                try:
                    if old_call("GET", "/health")[0] == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            old_call("POST", "/_test/reset", CFG)
            first = old_call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, "F", "k1")
            old_call("POST", "/tokens", {"team_id": "t1", "token": "T1b", "day": 4}, "O", "k2")
            dup = old_call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, "F", "k3")
            status, doc = old_call("GET", "/_test/export")
        finally:
            old.kill()
            old.wait()
        self.assertEqual(status, 200)
        return doc, first, dup

    def check_imported(self, doc, first, dup):
        self.assertEqual(call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, "F", "k1"), first)
        self.assertEqual(call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, "F", "k3"), dup)
        self.assertEqual(call("POST", "/tokens", {"team_id": "t1", "token": "T1b", "day": 4}, "O", "k2")[0], 200)
        self.assertEqual(call("GET", "/deployments/d1", token="T1")[0], 401)
        self.assertEqual(call("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 3}, "F", "k9")[0], 409)
        # the quarter continues: nothing earlier than the document's highest day (4) can be read
        self.assertEqual(call("GET", "/summary?as_of=3", token="O")[0], 422)
        self.assertEqual(call("GET", "/summary?as_of=4", token="O")[0], 200)
        self.assertEqual(call("GET", "/exposures?as_of=2", token="O")[0], 422)
        self.assertEqual(call("GET", "/deployments/d1?as_of=2", token="O")[0], 422)
        again = call("GET", "/_test/export")[1]  # our own export imports again, floor included
        self.assertEqual(call("POST", "/_test/import", again)[0], 204)
        self.assertEqual(call("GET", "/summary?as_of=3", token="O")[0], 422)

    def test_import_stage1_export(self):
        self.check_imported(*self.export_from("stage-1"))

    def test_import_stage2_export(self):
        self.check_imported(*self.export_from("stage-2"))

    def test_floor_survives_restart_and_full_history_has_none(self):
        self.check_imported(*self.export_from("stage-2"))
        self.kill()
        self.start()
        self.assertEqual(call("GET", "/summary?as_of=3", token="O")[0], 422)
        self.assertEqual(call("GET", "/summary?as_of=4", token="O")[0], 200)
        call("POST", "/_test/reset", CFG)
        call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, "F", "r1")
        self.assertEqual(call("GET", "/summary?as_of=0", token="O")[0], 200)
        doc = call("GET", "/_test/export")[1]
        call("POST", "/_test/reset", CFG)
        self.assertEqual(call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(call("GET", "/summary?as_of=0", token="O")[0], 200)

    def test_as_of_validation(self):
        call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, "F", "r1")
        for good in ("0", "5", "3"):
            self.assertEqual(call("GET", "/summary?as_of=" + good, token="O")[0], 200, good)
            self.assertEqual(call("GET", "/exposures?as_of=" + good, token="O")[0], 200, good)
            self.assertEqual(call("GET", "/deployments/d1?as_of=" + good, token="O")[0], 200, good)
        for bad in ("6", "-1", "1.5", "abc", "", "1e1", "05x", "1&as_of=2"):
            for path in ("/summary", "/exposures", "/deployments/d1"):
                self.assertEqual(call("GET", "%s?as_of=%s" % (path, bad), token="O")[0], 422, (path, bad))
        self.assertEqual(call("GET", "/deployments/zz?as_of=abc", token="O")[0], 404)  # path ids first
        self.assertEqual(call("GET", "/exposures?limit=0&as_of=abc", token="O")[0], 422)

    def test_token_role_only_bodies(self):
        rel = lambda day, key, tok: call("POST", "/releases", {"package": "libz", "version": "1.%d.0" % day, "day": day}, tok, key)
        first = rel(1, "r1", "F")
        self.assertEqual(first[0], 201)
        # feed: role and no team_id
        body = {"role": "feed", "token": "F2", "day": 2}
        self.assertEqual(call("POST", "/tokens", body, "O", "t1"), (200, {"token": {"role": "feed", "day": 2}}))
        self.assertEqual(call("POST", "/tokens", body, "O", "t1"), (200, {"token": {"role": "feed", "day": 2}}))
        self.assertEqual(rel(2, "r2", "F")[0], 401)  # the old token is unknown
        self.assertEqual(rel(2, "r2", "F2")[0], 201)  # the new one acts as the feed
        self.assertEqual(rel(1, "r1", "F2"), first)  # keys belong to the caller, not the token
        # scanner likewise
        body = {"role": "scanner", "token": "S2", "day": 3}
        self.assertEqual(call("POST", "/tokens", body, "O", "t2"), (200, {"token": {"role": "scanner", "day": 3}}))
        scan = {"day": 3, "packages": []}
        self.assertEqual(call("POST", "/deployments/d1/scans", scan, "S", "s1")[0], 401)
        self.assertEqual(call("POST", "/deployments/d1/scans", scan, "S2", "s1")[0], 200)
        # a team: team_id and no role
        body = {"team_id": "t1", "token": "T1b", "day": 4}
        self.assertEqual(call("POST", "/tokens", body, "O", "t3"), (200, {"token": {"team_id": "t1", "day": 4}}))
        self.assertEqual(call("GET", "/deployments/d1", token="T1")[0], 401)
        self.assertEqual(call("GET", "/deployments/d1", token="T1b")[0], 200)
        # held now or before: 409 token_taken
        for held in ("F", "F2", "S", "T1", "T1b", "O"):
            reply = call("POST", "/tokens", {"role": "feed", "token": held, "day": 5}, "O", "u" + held)
            self.assertEqual((reply[0], reply[1]["error"]["code"]), (409, "token_taken"), held)
        # lenient forms that worked before still work
        self.assertEqual(call("POST", "/tokens", {"team_id": "t2", "role": "team", "token": "T2b", "day": 5}, "O", "l1")[0], 200)
        self.assertEqual(call("POST", "/tokens", {"team_id": "t1", "feed": True, "token": "F3", "day": 5}, "O", "l2")[0], 200)
        # unknown team: 404; anything else is 422
        self.assertEqual(call("POST", "/tokens", {"team_id": "zz", "token": "n1", "day": 5}, "O", "e1")[0], 404)
        self.assertEqual(call("POST", "/tokens", {"role": "feed", "team_id": "zz", "token": "n2", "day": 5}, "O", "e2")[0], 404)
        for bad in ({"token": "n3", "day": 5},
                    {"role": "team", "token": "n4", "day": 5},
                    {"role": "ops", "token": "n5", "day": 5},
                    {"role": "feed", "scanner": True, "token": "n6", "day": 5},
                    {"role": "feed", "token": "n7"},
                    {"role": "feed", "token": "", "day": 5},
                    {"role": "feed", "token": "n8", "day": 5, "extra": 1}):
            self.assertEqual(call("POST", "/tokens", bad, "O", "b" + bad["token"])[0], 422, bad)
        # the rotation is journalled: it survives a kill
        self.kill()
        self.start()
        self.assertEqual(rel(5, "r3", "F"), (401, {"error": {"code": "unauthenticated", "message": "missing or unknown token"}}))
        self.assertEqual(rel(5, "r3", "F3")[0], 201)
        self.assertEqual(call("POST", "/deployments/d1/scans", {"day": 5, "packages": []}, "S2", "s5")[0], 200)

    def test_concurrent_releases(self):
        def post(i):
            return call("POST", "/releases", {"package": "p%d" % i, "version": "1.0.0", "day": 1}, "F", "k%d" % i)[0]
        with ThreadPoolExecutor(50) as pool:
            self.assertEqual(set(pool.map(post, range(200))), {201})


if __name__ == "__main__":
    unittest.main()
