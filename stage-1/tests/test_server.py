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


def call(method, path, body=None, token=None, key=None, raw=None):
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), data=data, method=method)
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
