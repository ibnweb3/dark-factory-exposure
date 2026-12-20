"""Exposure service: HTTP routing, auth, idempotency, durability, state transfer.

Business rules live in domain.py / validation.py. Every accepted (or
idempotently remembered) request is appended to a fsynced journal before its
response is sent; on boot the journal is replayed through the same code.
"""
import hashlib
import json
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import dashboard
import domain
import validation
from domain import ApiError
from journal import Journal

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
MAX_BODY = 64 * 1024 * 1024
EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 4
# Older exports lack what later stages record. After importing one the domain refuses
# `known` below the highest day it recorded, scans dated before that day are stale, and
# (for stage-1/2 documents, which have no per-day history) `as_of` is refused below it too.
IMPORTABLE_VERSIONS = (1, 2, 3, 4)
HISTORY_FLOOR_NO_AS_OF = {"op": "history_floor", "as_of": False}
HISTORY_FLOOR = {"op": "history_floor", "as_of": True}
LATE_SCAN_DAYS = 14  # a scan may be dated this many days before the highest accepted day
FEED, SCANNER, OPS = "feed", "scanner", "ops"


def fail(status, code, message):
    return ApiError(status, code, message)


def invalid(message):
    return fail(422, "validation_failed", message)


def canonical(obj):
    """Canonical JSON text; a JSON round trip first so int keys sort as the strings they become."""
    return json.dumps(json.loads(json.dumps(obj)), sort_keys=True, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


# ---- route table ----------------------------------------------------------
# name -> (method, regex, roles, idempotent, success status)
ROUTES = {
    "release":    ("POST", r"/releases", {FEED}, True, 201),
    "advisory":   ("POST", r"/advisories", {FEED}, True, 201),
    "exploited":  ("POST", r"/advisories/(?P<id>[^/]+)/exploited", {FEED}, True, 200),
    "scan":       ("POST", r"/deployments/(?P<id>[^/]+)/scans", {SCANNER}, True, 200),
    "change":     ("POST", r"/deployments/(?P<id>[^/]+)/changes", {OPS}, True, 200),
    "token":      ("POST", r"/tokens", {OPS}, True, 200),
    "plan":       ("POST", r"/plans", {OPS}, True, 201),
    "yank":       ("POST", r"/yanks", {FEED}, True, 200),
    "freeze":     ("POST", r"/freezes", {"team", OPS}, True, 201),
    "amendment":  ("POST", r"/advisories/(?P<id>[^/]+)/amendments", {FEED}, True, 200),
    "withdrawal": ("POST", r"/advisories/(?P<id>[^/]+)/withdrawal", {FEED}, True, 200),
    "acceptance": ("POST", r"/acceptances", {"team", OPS}, True, 201),
    "get_advisory":   ("GET", r"/advisories/(?P<id>[^/]+)", {OPS}, False, 200),
    "get_deployment": ("GET", r"/deployments/(?P<id>[^/]+)", {"team", OPS}, False, 200),
    "exposures":  ("GET", r"/exposures", {"team", OPS}, False, 200),
    "summary":    ("GET", r"/summary", {OPS}, False, 200),
}
COMPILED = {n: (m, re.compile(p + r"$"), r, i, s) for n, (m, p, r, i, s) in ROUTES.items()}
VALIDATORS = {
    "release": validation.validate_release,
    "advisory": validation.validate_advisory,
    "exploited": validation.validate_exploited,
    "scan": validation.validate_scan,
    "change": validation.validate_change,
    "plan": validation.validate_plan,
    "yank": validation.validate_yank,
    "freeze": validation.validate_freeze,
    "amendment": validation.validate_amendment,
    "withdrawal": validation.validate_withdrawal,
    "acceptance": validation.validate_acceptance,
}


def validate_token_body(body):
    """token, day and one selector: `role` (feed, scanner, team) or `team_id` (a team's token)."""
    allowed = {"team_id", "token", "day", "role", "feed", "scanner"}
    if not isinstance(body, dict) or set(body) - allowed:
        raise invalid("unexpected or missing fields")
    team_id, token, day = body.get("team_id"), body.get("token"), body.get("day")
    if team_id is not None and (not isinstance(team_id, str) or not ID_RE.match(team_id)):
        raise invalid("team_id must be an id")
    if not isinstance(token, str) or not 1 <= len(token) <= 1024:
        raise invalid("token must be a non-empty string")
    if isinstance(day, bool) or not isinstance(day, int) or day < 0:
        raise invalid("day must be an integer >= 0")
    selectors = [k for k in ("role", "feed", "scanner") if k in body]
    if len(selectors) > 1:
        raise invalid("name exactly one of role, feed or scanner")
    kind = "team"
    if selectors:
        sel = selectors[0]
        if sel == "role" and body["role"] in ("team", FEED, SCANNER):
            kind = body["role"]
        elif sel in ("feed", "scanner") and body[sel] is True:
            kind = sel
        else:
            raise invalid("invalid " + sel)
    if kind == "team" and team_id is None:
        raise invalid("name a team_id, or a role of feed or scanner")
    return {"team_id": team_id, "token": token, "day": day, "kind": kind}


ROUTE_PATHS = {
    "release": "/releases", "advisory": "/advisories", "token": "/tokens", "plan": "/plans",
    "exploited": "/advisories/%(id)s/exploited", "scan": "/deployments/%(id)s/scans",
    "change": "/deployments/%(id)s/changes",
}


def upgrade_stage1_entry(entry):
    """Give a stage-1 request entry the idempotency signature this version computes.

    Stage 1 signed the validated body; this version signs the body as sent.
    """
    if entry.get("op") != "req":
        return entry
    body = entry["body"]
    if entry["route"] == "token":
        kind = body["kind"]
        body = {k: v for k, v in body.items() if k != "kind"}
        if kind != "team":
            body[kind] = True
    path = ROUTE_PATHS[entry["route"]] % entry["params"]
    return dict(entry, sig=digest(["POST", path, body]))


class Service:
    """All mutable state; every method is called under the global lock."""

    def __init__(self, data_dir):
        self.journal = Journal(data_dir)
        self._clear()
        self._replay(self.journal.load())

    def _clear(self):
        self.domain = domain.Domain()
        self.tokens = {}
        self.held = set()
        self.idem = {}
        self.entries = []
        self.scan_floor = 0

    # -- state building ----------------------------------------------------
    def _apply_reset(self, cfg):
        self._clear()
        self.domain.reset(cfg)
        for team in cfg["teams"]:
            self.tokens[team["token"]] = "team:" + team["team_id"]
        self.tokens[cfg["feed_token"]] = FEED
        self.tokens[cfg["scanner_token"]] = SCANNER
        self.tokens[cfg["ops_token"]] = OPS
        self.held = set(self.tokens)

    def _apply_token(self, body):
        if body["token"] in self.held:
            raise fail(409, "token_taken", "token already used")
        caller = "team:" + body["team_id"] if body["kind"] == "team" else body["kind"]
        for old in [t for t, c in self.tokens.items() if c == caller]:
            del self.tokens[old]
        self.tokens[body["token"]] = caller
        self.held.add(body["token"])
        self.domain.note_day(body["day"])
        if body["kind"] == "team":
            return {"token": {"team_id": body["team_id"], "day": body["day"]}}
        return {"token": {"role": body["kind"], "day": body["day"]}}

    def _run(self, route, params, body, caller=""):
        d = self.domain
        if route == "release":
            return d.release(body)
        if route == "advisory":
            return d.advisory(body)
        if route == "exploited":
            return d.exploited(params["id"], body)
        if route == "scan":
            return d.scan(params["id"], body)
        if route == "change":
            return d.change(params["id"], body)
        if route == "plan":
            return d.plan(body)
        if route == "yank":
            return d.yank(body)
        if route == "amendment":
            return d.amend(params["id"], body)
        if route == "withdrawal":
            return d.withdraw(params["id"], body)
        if route == "acceptance":
            return d.accept(body, caller[5:] if caller.startswith("team:") else None)
        if route == "freeze":
            return d.freeze(body, caller[5:] if caller.startswith("team:") else None)
        if route == "token":
            return self._apply_token(body)
        raise ValueError(route)

    def _remember(self, entry):
        self.idem[(entry["caller"], entry["key"])] = (
            entry["sig"], entry["status"], entry["response"])

    def _replay(self, entries):
        """Rebuild state from journal entries; recorded responses are kept as written."""
        for e in entries:
            if e["op"] == "reset":
                self._apply_reset(e["cfg"])
            elif e["op"] == "history_floor":
                if e.get("as_of", True):
                    self.domain.min_as_of = self.domain.day
                self.domain.min_known = self.scan_floor = self.domain.day
            else:
                if e["status"] < 400:
                    self._run(e["route"], e["params"], e["body"], e["caller"])
                self._remember(e)
            self.entries.append(e)

    # -- state transfer ----------------------------------------------------
    def export(self):
        return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION,
                "checksum": digest(self.entries), "entries": self.entries}

    def load_export(self, doc):
        """Replace state from an exported document or raise 422, changing nothing."""
        try:
            if (not isinstance(doc, dict) or set(doc) != {"format", "version", "checksum", "entries"}
                    or doc["format"] != EXPORT_FORMAT or doc["version"] not in IMPORTABLE_VERSIONS
                    or not isinstance(doc["entries"], list)
                    or doc["checksum"] != digest(doc["entries"])
                    or (doc["entries"] and doc["entries"][0].get("op") != "reset")):
                raise ValueError("not an export")
            fresh = Service.__new__(Service)
            fresh.journal = self.journal
            fresh._clear()
            entries = doc["entries"]
            if doc["version"] == 1:
                entries = [upgrade_stage1_entry(e) for e in entries]
            if doc["version"] <= 2:
                entries = entries + [HISTORY_FLOOR]
            elif doc["version"] == 3:
                entries = entries + [HISTORY_FLOOR_NO_AS_OF]
            fresh._replay(entries)
        except (ValueError, KeyError, TypeError, AttributeError, ApiError):
            raise invalid("document was not produced by this service")
        self.journal.rewrite(fresh.entries)
        self.domain, self.tokens, self.held = fresh.domain, fresh.tokens, fresh.held
        self.idem, self.entries = fresh.idem, fresh.entries
        self.scan_floor = fresh.scan_floor

    def reset(self, cfg):
        self._apply_reset(cfg)
        self.entries = [{"op": "reset", "cfg": cfg}]
        self.journal.rewrite(self.entries)

    def record(self, entry):
        self.journal.append(entry)
        self.entries.append(entry)
        self._remember(entry)

    # -- request pipeline --------------------------------------------------
    def authenticate(self, headers):
        auth = headers.get("Authorization") or ""
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or parts[1] not in self.tokens:
            raise fail(401, "unauthenticated", "missing or unknown token")
        return self.tokens[parts[1]]

    def handle(self, method, target, headers, raw):
        """Return (status, body-or-None)."""
        url = urlsplit(target)
        path = url.path
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard" and method == "GET":
            return 200, Raw(dashboard.PAGE, "text/html; charset=utf-8")
        if path.startswith("/_test/"):
            return self._test_endpoint(method, path, raw)
        match = None
        for route, (m, rx, roles, idem, ok) in COMPILED.items():
            hit = rx.match(path)
            if hit and m == method:
                match = (route, hit.groupdict(), roles, idem, ok)
                break
        if not match:
            if any(rx.match(path) for _, rx, *_ in COMPILED.values()):
                raise fail(405, "method_not_allowed", "method not allowed")
            raise fail(404, "not_found", "no such endpoint")
        route, params, roles, idem, ok = match
        caller = self.authenticate(headers)
        role = caller.split(":")[0]
        if role not in roles:
            raise fail(403, "forbidden", "caller may not do this")
        if route in ("get_deployment", "change", "scan"):
            self._check_deployment(params["id"], caller)
        if route in ("get_advisory", "exploited", "amendment", "withdrawal") and not self.domain.has_advisory(params["id"]):
            raise fail(404, "not_found", "unknown advisory")
        if method == "GET":
            return ok, self._read(route, params, caller, url.query)
        raw_body = body = self._parse_body(raw)
        if route == "amendment":  # ranges are in the advisory's ecosystem
            body = validation.validate_amendment(body, self.domain.advisory_ecosystem(params["id"]))
        else:
            body = VALIDATORS[route](body) if route in VALIDATORS else validate_token_body(body)
        if route == "token" and body["team_id"] is not None                 and "team:" + body["team_id"] not in self.tokens.values():
            raise fail(404, "not_found", "unknown team")
        if route in ("freeze", "acceptance"):
            self._check_deployment(body["deployment_id"], caller)
        key = headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            raise invalid("Idempotency-Key header must be 1 to 200 characters")
        sig = digest([method, path, raw_body])
        seen = self.idem.get((caller, key))
        if seen:
            if seen[0] != sig:
                raise fail(409, "idempotency_key_reuse", "key used for a different request")
            return seen[1], seen[2]
        entry = {"op": "req", "route": route, "params": params, "caller": caller, "key": key,
                 "sig": sig, "body": body}
        try:
            if body["day"] < self._oldest_accepted_day(route):
                raise fail(409, "stale_time", "day is too old")
            status, resp = ok, self._run(route, params, body, caller)
        except ApiError as err:
            status, resp = err.status, error_body(err)
        entry.update(status=status, response=resp)
        self.record(entry)
        return status, resp

    def _oldest_accepted_day(self, route):
        """The lowest `day` a request may carry: scans may trail the highest day by LATE_SCAN_DAYS."""
        if route == "scan":
            return max(self.domain.day - LATE_SCAN_DAYS, self.scan_floor)
        return self.domain.day

    def _check_deployment(self, dep_id, caller):
        if not self.domain.has_deployment(dep_id):
            raise fail(404, "not_found", "unknown deployment")
        if caller.startswith("team:") and self.domain.deployment_team(dep_id) != caller[5:]:
            raise fail(404, "not_found", "unknown deployment")

    def _read(self, route, params, caller, query):
        d = self.domain
        qs = parse_qs(query, keep_blank_values=True)
        strict = route == "exposures"
        if any(len(v) != 1 for k, v in qs.items() if strict or k in ("as_of", "known")):
            raise invalid("query parameters may not repeat")
        arg = lambda name: qs[name][0] if name in qs else None
        if route == "get_advisory":
            return d.get_advisory(params["id"])
        if route == "get_deployment":
            return d.get_deployment(params["id"], arg("as_of"))
        if route == "summary":
            return d.summary(arg("as_of"), arg("known"))
        if set(qs) - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}:
            raise invalid("unknown query parameter")
        team = caller[5:] if caller.startswith("team:") else None
        return d.exposures(team, *(arg(k) for k in ("deployment_id", "limit", "after", "ecosystem", "as_of", "known")))

    @staticmethod
    def _parse_body(raw):
        def no_dupes(pairs):
            obj = dict(pairs)
            if len(obj) != len(pairs):
                raise ValueError("duplicate field")
            return obj

        def no_const(name):
            raise ValueError(name)
        try:
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes, parse_constant=no_const)
        except (ValueError, RecursionError):
            raise invalid("body is not valid JSON")
        if not isinstance(body, dict):
            raise invalid("body must be an object")
        return body

    def _test_endpoint(self, method, path, raw):
        if path == "/_test/export" and method == "GET":
            return 200, self.export()
        if method != "POST" or path not in ("/_test/reset", "/_test/import"):
            raise fail(404, "not_found", "no such endpoint")
        body = self._parse_body(raw) if path == "/_test/reset" else self._parse_import(raw)
        if path == "/_test/reset":
            self.reset(validation.validate_reset(body))
        else:
            self.load_export(body)
        return 204, None

    @staticmethod
    def _parse_import(raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise invalid("body is not valid JSON")


class Raw:
    """A non-JSON response body."""

    def __init__(self, text, content_type):
        self.data, self.content_type = text.encode(), content_type


def error_body(err):
    return {"error": {"code": err.code, "message": err.message}}


SERVICE = None
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def log_message(self, *args):
        pass

    def _serve(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if 0 < length <= MAX_BODY else b""
        try:
            with LOCK:
                status, body = SERVICE.handle(self.command, self.path, self.headers, raw)
        except ApiError as err:
            status, body = err.status, error_body(err)
        if isinstance(body, Raw):
            payload, content_type = body.data, body.content_type
        else:
            payload = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
            content_type = "application/json" if body is not None else None
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


def main():
    global SERVICE
    SERVICE = Service(os.environ.get("DATA_DIR", "/data"))
    ThreadingHTTPServer.request_queue_size = 256
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
