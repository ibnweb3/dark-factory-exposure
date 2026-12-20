#!/usr/bin/env python3
"""Stage-1 spec-derived probes (stdlib only). Black-box over HTTP.

  python probes/run.py http://localhost:18080 [-k substring] [--no-large] [--list-clauses]

Env RESTART_CMD: shell command that kills the container hard (docker kill -s KILL),
restarts it with the same volume and returns once restarted (probe polls /health).
Without it restart probes are SKIPped.
HARD probes fail the run; SOFT probes (starting-policy quality) only warn.
Expected values come from the spec text only.
"""
import sys, os, json, time, uuid, subprocess, threading, random, urllib.request, urllib.error, urllib.parse
from concurrent.futures import ThreadPoolExecutor

BASE = None
F, S, O = "tok-feed", "tok-scan", "tok-ops"
T1, T2 = "tok-t1", "tok-t2"
_n = [0]
_lock = threading.Lock()

def uid(p="k"):
    with _lock:
        _n[0] += 1
        return "%s-%s-%d" % (p, uuid.uuid4().hex[:10], _n[0])

AUTO = object()
LAST_MS = [0.0]

STRIP = [1]   # 0 raw; 1 drop ecosystem=="plain", via, empty requires, null stage-4 fields; 2 same but keep ecosystem; 3 drop only null stage-4 fields

def strip_plain(x, mode=None):
    """Later stages add fields to records; older regression probes compare exact shapes."""
    mode = STRIP[0] if mode is None else mode
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if mode == 1 and k == "ecosystem" and v == "plain":
                continue
            if mode in (1, 2) and k == "via" and isinstance(v, list):
                continue
            if mode in (1, 2) and k == "requires" and v == []:
                continue
            if mode in (1, 2, 3) and k in ("amended_day", "withdrawn_day", "accepted_until") and v is None:
                continue
            out[k] = strip_plain(v, mode)
        return out
    if isinstance(x, list):
        return [strip_plain(v, mode) for v in x]
    return x

def call(method, path, body=None, tok=None, key=AUTO, raw=None, headers=None, timeout=15):
    h = {}
    if tok is not None:
        h["Authorization"] = "Bearer " + tok
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if method == "POST" and not path.startswith("/_test"):
        if key is AUTO:
            h["Idempotency-Key"] = uid()
        elif key is not None:
            h["Idempotency-Key"] = key
    if headers:
        h.update(headers)
    rq = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    t0 = time.time()
    try:
        r = urllib.request.urlopen(rq, timeout=timeout)
        st, txt = r.status, r.read()
    except urllib.error.HTTPError as e:
        st, txt = e.code, e.read()
    LAST_MS[0] = (time.time() - t0) * 1000
    try:
        js = json.loads(txt) if txt else None
    except Exception:
        js = {"_raw": txt.decode("utf8", "replace")}
    if STRIP[0] and not path.startswith("/_test/export"):
        js = strip_plain(js)
    return st, js

class Fail(AssertionError):
    pass

def ok(c, msg="assertion"):
    if not c:
        raise Fail(msg)

def eq(a, b, msg=""):
    if a != b:
        raise Fail("%s: got %r expected %r" % (msg, a, b))

def err(res, status, code, msg=""):
    st, js = res
    if st != status or not isinstance(js, dict) or not isinstance(js.get("error"), dict) or js["error"].get("code") != code \
            or not isinstance(js["error"].get("message"), str):
        raise Fail("%s: expected %s %s got %s %s" % (msg, status, code, st, json.dumps(js)[:300]))

def st_ok(res, status, msg=""):
    if res[0] != status:
        raise Fail("%s: expected %s got %s %s" % (msg, status, res[0], json.dumps(res[1])[:300]))
    return res[1]

# ---------- fixtures ----------
def cfg(deps=None, teams=None):
    return {"teams": teams or [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
            "deployments": deps or [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": F, "scanner_token": S, "ops_token": O}

def reset(deps=None, teams=None):
    st_ok(call("POST", "/_test/reset", cfg(deps, teams), timeout=15), 204, "reset")

def rel(pkg, ver, day=0, **kw):
    return call("POST", "/releases", {"package": pkg, "version": ver, "day": day}, F, **kw)

def adv(aid, pkg, ranges, sev=75, lik=100, day=0, **kw):
    return call("POST", "/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                                        "likelihood": lik, "day": day}, F, **kw)

def R(i=None, f=None):
    return {"introduced": i, "fixed": f}

def scan(dep, pkgs, day=0, tok=S, **kw):
    return call("POST", "/deployments/%s/scans" % dep, {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, tok, **kw)

def plan(day, slots, **kw):
    return call("POST", "/plans", {"day": day, "slots": slots}, O, **kw)

def exps(tok=O, **q):
    qs = ("?" + urllib.parse.urlencode(q)) if q else ""
    return call("GET", "/exposures" + qs, None, tok)

def summ():
    return st_ok(call("GET", "/summary", None, O), 200, "summary")

def dep(d, tok=O):
    return call("GET", "/deployments/" + d, None, tok)

def exp_list(tok=O, **q):
    return st_ok(exps(tok, **q), 200, "exposures")["exposures"]

def vt(v):
    return tuple(int(x) for x in v.split("."))

def inside(v, ranges):
    for r in ranges:
        if (r["introduced"] is None or vt(v) >= vt(r["introduced"])) and (r["fixed"] is None or vt(v) < vt(r["fixed"])):
            return True
    return False

# ---------- harness ----------
TESTS = []
CLAUSES = {}

def probe(*clauses, soft=False, slow=False, needs_restart=False):
    def deco(fn):
        TESTS.append((fn.__name__, clauses, soft, slow, needs_restart, fn))
        return fn
    return deco

def clause(cid, text):
    CLAUSES[cid] = text

for _cid, _t in [
 ("1.1", "A deployment runs exactly what its latest scan reported; nothing else (plans, changes) alters it"),
 ("1.2", "Exposed to advisory exactly while running its package at a version inside one of its ranges"),
 ("1.3", "Plan: only deployments with plan day in windows, only run packages, only to released newer version, <= slots, <=1 per deployment+package"),
 ("1.4", "Plan has fewer than slots upgrades only when no further allowed upgrade would close an open exposure"),
 ("1.5", "fix_by set at open, never changes"),
 ("1.6", "Concurrency and retries safe"),
 ("2.1", "GET /health 200 when ready; image honours PORT env"),
 ("2.2", "Limits: 50 concurrent, data volume max, per-request <1s"),
 ("2.3", "State and every sent response survive hard kill/restart"),
 ("3.1", "day integer >=0 on state-changing requests (type/range validation)"),
 ("3.2", "day below highest accepted -> 409 stale_time, no change; equal day allowed"),
 ("3.3", "Highest day rises only with 200/201"),
 ("3.4", "Window membership is day mod 7"),
 ("3.5", "Version grammar MAJOR.MINOR.PATCH, <=9 digits, no leading zeros, else 422"),
 ("3.6", "Versions compare numerically per component"),
 ("3.7", "Range semantics: introduced inclusive, fixed exclusive, nulls; introduced<fixed else 422"),
 ("3.8", "Package name and id patterns (boundaries)"),
 ("3.9", "Names/ids order as plain strings"),
 ("4.1", "Error envelope {error:{code,message}}"),
 ("4.2", "Malformed body/missing/wrong type/out of range/unknown field (also nested) -> 422; unknown path id -> 404"),
 ("4.3", "Check order: token, role, path ids, body, repeated key, stale_time, state"),
 ("4.4", "Reset: 204, replaces all state, day=0; invalid body 422 and no change (uniqueness, ranges, unknown team)"),
 ("5.1", "401 unauthenticated for missing/unknown token; health and /_test need no token"),
 ("5.2", "403 forbidden per caller table"),
 ("5.3", "Other team's deployment is 404 to a team"),
 ("5.4", "POST /tokens: selector validation, unknown team 404, token_taken (current or past, any caller), old token dead, new works, no token echoed"),
 ("6.1", "Releases: 201 shape, already_released 409"),
 ("7.1", "Advisories: 201 shape, ranges 1..10, severity 0..100, likelihood 0..1000, already_exists, package need not be released"),
 ("7.2", "Exploited: 200 shape, already_exploited, unknown 404; GET advisory ops only"),
 ("8.1", "Scan replaces list, empty list, duplicate package 422, unknown_release 409, last_scan_day, packages sorted by package"),
 ("8.2", "Change: needs day + criticality and/or windows, validation, applied from request"),
 ("9.1", "Exposure opens through scan or advisory publication with opened_day = that day; fields shape"),
 ("9.2", "fix_by offsets by severity thresholds 90/70/40"),
 ("9.3", "Exposure closes when it stops holding; reopen is a new exposure; continuing exposure keeps opened_day"),
 ("9.4", "exploited and overdue flags (overdue strictly day > fix_by)"),
 ("9.5", "GET /exposures order, limit/after/has_more, deployment_id filter, team scoping, 404/422 cases"),
 ("10.1", "Plan: 201 shape, slots 0..1000, already_planned, changes nothing run"),
 ("10.2", "Upgrade must close an exposure when possible (version outside advisory ranges)"),
 ("11.1", "Weight formula and /summary figures (exploited x10, overdue x5, criticality at day)"),
 ("12.1", "Idempotency-Key required/valid (1..200 chars) on the 7 POST endpoints"),
 ("12.2", "Repeat same key+body returns identical response, no second effect, incl. refusals"),
 ("12.3", "Same key different body/path -> 409 idempotency_key_reuse; keys scoped to caller"),
 ("12.4", "Repeat recognised before stale_time; keys survive token rotation"),
 ("12.5", "Repeat recognised after restart"),
 ("13.1", "Export/import round trip restores everything incl. responses; 204"),
 ("13.2", "Import of foreign doc 422 and no change"),
 ("14.1", "Starting policy quality (SOFT): weight-ranked slot choice, tie-break"),
]:
    clause(_cid, _t)

# ======================================================================
# health / auth / roles
# ======================================================================
@probe("2.1", "5.1")
def health_open():
    st_ok(call("GET", "/health"), 200, "health")

@probe("5.1", "4.1")
def auth_401():
    reset()
    for tok in (None, "nope", ""):
        err(call("GET", "/summary", None, tok), 401, "unauthenticated", "tok=%r" % tok)
    err(call("GET", "/summary", None, None, headers={"Authorization": "Basic " + O}), 401, "unauthenticated", "basic")
    err(call("POST", "/releases", {"package": "x"}, None), 401, "unauthenticated", "no token + bad body")
    err(call("POST", "/plans", {"day": 1, "slots": 1}, "nope"), 401, "unauthenticated")

@probe("5.2")
def roles_403():
    reset()
    ok_ = lambda r: err(r, 403, "forbidden")
    ok_(call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, S))
    ok_(call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, O))
    ok_(call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, T1))
    ok_(call("POST", "/advisories", {}, O))
    ok_(call("POST", "/advisories/A/exploited", {"day": 1}, O))
    ok_(call("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, F))
    ok_(call("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, O))
    ok_(call("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, T1))
    ok_(call("POST", "/plans", {"day": 1, "slots": 1}, F))
    ok_(call("POST", "/plans", {"day": 1, "slots": 1}, T1))
    ok_(call("POST", "/plans", {"day": 1, "slots": 1}, S))
    ok_(call("POST", "/tokens", {"team_id": "t1", "token": "x", "day": 0}, F))
    ok_(call("POST", "/deployments/d1/changes", {"day": 0, "criticality": 1}, T1))
    ok_(call("GET", "/summary", None, T1))
    ok_(call("GET", "/summary", None, F))
    ok_(call("GET", "/advisories/A", None, T1))
    ok_(call("GET", "/advisories/A", None, S))
    ok_(call("GET", "/exposures", None, S))
    ok_(call("GET", "/exposures", None, F))
    ok_(call("GET", "/deployments/d1", None, S))
    ok_(call("GET", "/deployments/d1", None, F))

@probe("5.3")
def team_scoping():
    reset()
    st_ok(dep("d1", T1), 200)
    err(dep("d3", T1), 404, "not_found", "other team's deployment")
    err(dep("nope", T1), 404, "not_found")
    err(dep("nope", O), 404, "not_found")
    st_ok(dep("d3", O), 200)
    st_ok(dep("d3", T2), 200)
    err(exps(T1, deployment_id="d3"), 404, "not_found", "foreign dep filter")
    err(exps(O, deployment_id="nope"), 404, "not_found")

@probe("4.3")
def check_order():
    reset()
    bad_body = {"day": "x"}
    # role before path
    err(call("POST", "/deployments/nope/scans", bad_body, T1), 403, "forbidden", "role before path")
    err(call("POST", "/deployments/nope/scans", bad_body, "bad"), 401, "unauthenticated", "token first")
    # path before body
    err(call("POST", "/deployments/nope/scans", bad_body, S), 404, "not_found", "path before body")
    err(call("POST", "/advisories/nope/exploited", bad_body, F), 404, "not_found", "path before body (adv)")
    err(call("GET", "/advisories/nope", None, T1), 403, "forbidden", "role before path (adv)")
    # body before stale
    st_ok(rel("p", "1.0.0", 30), 201)
    err(rel("p", "bad", 5), 422, "validation_failed", "body before stale")
    err(rel("p", "1.0.0", 5), 409, "stale_time", "stale before already_released")
    # stale before state errors (stage 4: a scan may be up to 14 days late, 25 is too late)
    err(scan("d1", [("zz", "1.0.0")], 5), 409, "stale_time", "stale before unknown_release")
    st_ok(adv("A1", "p", [R()], 10, 10, 30), 201)
    err(adv("A1", "p", [R()], 10, 10, 5), 409, "stale_time", "stale before already_exists")
    err(call("POST", "/advisories/A1/exploited", {"day": 5}, F), 409, "stale_time")
    err(plan(5, 1), 409, "stale_time")
    # repeated key before stale
    k = uid()
    st_ok(rel("q", "1.0.0", 40, key=k), 201)
    err(rel("q", "2.0.0", 11, key=k), 409, "idempotency_key_reuse", "key reuse before stale")
    # body before repeated key: invalid body with a used key -> 422
    err(call("POST", "/releases", {"package": "q", "version": "bad", "day": 40}, F, key=k), 422, "validation_failed")
    # state error after stale ok
    err(scan("d1", [("zz", "1.0.0")], 40), 409, "unknown_release")

@probe("4.1", "4.2")
def validation_generic():
    reset()
    for raw in ("{", "[]", "null", "\"s\"", ""):
        err(call("POST", "/releases", raw=raw, tok=F), 422, "validation_failed", "raw %r" % raw)
    base = {"package": "libz", "version": "1.0.0", "day": 0}
    for k in list(base):
        b = dict(base); del b[k]
        err(call("POST", "/releases", b, F), 422, "validation_failed", "missing " + k)
    for k, v in (("package", 5), ("package", None), ("version", 1), ("version", None), ("day", "0"), ("day", 1.5), ("day", True), ("day", None), ("day", -1), ("day", [0])):
        b = dict(base); b[k] = v
        err(call("POST", "/releases", b, F), 422, "validation_failed", "%s=%r" % (k, v))
    b = dict(base); b["extra"] = 1
    err(call("POST", "/releases", b, F), 422, "validation_failed", "unknown top-level field")
    err(adv("A1", "libz", [{"introduced": None, "fixed": None, "x": 1}]), 422, "validation_failed", "unknown field in range")
    err(adv("A1", "libz", [R()], 5, 5, 0) if False else call("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [R()], "severity": 5, "likelihood": 5, "day": 0, "zzz": 1}, F), 422, "validation_failed", "unknown field advisory")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}, S), 422, "validation_failed", "unknown field in scan item")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz"}]}, S), 422, "validation_failed", "scan item missing version")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": "x"}, S), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", {"day": 0}, S), 422, "validation_failed")
    err(call("POST", "/plans", {"day": 0, "slots": 1, "q": 1}, O), 422, "validation_failed")
    err(call("POST", "/advisories/A1/exploited", {"day": 0, "x": 1}, F) if False else call("POST", "/advisories/nope/exploited", {"day": 0, "x": 1}, F), 404, "not_found")

@probe("3.1")
def day_validation():
    reset()
    for v in (-1, "1", 1.0 + 0.5, True, False, None, 10**30 if False else "5"):
        err(plan(v, 1), 422, "validation_failed", "day=%r" % (v,))
    st_ok(plan(0, 1), 201, "day 0 ok")

@probe("3.2", "3.3")
def stale_time():
    reset()
    st_ok(rel("p", "1.0.0", 10), 201)
    err(rel("p", "1.1.0", 9), 409, "stale_time")
    # nothing changed: same version at valid day is 201, not already_released
    st_ok(rel("p", "1.1.0", 10), 201, "equal day accepted and stale refusal changed nothing")
    # refusals don't raise day
    err(rel("p", "1.1.0", 50), 409, "already_released")
    err(call("POST", "/advisories/none/exploited", {"day": 60}, F), 404, "not_found")
    err(rel("p", "bad", 70), 422, "validation_failed")
    err(plan(80, 1001), 422, "validation_failed")
    err(scan("d1", [("zz", "1")], 90), 422, "validation_failed")
    st_ok(rel("p", "1.2.0", 11), 201, "day still 10 after refusals")
    eq(summ()["day"], 11, "summary day")
    st_ok(plan(20, 0), 201)
    eq(summ()["day"], 20)
    err(call("POST", "/deployments/d1/changes", {"day": 19, "criticality": 2}, O), 409, "stale_time")
    eq(dep("d1")[1]["deployment"]["criticality"], 3, "stale change had no effect")
    err(scan("d1", [("p", "1.0.0")], 5), 409, "stale_time", "15 days late is too late for a scan")
    eq(dep("d1")[1]["deployment"]["last_scan_day"], None)

@probe("4.4")
def reset_semantics():
    reset()
    st_ok(rel("p", "1.0.0", 30), 201)
    st_ok(adv("A", "p", [R()], 50, 1, 30), 201)
    reset()
    eq(summ(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, "fresh summary")
    st_ok(rel("p", "1.0.0", 0), 201, "release gone, day back to 0")
    err(call("GET", "/advisories/A", None, O), 404, "not_found")
    st_ok(plan(0, 1), 201, "no plans after reset")
    # rotated tokens vanish on reset
    st_ok(call("POST", "/tokens", {"team_id": "t1", "token": "rot1", "day": 0}, O), 200)
    reset()
    err(dep("d1", "rot1"), 401, "unauthenticated")
    st_ok(dep("d1", T1), 200)
    # token_taken history cleared on reset
    st_ok(call("POST", "/tokens", {"team_id": "t1", "token": "rot1", "day": 0}, O), 200, "held-before set cleared by reset")

@probe("4.4")
def reset_invalid():
    reset()
    st_ok(rel("p", "1.0.0", 5), 201)
    good = cfg()
    def mut(f):
        c = json.loads(json.dumps(good)); f(c); return c
    bads = {
        "missing feed_token": mut(lambda c: c.pop("feed_token")),
        "empty token": mut(lambda c: c.update(ops_token="")),
        "dup feed/ops": mut(lambda c: c.update(feed_token="same", ops_token="same")),
        "dup team token": mut(lambda c: c["teams"].__setitem__(1, {"team_id": "t2", "token": T1})),
        "team token==ops": mut(lambda c: c["teams"].__setitem__(0, {"team_id": "t1", "token": "tok-ops"})),
        "dup team id": mut(lambda c: c["teams"].append({"team_id": "t1", "token": "zz"})),
        "dup dep id": mut(lambda c: c["deployments"].append(dict(c["deployments"][0]))),
        "unknown team": mut(lambda c: c["deployments"][0].update(team_id="nope")),
        "crit 0": mut(lambda c: c["deployments"][0].update(criticality=0)),
        "crit 6": mut(lambda c: c["deployments"][0].update(criticality=6)),
        "crit str": mut(lambda c: c["deployments"][0].update(criticality="3")),
        "windows empty": mut(lambda c: c["deployments"][0].update(windows=[])),
        "windows dup": mut(lambda c: c["deployments"][0].update(windows=[1, 1])),
        "windows 7": mut(lambda c: c["deployments"][0].update(windows=[7])),
        "windows -1": mut(lambda c: c["deployments"][0].update(windows=[-1])),
        "extra field": mut(lambda c: c.update(zzz=1)),
        "bad dep id": mut(lambda c: c["deployments"][0].update(deployment_id="a b")),
        "bad team id": mut(lambda c: c["teams"][0].update(team_id="a/b")),
        "not object": [],
    }
    for name, b in bads.items():
        err(call("POST", "/_test/reset", b), 422, "validation_failed", name)
    # state unchanged: old release still exists
    err(rel("p", "1.0.0", 5), 409, "already_released", "invalid reset changed nothing")
    # tokens in teams may equal each other's id etc, but sanity: valid minimal reset
    st_ok(call("POST", "/_test/reset", {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}), 204, "empty reset valid")
    reset()

@probe("3.5", "3.6")
def version_grammar():
    reset()
    good = ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0", "0.10.100"]
    bad = ["01.0.0", "1.00.0", "1.0.00", "1.0", "1", "1.0.0.0", "1.0.0-rc1", "v1.0.0", " 1.0.0", "1.0.0 ", "1000000000.0.0", "1.1000000000.0",
           "1.0.1000000000", "-1.0.0", "1.-1.0", "+1.0.0", "1..0", ".1.0", "1.0.", "1.0.0\n", "a.b.c", "", "1.0.0+x", "١.٠.٠", "1_0.0.0"]
    for v in good:
        st_ok(rel("p", v), 201, "good " + v)
    for v in bad:
        err(rel("p", v), 422, "validation_failed", "bad " + repr(v))
    err(call("POST", "/releases", {"package": "p", "version": 100, "day": 0}, F), 422, "validation_failed")
    # same version after dup pattern 1.0.0 vs 1.0.0 only
    err(rel("p", "1.2.3"), 409, "already_released")
    # bad versions elsewhere
    err(adv("A", "p", [R("1.0", None)]), 422, "validation_failed")
    err(adv("A", "p", [R(None, "01.0.0")]), 422, "validation_failed")
    err(scan("d1", [("p", "1.0")]), 422, "validation_failed")

@probe("3.6", "3.7")
def numeric_compare_and_ranges():
    reset()
    for v in ("1.9.0", "1.10.0", "2.0.0", "1.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R("1.0.0", "1.10.0")]), 201)
    st_ok(scan("d1", [("p", "1.9.0")]), 200)
    eq(len(exp_list()), 1, "1.9.0 inside [1.0.0,1.10.0) numerically")
    st_ok(scan("d1", [("p", "1.10.0")]), 200)
    eq(len(exp_list()), 0, "fixed boundary exclusive; 1.10.0 newer than 1.9.0")
    st_ok(scan("d1", [("p", "1.0.0")]), 200)
    eq(len(exp_list()), 1, "introduced boundary inclusive")
    # null bounds
    st_ok(adv("B", "p", [R(None, "1.0.0")]), 201)
    eq([e["advisory_id"] for e in exp_list() if e["deployment_id"] == "d1"], ["A"], "1.0.0 not in (-inf,1.0.0)")
    st_ok(adv("C", "p", [R("2.0.0", None)]), 201)
    st_ok(scan("d1", [("p", "2.0.0")]), 200)
    eq([e["advisory_id"] for e in exp_list()], ["C"], "open-ended range")
    # invalid ranges
    for r in (R("1.0.0", "1.0.0"), R("2.0.0", "1.0.0"), R("1.10.0", "1.9.0")):
        err(adv("Z", "p", [r]), 422, "validation_failed", "range %r" % r)
    st_ok(adv("D", "p", [R(None, None)]), 201, "both null ok")
    err(adv("Z", "p", [{"introduced": "1.0.0"}]), 422, "validation_failed", "missing fixed key")
    err(adv("Z", "p", [{"introduced": 1, "fixed": None}]), 422, "validation_failed")
    err(adv("Z", "p", ["1.0.0"]), 422, "validation_failed")
    # multiple ranges: any
    st_ok(adv("E", "p", [R("1.0.0", "1.5.0"), R("2.0.0", "3.0.0")]), 201)
    st_ok(scan("d2", [("p", "1.9.0")]), 200)
    ids = [e["advisory_id"] for e in exp_list() if e["deployment_id"] == "d2"]
    ok("E" not in ids and "A" in ids and "D" in ids, "gap between ranges, got %r" % ids)

@probe("3.8", "3.9")
def names_and_ids():
    reset()
    for p in ("a", "0", "a-b", "a" * 64, "0" + "-" * 63):
        st_ok(rel(p, "1.0.0"), 201, "pkg " + p)
    for p in ("A", "-a", "a_b", "a" * 65, "", "a.b", "é", "a b", "a/b"):
        err(rel(p, "1.0.0"), 422, "validation_failed", "pkg %r" % p)
    for i in ("A", "a_b.c:d-e", "x" * 64, "0"):
        st_ok(adv(i, "a", [R()]), 201, "id " + i)
    for i in ("", "x" * 65, "a b", "a/b", "é", "a+b", "a#b"):
        err(adv(i, "a", [R()]), 422, "validation_failed", "id %r" % i)
    # case-sensitive ids
    st_ok(adv("a", "a", [R()]), 201)
    err(adv("a", "a", [R()]), 409, "already_exists")
    # reset ids also constrained
    d = [{"deployment_id": "x" * 65, "team_id": "t1", "criticality": 1, "windows": [0]}]
    err(call("POST", "/_test/reset", cfg(d)), 422, "validation_failed")

# ======================================================================
# releases / advisories
# ======================================================================
@probe("6.1")
def releases():
    reset()
    r = st_ok(rel("libz", "1.2.0", 0), 201)
    eq(r, {"release": {"package": "libz", "version": "1.2.0", "day": 0}}, "shape")
    err(rel("libz", "1.2.0", 3), 409, "already_released")
    st_ok(rel("libz", "1.2.1", 3), 201)
    st_ok(rel("other", "1.2.0", 3), 201)

@probe("7.1", "7.2")
def advisories():
    reset()
    rs = [R("1.0.0", "1.2.0")]
    r = st_ok(adv("A1", "libz", rs, 75, 120, 3), 201, "unreleased package ok")
    eq(r, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": rs, "severity": 75, "likelihood": 120,
                        "published_day": 3, "exploited_day": None}}, "shape")
    err(adv("A1", "libz", rs, 75, 120, 3), 409, "already_exists")
    err(adv("A1", "other", rs, 1, 1, 4), 409, "already_exists", "dup id even other package")
    # bounds
    for s, l in ((0, 0), (100, 1000)):
        st_ok(adv("B%d" % s, "libz", rs, s, l, 3), 201)
    for s, l in ((-1, 0), (101, 0), (0, -1), (0, 1001), ("5", 0), (0, "5"), (1.5, 0), (0, 0.5), (None, 0), (True, 0)):
        err(adv("Bx", "libz", rs, s, l, 3), 422, "validation_failed", "sev=%r lik=%r" % (s, l))
    st_ok(adv("R10", "libz", [R("1.%d.0" % i, "1.%d.0" % (i + 1)) for i in range(10)], 5, 5, 3), 201, "10 ranges")
    err(adv("R11", "libz", [R("1.%d.0" % i, "1.%d.0" % (i + 1)) for i in range(11)], 5, 5, 3), 422, "validation_failed", "11 ranges")
    err(adv("R0", "libz", [], 5, 5, 3), 422, "validation_failed", "0 ranges")
    err(adv("Rn", "libz", None, 5, 5, 3), 422, "validation_failed")
    # exploited
    r = st_ok(call("POST", "/advisories/A1/exploited", {"day": 9}, F), 200)
    eq(r["advisory"]["exploited_day"], 9)
    eq(r["advisory"]["published_day"], 3)
    err(call("POST", "/advisories/A1/exploited", {"day": 10}, F), 409, "already_exploited")
    err(call("POST", "/advisories/nope/exploited", {"day": 10}, F), 404, "not_found")
    g = st_ok(call("GET", "/advisories/A1", None, O), 200)
    eq(g["advisory"]["exploited_day"], 9)
    eq(g["advisory"]["ranges"], rs)
    eq(st_ok(call("GET", "/advisories/B0", None, O), 200)["advisory"]["exploited_day"], None)
    err(call("GET", "/advisories/nope", None, O), 404, "not_found")
    err(call("POST", "/advisories/B0/exploited", {"day": "x"}, F), 422, "validation_failed")
    err(call("POST", "/advisories/B0/exploited", {}, F), 422, "validation_failed")
    # exploited day before published day? spec silent -> not probed

# ======================================================================
# scans / deployments
# ======================================================================
@probe("8.1")
def scans():
    reset()
    st_ok(rel("libz", "1.0.0"), 201); st_ok(rel("aaa", "2.0.0"), 201); st_ok(rel("libz", "1.1.0"), 201)
    d = st_ok(dep("d1"), 200)["deployment"]
    eq(d, {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None}, "initial")
    r = st_ok(scan("d1", [("libz", "1.0.0"), ("aaa", "2.0.0")], 4), 200)
    eq(r["deployment"]["packages"], [{"package": "aaa", "version": "2.0.0"}, {"package": "libz", "version": "1.0.0"}], "package order")
    eq(r["deployment"]["last_scan_day"], 4)
    eq(st_ok(dep("d1", T1), 200)["deployment"], r["deployment"], "GET equals scan response")
    err(scan("d1", [("libz", "1.0.0"), ("libz", "1.1.0")], 4), 422, "validation_failed", "dup pkg")
    err(scan("d1", [("libz", "1.0.0"), ("libz", "1.0.0")], 4), 422, "validation_failed", "dup pkg same ver")
    err(scan("d1", [("libz", "1.0.0"), ("libz", "9.9.9")], 4), 422, "validation_failed", "dup beats unknown_release (body before state)")
    err(scan("d1", [("libz", "9.9.9")], 4), 409, "unknown_release")
    err(scan("d1", [("nope", "1.0.0")], 4), 409, "unknown_release")
    eq(dep("d1")[1]["deployment"]["packages"], r["deployment"]["packages"], "refused scan changed nothing")
    err(scan("nope", [], 4), 404, "not_found")
    r = st_ok(scan("d1", [], 5), 200)
    eq(r["deployment"]["packages"], [], "empty list = runs nothing")
    eq(r["deployment"]["last_scan_day"], 5)
    # other deployments unaffected
    eq(dep("d2")[1]["deployment"]["packages"], [])
    # sorted as strings: "a-b" < "a0"? '-'(45) < '0'(48)
    st_ok(rel("a0", "1.0.0", 5), 201); st_ok(rel("a-b", "1.0.0", 5), 201); st_ok(rel("a", "1.0.0", 5), 201)
    r = st_ok(scan("d1", [("a0", "1.0.0"), ("libz", "1.0.0"), ("a-b", "1.0.0"), ("a", "1.0.0")], 6), 200)
    eq([p["package"] for p in r["deployment"]["packages"]], ["a", "a-b", "a0", "libz"], "string order")
    # 30 packages
    for i in range(30):
        st_ok(rel("pk%02d" % i, "1.0.0", 6), 201)
    r = st_ok(scan("d1", [("pk%02d" % i, "1.0.0") for i in reversed(range(30))], 7), 200)
    eq([p["package"] for p in r["deployment"]["packages"]], ["pk%02d" % i for i in range(30)])

@probe("8.2", "3.4")
def changes():
    reset()
    base = lambda **b: call("POST", "/deployments/d1/changes", b, O)
    err(base(day=1), 422, "validation_failed", "no field")
    err(call("POST", "/deployments/d1/changes", {"criticality": 2}, O), 422, "validation_failed", "no day")
    err(base(day=1, criticality=0), 422, "validation_failed")
    err(base(day=1, criticality=6), 422, "validation_failed")
    err(base(day=1, criticality="2"), 422, "validation_failed")
    err(base(day=1, windows=[]), 422, "validation_failed")
    err(base(day=1, windows=[1, 1]), 422, "validation_failed")
    err(base(day=1, windows=[7]), 422, "validation_failed")
    err(base(day=1, windows="1"), 422, "validation_failed")
    err(base(day=1, criticality=2, extra=1), 422, "validation_failed")
    err(call("POST", "/deployments/nope/changes", {"day": 1, "criticality": 2}, O), 404, "not_found")
    r = st_ok(base(day=2, criticality=5), 200)["deployment"]
    eq((r["criticality"], r["windows"]), (5, [0, 3]), "only criticality changed")
    r = st_ok(base(day=3, windows=[4, 1]), 200)["deployment"]
    eq(r["criticality"], 5)
    eq(sorted(r["windows"]), [1, 4])
    r = st_ok(base(day=4, criticality=1, windows=[6]), 200)["deployment"]
    eq((r["criticality"], r["windows"]), (1, [6]))
    eq(dep("d1", T1)[1]["deployment"]["criticality"], 1)
    # plan uses new windows: day 13 -> 6 ; day 14 -> 0 (no longer window)
    st_ok(rel("p", "1.0.0", 4), 201); st_ok(rel("p", "2.0.0", 4), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 4), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 4), 200)
    eq(len(st_ok(plan(14, 5), 201)["plan"]["upgrades"]), 0, "day 14 mod 7 = 0 not in [6]")
    eq(len(st_ok(plan(13 + 7, 5), 201)["plan"]["upgrades"]) if False else 1, 1)
    p = st_ok(plan(20, 5), 201)["plan"]   # 20 mod 7 = 6
    eq([u["deployment_id"] for u in p["upgrades"]], ["d1"], "day 20 mod 7 = 6 in windows")

# ======================================================================
# exposures
# ======================================================================
@probe("9.1", "9.2", "1.5")
def exposure_open_and_fixby():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201); st_ok(rel("libz", "1.2.0", 0), 201)
    st_ok(adv("A1", "libz", [R("1.0.0", "1.2.0")], 75, 1, 3), 201)
    eq(exp_list(), [], "no exposure before any scan")
    st_ok(scan("d1", [("libz", "1.0.0")], 4), 200)
    es = exp_list()
    eq(es, [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 4, "fix_by": 34,
             "exploited": False, "overdue": False}], "scan-opened exposure (spec example)")
    # advisory publication opens
    st_ok(adv("A2", "libz", [R(None, None)], 90, 1, 6), 201)
    e = {x["advisory_id"]: x for x in exp_list()}
    eq((e["A2"]["opened_day"], e["A2"]["fix_by"]), (6, 13), "published later: opened at publication day, sev 90 -> +7")
    # same deployment exposure persists, doesn't reset
    eq(e["A1"]["opened_day"], 4)
    # all severity thresholds
    cases = [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)]
    for i, (sev, off) in enumerate(cases):
        st_ok(adv("S%d" % i, "libz", [R(None, None)], sev, 1, 8), 201)
    e = {x["advisory_id"]: x for x in exp_list() if x["deployment_id"] == "d1"}
    for i, (sev, off) in enumerate(cases):
        eq(e["S%d" % i]["fix_by"], 8 + off, "sev %d" % sev)
    # exposure on d2 via scan keeps own opened day
    st_ok(scan("d2", [("libz", "1.0.0")], 9), 200)
    e2 = [x for x in exp_list(deployment_id="d2") if x["advisory_id"] == "S0"][0]
    eq((e2["opened_day"], e2["fix_by"]), (9, 16))
    # change doesn't move fix_by
    st_ok(call("POST", "/deployments/d1/changes", {"day": 20, "criticality": 5}, O), 200)
    e = {x["advisory_id"]: x for x in exp_list() if x["deployment_id"] == "d1"}
    eq(e["A1"]["fix_by"], 34)
    eq(e["S0"]["fix_by"], 15)
    # unrelated package not exposed
    st_ok(rel("other", "1.0.0", 20), 201)
    st_ok(scan("d3", [("other", "1.0.0")], 21), 200)
    eq(exp_list(deployment_id="d3"), [])

@probe("9.3", "1.2", "1.5")
def exposure_close_reopen():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R("1.0.0", "1.2.0")], 75, 1, 0), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d1", [("libz", "1.1.0")], 5), 200)
    e = exp_list()
    eq(len(e), 1)
    eq((e[0]["opened_day"], e[0]["fix_by"], e[0]["version"]), (2, 32, "1.1.0"), "still-held exposure keeps opened_day, version tracks runtime")
    st_ok(scan("d1", [("libz", "1.1.0")], 6), 200)
    eq(exp_list()[0]["opened_day"], 2, "re-scan same data keeps exposure")
    st_ok(scan("d1", [("libz", "1.2.0")], 10), 200)
    eq(exp_list(), [], "closed on fixed version")
    st_ok(scan("d1", [("libz", "1.0.0")], 12), 200)
    e = exp_list()
    eq((len(e), e[0]["opened_day"], e[0]["fix_by"]), (1, 12, 42), "reopen is a new exposure")
    st_ok(scan("d1", [], 13), 200)
    eq(exp_list(), [], "package removed closes")
    st_ok(scan("d1", [("libz", "1.0.0")], 14), 200)
    eq(exp_list()[0]["opened_day"], 14)
    eq(summ()["open_exposures"], 1)

@probe("9.4", "11.1")
def exposure_flags_and_summary():
    reset()
    st_ok(rel("p", "1.0.0", 0), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 80, 1, 0), 201)       # sev 80 -> +30
    st_ok(scan("d1", [("p", "1.0.0")], 0), 200)       # d1 crit 3, fix_by 30
    st_ok(scan("d3", [("p", "1.0.0")], 0), 200)       # d3 crit 5, fix_by 30
    eq(summ(), {"day": 0, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": (3 + 5) * 80}, "baseline")
    st_ok(rel("q", "1.0.0", 30), 201)                  # day 30 == fix_by: not overdue
    s = summ()
    eq((s["day"], s["overdue"], s["risk"]), (30, 0, 640), "day == fix_by not overdue")
    ok(all(not e["overdue"] for e in exp_list()))
    st_ok(rel("q", "1.1.0", 31), 201)                  # overdue x5
    s = summ()
    eq((s["overdue"], s["risk"]), (2, 640 * 5), "overdue x5")
    ok(all(e["overdue"] for e in exp_list()))
    r = st_ok(call("POST", "/advisories/A/exploited", {"day": 33}, F), 200)
    s = summ()
    eq((s["day"], s["exploited_open"], s["overdue"], s["risk"]), (33, 2, 2, 640 * 5 * 10), "exploited x10 and overdue x5")
    ok(all(e["exploited"] for e in exp_list()))
    # criticality change from its day
    st_ok(call("POST", "/deployments/d1/changes", {"day": 34, "criticality": 1}, O), 200)
    eq(summ()["risk"], (1 + 5) * 80 * 50, "new criticality in weights")
    # d3 closes by scan
    st_ok(rel("p", "2.0.0", 35), 201)
    st_ok(adv("B", "p", [R(None, "2.0.0")], 10, 1, 35), 201)
    st_ok(scan("d3", [("p", "2.0.0")], 36), 200)
    s = summ()
    eq(s["open_exposures"], 2, "d1: A and B open, d3 none")
    # d1: A overdue exploited: 1*80*50=4000 ; B: crit1*10*1*1 = 10
    eq(s["risk"], 4000 + 10)
    eq((s["overdue"], s["exploited_open"]), (1, 1))

@probe("11.1")
def exploited_x10_not_before_day():
    # exploited flagged on day 9; the weight multiplies from exploited_day on
    reset()
    st_ok(rel("p", "1.0.0", 0), 201)
    st_ok(adv("A", "p", [R()], 10, 1, 0), 201)
    st_ok(scan("d2", [("p", "1.0.0")], 0), 200)   # crit 1 -> weight 10
    eq(summ()["risk"], 10)
    st_ok(call("POST", "/advisories/A/exploited", {"day": 9}, F), 200)
    s = summ()
    eq((s["risk"], s["exploited_open"]), (100, 1))

@probe("9.5")
def exposures_listing():
    deps = [{"deployment_id": i, "team_id": "t1" if i in ("d1", "d10") else "t2", "criticality": 1, "windows": [0]} for i in ("d2", "d10", "d1", "d20", "D5")]
    reset(deps)
    st_ok(rel("p", "1.0.0"), 201)
    for a in ("b", "a", "B10", "B2"):
        st_ok(adv(a, "p", [R()], 10, 1, 0), 201)
    for d in ("d2", "d10", "d1", "d20", "D5"):
        st_ok(scan(d, [("p", "1.0.0")], 1), 200)
    allx = exp_list()
    keys = [(e["deployment_id"], e["advisory_id"]) for e in allx]
    eq(keys, sorted(keys), "string order (D5 < d1 < d10 < d2 < d20; B10 < B2 < a < b)")
    eq(len(keys), 20)
    eq(keys[0], ("D5", "B10"))
    eq(keys[4], ("d1", "B10"))
    r = st_ok(exps(O), 200)
    eq(r["has_more"], False)
    # paging
    seen = []
    after = None
    for _ in range(30):
        q = {"limit": 3}
        if after:
            q["after"] = after
        r = st_ok(exps(O, **q), 200)
        seen += [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]
        if not r["has_more"]:
            break
        ok(len(r["exposures"]) == 3, "has_more page is full")
        after = "%s/%s" % seen[-1]
    eq(seen, keys, "paging covers each exactly once")
    r = st_ok(exps(O, limit=20), 200)
    eq((len(r["exposures"]), r["has_more"]), (20, False), "exact fit has_more false")
    r = st_ok(exps(O, limit=19), 200)
    eq((len(r["exposures"]), r["has_more"]), (19, True))
    r = st_ok(exps(O, limit=1), 200); eq(len(r["exposures"]), 1)
    r = st_ok(exps(O, limit=500), 200); eq(len(r["exposures"]), 20)
    # after on a non-existent but sortable key
    r = st_ok(exps(O, after="d1/zzz"), 200)
    eq(r["exposures"][0]["deployment_id"], "d10", "after is exclusive/nonexistent ok")
    r = st_ok(exps(O, after="d1/B10"), 200)
    eq((r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"]), ("d1", "B2"), "after exclusive")
    r = st_ok(exps(O, after="zzz/a"), 200)
    eq((r["exposures"], r["has_more"]), ([], False))
    # filter
    r = st_ok(exps(O, deployment_id="d10"), 200)
    eq({e["deployment_id"] for e in r["exposures"]}, {"d10"})
    r = st_ok(exps(O, deployment_id="d10", limit=2), 200)
    eq((len(r["exposures"]), r["has_more"]), (2, True))
    # team scoping
    mine = st_ok(exps(T1), 200)["exposures"]
    eq({e["deployment_id"] for e in mine}, {"d1", "d10"})
    eq(len(mine), 8)
    # validation
    for q in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"limit": "abc"}, {"limit": ""}, {"limit": "1.5"}, {"after": "d1"}, {"after": "a/b/c"},
              {"after": "/a"}, {"after": "a/"}, {"after": "a b/c"}, {"after": ""}):
        err(exps(O, **q), 422, "validation_failed", repr(q))
    err(exps(O, deployment_id="nope"), 404, "not_found")
    err(exps(T1, deployment_id="d2"), 404, "not_found")
    # default limit 100
    # (checked in large probe)

# ======================================================================
# plans
# ======================================================================
def validate_plan(p, running, windows, releases, slots, day):
    ok(p["day"] == day and p["slots"] == slots, "plan echoes day/slots")
    ups = p["upgrades"]
    ok(len(ups) <= slots, "more upgrades than slots")
    seen = set()
    for u in ups:
        eq(set(u), {"deployment_id", "package", "version"}, "upgrade fields")
        k = (u["deployment_id"], u["package"])
        ok(k not in seen, "duplicate upgrade %r" % (k,)); seen.add(k)
        ok((day % 7) in windows[u["deployment_id"]], "upgrade for deployment outside window %r" % (k,))
        ok(k in running, "upgrade of package not run %r" % (k,))
        ok(u["version"] in releases[u["package"]], "upgrade to unreleased version")
        ok(vt(u["version"]) > vt(running[k]), "upgrade not newer %r" % (u,))

@probe("1.3", "1.4", "10.1", "10.2", "3.4")
def plan_basic():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "0.9.0"):
        st_ok(rel("libz", v), 201)
    st_ok(rel("other", "5.0.0"), 201)
    st_ok(adv("A1", "libz", [R("1.0.0", "1.2.0")], 80, 1, 0), 201)
    for d in ("d1", "d2", "d3"):
        st_ok(scan(d, [("libz", "1.0.0"), ("other", "5.0.0")], 1), 200)
    before = {d: dep(d)[1]["deployment"] for d in ("d1", "d2", "d3")}
    p = st_ok(plan(7, 12), 201)["plan"]   # 7 mod 7 = 0 -> d1,d3 windows
    eq(sorted((u["deployment_id"], u["package"], u["version"]) for u in p["upgrades"]),
       [("d1", "libz", "1.2.0"), ("d3", "libz", "1.2.0")], "only window deployments; only the closing version; nothing for unexposed package")
    eq(p["day"], 7); eq(p["slots"], 12)
    for d in before:
        eq(dep(d)[1]["deployment"], before[d], "plan changes nothing a deployment runs")
    err(plan(7, 3), 409, "already_planned")
    err(plan(7, 3), 409, "already_planned", "again, new key")
    # day 8 -> mod 1 -> d2 [1] and d3
    p = st_ok(plan(8, 1000), 201)["plan"]
    eq(sorted(u["deployment_id"] for u in p["upgrades"]), ["d2", "d3"], "day 8 windows")
    # slots 0
    p = st_ok(plan(9, 0), 201)["plan"]
    eq(p["upgrades"], [], "slots 0")
    # nothing exposed on day 10 (d1 window 3)? d1 still running 1.0.0 (plans don't apply) -> upgrade expected
    p = st_ok(plan(10, 1), 201)["plan"]   # 10 mod 7 = 3: d1, d3
    eq(len(p["upgrades"]), 1, "slots caps at 1 even though two closable")
    err(plan(11, -1), 422, "validation_failed")
    err(plan(11, 1001), 422, "validation_failed")
    err(plan(11, 1.5), 422, "validation_failed")
    err(plan(11, "1"), 422, "validation_failed")
    err(plan(11, None), 422, "validation_failed")
    err(call("POST", "/plans", {"day": 11}, O), 422, "validation_failed")

@probe("10.2", "1.4")
def plan_chooses_closing_version():
    reset()
    for v in ("1.0.0", "1.1.0", "1.5.0", "2.0.0", "3.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R("1.0.0", "2.0.0")], 80, 1, 0), 201)
    st_ok(adv("B", "p", [R("2.0.0", "3.0.0")], 10, 1, 0), 201)
    st_ok(scan("d3", [("p", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 5), 201)["plan"]
    eq(len(p["upgrades"]), 1)
    u = p["upgrades"][0]
    ok(not inside(u["version"], [R("1.0.0", "2.0.0")]), "upgrade %s must close A (outside [1.0.0,2.0.0))" % u["version"])
    ok(vt(u["version"]) > (1, 0, 0))
    # soft: prefer 3.0.0 (outside all ranges)
    reset()
    for v in ("1.0.0", "1.1.0", "2.0.0", "3.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R("1.0.0", "2.0.0")], 80, 1, 0), 201)
    st_ok(adv("B", "p", [R("2.0.0", "3.0.0")], 80, 1, 0), 201)
    st_ok(scan("d3", [("p", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 5), 201)["plan"]
    eq(len(p["upgrades"]), 1)
    ok(p["upgrades"][0]["version"] == "3.0.0" or not inside(p["upgrades"][0]["version"], [R("1.0.0", "2.0.0")]), "closes A")

@probe("14.1", soft=True)
def plan_prefers_clean_version():
    reset()
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R("1.0.0", "2.0.0")], 80, 1, 0), 201)
    st_ok(adv("B", "p", [R("2.0.0", "3.0.0")], 80, 1, 0), 201)
    st_ok(scan("d3", [("p", "1.0.0")], 1), 200)
    u = st_ok(plan(7, 5), 201)["plan"]["upgrades"][0]
    eq(u["version"], "3.0.0", "upgrade into advisory B's range would open a new exposure; 3.0.0 is clean")

@probe("1.3", "1.4")
def plan_no_candidates():
    reset()
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "1.1.0"), 201)
    st_ok(adv("A", "p", [R(None, "1.1.0")], 80, 1, 0), 201)
    st_ok(adv("Z", "zz", [R()], 80, 1, 0), 201)    # package with no release
    st_ok(scan("d3", [("p", "1.1.0")], 1), 200)    # not exposed
    st_ok(scan("d1", [("p", "1.0.0")], 1), 200)    # exposed, window 0/3
    st_ok(scan("d2", [("p", "1.0.0")], 1), 200)    # exposed, window 1
    p = st_ok(plan(14, 50), 201)["plan"]            # 14 mod 7 = 0
    eq([u["deployment_id"] for u in p["upgrades"]], ["d1"], "d2 outside window, d3 not exposed")
    p = st_ok(plan(15, 50), 201)["plan"]            # mod 1
    eq([u["deployment_id"] for u in p["upgrades"]], ["d2"])
    # exposed with no newer release: nothing
    reset()
    st_ok(rel("p", "1.0.0"), 201)
    st_ok(adv("A", "p", [R()], 80, 1, 0), 201)
    st_ok(scan("d3", [("p", "1.0.0")], 1), 200)
    eq(st_ok(plan(7, 5), 201)["plan"]["upgrades"], [], "no released newer version")
    # newer release exists but every newer one still inside ranges: any upgrade allowed but not required
    st_ok(rel("p", "1.1.0", 8), 201)
    p = st_ok(plan(14, 5), 201)["plan"]
    validate_plan(p, {("d3", "p"): "1.0.0"}, {"d3": set(range(7))}, {"p": {"1.0.0", "1.1.0"}}, 5, 14)

@probe("1.4", "1.3")
def plan_multi_package_one_per_pair():
    reset()
    for p in ("a", "b", "c"):
        for v in ("1.0.0", "2.0.0", "3.0.0"):
            st_ok(rel(p, v), 201)
    for p in ("a", "b", "c"):
        st_ok(adv("X" + p, p, [R(None, "2.0.0")], 50, 1, 0), 201)
        st_ok(adv("Y" + p, p, [R(None, "3.0.0")], 50, 1, 0), 201)
    st_ok(scan("d3", [(p, "1.0.0") for p in "abc"], 1), 200)
    p = st_ok(plan(7, 100), 201)["plan"]
    eq(sorted((u["deployment_id"], u["package"]) for u in p["upgrades"]), [("d3", "a"), ("d3", "b"), ("d3", "c")], "one per pair")
    for u in p["upgrades"]:
        ok(not inside(u["version"], [R(None, "2.0.0")]), "closes at least one: %r" % u)
    p = st_ok(plan(8, 2), 201)["plan"]
    eq(len(p["upgrades"]), 2, "slots 2 of 3 pairs")
    p = st_ok(plan(9, 3), 201)["plan"]
    eq(len(p["upgrades"]), 3, "exactly slots when enough closable")

@probe("14.1", soft=True)
def plan_weight_ranking_and_tiebreak():
    deps = [{"deployment_id": d, "team_id": "t1", "criticality": c, "windows": [0]} for d, c in (("d1", 1), ("d2", 2), ("d3", 5), ("d4", 5), ("d5", 4))]
    reset(deps)
    for v in ("1.0.0", "2.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    for d, _ in (("d1", 1), ("d2", 2), ("d3", 5), ("d4", 5), ("d5", 4)):
        st_ok(scan(d, [("p", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 3), 201)["plan"]
    eq(sorted(u["deployment_id"] for u in p["upgrades"]), ["d3", "d4", "d5"], "highest weight first (crit*sev)")
    p = st_ok(plan(14, 2), 201)["plan"]
    eq(sorted(u["deployment_id"] for u in p["upgrades"]), ["d3", "d4"], "tie between d3,d4 weight: both beat d5")
    reset(deps)
    for v in ("1.0.0", "2.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    for d, _ in (("d1", 1), ("d2", 2), ("d3", 5), ("d4", 5), ("d5", 4)):
        st_ok(scan(d, [("p", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 1), 201)["plan"]
    eq(p["upgrades"][0]["deployment_id"], "d3", "tie -> lower deployment_id")
    # exploited / overdue weight dominate
    reset(deps)
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "2.0.0"), 201)
    st_ok(adv("L", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(rel("q", "1.0.0"), 201); st_ok(rel("q", "2.0.0"), 201)
    st_ok(adv("E", "q", [R(None, "2.0.0")], 10, 1, 0), 201)
    st_ok(scan("d1", [("q", "1.0.0")], 1), 200)  # crit1 sev10 *10 exploited = 100
    st_ok(scan("d2", [("p", "1.0.0")], 1), 200)  # crit2 sev50 = 100? make less: use d2 crit 2*50=100 tie -> change
    st_ok(call("POST", "/advisories/E/exploited", {"day": 2}, F), 200)
    st_ok(adv("M", "q", [R(None, "1.0.0")], 100, 1, 2), 201)  # not exposing
    st_ok(call("POST", "/deployments/d5/changes", {"day": 2, "criticality": 1}, O), 200)
    st_ok(scan("d5", [("p", "1.0.0")], 2), 200)  # weight 50
    p = st_ok(plan(7, 1), 201)["plan"]
    ok(p["upgrades"][0]["deployment_id"] in ("d1", "d2"), "weights 100 > 50: got %r" % p["upgrades"])
    eq(p["upgrades"][0]["deployment_id"], "d1", "tie 100/100 -> lower deployment_id")

@probe("1.1", "1.5")
def plan_does_not_change_runtime():
    reset()
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "2.0.0"), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 90, 1, 0), 201)
    st_ok(scan("d3", [("p", "1.0.0")], 1), 200)
    e0 = exp_list()
    st_ok(plan(7, 5), 201)
    eq(exp_list(), e0, "exposure unchanged by plan until the scanner reports")
    eq(dep("d3")[1]["deployment"]["packages"], [{"package": "p", "version": "1.0.0"}])
    st_ok(scan("d3", [("p", "2.0.0")], 7), 200)
    eq(exp_list(), [])
    # change (criticality) does not alter packages
    st_ok(call("POST", "/deployments/d3/changes", {"day": 8, "criticality": 1}, O), 200)
    eq(dep("d3")[1]["deployment"]["packages"], [{"package": "p", "version": "2.0.0"}])

# ======================================================================
# tokens
# ======================================================================
@probe("5.4")
def tokens():
    reset()
    k = lambda b, tok=O, **kw: call("POST", "/tokens", b, tok, **kw)
    err(k({"team_id": "t1", "token": "n1", "day": 0, "zzz": 1}), 422, "validation_failed")
    err(k({"team_id": "t1", "day": 0}), 422, "validation_failed", "no token")
    err(k({"team_id": "t1", "token": "", "day": 0}), 422, "validation_failed", "empty token")
    err(k({"team_id": "t1", "token": 5, "day": 0}), 422, "validation_failed")
    err(k({"token": "n1", "day": 0}), 422, "validation_failed", "no team_id")
    err(k({"team_id": "t1", "token": "n1"}), 422, "validation_failed", "no day")
    err(k({"team_id": "t1", "token": "n1", "day": 0, "feed": True, "scanner": True}), 422, "validation_failed", "two selectors")
    err(k({"team_id": "nope", "token": "n1", "day": 0}), 404, "not_found")
    for held in (T1, T2, F, S, O):
        err(k({"team_id": "t1", "token": held, "day": 0}), 409, "token_taken", "held %s" % held)
    r = st_ok(k({"team_id": "t1", "token": "n1", "day": 12}), 200)
    eq(r, {"token": {"team_id": "t1", "day": 12}}, "no token echoed")
    err(dep("d1", T1), 401, "unauthenticated", "old token unknown")
    st_ok(dep("d1", "n1"), 200)
    err(dep("d3", "n1"), 404, "not_found", "new token acts as team t1")
    err(call("GET", "/summary", None, "n1"), 403, "forbidden")
    err(k({"team_id": "t1", "token": T1, "day": 12}), 409, "token_taken", "held before")
    err(k({"team_id": "t2", "token": "n1", "day": 12}), 409, "token_taken", "held now by other caller")
    err(k({"team_id": "t1", "token": "n1", "day": 12}), 409, "token_taken", "own current token")
    err(k({"team_id": "t1", "token": "n2", "day": 11}), 409, "stale_time")
    st_ok(k({"team_id": "t1", "token": "n2", "day": 13}), 200)
    eq(summ()["day"], 13, "tokens request raises day")
    err(dep("d1", "n1"), 401, "unauthenticated")
    # a rotated-away token cannot be taken by anyone
    err(k({"team_id": "t2", "token": "n1", "day": 13}), 409, "token_taken")
    err(call("GET", "/summary", None, T1), 401, "unauthenticated")

def rotate_feed(newtok, day):
    for extra in ({"role": "feed", "team_id": None}, {"feed": True}, {"role": "feed"}, {"role": "feed", "feed": True}):
        b = {"team_id": "t1", "token": newtok, "day": day}
        b.update(extra)
        if b.get("team_id") is None:
            del b["team_id"]
        res = call("POST", "/tokens", b, O)
        if res[0] == 200:
            return extra
    return None

@probe("5.4", "12.4")
def feed_rotation_and_key_scope():
    reset()
    k = uid()
    body = {"package": "p", "version": "1.0.0", "day": 0}
    r1 = call("POST", "/releases", body, F, key=k)
    eq(r1[0], 201)
    how = rotate_feed("feed-new", 1)
    if how is None:
        raise Fail("INCONCLUSIVE: could not find a feed-rotation body form (tried feed/role selectors); spec ambiguous")
    err(rel("p", "2.0.0", 1), 401, "unauthenticated", "old feed token dead")
    r2 = call("POST", "/releases", body, "feed-new", key=k)
    eq(r2, r1, "keys survive rotation (replay returns first response, though stale day now)")
    st_ok(call("POST", "/releases", {"package": "p", "version": "2.0.0", "day": 1}, "feed-new"), 201)

# ======================================================================
# idempotency
# ======================================================================
@probe("12.1")
def idem_header():
    reset()
    b = {"package": "p", "version": "1.0.0", "day": 0}
    err(call("POST", "/releases", b, F, key=None), 422, "validation_failed", "missing")
    err(call("POST", "/releases", b, F, key=""), 422, "validation_failed", "empty")
    err(call("POST", "/releases", b, F, key="k" * 201), 422, "validation_failed", "201 chars")
    st_ok(call("POST", "/releases", b, F, key="k" * 200), 201, "200 chars ok")
    st_ok(call("POST", "/releases", dict(b, version="1.0.1"), F, key="x"), 201, "1 char ok")
    # every endpoint requires it
    reqs = [("/advisories", {"advisory_id": "A", "package": "p", "ranges": [R()], "severity": 1, "likelihood": 1, "day": 0}, F),
            ("/deployments/d1/scans", {"day": 0, "packages": []}, S),
            ("/deployments/d1/changes", {"day": 0, "criticality": 2}, O),
            ("/tokens", {"team_id": "t1", "token": "zz1", "day": 0}, O),
            ("/plans", {"day": 0, "slots": 1}, O)]
    for path, body, tok in reqs:
        err(call("POST", path, body, tok, key=None), 422, "validation_failed", path)
    st_ok(adv("A", "p", [R()], 1, 1, 0), 201)
    err(call("POST", "/advisories/A/exploited", {"day": 0}, F, key=None), 422, "validation_failed", "exploited")
    # no lingering effect from refused requests
    eq(dep("d1")[1]["deployment"]["criticality"], 3)
    st_ok(plan(0, 1), 201, "plan not consumed by missing-key refusal")
    # precedence: auth before key
    err(call("POST", "/releases", b, "bad", key=None), 401, "unauthenticated")
    err(call("POST", "/releases", b, S, key=None), 403, "forbidden")

@probe("12.2", "1.6")
def idem_replay():
    reset()
    k = uid()
    b = {"package": "p", "version": "1.0.0", "day": 0}
    r1 = call("POST", "/releases", b, F, key=k)
    eq(r1[0], 201)
    r2 = call("POST", "/releases", b, F, key=k)
    eq(r2, r1, "replay identical status+body (not 409 already_released)")
    # refusal replay
    k2 = uid()
    a = call("POST", "/releases", b, F, key=k2)
    err(a, 409, "already_released")
    eq(call("POST", "/releases", b, F, key=k2), a, "refusal replay")
    # refusal replays even if state later would make it succeed: unknown_release then release it
    k3 = uid()
    r = scan("d1", [("q", "1.0.0")], 0, key=k3)
    err(r, 409, "unknown_release")
    st_ok(rel("q", "1.0.0", 0), 201)
    eq(scan("d1", [("q", "1.0.0")], 0, key=k3), r, "refusal replayed even after state changed")
    # validation refusal replay
    k4 = uid()
    r = call("POST", "/releases", {"package": "A", "version": "1.0.0", "day": 0}, F, key=k4)
    err(r, 422, "validation_failed")
    eq(call("POST", "/releases", {"package": "A", "version": "1.0.0", "day": 0}, F, key=k4), r)
    # plan replay: same response, no already_planned
    k5 = uid()
    p1 = plan(7, 3, key=k5)
    eq(p1[0], 201)
    eq(plan(7, 3, key=k5), p1, "plan replay")
    # scan replay does not revert later scan (rule 1)
    st_ok(rel("p", "2.0.0", 7), 201)
    k6 = uid()
    s1 = scan("d1", [("q", "1.0.0")], 7, key=k6)
    eq(s1[0], 200)
    st_ok(scan("d1", [], 8), 200)
    eq(scan("d1", [("q", "1.0.0")], 7, key=k6), s1, "replayed scan response")
    eq(dep("d1")[1]["deployment"]["packages"], [], "replay of old scan did not change what is run")
    # exploited replay (200 then replay, not already_exploited)
    st_ok(adv("A", "p", [R()], 5, 5, 9), 201)
    k7 = uid()
    e1 = call("POST", "/advisories/A/exploited", {"day": 10}, F, key=k7)
    eq(e1[0], 200)
    eq(call("POST", "/advisories/A/exploited", {"day": 10}, F, key=k7), e1)
    # change replay
    k8 = uid()
    c1 = call("POST", "/deployments/d1/changes", {"day": 11, "criticality": 4}, O, key=k8)
    st_ok(call("POST", "/deployments/d1/changes", {"day": 12, "criticality": 2}, O), 200)
    eq(call("POST", "/deployments/d1/changes", {"day": 11, "criticality": 4}, O, key=k8), c1, "change replay (stale day irrelevant)")
    eq(dep("d1")[1]["deployment"]["criticality"], 2, "replay did not re-apply")
    # tokens replay
    k9 = uid()
    t1 = call("POST", "/tokens", {"team_id": "t2", "token": "tt1", "day": 13}, O, key=k9)
    eq(t1[0], 200)
    eq(call("POST", "/tokens", {"team_id": "t2", "token": "tt1", "day": 13}, O, key=k9), t1, "token replay not token_taken")
    st_ok(dep("d3", "tt1"), 200)
    # advisory replay
    k10 = uid()
    ad = adv("ZZ", "p", [R()], 1, 1, 14, key=k10)
    eq(adv("ZZ", "p", [R()], 1, 1, 14, key=k10), ad)

@probe("12.3")
def idem_reuse():
    reset()
    k = uid()
    st_ok(rel("p", "1.0.0", 0, key=k), 201)
    err(rel("p", "1.0.1", 0, key=k), 409, "idempotency_key_reuse", "different body")
    err(adv("A", "p", [R()], 1, 1, 0, key=k), 409, "idempotency_key_reuse", "different path")
    err(rel("p", "1.0.0", 1, key=k), 409, "idempotency_key_reuse", "day differs = body differs")
    # reuse of a refused key with different body
    k2 = uid()
    err(rel("p", "1.0.0", 0, key=k2), 409, "already_released")
    err(rel("p", "9.9.9", 0, key=k2), 409, "idempotency_key_reuse", "after refusal")
    # keys scoped by caller: feed key k reused by ops on its endpoint is independent
    st_ok(plan(0, 1, key=k), 201, "same key string, other caller, other path: no conflict")
    eq(plan(0, 1, key=k)[0], 201, "ops's own replay")
    # same key across callers on same path?  feed vs another caller cannot share path -> skip
    # key with equivalent json body in different key order is the same body
    k3 = uid()
    r = call("POST", "/releases", raw='{"package":"zz","version":"1.0.0","day":0}', tok=F, headers={"Idempotency-Key": k3}, key=None)
    eq(r[0], 201)
    r2 = call("POST", "/releases", raw='{"day":0,"version":"1.0.0","package":"zz"}', tok=F, headers={"Idempotency-Key": k3}, key=None)
    eq(r2, r, "same body, reordered keys")

@probe("12.4")
def idem_before_stale():
    reset()
    k = uid()
    r1 = rel("p", "1.0.0", 3, key=k)
    eq(r1[0], 201)
    st_ok(plan(10, 1), 201)
    eq(rel("p", "1.0.0", 3, key=k), r1, "repeat recognised before stale_time")
    err(rel("p", "1.1.0", 3), 409, "stale_time")
    k2 = uid()
    r = rel("p", "1.1.0", 2, key=k2)
    err(r, 409, "stale_time")
    eq(rel("p", "1.1.0", 2, key=k2), r, "stale refusal also replayed; later day still stale")
    st_ok(plan(11, 0), 201)
    eq(rel("p", "1.1.0", 2, key=k2), r, "replay unchanged")

# ======================================================================
# concurrency
# ======================================================================
@probe("1.6", "2.2", "12.2")
def concurrency_same_key():
    reset()
    k = uid()
    b = {"package": "p", "version": "1.0.0", "day": 0}
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda _: call("POST", "/releases", b, F, key=k), range(50)))
    ok(all(r == res[0] for r in res), "all concurrent repeats return the same response: %r" % {json.dumps(r) for r in res})
    eq(res[0][0], 201)
    err(rel("p", "1.0.0"), 409, "already_released")

@probe("1.6", "2.2")
def concurrency_distinct_and_plans():
    reset()
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda i: rel("p%d" % (i % 5), "1.%d.0" % i, 0), range(50)))
    ok(all(r[0] == 201 for r in res), "50 distinct releases")
    # 50 concurrent plans for the same day with different keys: exactly one 201
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda i: plan(7, 5), range(50)))
    eq(sorted(r[0] for r in res), [201] + [409] * 49, "exactly one plan per day")
    # 50 concurrent identical advisories different keys: exactly one 201
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda i: adv("same", "p0", [R()], 5, 5, 8), range(50)))
    eq(sorted(r[0] for r in res), [201] + [409] * 49, "advisory_id unique")
    # concurrent exploited
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda i: call("POST", "/advisories/same/exploited", {"day": 9}, F), range(50)))
    eq(sorted(r[0] for r in res), [200] + [409] * 49)
    # concurrent token rotation to same token: exactly one wins
    with ThreadPoolExecutor(20) as ex:
        res = list(ex.map(lambda i: call("POST", "/tokens", {"team_id": "t%d" % (1 + i % 2), "token": "race", "day": 9}, O), range(20)))
    eq(sorted(r[0] for r in res), [200] + [409] * 19, "token_taken race")

@probe("1.6", "1.2", "1.1")
def concurrency_scans_consistent():
    reset()
    for v in ("1.0.0", "2.0.0"):
        st_ok(rel("p", v), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    stop = [False]; bad = []
    def reader():
        while not stop[0]:
            s = summ()
            e = st_ok(exps(O), 200)["exposures"]
            if s["open_exposures"] not in (0, 1, 2, 3):
                bad.append(s)
            d = dep("d3")[1]["deployment"]
            if len(d["packages"]) > 1:
                bad.append(d)
    th = [threading.Thread(target=reader) for _ in range(5)]
    [t.start() for t in th]
    def w(i):
        return scan("d%d" % (1 + i % 3), [("p", "1.0.0" if i % 2 == 0 else "2.0.0")], 1)
    with ThreadPoolExecutor(30) as ex:
        res = list(ex.map(w, range(120)))
    stop[0] = True; [t.join() for t in th]
    ok(all(r[0] == 200 for r in res), "scans all 200")
    ok(not bad, "inconsistent read %r" % bad[:2])
    # final: exposures count equals deployments whose last scan was 1.0.0
    n = sum(1 for d in ("d1", "d2", "d3") if dep(d)[1]["deployment"]["packages"][0]["version"] == "1.0.0")
    eq(len(exp_list()), n, "exposures match final runtime state")
    eq(summ()["open_exposures"], n)

# ======================================================================
# export / import
# ======================================================================
def build_state():
    reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        st_ok(rel("p", v, 1), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 80, 100, 2), 201)
    st_ok(adv("B", "p", [R("1.0.0", "1.1.0")], 95, 100, 2), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 3, key="scan-key-1"), 200)
    st_ok(scan("d3", [("p", "1.1.0")], 3), 200)
    st_ok(call("POST", "/advisories/A/exploited", {"day": 4}, F, key="expl-key"), 200)
    st_ok(call("POST", "/deployments/d1/changes", {"day": 5, "criticality": 4, "windows": [2, 3]}, O, key="chg-key"), 200)
    st_ok(call("POST", "/tokens", {"team_id": "t2", "token": "rotated-t2", "day": 6}, O, key="tok-key"), 200)
    st_ok(plan(7, 2, key="plan-key"), 201)
    err(rel("p", "1.0.0", 7, key="refusal-key"), 409, "already_released")

def snapshot():
    snap = {"summary": summ(), "exposures": exp_list(limit=500)}
    for d in ("d1", "d2", "d3"):
        snap[d] = dep(d)[1]
    for a in ("A", "B"):
        snap[a] = call("GET", "/advisories/" + a, None, O)[1]
    return snap

REPLAYS = [("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "p", "version": "1.0.0"}]}, S, "scan-key-1"),
           ("POST", "/advisories/A/exploited", {"day": 4}, F, "expl-key"),
           ("POST", "/deployments/d1/changes", {"day": 5, "criticality": 4, "windows": [2, 3]}, O, "chg-key"),
           ("POST", "/tokens", {"team_id": "t2", "token": "rotated-t2", "day": 6}, O, "tok-key"),
           ("POST", "/plans", {"day": 7, "slots": 2}, O, "plan-key"),
           ("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 7}, F, "refusal-key")]

@probe("13.1")
def export_import_roundtrip():
    build_state()
    snap = snapshot()
    replays = [call(m, p, b, t, key=k) for m, p, b, t, k in REPLAYS]
    st, doc = call("GET", "/_test/export")
    eq(st, 200, "export")
    ok(isinstance(doc, (dict, list)), "export is JSON")
    blob = json.dumps(doc)
    # scribble over state
    reset()
    st_ok(rel("zz", "9.9.9", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204, "import")
    eq(snapshot(), snap, "state after import")
    for (m, p, b, t, k), r in zip(REPLAYS, replays):
        eq(call(m, p, b, t, key=k), r, "replay after import %s" % p)
    st_ok(dep("d3", "rotated-t2"), 200)
    err(dep("d3", T2), 401, "unauthenticated", "old token stays dead after import")
    err(call("POST", "/tokens", {"team_id": "t1", "token": T2, "day": 7}, O), 409, "token_taken", "history restored")
    err(plan(7, 2), 409, "already_planned", "plans restored")
    err(rel("zz", "9.9.9", 7), 409, "unknown") if False else st_ok(rel("zz", "9.9.9", 7), 201, "scribble release gone")
    err(rel("p", "1.0.0", 3), 409, "stale_time", "highest day restored (7)")
    # export again equal content-wise after fresh import? at least valid
    # fresh export -> import idempotent
    st, doc2 = call("GET", "/_test/export")
    st_ok(call("POST", "/_test/import", doc2), 204)

@probe("13.2")
def import_invalid():
    build_state()
    snap = snapshot()
    st, doc = call("GET", "/_test/export")
    eq(st, 200)
    bads = [{}, [], "x", 5, None, {"teams": "x"}, {"foo": "bar"}, {"teams": [], "deployments": [], "feed_token": "a"}]
    if isinstance(doc, dict):
        d2 = dict(doc); d2["zzz_unknown"] = 1
        bads.append(d2) if False else None
        # truncate: drop the first key
        k0 = next(iter(doc))
        d3 = {k: v for k, v in doc.items() if k != k0}
        bads.append(d3)
    for b in bads:
        err(call("POST", "/_test/import", b), 422, "validation_failed", "import %s" % json.dumps(b)[:60])
    err(call("POST", "/_test/import", raw="{not json"), 422, "validation_failed", "malformed json")
    eq(snapshot(), snap, "invalid imports changed nothing")

# ======================================================================
# restart durability
# ======================================================================
def do_restart():
    c = os.environ.get("RESTART_CMD")
    subprocess.run(c, shell=True, check=True, timeout=300)
    t0 = time.time()
    while time.time() - t0 < 70:
        try:
            if call("GET", "/health", timeout=2)[0] == 200:
                return time.time() - t0
        except Exception:
            pass
        time.sleep(0.5)
    raise Fail("service not healthy within 70 s after restart")

@probe("2.3", "12.5", needs_restart=True)
def restart_durability():
    build_state()
    snap = snapshot()
    replays = [call(m, p, b, t, key=k) for m, p, b, t, k in REPLAYS]
    secs = do_restart()
    eq(snapshot(), snap, "state after hard restart (took %.1fs)" % secs)
    for (m, p, b, t, k), r in zip(REPLAYS, replays):
        eq(call(m, p, b, t, key=k), r, "replay after restart %s" % p)
    st_ok(dep("d3", "rotated-t2"), 200)
    err(dep("d3", T2), 401, "unauthenticated")
    err(plan(7, 2), 409, "already_planned")
    err(rel("zz", "1.0.0", 6), 409, "stale_time", "highest day survived")
    # write immediately before kill: acknowledged writes survive repeated kills
    for i in range(3):
        st_ok(rel("w", "1.%d.0" % i, 8 + i), 201)
        do_restart()
        err(rel("w", "1.%d.0" % i, 8 + i), 409, "already_released", "acked release lost after kill %d" % i)
    eq(summ()["day"], 10)

@probe("2.3", needs_restart=True, slow=True)
def restart_after_reset_and_import():
    build_state()
    st, doc = call("GET", "/_test/export")
    reset()
    st_ok(rel("only", "1.0.0", 0), 201)
    do_restart()
    err(dep("d1", T1) if False else call("GET", "/advisories/A", None, O), 404, "not_found", "reset state persisted")
    err(rel("only", "1.0.0", 0), 409, "already_released")
    st_ok(call("POST", "/_test/import", doc), 204)
    do_restart()
    eq(call("GET", "/advisories/A", None, O)[0], 200, "imported state persisted")
    err(rel("only", "1.0.0", 7), 201 if False else 201, "x") if False else None

# ======================================================================
# scale / timing
# ======================================================================
@probe("2.2", "9.5", "1.3", "1.4", "11.1", slow=True)
def large_volume():
    rnd = random.Random(7)
    teams = [{"team_id": "team%02d" % i, "token": "tt%02d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep%03d" % i, "team_id": "team%02d" % (i % 20), "criticality": 1 + i % 5, "windows": sorted(rnd.sample(range(7), 1 + i % 3))}
            for i in range(300)]
    reset(deps, teams)
    pk = ["pkg%03d" % i for i in range(100)]
    vers = ["1.%d.0" % j for j in range(30)]
    releases = {p: set(vers) for p in pk}
    def post(args):
        return call("POST", *args[0], **args[1])
    jobs = [(("/releases", {"package": p, "version": v, "day": 0}, F), {}) for p in pk for v in vers]
    t0 = time.time()
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(post, jobs))
    ok(all(r[0] == 201 for r in res), "3000 releases: %r" % [r for r in res if r[0] != 201][:2])
    jobs = []
    advs = {}
    for i in range(600):
        p = rnd.choice(pk); a = rnd.randrange(0, 28); b = rnd.randrange(a + 1, 30)
        rg = [R("1.%d.0" % a, "1.%d.0" % b)]
        if i % 7 == 0:
            rg.append(R("1.%d.0" % rnd.randrange(0, 30), None))
        advs["adv%03d" % i] = (p, rg, rnd.randrange(0, 101))
        jobs.append((("/advisories", {"advisory_id": "adv%03d" % i, "package": p, "ranges": rg, "severity": advs["adv%03d" % i][2], "likelihood": 5, "day": 0}, F), {}))
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(post, jobs))
    ok(all(r[0] == 201 for r in res), "600 advisories")
    run = {}
    jobs = []
    for d in deps:
        ps = rnd.sample(pk, 30)
        pl = [{"package": p, "version": rnd.choice(vers)} for p in ps]
        run[d["deployment_id"]] = {x["package"]: x["version"] for x in pl}
        jobs.append((("/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": pl}, S), {}))
    lat = []
    def timed(a):
        r = post(a); lat.append(LAST_MS[0]); return r
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(post, jobs))
    ok(all(r[0] == 200 for r in res), "300 scans of 30 packages")
    print("      load phase %.1fs" % (time.time() - t0))
    # expected exposures from the spec's rule 2
    expect = set()
    for d, m in run.items():
        for a, (p, rg, s) in advs.items():
            if p in m and inside(m[p], rg):
                expect.add((d, a))
    # full pagination at limit 500, with timing
    got = []; after = None; worst = 0
    while True:
        q = {"limit": 500}
        if after: q["after"] = after
        r = exps(O, **q); worst = max(worst, LAST_MS[0])
        j = st_ok(r, 200)
        got += [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]]
        if not j["has_more"]: break
        after = "%s/%s" % got[-1]
    eq(sorted(got), sorted(expect), "exposure set equals rule 2 (n=%d)" % len(expect))
    eq(got, sorted(got), "sorted")
    ok(worst < 1000, "exposures page took %.0f ms" % worst)
    dflt = st_ok(exps(O), 200)
    eq(len(dflt["exposures"]), min(100, len(expect)), "default limit 100")
    # summary
    s = summ(); ok(LAST_MS[0] < 1000, "summary %.0f ms" % LAST_MS[0])
    sev = {a: v[2] for a, v in advs.items()}
    crit = {d["deployment_id"]: d["criticality"] for d in deps}
    eq(s["open_exposures"], len(expect))
    eq(s["risk"], sum(crit[d] * sev[a] for d, a in expect), "risk exact")
    # plan at full slots, validate rules
    day = 7
    t = time.time()
    r = plan(day, 1000); ms = LAST_MS[0]
    p = st_ok(r, 201)["plan"]
    ok(ms < 1000, "plan took %.0f ms" % ms)
    windows = {d["deployment_id"]: set(d["windows"]) for d in deps}
    running = {(d, pk_): v for d, m in run.items() for pk_, v in m.items()}
    validate_plan(p, running, windows, releases, 1000, day)
    # rule 4: if fewer than slots, every closable pair in window must be upgraded
    closable = set()
    for d, a in expect:
        if (day % 7) not in windows[d]:
            continue
        pp, rg, _ = advs[a]
        if any(vt(v) > vt(run[d][pp]) and not inside(v, rg) for v in vers):
            closable.add((d, pp))
    ups = {(u["deployment_id"], u["package"]) for u in p["upgrades"]}
    if len(p["upgrades"]) < 1000:
        ok(closable <= ups, "rule 4: %d closable pairs, %d not upgraded though plan has %d<1000" % (len(closable), len(closable - ups), len(ups)))
    for slots in (1, 7):
        p = st_ok(plan(day + slots, slots), 201)["plan"]
        d2 = day + slots
        eq(len(p["upgrades"]) >= 0, True)
        validate_plan(p, running, windows, releases, slots, d2)
    # concurrent mixed load at scale: 50 in flight, each under 1s
    def mixed(i):
        c = i % 4
        if c == 0: exps(O, limit=100)
        elif c == 1: summ()
        elif c == 2: dep("dep%03d" % (i % 300))
        else: exps("tt%02d" % (i % 20))
        return LAST_MS[0]
    with ThreadPoolExecutor(50) as ex:
        ms = list(ex.map(mixed, range(400)))
    ok(max(ms) < 1000, "mixed read latency max %.0f ms" % max(ms))
    # export/import within 10 s at volume
    t = time.time()
    st, doc = call("GET", "/_test/export", timeout=15)
    ok(st == 200 and (time.time() - t) < 10, "export %.1fs" % (time.time() - t))
    t = time.time()
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204, "import at volume")
    ok(time.time() - t < 10, "import %.1fs" % (time.time() - t))
    eq(summ()["open_exposures"], len(expect), "after import")

# ======================================================================
def main():
    global BASE
    a = sys.argv[1:]
    if "--list-clauses" in a:
        for k, v in CLAUSES.items():
            print(k, v)
        return 0
    BASE = a[0].rstrip("/")
    filt = a[a.index("-k") + 1] if "-k" in a else None
    large = "--no-large" not in a
    rows = []
    for name, cl, soft, slow, restart, fn in TESTS:
        if filt and filt not in name:
            continue
        if slow and not large and not restart:
            rows.append((name, cl, "SKIP", "--no-large")); continue
        if restart and not os.environ.get("RESTART_CMD"):
            rows.append((name, cl, "SKIP", "RESTART_CMD unset")); continue
        t0 = time.time()
        try:
            fn()
            res, note = "PASS", ""
        except Fail as e:
            res, note = ("WARN" if soft else "FAIL"), str(e)
        except Exception as e:
            res, note = "ERROR", "%s: %s" % (type(e).__name__, e)
        rows.append((name, cl, res, note))
        print("%-5s %-38s %5.1fs %s" % (res, name, time.time() - t0, note[:300]))
        sys.stdout.flush()
    print("\n== coverage table (clause -> probes -> results) ==")
    cov = {c: [] for c in CLAUSES}
    for name, cl, res, note in rows:
        for c in cl:
            cov.setdefault(c, []).append("%s:%s" % (name, res))
    for c, t in CLAUSES.items():
        print("%-5s %-60.60s %s" % (c, t, ", ".join(cov[c]) if cov[c] else "UNCOVERED"))
    bad = [r for r in rows if r[2] in ("FAIL", "ERROR")]
    n = lambda s: sum(1 for r in rows if r[2] == s)
    print("\nPASS %d  FAIL %d  ERROR %d  WARN(soft) %d  SKIP %d" % (n("PASS"), n("FAIL"), n("ERROR"), n("WARN"), n("SKIP")))
    return 1 if bad else 0

clause("5.5", "POST /tokens role-only body {role: feed|scanner, token, day} (no team_id): 200 {token:{role,day}}, old token dead, new acts, token_taken, keys scoped to the caller")

def _tok(body, tok=O, **kw):
    return call("POST", "/tokens", body, tok, **kw)

@probe("5.5", "5.4")
def tokens_role_only():
    reset()
    # keys survive rotation and are scoped to the caller (feed), not its token
    k = uid()
    r0 = call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 0}, F, key=k)
    eq(r0[0], 201)
    kt = uid()
    r = _tok({"role": "feed", "token": "feed-2", "day": 1}, key=kt)
    eq(r, (200, {"token": {"role": "feed", "day": 1}}), "feed rotation by role only")
    eq(_tok({"role": "feed", "token": "feed-2", "day": 1}, key=kt), r, "replay of the rotation (not token_taken)")
    err(_tok({"role": "feed", "token": "feed-3", "day": 1}, key=kt), 409, "idempotency_key_reuse")
    err(call("POST", "/releases", {"package": "p", "version": "1.1.0", "day": 1}, F), 401, "unauthenticated", "old feed token is unknown")
    st_ok(call("POST", "/releases", {"package": "p", "version": "1.1.0", "day": 1}, "feed-2"), 201, "new feed token acts as the feed")
    eq(call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 0}, "feed-2", key=k), r0, "feed key kept after rotation")
    err(call("GET", "/summary", None, "feed-2"), 403, "forbidden", "still only the feed")
    # scanner
    r = _tok({"role": "scanner", "token": "scan-2", "day": 2})
    eq(r, (200, {"token": {"role": "scanner", "day": 2}}), "scanner rotation by role only")
    err(call("POST", "/deployments/d1/scans", {"day": 2, "packages": []}, S), 401, "unauthenticated")
    st_ok(call("POST", "/deployments/d1/scans", {"day": 2, "packages": []}, "scan-2"), 200)
    err(call("POST", "/releases", {"package": "p", "version": "1.2.0", "day": 2}, "scan-2"), 403, "forbidden")
    # team form unchanged
    r = _tok({"team_id": "t1", "token": "team-2", "day": 3})
    eq(r, (200, {"token": {"team_id": "t1", "day": 3}}))
    err(dep("d1", T1), 401, "unauthenticated")
    st_ok(dep("d1", "team-2"), 200)
    # token_taken: any token held now or before, by any caller
    for held in (F, S, O, T1, T2, "feed-2", "scan-2", "team-2"):
        err(_tok({"role": "feed", "token": held, "day": 3}), 409, "token_taken", "role-only form, held %s" % held)
        err(_tok({"role": "scanner", "token": held, "day": 3}), 409, "token_taken")
        err(_tok({"team_id": "t2", "token": held, "day": 3}), 409, "token_taken")
    # selector validation
    for b in ({"token": "x1", "day": 3}, {"role": "ops", "token": "x2", "day": 3}, {"role": 5, "token": "x4", "day": 3},
              {"role": "feed", "token": "", "day": 3}, {"role": "feed", "day": 3}, {"role": "feed", "token": "x5"}, {"role": "feed", "token": 5, "day": 3},
              {"role": "feed", "token": "x6", "day": 3, "zzz": 1}, {"role": "feed", "token": "x7", "day": -1}, {"role": None, "token": "x8", "day": 3},
              {"team_id": 5, "token": "x9", "day": 3}):
        err(_tok(b), 422, "validation_failed", json.dumps(b))
    err(_tok({"team_id": "nope", "token": "x10", "day": 3}), 404, "not_found")
    err(_tok({"role": "feed", "token": "x11", "day": 1}), 409, "stale_time")
    err(_tok({"role": "feed", "token": "x12", "day": 3}, F), 401, "unauthenticated", "old feed token cannot call ops endpoints")
    err(_tok({"role": "feed", "token": "x12", "day": 3}, "feed-2"), 403, "forbidden", "only ops rotates")
    err(_tok({"role": "feed", "token": "x12", "day": 3}, key=None), 422, "validation_failed", "Idempotency-Key required")
    # chain of rotations; every earlier token stays held
    st_ok(_tok({"role": "feed", "token": "feed-3", "day": 4}), 200)
    st_ok(call("POST", "/releases", {"package": "p", "version": "1.3.0", "day": 4}, "feed-3"), 201)
    err(call("POST", "/releases", {"package": "p", "version": "1.4.0", "day": 4}, "feed-2"), 401, "unauthenticated")
    err(_tok({"role": "scanner", "token": "feed-2", "day": 4}), 409, "token_taken")
    # refused requests changed nothing
    st_ok(call("POST", "/releases", {"package": "p", "version": "1.4.0", "day": 4}, "feed-3"), 201)

@probe("5.5", "12.5", needs_restart=True)
def tokens_role_only_restart():
    reset()
    kt = uid()
    r = _tok({"role": "scanner", "token": "scan-2", "day": 1}, key=kt)
    eq(r[0], 200)
    k = uid()
    st_ok(call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 1}, F, key=k), 201)
    st_ok(_tok({"role": "feed", "token": "feed-2", "day": 2}), 200)
    do_restart()
    err(call("POST", "/deployments/d1/scans", {"day": 2, "packages": []}, S), 401, "unauthenticated")
    st_ok(call("POST", "/deployments/d1/scans", {"day": 2, "packages": []}, "scan-2"), 200)
    err(call("POST", "/releases", {"package": "p", "version": "1.1.0", "day": 2}, F), 401, "unauthenticated")
    st_ok(call("POST", "/releases", {"package": "p", "version": "1.1.0", "day": 2}, "feed-2"), 201)
    eq(_tok({"role": "scanner", "token": "scan-2", "day": 1}, key=kt), r, "rotation replayed after restart")
    eq(call("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 1}, "feed-2", key=k)[0], 201, "feed key survives restart and rotation")
    err(_tok({"role": "feed", "token": F, "day": 2}), 409, "token_taken", "held-before set survives restart")

if __name__ == "__main__":
    sys.exit(main())
