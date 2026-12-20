#!/usr/bin/env python3
"""Stage-4 probes = stage-1/2/3 regression (s3.py, s2.py, run.py; older shapes are compared with the fields later
stages added stripped) + stage-4 probes: amendments, withdrawals, late exploit flags (since), late scans, as_of/known,
acceptances, stage-3 import, plus a randomized comparison of the service against an independent reference model of the
temporal semantics written from the stage-4 text.

  python probes/s4.py http://127.0.0.1:18080 [-k substring] [--no-large]

Use 127.0.0.1 (not localhost). RESTART_CMD as in run.py. The stage-3 import probe starts ../../stage-3/server.py itself,
or uses STAGE3_URL. Expected values come from the specs only.
"""
import sys, os, json, time, random, subprocess, tempfile, urllib.request, urllib.error, urllib.parse
import run, s2, s3
from run import (call, reset, cfg, rel, adv, scan, plan, exps, summ, dep, exp_list, R, ok, eq, err, st_ok, Fail, uid,
                 F, S, O, T1, T2, probe, clause)
from s2 import relx, advx, scanx, yank, freeze, all_open_deps, free_port
from s3 import rl, rq, vk, plan_ok, slot_count

for _c, _t in [
 ("M.1", "amendment: validation, roles, idempotency, stale, record fields (amended_day/withdrawn_day), effect on exposures"),
 ("M.2", "amendment severity moves fix_by by the severity on the day read; as_of/known read the severity of that day"),
 ("M.3", "withdrawal: exposes nothing from its day; 409 withdrawn for amend/withdraw/exploit; history kept for earlier days"),
 ("M.4", "re-exposure after amendment gives a new exposure with a new opened_day"),
 ("X.1", "exploited since: 422 for bad since, 409 before_publication, exploited_day = since, retroactive weights/flags"),
 ("L.1", "late scans: up to 14 days late accepted, 15 stale; other requests stay strict; last_scan_day = max scan day"),
 ("L.2", "late scans change earlier days only until the next later scan; exposures open/close/split retroactively (opened_day)"),
 ("K.1", "known: validation (needs as_of, known >= as_of, <= highest) and prefix-of-acceptance-order semantics"),
 ("C.1", "acceptances: shape, roles, 404/409 not_exposed, validation, idempotency, day rules"),
 ("C.2", "accepted exposures: accepted_until (highest covering until), not overdue, weight 0, still open; windows by day read"),
 ("C.3", "rule 4 / starting policy ignore exposures accepted on the plan's day; expired acceptance counts again"),
 ("F.1", "scan reporting no change after a plan leaves state untouched (failed upgrades)"),
 ("I.1", "stage-3 export imports: advisories unamended, no acceptances, replays exact, scan floor, known floor"),
 ("T.9", "randomized reference-model comparison of exposures/summary/deployment reads with as_of and known"),
 ("T.10", "temporal state survives restart and export/import round trip (amendments, acceptances, late scans)"),
]:
    clause(_c, _t)

def p4(*clauses, **kw):
    def deco(fn):
        def wrapped():
            run.STRIP[0] = 0
            try:
                fn()
            finally:
                run.STRIP[0] = 1
        wrapped.__name__ = fn.__name__
        return probe(*clauses, **kw)(wrapped)
    return deco

def amend(aid, day, ranges=None, sev=None, tok=F, **kw):
    b = {"day": day}
    if ranges is not None: b["ranges"] = ranges
    if sev is not None: b["severity"] = sev
    return call("POST", "/advisories/%s/amendments" % aid, b, tok, **kw)

def withdraw(aid, day, tok=F, **kw):
    return call("POST", "/advisories/%s/withdrawal" % aid, {"day": day}, tok, **kw)

def exploit(aid, day, since=None, tok=F, **kw):
    b = {"day": day}
    if since is not None: b["since"] = since
    return call("POST", "/advisories/%s/exploited" % aid, b, tok, **kw)

def accept(d, a, until, day, tok=O, **kw):
    return call("POST", "/acceptances", {"deployment_id": d, "advisory_id": a, "until": until, "day": day}, tok, **kw)

def asof(path, as_of=None, known=None, tok=O, **q):
    q = dict(q)
    if as_of is not None: q["as_of"] = as_of
    if known is not None: q["known"] = known
    qs = ("?" + urllib.parse.urlencode(q)) if q else ""
    return call("GET", path + qs, None, tok)

def ex_at(as_of=None, known=None, tok=O, **q):
    return st_ok(asof("/exposures", as_of, known, tok, **q), 200)["exposures"]

def sm_at(as_of=None, known=None):
    return st_ok(asof("/summary", as_of, known), 200)

def adv_get(a):
    return st_ok(call("GET", "/advisories/" + a, None, O), 200)["advisory"]

OFFS = ((90, 7), (70, 30), (40, 90), (0, 180))
def off(sev):
    for t, o in OFFS:
        if sev >= t:
            return o

# ===================================================================== amendments / withdrawals
@p4("M.1", "M.2", "M.4")
def amendments_effects():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        st_ok(rel("libz", v, 0), 201)
    a = st_ok(adv("A1", "libz", [R(None, "1.2.0")], 80, 1, 1), 201)["advisory"]
    eq((a["amended_day"], a["withdrawn_day"], a["severity"]), (None, None, 80), "published record carries both fields")
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.2.0")], 2), 200)
    eq([(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in ex_at()], [("d1", 2, 32)])
    r = st_ok(amend("A1", 5, [R(None, "1.3.0")]), 200)["advisory"]
    eq((r["ranges"], r["severity"], r["amended_day"], r["withdrawn_day"]), ([R(None, "1.3.0")], 80, 5, None), "amend record")
    eq(adv_get("A1"), r, "GET shows the amended record")
    es = ex_at()
    eq([(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in es], [("d1", 2, 32), ("d2", 5, 35)], "d1 continues, d2 newly covered opens on the amendment day")
    eq([e["deployment_id"] for e in ex_at(4)], ["d1"], "before the amendment day d2 was not exposed")
    eq([e["deployment_id"] for e in ex_at(5)], ["d1", "d2"])
    # severity-only amendment: fix_by follows the severity of the day read
    r = st_ok(amend("A1", 6, sev=95), 200)["advisory"]
    eq((r["ranges"], r["severity"], r["amended_day"]), ([R(None, "1.3.0")], 95, 6), "severity only keeps ranges")
    st_ok(rel("pad", "1.0.0", 10), 201)
    cur = {e["deployment_id"]: e for e in ex_at()}
    eq((cur["d1"]["fix_by"], cur["d1"]["overdue"]), (9, True), "2+7, day 10 > 9")
    eq((cur["d2"]["fix_by"], cur["d2"]["overdue"]), (12, False), "5+7, day 10 <= 12")
    s = sm_at()
    eq(s, {"day": 10, "open_exposures": 2, "overdue": 1, "exploited_open": 0, "risk": 3 * 95 * 5 + 1 * 95}, "summary at 10")
    past = {e["deployment_id"]: e for e in ex_at(5)}
    eq((past["d1"]["fix_by"], past["d2"]["fix_by"]), (32, 35), "as_of 5: severity then was 80")
    eq(sm_at(5), {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 3 * 80 + 1 * 80})
    past = {e["deployment_id"]: e for e in ex_at(8)}
    eq((past["d1"]["fix_by"], past["d1"]["overdue"], past["d2"]["fix_by"]), (9, False, 12), "as_of 8: severity 95, 8 <= 9")
    eq(sm_at(8)["risk"], 3 * 95 + 95)
    # downgrade un-overdues
    st_ok(amend("A1", 11, sev=10), 200)
    cur = {e["deployment_id"]: e for e in ex_at()}
    eq((cur["d1"]["fix_by"], cur["d1"]["overdue"]), (2 + 180, False), "severity 10 -> +180")
    eq(sm_at(), {"day": 11, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 3 * 10 + 10})
    eq(sm_at(10)["risk"], 3 * 95 * 5 + 95, "as_of 10 still 95")
    # amendment narrowing the range closes exposures from its day; ones that stop holding disappear
    st_ok(amend("A1", 12, [R(None, "1.0.0")]), 200)
    eq(ex_at(), [], "nothing runs below 1.0.0")
    eq(len(ex_at(11)), 2, "history kept")
    # same-day amendments: the later accepted wins
    st_ok(amend("A1", 15, [R(None, "1.1.0")]), 200)
    st_ok(amend("A1", 15, [R(None, "1.0.0")]), 200)
    r = adv_get("A1")
    eq((r["ranges"], r["amended_day"]), ([R(None, "1.0.0")], 15))
    eq(ex_at(), [], "second same-day amendment wins")
    # reopen: covers again on day 20 -> new exposure for d1 (opened 20), fix_by 20 + 180
    st_ok(amend("A1", 20, [R(None, "1.3.0")]), 200)
    es = {e["deployment_id"]: e for e in ex_at()}
    eq((es["d1"]["opened_day"], es["d1"]["fix_by"]), (20, 200), "a gap makes it a new exposure")
    eq(ex_at(14), [])
    eq([e["opened_day"] for e in ex_at(11)], [2, 5], "old exposures at 11")

@p4("M.1")
def amendments_api():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201); st_ok(rel("libz", "1.1.0", 0), 201)
    st_ok(adv("A1", "libz", [R(None, "1.1.0")], 80, 1, 1), 201)
    ok_ = lambda b, tok=F, aid="A1", **kw: call("POST", "/advisories/%s/amendments" % aid, b, tok, **kw)
    for b in ({"day": 3}, {"ranges": [R(None, "1.1.0")]}, {"severity": 5}, {"day": 3, "ranges": []}, {"day": 3, "ranges": None}, {"day": 3, "severity": None},
              {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": "5"}, {"day": 3, "severity": 5.5}, {"day": 3, "severity": True},
              {"day": 3, "ranges": [R("1.1.0", "1.0.0")]}, {"day": 3, "ranges": [R("1.0.0", "1.0.0")]}, {"day": 3, "ranges": [R("1.0", None)]},
              {"day": 3, "ranges": [{"introduced": None}]}, {"day": 3, "ranges": [R() for _ in range(11)]}, {"day": 3, "ranges": R()},
              {"day": 3, "severity": 5, "zzz": 1}, {"day": 3, "severity": 5, "likelihood": 5}, {"day": 3, "severity": 5, "package": "x"},
              {"day": -1, "severity": 5}, {"day": "3", "severity": 5}, {"day": 3, "ranges": [{"introduced": None, "fixed": None, "x": 1}]}):
        err(ok_(b), 422, "validation_failed", json.dumps(b)[:80])
    st_ok(ok_({"day": 3, "ranges": [R() for _ in range(10)]}), 200)       # 10 ranges allowed
    st_ok(ok_({"day": 3, "ranges": [R("1.0.0", "1.1.0")], "severity": 0}), 200)
    # roles, path, order
    for tok in (S, O, T1):
        err(ok_({"day": 4, "severity": 5}, tok), 403, "forbidden")
    err(ok_({"day": 4, "severity": 5}, "nope"), 401, "unauthenticated")
    err(ok_({"bad": 1}, aid="NOPE"), 404, "not_found")
    err(ok_({"day": 4, "severity": 5}, aid="NOPE"), 404, "not_found")
    err(ok_({"day": 4, "severity": 5}, T1, aid="NOPE"), 403, "forbidden")
    err(ok_({"day": 4, "severity": 5}, key=None), 422, "validation_failed", "Idempotency-Key required")
    # stale: any lower day is stale for amendments
    err(ok_({"day": 2, "severity": 5}), 409, "stale_time")
    eq(adv_get("A1")["severity"], 0, "stale amendment changed nothing")
    # idempotency
    k = uid()
    r1 = ok_({"day": 5, "severity": 33}, key=k)
    eq(r1[0], 200)
    eq(ok_({"day": 5, "severity": 33}, key=k), r1, "replay")
    err(ok_({"day": 5, "severity": 34}, key=k), 409, "idempotency_key_reuse")
    st_ok(rel("pad", "1.0.0", 9), 201)
    eq(ok_({"day": 5, "severity": 33}, key=k), r1, "replay before stale_time")
    # amendment also works for another ecosystem; bounds are in the advisory's ecosystem
    st_ok(advx("heron", "H1", "hl", [R("1.0", "2.0")], 50, 10), 201)
    st_ok(amend("H1", 11, [R("1.0rc1", "1.0.0.1")]), 200)
    err(amend("H1", 11, [R("1.0.0-rc.1", None)]), 422, "validation_failed", "wren text in heron advisory")
    eq(adv_get("H1")["ranges"], [R("1.0rc1", "1.0.0.1")], "ranges as published")
    eq(call("POST", "/advisories/A1/amendments", {"day": 11, "severity": 1}, F, key=uid())[1]["advisory"]["amended_day"], 11)

@p4("M.1", "4.3")
def amendment_body_validation_precedes_stale():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201)
    st_ok(adv("A1", "libz", [R()], 50, 1, 1), 201)
    st_ok(advx("heron", "H1", "hl", [R("1.0", "2.0")], 50, 2), 201)
    st_ok(rel("pad", "1.0.0", 30), 201)
    # day 5 is stale (highest 30); an invalid body is 422 first (checked order: body, then stale_time)
    err(amend("A1", 5, [R("1.0", None)]), 422, "validation_failed", "bad version text, stale day")
    err(amend("A1", 5, [R(None, "01.0.0")]), 422, "validation_failed")
    err(amend("A1", 5, [R("2.0.0", "1.0.0")]), 422, "validation_failed", "introduced after fixed, stale day")
    err(amend("A1", 5, sev=101), 422, "validation_failed")
    err(call("POST", "/advisories/A1/amendments", {"day": 5}, F), 422, "validation_failed", "neither field, stale day")
    err(amend("A1", 5, [R("1.0.0", None)]), 409, "stale_time", "valid body, stale day")
    # ecosystem-specific text: wren text is not a heron version
    err(amend("H1", 5, [R("1.0.0-rc.1", None)]), 422, "validation_failed", "wren text in a heron advisory, stale day")
    err(amend("H1", 5, [R("1.0rc1", None)]), 409, "stale_time", "valid heron text, stale day")
    st_ok(amend("H1", 31, [R("1.0rc1", None)]), 200)
    err(amend("H1", 31, [R("1.0.0-rc.1", None)]), 422, "validation_failed", "wren text in a heron advisory")
    eq(adv_get("A1")["amended_day"], None, "refusals changed nothing")

@p4("M.3")
def withdrawals():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201)
    st_ok(adv("A1", "libz", [R()], 80, 1, 1), 201)
    st_ok(adv("A2", "libz", [R()], 20, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d3", [("libz", "1.0.0")], 2), 200)
    eq(len(ex_at()), 4)
    w = lambda b, tok=F, aid="A1", **kw: call("POST", "/advisories/%s/withdrawal" % aid, b, tok, **kw)
    for b in ({}, {"day": "3"}, {"day": -1}, {"day": 3, "severity": 1}, {"day": 3, "x": 1}, {"ranges": []}):
        err(w(b), 422, "validation_failed", json.dumps(b))
    for tok in (S, O, T1):
        err(w({"day": 5}, tok), 403, "forbidden")
    err(w({"day": 5}, aid="NOPE"), 404, "not_found")
    err(w({"day": 5}, key=None), 422, "validation_failed")
    r = st_ok(w({"day": 6}), 200)["advisory"]
    eq((r["withdrawn_day"], r["amended_day"], r["severity"], r["ranges"]), (6, None, 80, [R()]), "withdrawn record keeps ranges and severity")
    eq(adv_get("A1"), r)
    eq([e["advisory_id"] for e in ex_at()], ["A2", "A2"], "A1 exposes nothing from day 6")
    eq([(e["deployment_id"], e["advisory_id"]) for e in ex_at(5)], [("d1", "A1"), ("d1", "A2"), ("d3", "A1"), ("d3", "A2")], "history kept before the withdrawal (deployment_id, then advisory_id order)")
    eq(sm_at(), {"day": 6, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 3 * 20 + 5 * 20})
    # 409 withdrawn for everything, after validation and stale
    err(w({"day": 7}), 409, "withdrawn", "withdraw again")
    err(amend("A1", 7, sev=5), 409, "withdrawn")
    err(exploit("A1", 7), 409, "withdrawn")
    err(exploit("A1", 7, 6), 409, "withdrawn")
    err(w({"day": 3}), 409, "stale_time", "stale before withdrawn")
    err(amend("A1", 3, sev=5), 409, "stale_time")
    err(call("POST", "/advisories/A1/amendments", {"day": 7}, F), 422, "validation_failed", "validation before withdrawn")
    # withdrawn advisory exposes nothing later either: a new scan creates no exposure for it
    st_ok(scan("d2", [("libz", "1.0.0")], 8), 200)
    eq(sorted({(e["deployment_id"], e["advisory_id"]) for e in ex_at()}), [("d1", "A2"), ("d2", "A2"), ("d3", "A2")])
    # replay of a successful withdrawal still returns it
    k = uid()
    r1 = w({"day": 9}, aid="A2", key=k)
    eq(r1[0], 200)
    eq(w({"day": 9}, aid="A2", key=k), r1, "replay (not 409 withdrawn)")
    eq(ex_at(), [], "all withdrawn")
    # an acceptance cannot target a withdrawn advisory (no open exposure)
    err(accept("d1", "A1", 50, 10), 409, "not_exposed")

# ===================================================================== exploited since
@p4("X.1")
def exploited_since():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201)
    st_ok(adv("A", "libz", [R()], 50, 1, 3), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 4), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 4), 200)
    st_ok(adv("B", "libz", [R()], 50, 1, 5), 201)
    for since in (31, -1, "24", 24.5, True):
        b = {"day": 30, "since": since}
        err(call("POST", "/advisories/A/exploited", b, F), 422, "validation_failed", "since=%r" % (since,))
    err(call("POST", "/advisories/A/exploited", {"day": 30, "since": 24, "x": 1}, F), 422, "validation_failed")
    err(exploit("A", 30, 2), 409, "before_publication", "published 3, since 2")
    err(exploit("A", 30, 0), 409, "before_publication")
    eq(adv_get("A")["exploited_day"], None, "refusals changed nothing")
    err(exploit("NOPE", 30, 5), 404, "not_found")
    err(exploit("A", 30, 24, S), 403, "forbidden")
    r = st_ok(exploit("A", 30, 24), 200)["advisory"]
    eq((r["exploited_day"], r["published_day"]), (24, 3), "exploited_day becomes since")
    eq(adv_get("A")["exploited_day"], 24)
    err(exploit("A", 31, 25), 409, "already_exploited")
    err(exploit("A", 31), 409, "already_exploited")
    err(exploit("A", 31, 99), 422, "validation_failed", "validation before already_exploited")
    err(exploit("A", 10, 5), 409, "stale_time", "stale for day lower than highest")
    # retroactive: exploited_day 24 <= as_of
    for D, ex_flag in ((23, False), (24, True), (25, True), (30, True)):
        es = [e for e in ex_at(D) if e["advisory_id"] == "A"]
        ok(es and all(e["exploited"] is ex_flag for e in es), "as_of %d exploited flag" % D)
    # weights: A (sev 50, d1 crit 3, d2 crit 1) + B (sev 50 from day 5)
    eq(sm_at(23), {"day": 23, "open_exposures": 4, "overdue": 0, "exploited_open": 0, "risk": 4 * 50 * 2})
    eq(sm_at(24)["risk"], (3 * 50 + 1 * 50) * 10 + (3 * 50 + 1 * 50), "as_of 24: A x10, B not")
    eq(sm_at(24)["exploited_open"], 2)
    # known: end of day 29 = before the flag (day 30) was accepted
    eq(sm_at(25, 29)["exploited_open"], 0)
    eq(sm_at(25, 29)["risk"], 400, "as known at the end of 29")
    eq(sm_at(25, 30)["exploited_open"], 2)
    eq(sm_at(25, 30)["risk"], (3 * 50 + 50) * 10 + (3 * 50 + 50), "as known at 30: A x10")
    eq([e["exploited"] for e in ex_at(25, 29) if e["advisory_id"] == "A"], [False, False])
    # since == day is fine, exploited_day then is the day
    r = st_ok(exploit("B", 31, 31), 200)["advisory"]
    eq(r["exploited_day"], 31)
    # without since: the flag's day
    st_ok(adv("C", "libz", [R()], 5, 1, 32), 201)
    eq(st_ok(exploit("C", 33), 200)["advisory"]["exploited_day"], 33)
    # idempotent replay carries since
    st_ok(adv("D", "libz", [R()], 5, 1, 34), 201)
    k = uid()
    r1 = exploit("D", 40, 36, key=k)
    eq(r1[0], 200)
    eq(exploit("D", 40, 36, key=k), r1)
    err(exploit("D", 40, 37, key=k), 409, "idempotency_key_reuse")
    err(exploit("D", 40, key=k), 409, "idempotency_key_reuse")

# ===================================================================== late scans
@p4("L.1")
def late_scan_window():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201); st_ok(rel("libz", "1.1.0", 0), 201)
    st_ok(rel("pad", "1.0.0", 30), 201)
    err(scan("d1", [("libz", "1.0.0")], 15), 409, "stale_time", "15 days late")
    err(scan("d1", [("libz", "1.0.0")], 0), 409, "stale_time")
    r = st_ok(scan("d1", [("libz", "1.0.0")], 16), 200)
    eq(r["deployment"]["last_scan_day"], 16, "14 days late is accepted")
    eq(summ()["day"], 30, "a late scan does not lower the highest day")
    st_ok(scan("d2", [("libz", "1.0.0")], 30), 200)
    st_ok(scan("d3", [("libz", "1.0.0")], 29), 200)
    # last_scan_day is the highest scan day
    r = st_ok(scan("d1", [("libz", "1.1.0")], 20), 200)
    eq(r["deployment"]["last_scan_day"], 20)
    r = st_ok(scan("d1", [("libz", "1.0.0")], 17), 200)
    eq(r["deployment"]["last_scan_day"], 20, "late scan below the latest scan: last_scan_day is the highest")
    eq(r["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}], "what it runs is the day-20 scan, not the late one")
    eq(dep("d1")[1]["deployment"]["last_scan_day"], 20)
    # all other requests stay strict, even by one day
    err(rel("zz", "1.0.0", 29), 409, "stale_time")
    err(call("POST", "/deployments/d1/changes", {"day": 29, "criticality": 2}, O), 409, "stale_time")
    err(plan(29, 1), 409, "stale_time")
    err(freeze("d1", 30, 31, 29), 409, "stale_time")
    err(adv("Z", "libz", [R()], 5, 1, 29), 409, "stale_time")
    err(call("POST", "/tokens", {"team_id": "t1", "token": "newtok", "day": 29}, O), 409, "stale_time")
    # order: validation, then stale, then state (unknown_release only inside the window)
    err(scan("d1", [("nope", "1.0.0")], 14), 409, "stale_time")
    err(scan("d1", [("nope", "1.0.0")], 16), 409, "unknown_release")
    err(scan("d1", [("libz", "1.0.0"), ("libz", "1.0.0")], 16), 422, "validation_failed")
    err(scan("nope", [], 16), 404, "not_found")
    err(scan("d1", [], 16, tok=O), 403, "forbidden")
    # the window moves with the highest day
    st_ok(rel("pad", "1.1.0", 40), 201)
    err(scan("d2", [("libz", "1.0.0")], 25), 409, "stale_time", "40-25 = 15")
    st_ok(scan("d2", [("libz", "1.0.0")], 26), 200)
    # replay of an earlier late scan after it became too late still returns the first response
    k = uid()
    r1 = scan("d3", [("libz", "1.0.0")], 31, key=k)
    eq(r1[0], 200)
    st_ok(rel("pad", "1.2.0", 60), 201)
    eq(scan("d3", [("libz", "1.0.0")], 31, key=k), r1, "replay recognised before stale_time")
    # a late scan before the deployment's first scan
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201)
    st_ok(adv("A", "libz", [R()], 50, 1, 1), 201)
    st_ok(rel("pad", "1.0.0", 20), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 20), 200)
    r = st_ok(scan("d2", [("libz", "1.0.0")], 6), 200)
    eq(r["deployment"]["last_scan_day"], 6)
    es = [e for e in ex_at() if e["deployment_id"] == "d2"]
    eq((es[0]["opened_day"], es[0]["fix_by"]), (6, 6 + 90), "exposure opened on the late scan's day")

@p4("L.2")
def late_scan_retroactive():
    reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "2.0.0")], 80, 1, 1), 201)       # +30
    st_ok(scan("d1", [("libz", "1.0.0")], 10), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 10), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 20), 200)
    st_ok(scan("d3", [("libz", "2.0.0")], 10), 200)
    st_ok(scan("d3", [("libz", "1.0.0")], 20), 200)
    st_ok(scan("d1", [("libz", "2.0.0")], 20), 200)
    st_ok(rel("pad", "1.0.0", 30), 201)
    def cur(d):
        return [(e["opened_day"], e["fix_by"], e["version"]) for e in ex_at() if e["deployment_id"] == d]
    eq(cur("d1"), [], "d1 fixed on day 20")
    eq(cur("d2"), [(10, 40, "1.0.0")])
    eq(cur("d3"), [(20, 50, "1.0.0")])
    # (a) late scan inside an exposure: version changes for those days, opened_day unchanged
    st_ok(scan("d1", [("libz", "1.1.0")], 16), 200)
    eq([(e["opened_day"], e["version"]) for e in ex_at(17) if e["deployment_id"] == "d1"], [(10, "1.1.0")], "d1 as_of 17: late scan 1.1.0; run since day 10")
    eq([(e["opened_day"], e["version"]) for e in ex_at(12) if e["deployment_id"] == "d1"], [(10, "1.0.0")])
    eq([e for e in ex_at(20) if e["deployment_id"] == "d1"], [], "closed by the day-20 scan")
    eq(cur("d1"), [])
    # (b) a late scan that reports a clean version in the middle splits d2's exposure into two
    st_ok(scan("d2", [], 16), 200)
    eq(cur("d2"), [(20, 50, "1.0.0")], "now opened on day 20")
    eq([(e["opened_day"], e["fix_by"]) for e in ex_at(12) if e["deployment_id"] == "d2"], [(10, 40)], "as_of 12: the first run")
    eq([(e["opened_day"]) for e in ex_at(15) if e["deployment_id"] == "d2"], [10], "as_of 15: still the first run")
    eq([e for e in ex_at(16) if e["deployment_id"] == "d2"], [], "gap 16..19")
    eq([(e["opened_day"]) for e in ex_at(25) if e["deployment_id"] == "d2"], [20])
    # (c) a late scan that finds d3 vulnerable earlier moves opened_day back (and fix_by with it)
    st_ok(scan("d3", [("libz", "1.0.0")], 18), 200)
    eq(cur("d3"), [(18, 48, "1.0.0")], "run starts on day 18 now")
    eq([e for e in ex_at(17) if e["deployment_id"] == "d3"], [])
    eq([(e["opened_day"], e["fix_by"]) for e in ex_at(19) if e["deployment_id"] == "d3"], [(18, 48)])
    # deployment reads: what it runs until the next later scan
    d = lambda n, did="d1": st_ok(call("GET", "/deployments/%s?as_of=%d" % (did, n), None, O), 200)["deployment"]
    eq((d(17)["packages"][0]["version"], d(17)["last_scan_day"]), ("1.1.0", 16))
    eq((d(12)["packages"][0]["version"], d(12)["last_scan_day"]), ("1.0.0", 10))
    eq((d(25)["packages"][0]["version"], d(25)["last_scan_day"]), ("2.0.0", 20))
    eq((d(9)["packages"], d(9)["last_scan_day"]), ([], None))
    eq(dep("d2")[1]["deployment"]["last_scan_day"], 20)
    eq(d(17, "d2")["packages"], [], "d2 reported nothing on day 16, runs nothing until day 20")
    eq(d(19, "d2")["last_scan_day"], 16)
    eq(d(14, "d2")["last_scan_day"], 10)
    # summary at as_of reflects the late scans too
    eq(sm_at(17)["open_exposures"], 1, "as_of 17: only d1 (late scan day 16 keeps the run; d2 empty; d3 not yet)")
    eq(sm_at(12), {"day": 12, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": (3 + 1) * 80})
    eq(sm_at(19)["open_exposures"], 2, "d1 and d3 (from 18)")
    # same-day scans of one deployment: the one accepted later wins
    st_ok(scan("d1", [("libz", "1.0.0")], 28), 200)
    st_ok(scan("d1", [("libz", "2.0.0")], 28), 200)
    eq(dep("d1")[1]["deployment"]["packages"][0]["version"], "2.0.0", "later scan of the same day (and later day than 20)")
    eq(cur("d1"), [])

@p4("K.1")
def known_semantics():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201)
    st_ok(adv("A", "libz", [R()], 80, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 10), 200)          # accepted #1
    st_ok(rel("p1", "1.0.0", 20), 201)                        # accepted #2 (day 20)
    st_ok(scan("d1", [], 12), 200)                            # accepted #3: late scan, day 12
    st_ok(rel("p2", "1.0.0", 30), 201)                        # accepted #4 (day 30)
    # now: scans 10 (libz), 12 (nothing) -> exposure ran 10..11 only
    eq(ex_at(), [])
    eq([e["opened_day"] for e in ex_at(11)], [10], "as known now")
    eq([e["opened_day"] for e in ex_at(11, 30)], [10], "as_of 11 with everything known")
    eq(ex_at(15, 30), [])
    eq([e["opened_day"] for e in ex_at(15, 19)], [10], "known 19: before the first request with day > 19 (the day-20 release) only the day-10 scan existed")
    eq(sm_at(15, 19), {"day": 15, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 80})
    eq(ex_at(15, 20), [], "known 20: the late scan was accepted before the day-30 request, so it is known")
    eq(sm_at(15, 20)["open_exposures"], 0)
    eq(ex_at(15, 25), [], "known 25")
    eq(len(ex_at(15, 15)), 1, "known = as_of: only requests before the first accepted request with day > 15")
    eq(sm_at(15, 30), sm_at(15), "known = highest equals no known")
    eq(ex_at(15, 30), ex_at(15))
    # later events: a request with a day above known added afterwards changes nothing for older known
    st_ok(rel("p3", "1.0.0", 40), 201)
    eq(sm_at(15, 19)["open_exposures"], 1)
    eq(sm_at(15, 30)["open_exposures"], 0)
    # validation
    for q in ({"known": 20}, {"as_of": 15, "known": 14}, {"as_of": 15, "known": 41}, {"as_of": 15, "known": "x"}, {"as_of": 15, "known": -1},
              {"as_of": 15, "known": 15.5}, {"as_of": 15, "known": ""}, {"known": 20, "as_of": "x"}, {"as_of": 50, "known": 40}):
        for path in ("/exposures", "/summary"):
            err(call("GET", path + "?" + urllib.parse.urlencode(q), None, O), 422, "validation_failed", "%s %r" % (path, q))
    st_ok(call("GET", "/exposures?as_of=15&known=40", None, O), 200)
    st_ok(call("GET", "/summary?as_of=40&known=40", None, O), 200)
    st_ok(call("GET", "/summary?as_of=0&known=0", None, O), 200)
    err(call("GET", "/summary?as_of=15&known=15", None, T1), 403, "forbidden")
    eq(len(ex_at(15, 19, T1, deployment_id="d1")), 1, "other query parameters apply with known")
    eq(len(ex_at(15, 19, T1)), 1)
    eq(len(ex_at(15, 19, T2)), 0)

# ===================================================================== acceptances
@p4("C.1")
def acceptances_api():
    reset()
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 90, 1, 1), 201)
    st_ok(adv("C", "libz", [R("5.0.0", None)], 90, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d3", [("libz", "1.0.0")], 2), 200)
    r = st_ok(accept("d1", "A", 40, 4), 201)
    eq(r, {"acceptance": {"deployment_id": "d1", "advisory_id": "A", "from": 4, "until": 40}}, "shape")
    eq(summ()["day"], 4, "an acceptance raises the highest day")
    st_ok(accept("d1", "A", 4, 4), 201)    # until == day
    st_ok(accept("d2", "A", 20, 5, T1), 201)        # team, own
    err(accept("d3", "A", 20, 5, T1), 404, "not_found", "other team's deployment")
    st_ok(accept("d3", "A", 20, 5, T2), 201)
    err(accept("nope", "A", 20, 5), 404, "not_found")
    err(accept("nope", "A", 20, 5, T1), 404, "not_found")
    err(accept("d1", "NOPE", 20, 5), 409, "not_exposed", "unknown advisory")
    err(accept("d1", "C", 20, 5), 409, "not_exposed", "advisory exists, deployment not exposed")
    err(accept("d1", "A", 20, 5, S), 403, "forbidden")
    err(accept("d1", "A", 20, 5, F), 403, "forbidden")
    err(accept("d1", "A", 20, 5, "bad"), 401, "unauthenticated")
    for b in ({"deployment_id": "d1", "advisory_id": "A", "until": 3, "day": 5}, {"deployment_id": "d1", "advisory_id": "A", "until": 20},
              {"deployment_id": "d1", "advisory_id": "A", "day": 5}, {"deployment_id": "d1", "until": 20, "day": 5}, {"advisory_id": "A", "until": 20, "day": 5},
              {"deployment_id": "d1", "advisory_id": "A", "until": "20", "day": 5}, {"deployment_id": "d1", "advisory_id": "A", "until": 20.5, "day": 5},
              {"deployment_id": "d1", "advisory_id": "A", "until": 20, "day": 5, "x": 1}, {"deployment_id": "d1", "advisory_id": "A", "until": -1, "day": -2},
              {"deployment_id": 5, "advisory_id": "A", "until": 20, "day": 5}, {"deployment_id": "d1", "advisory_id": 5, "until": 20, "day": 5},
              {"deployment_id": "d1", "advisory_id": "A", "until": 20, "day": 5, "from": 5}):
        err(call("POST", "/acceptances", b, O), 422, "validation_failed", json.dumps(b))
    err(call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A", "until": 20, "day": 5}, O, key=None), 422, "validation_failed", "key required")
    err(call("POST", "/acceptances", {"bad": 1}, F), 403, "forbidden", "role before body")
    err(accept("d1", "A", 20, 3), 409, "stale_time")
    # idempotency incl. refusals
    k = uid()
    r1 = accept("d1", "A", 30, 6, key=k)
    eq(r1[0], 201)
    eq(accept("d1", "A", 30, 6, key=k), r1, "replay")
    err(accept("d1", "A", 31, 6, key=k), 409, "idempotency_key_reuse")
    k2 = uid()
    r2 = accept("d1", "C", 30, 6, key=k2)
    err(r2, 409, "not_exposed")
    st_ok(adv("C2", "libz", [R()], 5, 1, 7), 201)
    eq(accept("d1", "C", 30, 6, key=k2), r2, "refusal replayed")
    st_ok(rel("pad", "1.0.0", 60), 201)
    eq(accept("d1", "A", 30, 6, key=k), r1, "replay before stale_time")
    # no open exposure now: fixed by a scan -> not_exposed
    st_ok(scan("d3", [("libz", "1.1.0")], 61), 200)
    err(accept("d3", "A", 70, 61, T2), 409, "not_exposed", "exposure closed")

@p4("C.2")
def acceptances_effects():
    reset()
    st_ok(rel("libz", "1.0.0", 0), 201); st_ok(rel("libz", "1.1.0", 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 90, 1, 1), 201)         # fix_by opened+7
    for d in ("d1", "d2", "d3"):
        st_ok(scan(d, [("libz", "1.0.0")], 2), 200)
    st_ok(accept("d1", "A", 40, 4), 201)
    by = lambda D=None, K=None: {e["deployment_id"]: e for e in ex_at(D, K)}
    eq(by()["d1"]["accepted_until"], 40)
    eq(by()["d2"]["accepted_until"], None)
    eq(by(3)["d1"]["accepted_until"], None, "before from")
    eq(by(4)["d1"]["accepted_until"], 40)
    st_ok(rel("pad", "1.0.0", 10), 201)
    e = by()["d1"]
    eq((e["overdue"], e["fix_by"], e["accepted_until"]), (False, 9, 40), "accepted: not overdue though 10 > 9")
    s = sm_at()
    eq(s, {"day": 10, "open_exposures": 3, "overdue": 2, "exploited_open": 0, "risk": 1 * 90 * 5 + 5 * 90 * 5}, "weight 0 while accepted; still counted open")
    eq(sm_at(9), {"day": 9, "open_exposures": 3, "overdue": 0, "exploited_open": 0, "risk": 1 * 90 + 5 * 90}, "as_of 9: d1 accepted -> 0")
    eq(sm_at(3)["risk"], (3 + 1 + 5) * 90, "as_of 3: acceptance not yet in force")
    # exploited exposure that is accepted: still exploited, weight 0
    st_ok(call("POST", "/advisories/A/exploited", {"day": 11, "since": 8}, F), 200)
    e = by()["d1"]
    eq((e["exploited"], e["accepted_until"]), (True, 40))
    s = sm_at()
    eq(s["exploited_open"], 3)
    eq(s["risk"], (1 * 90 * 10 * 5) + (5 * 90 * 10 * 5), "d1 weight 0")
    # several acceptances: highest until among those covering the day read
    st_ok(accept("d2", "A", 20, 12), 201)       # from 12
    st_ok(accept("d2", "A", 15, 14), 201)       # from 14, until 15
    st_ok(rel("pad", "1.1.0", 25), 201)
    eq(by(11)["d2"]["accepted_until"], None)
    eq(by(12)["d2"]["accepted_until"], 20)
    eq(by(14)["d2"]["accepted_until"], 20, "both cover: highest until")
    eq(by(16)["d2"]["accepted_until"], 20, "only the first covers")
    eq(by(21)["d2"]["accepted_until"], None, "expired")
    e = by(21)["d2"]
    eq((e["overdue"], e["fix_by"]), (True, 9), "expired acceptance: overdue again")
    eq(by(20)["d2"]["overdue"], False)
    s21 = sm_at(21)
    eq(s21["risk"], 1 * 90 * 10 * 5 + 5 * 90 * 10 * 5, "as_of 21: d1 accepted (0), d2 and d3 weighted")
    # a later acceptance: from = its own day
    st_ok(accept("d3", "A", 50, 25, T2), 201)
    eq(by(24)["d3"]["accepted_until"], None)
    eq(by(25)["d3"]["accepted_until"], 50)
    # acceptance outlives the exposure: a reopened exposure inside the window is accepted too
    st_ok(scan("d1", [("libz", "1.1.0")], 26), 200)
    eq("d1" in by(), False)
    st_ok(scan("d1", [("libz", "1.0.0")], 28), 200)
    e = by()["d1"]
    eq((e["opened_day"], e["accepted_until"]), (28, 40), "acceptance of (deployment, advisory) covers the new exposure")
    # known: acceptances are requests like any other (the day-26 scan is not known at the end of day 25)
    eq(by(25, 25)["d3"]["accepted_until"], 50)
    # rule: acceptance requires an open exposure NOW
    st_ok(scan("d2", [("libz", "1.1.0")], 29), 200)
    err(accept("d2", "A", 99, 30), 409, "not_exposed")

@p4("C.3")
def acceptance_and_plans():
    reset(all_open_deps(2))
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 2), 200)
    st_ok(accept("d1", "A", 30, 3), 201)
    p = st_ok(plan(10, 5), 201)["plan"]
    ok(any(u["deployment_id"] == "d2" for u in p["upgrades"]), "rule 4: d2 is not accepted, so its upgrade is forced")
    # soft: the starting policy leaves the accepted one off
    reset(all_open_deps(2))
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 2), 200)
    st_ok(accept("d1", "A", 30, 3), 201)
    st_ok(accept("d2", "A", 30, 3), 201)
    p = st_ok(plan(10, 5), 201)["plan"]
    ok(len(p["upgrades"]) <= 2, "valid either way")
    # an expired acceptance counts again: plan day 31 > until 30
    p = st_ok(plan(31, 5), 201)["plan"]
    eq(sorted(u["deployment_id"] for u in p["upgrades"]), ["d1", "d2"], "acceptance expired on day 31: both exposures count, rule 4 forces both upgrades")
    # acceptance valid on the plan day (until == plan day) counts as accepted on that day
    reset(all_open_deps(2))
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(accept("d1", "A", 10, 3), 201)
    p = st_ok(plan(11, 5), 201)["plan"]
    eq([u["deployment_id"] for u in p["upgrades"]], ["d1"], "day 11 is after until 10: counts again")

@p4("C.3", soft=True)
def acceptance_policy_leaves_off():
    reset(all_open_deps(2))
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 2), 200)
    st_ok(accept("d1", "A", 30, 3), 201)
    st_ok(accept("d2", "A", 30, 3), 201)
    eq(st_ok(plan(10, 5), 201)["plan"]["upgrades"], [], "every open exposure is accepted on the plan day: the policy leaves them all off")

@p4("F.1")
def failed_upgrade_is_no_change():
    reset(all_open_deps(1))
    for v in ("1.0.0", "1.1.0"):
        st_ok(rel("libz", v, 0), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    before = (ex_at(), dep("d1")[1], summ())
    p = st_ok(plan(7, 3), 201)["plan"]
    eq(len(p["upgrades"]), 1)
    # the team failed; the scanner reports the same state later: nothing changes except last_scan_day
    r = st_ok(scan("d1", [("libz", "1.0.0")], 8), 200)
    es = ex_at()
    eq((es[0]["opened_day"], es[0]["fix_by"], es[0]["version"]), (2, 92, "1.0.0"), "same exposure continues (severity 50: +90)")
    eq(r["deployment"]["last_scan_day"], 8)
    err(plan(7, 3), 409, "stale_time", "day 7 is below the highest day 8 (stale precedes already_planned)")
    p2 = st_ok(plan(8, 3), 201)["plan"]
    eq(p2["upgrades"], p["upgrades"], "same upgrade planned again the next day")
    err(plan(8, 1), 409, "already_planned")

# ===================================================================== reference model
class Model:
    def __init__(s, crit):
        s.crit = crit          # dep -> criticality
        s.reqs = []            # accepted requests in acceptance order
        s.pk = {}              # package versions known (all released at day 0)
    def hi(s):
        return max([r["day"] for r in s.reqs] + [0])
    def prefix(s, known):
        if known is None:
            return list(s.reqs)
        out = []
        for r in s.reqs:
            if r["day"] > known:
                break
            out.append(r)
        return out
    # --- advisory facts
    def adv_info(s, R_, aid):
        pub = None; amends = []; wd = None; expl = None
        for r in R_:
            if r.get("id") != aid:
                continue
            k = r["kind"]
            if k == "adv": pub = r
            elif k == "amend": amends.append(r)
            elif k == "withdraw": wd = r["day"]
            elif k == "exploit": expl = r["since"] if r["since"] is not None else r["day"]
        return pub, amends, wd, expl
    def state_at(s, R_, aid, m):
        pub, amends, wd, expl = s.adv_info(R_, aid)
        if pub is None or pub["day"] > m or (wd is not None and wd <= m):
            return None
        ranges, sev = pub["ranges"], pub["sev"]
        best = None
        for a in amends:
            if a["day"] <= m and (best is None or a["day"] >= best["day"]):
                best = a
        if best is not None:
            pass
        for a in sorted([a for a in amends if a["day"] <= m], key=lambda a: a["day"]):
            if a.get("ranges") is not None: ranges = a["ranges"]
            if a.get("sev") is not None: sev = a["sev"]
        return ranges, sev, pub["pkg"]
    def running(s, R_, d, m):
        best = None
        for r in R_:
            if r["kind"] == "scan" and r["dep"] == d and r["day"] <= m:
                if best is None or r["day"] >= best["day"]:
                    best = r          # later accepted wins on ties
        return best
    def holds(s, R_, d, aid, m):
        st = s.state_at(R_, aid, m)
        if st is None:
            return None
        ranges, sev, pkg = st
        sc = s.running(R_, d, m)
        if sc is None:
            return None
        for p, v in sc["pkgs"]:
            if p == pkg:
                if any(inr1(v, rg) for rg in ranges):
                    return v
        return None
    def view(s, D, known=None):
        R_ = s.prefix(known)
        aids = sorted({r["id"] for r in R_ if r["kind"] == "adv"})
        out = []
        for d in sorted(s.crit):
            for a in aids:
                v = s.holds(R_, d, a, D)
                if v is None:
                    continue
                m = D
                while m - 1 >= 0 and s.holds(R_, d, a, m - 1) is not None:
                    m -= 1
                st = s.state_at(R_, a, D)
                sev = st[1]
                pub, amends, wd, expl = s.adv_info(R_, a)
                exploited = expl is not None and expl <= D
                acc = [r["until"] for r in R_ if r["kind"] == "accept" and r["dep"] == d and r["adv"] == a and r["day"] <= D <= r["until"]]
                accepted_until = max(acc) if acc else None
                fix_by = m + off(sev)
                overdue = D > fix_by and accepted_until is None
                w = 0 if accepted_until is not None else s.crit[d] * sev * (10 if exploited else 1) * (5 if overdue else 1)
                out.append({"deployment_id": d, "advisory_id": a, "ecosystem": "plain", "package": st[2], "version": v, "opened_day": m, "fix_by": fix_by,
                            "exploited": exploited, "overdue": overdue, "accepted_until": accepted_until, "via": [st[2]], "_w": w})
        summ_ = {"day": D, "open_exposures": len(out), "overdue": sum(1 for e in out if e["overdue"]),
                 "exploited_open": sum(1 for e in out if e["exploited"]), "risk": sum(e["_w"] for e in out)}
        return out, summ_
    def dep_view(s, d, D):
        sc = s.running(s.reqs, d, D)
        pk = sorted(sc["pkgs"]) if sc else []
        return [{"ecosystem": "plain", "package": p, "version": v} for p, v in pk], (max(r["day"] for r in s.reqs if r["kind"] == "scan" and r["dep"] == d and r["day"] <= D) if sc else None)

def inr1(v, rg):
    k = vk("plain", v)
    return (rg["introduced"] is None or k >= vk("plain", rg["introduced"])) and (rg["fixed"] is None or k < vk("plain", rg["fixed"]))

VERS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"]
EKEYS = ("deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue", "accepted_until", "via")

def run_scenario(seed, n_ops=40, log=None):
    rnd = random.Random(seed)
    deps = {"d1": 3, "d2": 1, "d3": 5}
    reset()
    m = Model(deps)
    for p in ("p", "q"):
        for v in VERS:
            st_ok(rel(p, v, 0), 201)
    used = {0}
    advs = {}
    def newday():
        d = m.hi() + rnd.randrange(1, 4)
        used.add(d)
        return d
    def check(res, want, what):
        if want == 201 or want == 200:
            if res[0] != want:
                raise Fail("seed %d: %s expected %d got %s %s" % (seed, what, want, res[0], json.dumps(res[1])[:200]))
        else:
            err(res, want[0], want[1], "seed %d: %s" % (seed, what))
    for i in range(n_ops):
        kind = rnd.choices(["scan", "adv", "amend", "withdraw", "exploit", "accept"], [40, 14, 16, 5, 9, 16])[0]
        if kind == "scan":
            d = rnd.choice(sorted(deps))
            late = rnd.random() < .35 and m.hi() > 1
            day = None
            if late:
                cand = [x for x in range(max(0, m.hi() - 14), m.hi()) if x not in used]
                if cand:
                    day = rnd.choice(cand)
            if day is None:
                day = newday()
            used.add(day)
            pkgs = []
            if rnd.random() < .85:
                pkgs.append(("p", rnd.choice(VERS)))
            if rnd.random() < .3:
                pkgs.append(("q", rnd.choice(VERS)))
            res = scan(d, pkgs, day)
            check(res, 200, "scan %s day %d (hi %d) %r" % (d, day, m.hi(), pkgs))
            m.reqs.append({"kind": "scan", "day": day, "dep": d, "pkgs": pkgs})
        elif kind == "adv" and len(advs) < 4:
            aid = "A%d" % len(advs)
            day = newday()
            lo = rnd.choice([None, "1.0.0", "1.1.0"]); hi_ = rnd.choice(["1.2.0", "1.3.0", "1.4.0", None])
            if lo and hi_ and vk("plain", lo) >= vk("plain", hi_): lo = None
            rg = [R(lo, hi_)]
            sev = rnd.choice([10, 45, 75, 95]); pkg = rnd.choice(["p", "p", "q"])
            check(adv(aid, pkg, rg, sev, 1, day), 201, "adv " + aid)
            advs[aid] = {"wd": False, "ex": False, "pub": day}
            m.reqs.append({"kind": "adv", "day": day, "id": aid, "pkg": pkg, "ranges": rg, "sev": sev})
        elif kind in ("amend", "withdraw", "exploit", "accept") and advs:
            aid = rnd.choice(sorted(advs))
            a = advs[aid]
            if kind == "amend":
                day = newday()
                body = {}
                if rnd.random() < .6:
                    lo = rnd.choice([None, "1.0.0", "1.1.0"]); hi_ = rnd.choice(["1.1.0", "1.2.0", "1.3.0", None])
                    if lo and hi_ and vk("plain", lo) >= vk("plain", hi_): lo = None
                    body["ranges"] = [R(lo, hi_)]
                if rnd.random() < .6 or not body:
                    body["severity"] = rnd.choice([0, 10, 45, 75, 95])
                res = call("POST", "/advisories/%s/amendments" % aid, dict(body, day=day), F)
                if a["wd"]:
                    err(res, 409, "withdrawn", "seed %d amend withdrawn" % seed)
                    m.hi()   # day was only attempted
                    used.discard(day)
                else:
                    check(res, 200, "amend " + aid)
                    m.reqs.append({"kind": "amend", "day": day, "id": aid, "ranges": body.get("ranges"), "sev": body.get("severity")})
            elif kind == "withdraw":
                day = newday()
                res = withdraw(aid, day)
                if a["wd"]:
                    err(res, 409, "withdrawn", "seed %d" % seed)
                else:
                    check(res, 200, "withdraw " + aid)
                    a["wd"] = True
                    m.reqs.append({"kind": "withdraw", "day": day, "id": aid})
            elif kind == "exploit":
                if a["wd"] and a["ex"]:
                    continue
                day = newday()
                since = None
                if rnd.random() < .6:
                    since = rnd.choice([x for x in range(0, day + 1)])
                if (a["wd"] or a["ex"]) and since is not None and since < a["pub"]:
                    since = None                      # avoid ambiguous error precedence
                if a["wd"]:
                    err(exploit(aid, day, since), 409, "withdrawn", "seed %d" % seed)
                elif a["ex"]:
                    err(exploit(aid, day, None if since is None else since), 409, "already_exploited", "seed %d" % seed)
                elif since is not None and since < a["pub"]:
                    err(exploit(aid, day, since), 409, "before_publication", "seed %d since %d pub %d" % (seed, since, a["pub"]))
                else:
                    check(exploit(aid, day, since), 200, "exploit %s since %r" % (aid, since))
                    a["ex"] = True
                    m.reqs.append({"kind": "exploit", "day": day, "id": aid, "since": since})
            else:
                d = rnd.choice(sorted(deps))
                day = newday()
                until = day + rnd.randrange(0, 25)
                cur, _ = m.view(m.hi())
                exposed = any(e["deployment_id"] == d and e["advisory_id"] == aid for e in cur)
                res = accept(d, aid, until, day)
                if exposed:
                    check(res, 201, "accept %s %s" % (d, aid))
                    m.reqs.append({"kind": "accept", "day": day, "dep": d, "adv": aid, "until": until})
                else:
                    err(res, 409, "not_exposed", "seed %d accept %s %s" % (seed, d, aid))
                    used.discard(day)
    return m

def compare_reads(m, label, rnd, full=True):
    hi = m.hi()
    days = list(range(0, hi + 1))
    if len(days) > 60:
        days = sorted(set(rnd.sample(days, 50)) | {0, hi})
    def cmp_exp(got, want, ctx):
        g = [{k: e[k] for k in EKEYS} for e in got]
        w = [{k: e[k] for k in EKEYS} for e in want]
        if g != w:
            for i, (a, b) in enumerate(zip(g, w)):
                if a != b:
                    raise Fail("%s: exposure #%d differs\\n got  %s\\n want %s" % (ctx, i, a, b))
            raise Fail("%s: %d exposures, expected %d (got %s want %s)" % (ctx, len(g), len(w), [(e["deployment_id"], e["advisory_id"]) for e in g],
                                                                        [(e["deployment_id"], e["advisory_id"]) for e in w]))
    for D in days:
        want_e, want_s = m.view(D)
        got = st_ok(asof("/exposures", D, None, O, limit=500), 200)
        cmp_exp(got["exposures"], want_e, "%s as_of=%d" % (label, D))
        eq(st_ok(asof("/summary", D), 200), want_s, "%s summary as_of=%d" % (label, D))
    want_e, want_s = m.view(hi)
    cmp_exp(st_ok(call("GET", "/exposures?limit=500", None, O), 200)["exposures"], want_e, label + " current")
    eq(st_ok(call("GET", "/summary", None, O), 200), want_s, label + " current summary")
    # known
    pairs = set()
    for _ in range(14):
        D = rnd.choice(days); K = rnd.randrange(D, hi + 1)
        pairs.add((D, K))
    for D, K in sorted(pairs):
        want_e, want_s = m.view(D, K)
        cmp_exp(st_ok(asof("/exposures", D, K, O, limit=500), 200)["exposures"], want_e, "%s as_of=%d known=%d" % (label, D, K))
        eq(st_ok(asof("/summary", D, K), 200), want_s, "%s summary as_of=%d known=%d" % (label, D, K))
    # deployments
    for d in sorted(m.crit):
        for D in rnd.sample(days, min(8, len(days))):
            got = st_ok(call("GET", "/deployments/%s?as_of=%d" % (d, D), None, O), 200)["deployment"]
            pk, lsd = m.dep_view(d, D)
            eq((got["packages"], got["last_scan_day"]), (pk, lsd), "%s deployment %s as_of=%d" % (label, d, D))
        got = st_ok(dep(d), 200)["deployment"]
        pk, lsd = m.dep_view(d, hi)
        eq((got["packages"], got["last_scan_day"]), (pk, lsd), "%s deployment %s current" % (label, d))

@p4("T.9")
def model_random_scenarios():
    for seed in range(1, 9):
        m = run_scenario(seed)
        compare_reads(m, "seed %d" % seed, random.Random(seed))

@p4("T.9", slow=True)
def model_random_long():
    for seed in (101, 102):
        m = run_scenario(seed, 90)
        compare_reads(m, "long seed %d" % seed, random.Random(seed))

@p4("T.10", "13.1")
def model_survives_export_import():
    m = run_scenario(31, 60)
    compare_reads(m, "before", random.Random(1))
    st, doc = call("GET", "/_test/export")
    eq(st, 200)
    reset()
    st_ok(rel("junk", "1.0.0", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204)
    compare_reads(m, "after import", random.Random(2))
    # the restored service keeps working with the late-scan window and the acceptance order
    hi = m.hi()
    st_ok(rel("later", "1.0.0", hi + 3), 201)
    err(scan("d1", [], hi + 3 - 15), 409, "stale_time")
    st_ok(scan("d1", [("p", "1.0.0")], hi + 3 - 14) if hi + 3 - 14 >= 0 else scan("d1", [], hi + 3), 200)

@p4("T.10", "12.5", needs_restart=True)
def model_survives_restart():
    m = run_scenario(32, 60)
    compare_reads(m, "before", random.Random(3))
    run.do_restart()
    compare_reads(m, "after restart", random.Random(4))
    # idempotent replay after restart of an acceptance
    hi = m.hi()
    k = uid()
    st_ok(rel("zz", "1.0.0", hi + 1), 201)
    r1 = scan("d2", [("p", "1.0.0")], hi + 1 - 14, key=k)
    eq(r1[0], 200)
    run.do_restart()
    eq(scan("d2", [("p", "1.0.0")], hi + 1 - 14, key=k), r1, "late scan replay after restart")

# ===================================================================== stage-3 import
def start_stage3():
    here = os.path.dirname(os.path.abspath(__file__))
    srv = os.path.normpath(os.path.join(here, "..", "..", "stage-3", "server.py"))
    if not os.path.exists(srv):
        return None, None
    port = free_port()
    d = tempfile.mkdtemp(prefix="s3data")
    pr = subprocess.Popen([sys.executable, srv], env=dict(os.environ, PORT=str(port), DATA_DIR=d), cwd=os.path.dirname(srv),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            if urllib.request.urlopen(base + "/health", timeout=1).status == 200:
                return pr, base
        except Exception:
            time.sleep(0.1)
    pr.kill()
    return None, None

@p4("I.1")
def import_stage3_export():
    base = os.environ.get("STAGE3_URL"); pr = None
    if not base:
        pr, base = start_stage3()
    if not base:
        raise Fail("INCONCLUSIVE: no stage-3 service (set STAGE3_URL or keep stage-3/server.py beside stage-4)")
    try:
        c = lambda m_, p, b=None, t=None, k=None: s2.s1call(base, m_, p, b, t, k)
        eq(c("POST", "/_test/reset", cfg())[0], 204)
        steps = [("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, F, "y-r1"),
                 ("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 1, "requires": [rq("other")]}, F, "y-r2"),
                 ("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [R(None, "2.0.0")], "severity": 80, "likelihood": 5, "day": 2}, F, "y-a1"),
                 ("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, S, "y-s1"),
                 ("POST", "/deployments/d3/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, S, "y-s3"),
                 ("POST", "/advisories/A1/exploited", {"day": 8}, F, "y-e1"),
                 ("POST", "/plans", {"day": 9, "slots": 2}, O, "y-p1"),
                 ("POST", "/deployments/d1/changes", {"day": 20, "criticality": 4}, O, "y-c1")]
        first = []
        for m_, p, b, t, k in steps:
            r = c(m_, p, b, t, k)
            ok(r[0] in (200, 201), "stage-3 setup step failed %s %r" % (p, r))
            first.append(r)
        refusal = c("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 20}, F, "y-refuse")
        eq(refusal[0], 409)
        st, doc = c("GET", "/_test/export")
        eq(st, 200)
        s3_exp = c("GET", "/exposures", None, O)[1]
        s3_sum = c("GET", "/summary", None, O)[1]
        s3_past = c("GET", "/exposures?as_of=5", None, O)[1]
    finally:
        if pr: pr.kill()
    reset()
    st_ok(rel("junk", "1.0.0", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204, "import stage-3 export")
    es = ex_at()
    eq([(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["via"], e["exploited"]) for e in es],
       [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["via"], e["exploited"]) for e in s3_exp["exposures"]], "same exposures, via kept")
    ok(all(e["accepted_until"] is None for e in es), "no acceptances")
    eq(summ(), s3_sum, "summary equal")
    a = adv_get("A1")
    eq((a["amended_day"], a["withdrawn_day"], a["exploited_day"]), (None, None, 8), "never amended or withdrawn")
    eq([(e["deployment_id"], e["opened_day"]) for e in ex_at(5)], [(e["deployment_id"], e["opened_day"]) for e in s3_past["exposures"]], "history kept")
    # replays exactly as stage 3 sent them
    for (m_, p, b, t, k), r in zip(steps + [("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 20}, F, "y-refuse")], first + [refusal]):
        eq(call(m_, p, b, t, key=k), r, "replay %s exactly" % p)
    # floors: highest recorded day is 20
    err(scan("d1", [("libz", "1.0.0")], 19), 409, "stale_time", "scan before the document's highest day")
    err(scan("d1", [("libz", "1.0.0")], 6), 409, "stale_time")
    err(call("GET", "/exposures?as_of=0&known=19", None, O), 422, "validation_failed", "known below the floor")
    err(call("GET", "/summary?as_of=0&known=19", None, O), 422, "validation_failed")
    st_ok(call("GET", "/exposures?as_of=0&known=20", None, O), 200)
    st_ok(call("GET", "/summary?as_of=5&known=20", None, O), 200)
    r = st_ok(scan("d1", [("libz", "1.0.0")], 20), 200)
    eq(r["deployment"]["last_scan_day"], 20)
    # the floor persists; once the highest day moves, the 14-day window applies above the floor
    st_ok(rel("pad", "1.0.0", 30), 201)
    st_ok(scan("d3", [("libz", "1.0.0")], 20), 200)
    err(scan("d3", [("libz", "1.0.0")], 19), 409, "stale_time")
    st_ok(rel("pad", "1.1.0", 40), 201)
    err(scan("d3", [("libz", "1.0.0")], 25), 409, "stale_time", "15 late")
    st_ok(scan("d3", [("libz", "2.0.0")], 26), 200)
    err(call("GET", "/exposures?as_of=0&known=19", None, O), 422, "validation_failed", "floor stays")
    # new features work on top of the imported state
    st_ok(accept("d1", "A1", 60, 40), 201)
    eq([e["accepted_until"] for e in ex_at() if e["deployment_id"] == "d1"], [60])
    st_ok(amend("A1", 41, sev=5), 200)
    err(plan(10, 1), 409, "stale_time")
    err(plan(9, 1), 409, "stale_time")

@p4("I.1", "13.2")
def import_still_rejects_garbage():
    reset()
    st_ok(rel("p", "1.0.0", 0), 201)
    snap = (ex_at(), summ())
    for b in ({}, [], "x", {"format": "exposure-state", "version": 99, "checksum": "x", "entries": []}, {"format": "exposure-state"}):
        err(call("POST", "/_test/import", b), 422, "validation_failed")
    eq((ex_at(), summ()), snap)

if __name__ == "__main__":
    sys.exit(run.main())
