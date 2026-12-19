#!/usr/bin/env python3
"""Stage-2 probes = stage-1 regression probes (run.py, "ecosystem":"plain" stripped) + stage-2 probes.

  python probes/s2.py http://localhost:18080 [-k substring] [--no-large]

Stage-1 import probe starts ../../stage-1/server.py itself on a free port (stdlib python)
unless STAGE1_URL points at a running stage-1 service. RESTART_CMD as in run.py.
Expected values come from the stage-1/stage-2 spec text only.
"""
import sys, os, json, time, subprocess, socket, tempfile, re, urllib.request, urllib.error
from html.parser import HTMLParser
import run
from run import (call, reset, cfg, rel, adv, scan, plan, exps, summ, dep, exp_list, R, ok, eq, err, st_ok, Fail, uid,
                 F, S, O, T1, T2, probe, clause, CLAUSES)

for _c, _t in [
 ("E.1", "ecosystem optional (default plain), any other value 422; records carry ecosystem; unknown fields still 422"),
 ("E.2", "same name in two ecosystems = two packages (releases, advisories, scans, exposures)"),
 ("E.3", "deployment packages ordered by ecosystem then package"),
 ("E.4", "GET /exposures ecosystem filter; invalid value 422"),
 ("V.1", "plain/wren/heron/crane version grammar: accepted and rejected texts, 64-char limit"),
 ("V.2", "wren ordering incl. numeric-newer-than-alphanumeric, prefix shorter older, build ignored"),
 ("V.3", "heron ordering: epoch, zero padding, dev<a<b<rc<none<post, suffix numbers"),
 ("V.4", "crane ordering: ~ < end < letters < . < +, digit runs numeric, revision default 0, epoch"),
 ("V.5", "same version = neither older: released/yank/plan/range semantics; text kept as written"),
 ("V.6", "range bounds validated in advisory's ecosystem; introduced older than fixed in that order"),
 ("P.1", "slots count slots: non-plain package+version shared across deployments, plain one each"),
 ("P.2", "rule 4 under slot counting; upgrades per ecosystem order; closes exposure"),
 ("Y.1", "yank: shape, errors (unknown_release, already_yanked), roles, idempotency, day rules"),
 ("Y.2", "yanked release never planned (same-version match); scan may still report it; exposure unaffected"),
 ("Z.1", "freeze: shape, validation from>=day, until>=from, 404 scoping, roles, idempotency"),
 ("Z.2", "frozen deployment gets no upgrade on frozen days (inclusive bounds, multiple freezes), overrides windows"),
 ("U.1", "stage-1 export imports into stage-2 (plain), state and responses preserved"),
 ("D.1", "dashboard: GET /dashboard no token, HTML, required data-testids, select options, no external hosts"),
 ("D.2", "dashboard browser behaviour (only if playwright importable)"),
]:
    clause(_c, _t)

def p2(*clauses, **kw):
    def deco(fn):
        def wrapped():
            run.STRIP[0] = False
            try:
                fn()
            finally:
                run.STRIP[0] = True
        wrapped.__name__ = fn.__name__
        return probe(*clauses, **kw)(wrapped)
    return deco

def relx(eco, pkg, ver, day=0, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco: b["ecosystem"] = eco
    return call("POST", "/releases", b, F, **kw)

def advx(eco, aid, pkg, ranges, sev=50, day=0, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": 1, "day": day}
    if eco: b["ecosystem"] = eco
    return call("POST", "/advisories", b, F, **kw)

def scanx(dep_id, items, day=0, tok=S, **kw):
    """items: (eco, pkg, ver)"""
    pk = []
    for e, p, v in items:
        d = {"package": p, "version": v}
        if e: d["ecosystem"] = e
        pk.append(d)
    return call("POST", "/deployments/%s/scans" % dep_id, {"day": day, "packages": pk}, tok, **kw)

def yank(eco, pkg, ver, day=0, tok=F, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco: b["ecosystem"] = eco
    return call("POST", "/yanks", b, tok, **kw)

def freeze(dep_id, frm, until, day, tok=O, **kw):
    return call("POST", "/freezes", {"deployment_id": dep_id, "from": frm, "until": until, "day": day}, tok, **kw)

def all_open_deps(n=5, crit=1):
    return [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": crit, "windows": list(range(7))} for i in range(1, n + 1)]

# ---------------------------------------------------------------- ecosystems
@p2("E.1", "E.2", "E.3", "E.4")
def ecosystems_basic():
    reset()
    r = st_ok(relx(None, "libz", "1.2.0"), 201)
    eq(r, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0}}, "default plain, record carries ecosystem")
    r = st_ok(relx("plain", "libz", "1.3.0"), 201)
    eq(r["release"]["ecosystem"], "plain")
    err(relx("plain", "libz", "1.3.0"), 409, "already_released")
    err(relx(None, "libz", "1.3.0"), 409, "already_released", "explicit plain == default")
    for bad in ("npm", "Plain", "WREN", "", None, 5, ["wren"], "wren "):
        b = {"package": "q", "version": "1.0.0", "day": 0, "ecosystem": bad}
        err(call("POST", "/releases", b, F), 422, "validation_failed", "ecosystem %r" % (bad,))
    for e in ("wren", "heron", "crane"):
        st_ok(relx(e, "libz", "1.2.0"), 201)
    r = st_ok(relx("heron", "zz", "2.0"), 201)
    eq(r["release"], {"ecosystem": "heron", "package": "zz", "version": "2.0", "day": 0}, "heron text kept")
    # advisory
    a = st_ok(advx("heron", "A1", "libz", [R("1.0", "2.0")], 75, 0), 201)["advisory"]
    eq((a["ecosystem"], a["ranges"]), ("heron", [R("1.0", "2.0")]), "ranges as published")
    eq(st_ok(call("GET", "/advisories/A1", None, O), 200)["advisory"]["ecosystem"], "heron")
    a = st_ok(advx(None, "A2", "libz", [R()], 10, 0), 201)["advisory"]
    eq(a["ecosystem"], "plain")
    err(advx("npm", "A3", "libz", [R()]), 422, "validation_failed")
    err(call("POST", "/advisories", {"advisory_id": "A4", "package": "q", "ranges": [R()], "severity": 1, "likelihood": 1, "day": 0, "ecosystems": "x"}, F), 422, "validation_failed", "typo field")
    # scan
    err(scanx("d1", [("npm", "libz", "1.2.0")]), 422, "validation_failed")
    err(scanx("d1", [("wren", "libz", "1.2.0"), ("wren", "libz", "1.2.0")]), 422, "validation_failed", "dup within ecosystem")
    r = st_ok(scanx("d1", [("wren", "libz", "1.2.0"), ("crane", "libz", "1.2.0"), (None, "libz", "1.2.0"), ("heron", "libz", "1.2.0")], 1), 200)
    eq([(p["ecosystem"], p["package"]) for p in r["deployment"]["packages"]],
       [("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "libz")], "ecosystem then package order")
    r = st_ok(scanx("d1", [("wren", "b", "1.0.0") if False else ("plain", "zebra", "1.0.0") if False else ("wren", "libz", "1.2.0"), ("plain", "libz", "1.2.0")], 2), 200)
    eq([(p["ecosystem"], p["package"]) for p in r["deployment"]["packages"]], [("plain", "libz"), ("wren", "libz")])
    # unknown release is per ecosystem
    st_ok(relx("wren", "onlywren", "1.0.0"), 201)
    err(scanx("d1", [("crane", "onlywren", "1.0.0")], 3), 409, "unknown_release")
    err(scanx("d1", [("plain", "onlywren", "1.0.0")], 3), 409, "unknown_release")
    st_ok(scanx("d1", [("wren", "onlywren", "1.0.0")], 3), 200)
    # exposures separate per ecosystem: advisory in heron only hits heron libz
    reset()
    for e in ("wren", "heron", "crane", "plain"):
        st_ok(relx(e, "libz", "1.2.3"), 201)
    st_ok(advx("crane", "AC", "libz", [R()], 80, 0), 201)
    st_ok(advx("heron", "AH", "libz", [R(None, "1.2.4")], 60, 0), 201)
    st_ok(scanx("d1", [("wren", "libz", "1.2.3"), ("plain", "libz", "1.2.3")], 1), 200)
    eq(exp_list(), [], "wren/plain libz not exposed to crane/heron advisories")
    st_ok(scanx("d1", [("wren", "libz", "1.2.3"), ("heron", "libz", "1.2.3"), ("crane", "libz", "1.2.3")], 2), 200)
    es = exp_list()
    eq([(e["advisory_id"], e["ecosystem"], e["package"]) for e in es], [("AC", "crane", "libz"), ("AH", "heron", "libz")])
    eq(set(es[0]), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue"}, "exposure fields")
    eq([e["advisory_id"] for e in exp_list(ecosystem="heron")], ["AH"])
    eq([e["advisory_id"] for e in exp_list(ecosystem="crane")], ["AC"])
    eq(exp_list(ecosystem="wren"), [])
    eq(exp_list(ecosystem="plain"), [])
    eq([e["advisory_id"] for e in exp_list(T1, ecosystem="heron")], ["AH"], "team + filter")
    for bad in ("npm", "Heron", "", "heron,crane"):
        err(exps(O, ecosystem=bad), 422, "validation_failed", "ecosystem=%r" % bad)
    r = st_ok(exps(O, ecosystem="heron", limit=1, deployment_id="d1"), 200)
    eq((len(r["exposures"]), r["has_more"]), (1, False))

# ---------------------------------------------------------------- versions
def good_bad(eco, good, bad):
    reset()
    for i, v in enumerate(good):
        r = relx(eco, "g%d" % i, v)
        if r[0] != 201:
            raise Fail("%s good %r rejected: %s %s" % (eco, v, r[0], json.dumps(r[1])[:150]))
        eq(r[1]["release"]["version"], v, "text kept")
    for v in bad:
        r = relx(eco, "b", v)
        if r[0] != 422 or r[1]["error"]["code"] != "validation_failed":
            raise Fail("%s bad %r accepted/other: %s %s" % (eco, v, r[0], json.dumps(r[1])[:150]))
    # same grammar for range bounds and scans (sample)
    if bad:
        err(advx(eco, "AB", "b", [R(bad[0], None)]), 422, "validation_failed", "range bound " + repr(bad[0]))
        err(advx(eco, "AB", "b", [R(None, bad[-1])]), 422, "validation_failed", "range bound " + repr(bad[-1]))
        err(scanx("d1", [(eco, "g0", bad[0])]), 422, "validation_failed", "scan version " + repr(bad[0]))
    st_ok(advx(eco, "AG", "g0", [R(good[0], None)]), 201)

@p2("V.1")
def grammar_plain():
    good_bad("plain", ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
             ["1.0", "01.0.0", "1.0.0-rc.1", "1.0.0+b", "1.0rc1", "1!1.0.0", "1:1.0.0", "1.0.0.0", "1.0.0 ", "1000000000.0.0", ""])

@p2("V.1")
def grammar_wren():
    good_bad("wren", ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0-0", "1.0.0-a-b", "1.0.0+001", "1.0.0-0a", "1.0.0-01a",
                      "1.0.0-Z.z.9.0-0", "999999999.0.0-999999999", "1.0.0+a.b.c", "1.0.0--", "1.0.0-" + "a" * 58],
             ["1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-00", "1.0.0-rc..1", "1.0.0-rc.", "1.0.0-.rc", "1.0.0-rc_1", "01.0.0", "1.0.0-1234567890",
              "v1.0.0", "1.0.0 -rc", "1.0.0-rc+", "1.0.0+a..b", "1.0.0-rc.1+", "1.0.0-é", "1.0.0-rc.1.", "1.0.0-" + "a" * 59, "1.0.0.0", "1.0.0+a+b", "1.0.0-a-+", ""])

@p2("V.1")
def grammar_heron():
    good_bad("heron", ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.2.3.4.5", "0", "0!0", "1a0", "1.0b2", "999999999!999999999.0",
                       "1.0.dev0", "1.0a999999999"],
             ["1.2.3.4.5.6", "", "1!", "!1", "1.0rc", "1.0.post", "1.0post1", "1.0.rc1", "1.0dev1", "1.0.a1", "1.0a1b2", "1.0.post1.dev2", "01.0", "1.00", "1.0a01",
              "v1.0", "1..0", "1.0-1", "1!2!3", "1.0+local", "1.0.dev", "1.0.post01", "1.0c1", "1.0pre1", "01!1.0", "1.0 ", "1.0a1000000000", "1.0.", ".1", "1.0.0.0.0.0"])

@p2("V.1")
def grammar_crane():
    good_bad("crane", ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1.02", "0:1", "1.0-0001", "1~", "9a", "1" + "a" * 63, "1~~", "1.0-a~b", "123456789", "1.0-123456789",
                       "5:1.0", "1.0~"],
             ["a1", ".1", "1.2-", "1.2_3", "1 2", "", "1.0-1-2", ":1", "1:", "x:1.0", "1:2:3", "1234567890", "1.1234567890", "1.0-1234567890", "01:1.0",
              "1234567890:1", "-1", "1.0/2", "1.0-é", "~1.0", "1" + "a" * 64, "1.0-a b", "1.2-3-"])

def v_order(eco, chain, equiv, suffix_ok=True):
    """chain strictly increasing in the ecosystem order; equiv: groups of same-version texts"""
    reset()
    for v in chain:
        st_ok(relx(eco, "p", v), 201, "release %r" % v)
    for i, v in enumerate(chain):
        st_ok(advx(eco, "A%02d" % i, "p", [R(None, v)]), 201)          # exposed iff running < chain[i]
        st_ok(advx(eco, "B%02d" % i, "p", [R(v, None)]), 201)          # exposed iff running >= chain[i]
    for j, v in enumerate(chain):
        st_ok(scanx("d3", [(eco, "p", v)], 1), 200)
        got = {e["advisory_id"] for e in exp_list()}
        want = {"A%02d" % i for i in range(len(chain)) if j < i} | {"B%02d" % i for i in range(len(chain)) if j >= i}
        if got != want:
            raise Fail("%s running %r: unexpected exposure set; extra %s missing %s" % (eco, v, sorted(got - want)[:6], sorted(want - got)[:6]))
        es = [e for e in exp_list()]
        ok(all(e["version"] == v for e in es), "exposure version keeps scan text")
    # equivalence classes
    for grp in equiv:
        reset()
        st_ok(relx(eco, "q", grp[0]), 201)
        for other in grp[1:]:
            err(relx(eco, "q", other), 409, "already_released", "%r same version as %r" % (other, grp[0]))
        st_ok(advx(eco, "E1", "q", [R(None, grp[0])]), 201)   # fixed = x
        st_ok(advx(eco, "E2", "q", [R(grp[0], None)]), 201)   # introduced = x
        for other in grp[1:]:
            st_ok(scanx("d3", [(eco, "q", other)], 1), 200, "scan with equal-version text %r accepted as released" % other)
            ids = sorted(e["advisory_id"] for e in exp_list())
            eq(ids, ["E2"], "%r vs %r: not older than fixed, not older than introduced" % (other, grp[0]))
            eq(exp_list()[0]["version"], other)
            err(advx(eco, "E3", "q", [R(grp[0], other)]), 422, "validation_failed", "introduced must be older than fixed (equal texts differ)")
            err(advx(eco, "E3", "q", [R(other, grp[0])]), 422, "validation_failed")
        # same-version scan after: records keep as written
        d = dep("d3")[1]["deployment"]["packages"][0]
        eq(d["version"], grp[-1])

@p2("V.2")
def order_wren():
    chain = ["0.9.9", "1.0.0-Z", "1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0-rc.1",
             "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1-0", "1.0.1", "1.10.0", "2.0.0-a-b"]
    # 1.0.0-a-b is older than 2.0.0 ; list keeps 2.0.0-a-b as the last (major 2 > 1.10)
    v_order("wren", chain, [["1.0.0", "1.0.0+x", "1.0.0+y.2"], ["1.0.0-rc.1", "1.0.0-rc.1+a", "1.0.0-rc.1+b.c"]])

@p2("V.3")
def order_heron():
    chain = ["0.9", "1.0.dev0", "1.0.dev5", "1.0a1", "1.0a10", "1.0b0", "1.0rc1", "1.0rc2", "1.0", "1.0.post0", "1.0.post3", "1.0.0.0.1", "1.0.1", "1.1", "2.0",
             "10.0", "1!0.1", "1!0.1.post1", "2!0"]
    v_order("heron", chain, [["1.0", "1.0.0", "0!1.0", "1.0.0.0.0"], ["1.0rc1", "1.0.0rc1", "0!1.0.0.0.0rc1"]])

@p2("V.4")
def order_crane():
    chain = ["0.9", "1.0~~", "1.0~", "1.0~a", "1.0~rc1", "1.0~rc2", "1.0~rc10", "1.0", "1.0-1", "1.0-2", "1.0-10", "1.0a", "1.0b", "1.0.1", "1.0+dfsg",
             "1.1", "1.10", "2", "1:0.1", "1:0.1-1"]
    v_order("crane", chain, [["1.0", "1.0-0", "0:1.0", "1.00", "1.0-00", "0:1.0-0"], ["1.2", "1.02", "1.2-0"]])

@p2("V.4")
def order_crane_runs():
    # digit runs numeric (2 < 10), case: letters as strings (A < a), '+' newest, '.' older than '+'
    chain = ["1.2", "1.9", "1.10", "1.10A", "1.10a", "1.10b", "1.10.1", "1.10+1", "1.11"]
    v_order("crane", chain, [])

@p2("V.2", "V.3")
def order_plain_still_numeric():
    v_order("plain", ["0.0.1", "0.1.0", "1.0.0", "1.2.9", "1.2.10", "1.10.0", "2.0.0", "10.0.0"], [])

@p2("V.5", "V.6")
def same_version_semantics():
    reset()
    st_ok(relx("heron", "p", "1.0"), 201)
    err(relx("heron", "p", "1.0.0"), 409, "already_released")
    st_ok(relx("wren", "p", "1.0.0+a"), 201)
    err(relx("wren", "p", "1.0.0+b"), 409, "already_released")
    st_ok(relx("crane", "p", "1.0"), 201)
    err(relx("crane", "p", "1.0-0"), 409, "already_released")
    # same text in another ecosystem is another package
    st_ok(relx("plain", "p", "1.0.0"), 201)
    # range validity in ecosystem order
    err(advx("heron", "R1", "p", [R("1.0", "1.0.0")]), 422, "validation_failed")
    err(advx("crane", "R2", "p", [R("1.0-1", "1.0")]), 422, "validation_failed")
    err(advx("wren", "R3", "p", [R("1.0.0", "1.0.0-rc.1")]), 422, "validation_failed")
    st_ok(advx("wren", "R4", "p", [R("1.0.0-rc.1", "1.0.0")]), 201)
    st_ok(advx("heron", "R5", "p", [R("1.0rc1", "1.0")]), 201, "rc older than final")
    st_ok(advx("crane", "R6", "p", [R("1.0~rc1", "1.0")]), 201)
    st_ok(advx("heron", "R7", "p", [R("1!0", "2!0"), R("1.0.dev0", "1.0a1")]), 201)
    # bounds in advisory ecosystem: wren-only text in plain advisory is invalid
    err(advx("plain", "R8", "p", [R("1.0.0-rc.1", None)]), 422, "validation_failed")
    err(advx("heron", "R9", "p", [R("1.0.0-rc.1", None)]), 422, "validation_failed")
    # response keeps range text
    a = st_ok(advx("crane", "R10", "p", [R("1.00", "2.0-00")]), 201)["advisory"]
    eq(a["ranges"], [R("1.00", "2.0-00")])
    # >64 chars rejected everywhere
    long_crane = "1" + "a" * 64
    err(relx("crane", "p", long_crane), 422, "validation_failed")
    err(advx("crane", "R11", "p", [R(None, long_crane)]), 422, "validation_failed")

# ---------------------------------------------------------------- plans
def slots_used(upgrades):
    seen = set(); n = 0
    for u in upgrades:
        if u.get("ecosystem", "plain") == "plain":
            n += 1
        else:
            seen.add((u["ecosystem"], u["package"], u["version"]))  # texts; equal-version texts treated separately here
    return n + len(seen)

def validate_pairs(p, expect_keys=None):
    seen = set()
    for u in p["upgrades"]:
        eq(set(u), {"deployment_id", "ecosystem", "package", "version"}, "upgrade fields")
        k = (u["deployment_id"], u["ecosystem"], u["package"])
        ok(k not in seen, "dup upgrade %r" % (k,)); seen.add(k)
    return seen

def exposed_fixture(eco, n=4, run_v="1.0", rel_vs=("2.0", "2.1"), rng=(None, "2.0"), pkg="libz"):
    reset(all_open_deps(n))
    for v in (run_v,) + tuple(rel_vs):
        st_ok(relx(eco, pkg, v), 201)
    st_ok(advx(eco, "X", pkg, [R(*rng)], 50), 201)
    for i in range(1, n + 1):
        st_ok(scanx("d%d" % i, [(eco, pkg, run_v)], 1), 200)

@p2("P.1", "P.2")
def slots_shared_nonplain():
    for eco in ("wren", "heron", "crane"):
        v0, vs = {"wren": ("1.0.0", ("2.0.0", "2.1.0")), "heron": ("1.0", ("2.0", "2.1")), "crane": ("1.0", ("2.0", "2.1"))}[eco]
        exposed_fixture(eco, 4, v0, vs, (None, vs[0]))
        p = st_ok(plan(7, 1), 201)["plan"]
        keys = validate_pairs(p)
        ok(slots_used(p["upgrades"]) <= 1, "%s: more than 1 slot used: %r" % (eco, p["upgrades"]))
        # rule 4 is not forced at used==slots, but 1 slot must have been used (an upgrade closes)
        ok(len(p["upgrades"]) >= 1, "%s: slots 1, closable upgrades exist, none planned" % eco)
        for u in p["upgrades"]:
            ok(u["version"] in vs, "closing release")
        # slots 5: all four deployments must be upgraded (sharing costs one slot)
        p = st_ok(plan(8, 5), 201)["plan"]
        keys = validate_pairs(p)
        eq(sorted(k[0] for k in keys), ["d1", "d2", "d3", "d4"], "%s: rule 4 with sharing: every closable pair upgraded when slots remain" % eco)
        ok(slots_used(p["upgrades"]) <= 5)

@p2("P.1")
def slots_plain_one_each():
    exposed_fixture("plain", 4, "1.0.0", ("2.0.0",), (None, "2.0.0"))
    p = st_ok(plan(7, 2), 201)["plan"]
    eq(len(p["upgrades"]), 2, "plain: one slot per upgrade, slots=2 -> exactly 2 (rule 4)")
    p = st_ok(plan(8, 3), 201)["plan"]
    eq(len(p["upgrades"]), 3)
    p = st_ok(plan(9, 100), 201)["plan"]
    eq(len(p["upgrades"]), 4)
    for u in p["upgrades"]:
        eq((u["ecosystem"], u["version"]), ("plain", "2.0.0"))

@p2("P.1", "P.2")
def slots_mixed_example():
    # spec example: heron libz 2.0 on d1..d3 = 1 slot; heron libz 2.1 on d4 = 2nd slot; crane libz 2.0 = 3rd
    reset(all_open_deps(5))
    for v in ("1.0", "2.0", "2.1"):
        st_ok(relx("heron", "libz", v), 201)
    for v in ("1.0", "2.0"):
        st_ok(relx("crane", "libz", v), 201)
    st_ok(advx("heron", "H1", "libz", [R(None, "2.0")], 50), 201)         # d1..d3 run 1.0
    st_ok(advx("heron", "H2", "libz", [R("2.0", "2.1")], 50), 201)         # d4 runs 2.0: only >=2.1 closes
    st_ok(advx("crane", "C1", "libz", [R(None, "2.0")], 50), 201)          # d5 runs crane 1.0
    for d in ("d1", "d2", "d3"):
        st_ok(scanx(d, [("heron", "libz", "1.0")], 1), 200)
    st_ok(scanx("d4", [("heron", "libz", "2.0")], 1), 200)
    st_ok(scanx("d5", [("crane", "libz", "1.0")], 1), 200)
    p = st_ok(plan(7, 3), 201)["plan"]
    keys = validate_pairs(p)
    eq(sorted(k[0] for k in keys), ["d1", "d2", "d3", "d4", "d5"], "all 5 upgrades fit in 3 slots; rule 4 forces them? slots used must be < 3 only if nothing left")
    ok(slots_used(p["upgrades"]) <= 3)
    by = {u["deployment_id"]: u for u in p["upgrades"]}
    eq(by["d4"]["version"], "2.1", "only 2.1 closes H2")
    eq(by["d5"]["ecosystem"], "crane")
    ok(by["d1"]["version"] in ("2.0", "2.1"), "closes H1")
    # tight: slots 2 -> at most 2 slots
    reset(all_open_deps(5))
    for v in ("1.0", "2.0", "2.1"):
        st_ok(relx("heron", "libz", v), 201)
    for v in ("1.0", "2.0"):
        st_ok(relx("crane", "libz", v), 201)
    st_ok(advx("heron", "H1", "libz", [R(None, "2.0")], 50), 201)
    st_ok(advx("heron", "H2", "libz", [R("2.0", "2.1")], 50), 201)
    st_ok(advx("crane", "C1", "libz", [R(None, "2.0")], 50), 201)
    for d in ("d1", "d2", "d3"):
        st_ok(scanx(d, [("heron", "libz", "1.0")], 1), 200)
    st_ok(scanx("d4", [("heron", "libz", "2.0")], 1), 200)
    st_ok(scanx("d5", [("crane", "libz", "1.0")], 1), 200)
    p = st_ok(plan(7, 2), 201)["plan"]
    validate_pairs(p)
    ok(slots_used(p["upgrades"]) <= 2, "slots 2: %r" % p["upgrades"])
    p = st_ok(plan(8, 1), 201)["plan"]
    ok(slots_used(p["upgrades"]) <= 1 and len(p["upgrades"]) >= 1)

@p2("P.2", "V.5")
def plan_uses_ecosystem_order():
    # heron: text order would pick the wrong version
    reset()
    for v in ("1.2", "1.9", "1.10", "1.20"):
        st_ok(relx("heron", "p", v), 201)
    st_ok(advx("heron", "A", "p", [R(None, "1.10")], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "1.2")], 1), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq(len(u), 1)
    ok(u[0]["version"] in ("1.10", "1.20"), "must close A: got %r" % u[0]["version"])
    # crane: only >= 1.0a (ecosystem order) closes; 1.0~rc1 and 1.0-10 are older
    reset()
    for v in ("1.0-10", "1.0~rc1", "1.0a", "1.0.1"):
        st_ok(relx("crane", "p", v), 201)
    st_ok(advx("crane", "A", "p", [R(None, "1.0a")], 50), 201)
    st_ok(scanx("d3", [("crane", "p", "1.0-10")], 1), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq(len(u), 1)
    ok(u[0]["version"] in ("1.0a", "1.0.1"), "got %r; 1.0~rc1 is older than running" % u[0]["version"])
    # not newer by ecosystem order: running 1.0 released also as ... 'upgrade' to same version never allowed
    reset()
    st_ok(relx("heron", "p", "1.0"), 201)
    st_ok(advx("heron", "A", "p", [R()], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "1.0.0")], 1), 200)
    eq(st_ok(plan(7, 3), 201)["plan"]["upgrades"], [], "same version is not newer")
    # upgrade as written by the release
    reset()
    st_ok(relx("heron", "p", "1.0"), 201); st_ok(relx("heron", "p", "2.0.0"), 201)
    st_ok(advx("heron", "A", "p", [R(None, "2.0")], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "1.0.0")], 1), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq(u, [{"deployment_id": "d3", "ecosystem": "heron", "package": "p", "version": "2.0.0"}], "upgrade names release as released")

@p2("14.1", soft=True)
def plan_policy_oldest_closing():
    reset()
    for v in ("1.0", "1.5", "2.0", "2.5"):
        st_ok(relx("heron", "p", v), 201)
    st_ok(advx("heron", "A", "p", [R(None, "2.0")], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "1.0")], 1), 200)
    u = st_ok(plan(7, 1), 201)["plan"]["upgrades"]
    eq(u[0]["version"], "2.0", "oldest version that closes")

# ---------------------------------------------------------------- yanks
@p2("Y.1")
def yanks_api():
    reset()
    st_ok(relx("heron", "libz", "2.0", 1), 201)
    r = st_ok(yank("heron", "libz", "2.0.0", 9), 200)
    eq(r, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}, "answer names release as released; day is the yank's")
    eq(summ()["day"], 9)
    err(yank("heron", "libz", "2.0", 9), 409, "already_yanked")
    err(yank("heron", "libz", "2.0.0", 10), 409, "already_yanked")
    err(yank("heron", "libz", "3.0", 10), 409, "unknown_release")
    err(yank("wren", "libz", "1.0.0", 10), 409, "unknown_release", "other ecosystem not released")
    err(yank("crane", "libz", "2.0", 10), 409, "unknown_release")
    st_ok(relx(None, "plainpkg", "1.0.0", 10), 201)
    r = st_ok(yank(None, "plainpkg", "1.0.0", 10), 200)
    eq(r["yank"], {"ecosystem": "plain", "package": "plainpkg", "version": "1.0.0", "day": 10})
    err(yank("plain", "plainpkg", "1.0.0", 10), 409, "already_yanked")
    # validation / order
    err(yank("npm", "libz", "2.0", 10), 422, "validation_failed")
    err(yank("heron", "libz", "bad!", 10), 422, "validation_failed")
    err(yank("heron", "libz", "2.0", -1), 422, "validation_failed")
    err(call("POST", "/yanks", {"package": "libz", "day": 10}, F), 422, "validation_failed")
    err(call("POST", "/yanks", {"package": "libz", "version": "2.0", "day": 10, "x": 1}, F), 422, "validation_failed")
    err(yank("heron", "libz", "2.0", 1), 409, "stale_time", "stale before already_yanked")
    # roles
    for tok in (S, O, T1):
        err(yank("heron", "libz", "2.0", 10, tok), 403, "forbidden")
    err(yank("heron", "libz", "2.0", 10, "nope"), 401, "unauthenticated")
    # idempotency
    err(call("POST", "/yanks", {"package": "libz", "version": "2.0", "day": 10, "ecosystem": "heron"}, F, key=None), 422, "validation_failed", "key required")
    st_ok(relx("wren", "w", "1.0.0", 10), 201)
    k = uid()
    r1 = yank("wren", "w", "1.0.0", 10, key=k)
    eq(r1[0], 200)
    eq(yank("wren", "w", "1.0.0", 10, key=k), r1, "replay, not already_yanked")
    err(yank("wren", "w", "1.0.0", 11, key=k), 409, "idempotency_key_reuse")
    st_ok(plan(20, 0), 201)
    eq(yank("wren", "w", "1.0.0", 10, key=k), r1, "replay before stale_time")
    # yanking another ecosystem's same-named package does not affect
    st_ok(relx("crane", "w", "1.0.0", 20), 201)
    st_ok(yank("crane", "w", "1.0.0", 20), 200)

@p2("Y.2")
def yank_blocks_plan():
    reset()
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        st_ok(relx("wren", "p", v), 201)
    st_ok(advx("wren", "A", "p", [R(None, "2.0.0")], 50), 201)
    st_ok(scanx("d3", [("wren", "p", "1.0.0")], 1), 200)
    st_ok(yank("wren", "p", "2.0.0+build", 2) if False else yank("wren", "p", "2.0.0", 2), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq([(x["package"], x["version"]) for x in u], [("p", "3.0.0")], "oldest closing release is yanked -> next")
    st_ok(yank("wren", "p", "3.0.0", 7), 200)
    eq(st_ok(plan(8, 3), 201)["plan"]["upgrades"], [], "all newer releases yanked: no upgrade")
    # a scan may still report a yanked release; exposure unaffected, no error
    st_ok(scanx("d3", [("wren", "p", "2.0.0")], 8), 200, "scan of yanked release allowed")
    eq(dep("d3")[1]["deployment"]["packages"][0]["version"], "2.0.0")
    eq(exp_list(), [])
    # same-version match: heron "1.0" released, yanked via "1.0.0"; plan must not use it
    reset()
    st_ok(relx("heron", "p", "0.5"), 201); st_ok(relx("heron", "p", "1.0"), 201); st_ok(relx("heron", "p", "2.0"), 201)
    st_ok(advx("heron", "A", "p", [R(None, "1.0")], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "0.5")], 1), 200)
    st_ok(yank("heron", "p", "1.0.0", 2), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq([x["version"] for x in u], ["2.0"], "yanked by equal-version text; 2.0 as released")
    # yank only affects its ecosystem
    reset()
    for e in ("heron", "crane"):
        st_ok(relx(e, "p", "1.0"), 201); st_ok(relx(e, "p", "2.0"), 201)
        st_ok(advx(e, "A" + e, "p", [R(None, "2.0")], 50), 201)
    st_ok(scanx("d3", [("heron", "p", "1.0"), ("crane", "p", "1.0")], 1), 200)
    st_ok(yank("heron", "p", "2.0", 2), 200)
    u = st_ok(plan(7, 3), 201)["plan"]["upgrades"]
    eq([(x["ecosystem"], x["version"]) for x in u], [("crane", "2.0")], "heron 2.0 yanked, crane 2.0 not")
    # yank without exposure change
    eq(len(exp_list()), 2)

# ---------------------------------------------------------------- freezes
@p2("Z.1")
def freezes_api():
    reset()
    r = st_ok(freeze("d1", 12, 15, 10), 201)
    eq(r, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}, "shape")
    eq(summ()["day"], 10, "freeze raises day")
    st_ok(freeze("d1", 10, 10, 10), 201, "from == day, until == from")
    st_ok(freeze("d1", 12, 15, 10), 201, "duplicate freeze allowed (new key)")
    r = st_ok(freeze("d1", 11, 20, 11, T1), 201)
    eq(r["freeze"]["deployment_id"], "d1")
    st_ok(freeze("d3", 11, 12, 11, T2), 201)
    err(freeze("d3", 11, 12, 11, T1), 404, "not_found", "other team's deployment")
    err(freeze("nope", 11, 12, 11, T1), 404, "not_found")
    err(freeze("nope", 11, 12, 11, O), 404, "not_found")
    st_ok(freeze("d3", 11, 12, 11, O), 201, "ops any deployment")
    for tok in (F, S):
        err(freeze("d1", 12, 15, 11, tok), 403, "forbidden")
    err(freeze("d1", 12, 15, 11, "bad"), 401, "unauthenticated")
    err(freeze("d1", 11, 15, 12), 422, "validation_failed", "from < day")
    err(freeze("d1", 14, 13, 12), 422, "validation_failed", "until < from")
    for body in ({"deployment_id": "d1", "from": 12, "until": 15}, {"deployment_id": "d1", "from": 12, "day": 12}, {"deployment_id": "d1", "until": 12, "day": 12},
                 {"from": 12, "until": 15, "day": 12}, {"deployment_id": 5, "from": 12, "until": 15, "day": 12},
                 {"deployment_id": "d1", "from": "12", "until": 15, "day": 12}, {"deployment_id": "d1", "from": 12.5, "until": 15, "day": 12},
                 {"deployment_id": "d1", "from": 12, "until": 15, "day": 12, "x": 1}, {"deployment_id": "d1", "from": -1, "until": 15, "day": -1}):
        err(call("POST", "/freezes", body, O), 422, "validation_failed", json.dumps(body))
    err(call("POST", "/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 12}, O, key=None), 422, "validation_failed", "key required")
    # check order: role before body
    err(call("POST", "/freezes", {"bad": 1}, F), 403, "forbidden")
    err(call("POST", "/freezes", {"bad": 1}, "x"), 401, "unauthenticated")
    err(freeze("d1", 5, 6, 5), 409, "stale_time")
    # replay
    k = uid()
    r1 = freeze("d2", 30, 31, 12, key=k)
    eq(r1[0], 201)
    eq(freeze("d2", 30, 31, 12, key=k), r1)
    st_ok(plan(40, 0), 201)
    eq(freeze("d2", 30, 31, 12, key=k), r1, "replay before stale")
    err(freeze("d2", 30, 32, 12, key=k), 409, "idempotency_key_reuse")
    # unknown deployment 404 vs team scoping refusal replay
    k2 = uid()
    a = freeze("d3", 50, 51, 40, T1, key=k2)
    err(a, 404, "not_found")
    # huge until fine
    st_ok(freeze("d1", 41, 10 ** 6, 41), 201)

@p2("Z.2")
def freeze_blocks_plan():
    reset(all_open_deps(2))   # windows all days
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "2.0.0"), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    for d in ("d1", "d2"):
        st_ok(scan(d, [("p", "1.0.0")], 1), 200)
    st_ok(freeze("d1", 8, 10, 7), 201)
    st_ok(freeze("d1", 12, 12, 7), 201)
    def ups(day, slots=5):
        return sorted(u["deployment_id"] for u in st_ok(plan(day, slots), 201)["plan"]["upgrades"])
    eq(ups(7), ["d1", "d2"], "day before from")
    eq(ups(8), ["d2"], "from inclusive")
    eq(ups(9), ["d2"])
    eq(ups(10), ["d2"], "until inclusive")
    eq(ups(11), ["d1", "d2"], "gap between freezes")
    eq(ups(12), ["d2"], "single-day freeze")
    eq(ups(13), ["d1", "d2"], "after")
    # frozen deployment does not use a slot: slots 1 on frozen day still gives d2
    reset(all_open_deps(2))
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "2.0.0"), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 1), 200)
    st_ok(scan("d2", [("p", "1.0.0")], 1), 200)
    st_ok(call("POST", "/deployments/d1/changes", {"day": 1, "criticality": 5}, O), 200)   # d1 would rank first
    st_ok(freeze("d1", 7, 7, 2), 201)
    eq(ups(7, 1), ["d2"], "frozen high-weight deployment skipped; slot goes to d2")
    # freeze not affecting exposure/summary
    s = summ()
    eq(s["open_exposures"], 2)
    # freeze plus windows: not in window stays out
    reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [1]}])
    st_ok(rel("p", "1.0.0"), 201); st_ok(rel("p", "2.0.0"), 201)
    st_ok(adv("A", "p", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 1), 200)
    st_ok(freeze("d1", 15, 15, 2), 201)
    eq(ups(8), ["d1"], "day 8 mod 7 = 1")
    eq(ups(15), [], "frozen and window")
    eq(ups(22), ["d1"], "after freeze, in window")

# ---------------------------------------------------------------- stage-1 import
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def start_stage1():
    here = os.path.dirname(os.path.abspath(__file__))
    srv = os.path.normpath(os.path.join(here, "..", "..", "stage-1", "server.py"))
    if not os.path.exists(srv):
        return None, None
    port = free_port()
    d = tempfile.mkdtemp(prefix="s1data")
    env = dict(os.environ, PORT=str(port), DATA_DIR=d)
    pr = subprocess.Popen([sys.executable, srv], env=env, cwd=os.path.dirname(srv), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            if urllib.request.urlopen(base + "/health", timeout=1).status == 200:
                return pr, base
        except Exception:
            time.sleep(0.1)
    pr.kill()
    return None, None

def s1call(base, method, path, body=None, tok=None, key=None):
    h = {"Content-Type": "application/json"}
    if tok: h["Authorization"] = "Bearer " + tok
    if key: h["Idempotency-Key"] = key
    rq = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers=h)
    try:
        r = urllib.request.urlopen(rq, timeout=15); st, txt = r.status, r.read()
    except urllib.error.HTTPError as e:
        st, txt = e.code, e.read()
    return st, (json.loads(txt) if txt else None)

@p2("U.1")
def import_stage1_export():
    base = os.environ.get("STAGE1_URL"); pr = None
    if not base:
        pr, base = start_stage1()
    if not base:
        raise Fail("INCONCLUSIVE: no stage-1 service (set STAGE1_URL or keep stage-1/server.py beside stage-2)")
    try:
        cfg1 = cfg()
        eq(s1call(base, "POST", "/_test/reset", cfg1)[0], 204)
        c = lambda m, p, b, t, k: s1call(base, m, p, b, t, k)
        ok(c("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, F, "s1-r1")[0] == 201)
        ok(c("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 1}, F, "s1-r2")[0] == 201)
        ok(c("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 1}, F, "s1-r3")[0] == 201)
        ok(c("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [R(None, "2.0.0")], "severity": 80, "likelihood": 5, "day": 2}, F, "s1-a1")[0] == 201)
        ok(c("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, S, "s1-s1")[0] == 200)
        ok(c("POST", "/deployments/d3/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, S, "s1-s3")[0] == 200)
        ok(c("POST", "/advisories/A1/exploited", {"day": 4}, F, "s1-e1")[0] == 200)
        ok(c("POST", "/deployments/d1/changes", {"day": 5, "criticality": 4}, O, "s1-c1")[0] == 200)
        ok(c("POST", "/tokens", {"team_id": "t2", "token": "s1-rot", "day": 6}, O, "s1-t1")[0] == 200)
        ok(c("POST", "/plans", {"day": 7, "slots": 1}, O, "s1-p1")[0] == 201)
        refuse = c("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 7}, F, "s1-refuse")
        eq(refuse[0], 409)
        s1 = {"summary": s1call(base, "GET", "/summary", None, O)[1]}
        s1["exp"] = s1call(base, "GET", "/exposures", None, O)[1]
        s1["d1"] = s1call(base, "GET", "/deployments/d1", None, O)[1]
        replays = [("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 7}, F, "s1-refuse"),
                   ("POST", "/plans", {"day": 7, "slots": 1}, O, "s1-p1"),
                   ("POST", "/tokens", {"team_id": "t2", "token": "s1-rot", "day": 6}, O, "s1-t1"),
                   ("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, S, "s1-s1"),
                   ("POST", "/advisories/A1/exploited", {"day": 4}, F, "s1-e1")]
        first = [s1call(base, m, p, b, t, k) for m, p, b, t, k in replays]
        st, doc = s1call(base, "GET", "/_test/export")
        eq(st, 200, "stage-1 export")
    finally:
        if pr: pr.kill()
    # into stage 2
    reset()
    st_ok(relx("heron", "pre", "1.0", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204, "import of stage-1 document")
    ex = exp_list()
    eq(len(ex), 2, "d1 and d3 exposed to A1")
    for e in ex:
        eq((e["ecosystem"], e["package"], e["advisory_id"], e["exploited"]), ("plain", "libz", "A1", True))
    eq(sorted(e["deployment_id"] for e in ex), ["d1", "d3"])
    d1 = dep("d1")[1]["deployment"]
    eq(d1["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "packages plain")
    eq(d1["criticality"], 4, "change preserved")
    eq(summ()["day"], 7, "quarter continues from the export's highest day")
    s = summ()
    eq((s["open_exposures"], s["exploited_open"]), (2, 2))
    # the stage-1 state replaced everything: heron release from before is gone
    st_ok(relx("heron", "pre", "1.0", 7), 201, "import replaced earlier state")
    # responses completed before the export are repeated exactly (stage-1 shape: no ecosystem)
    for (m, p, b, t, k), r in zip(replays, first):
        got = call(m, p, b, t, key=k)
        eq(got, r, "replay %s %s as stage-1 sent it" % (m, p))
    err(plan(7, 1), 409, "already_planned")
    st_ok(dep("d3", "s1-rot"), 200)
    err(call("POST", "/tokens", {"team_id": "t1", "token": T2, "day": 7}, O), 409, "token_taken")
    err(rel("zz", "1.0.0", 3), 409, "stale_time")
    # works going forward in stage-2 semantics
    p = st_ok(plan(8, 5), 201)["plan"]
    ok(all(u["ecosystem"] == "plain" for u in p["upgrades"]))
    st_ok(relx("wren", "libz", "1.0.0", 8), 201, "same name in another ecosystem is a different package")

# ---------------------------------------------------------------- dashboard
class Dash(HTMLParser):
    def __init__(self):
        super().__init__()
        self.testids = []; self.urls = []; self.opts = []; self.sel = False; self.tags = []
        self.inputs = {}
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append(tag)
        if "data-testid" in a: self.testids.append((tag, a["data-testid"], a))
        for k in ("src", "href", "action", "data"):
            if k in a and a[k]: self.urls.append((tag, k, a[k]))
        if tag == "select": self.sel = a.get("data-testid") == "exposures-ecosystem"
        if tag == "option" and self.sel: self.opts.append(a.get("value"))
    def handle_endtag(self, tag):
        if tag == "select": self.sel = False

@p2("D.1")
def dashboard_static():
    rq = urllib.request.Request(run.BASE + "/dashboard")
    r = urllib.request.urlopen(rq, timeout=5)
    eq(r.status, 200)
    ct = r.headers.get("Content-Type", "")
    ok("text/html" in ct.lower(), "content type %r" % ct)
    html = r.read().decode("utf8")
    p = Dash(); p.feed(html)
    ids = {t[1]: t for t in p.testids}
    for need, tag in (("dashboard-token", "input"), ("dashboard-open", "button"), ("dashboard-refresh", "button"), ("exposures-ecosystem", "select")):
        ok(need in ids or need in html, "missing data-testid %s" % need)
    if "dashboard-token" in ids:
        eq(ids["dashboard-token"][0], "input")
    eq(ids["dashboard-open"][0] if "dashboard-open" in ids else "button", "button", "open is a button")
    eq(ids["exposures-ecosystem"][0] if "exposures-ecosystem" in ids else "select", "select")
    if p.opts:
        eq(sorted(p.opts, key=lambda x: (x is None, x)), sorted(["", "plain", "wren", "heron", "crane"]), "select option values (static page)")
    else:
        ok(all(e in html for e in ("plain", "wren", "heron", "crane")), "options appear to be built by script; ecosystems not in page")
    ok("exposures" in html and "summary-day" in html, "script/markup mentions summary and exposures testids")
    # no other host
    for tag, k, u in p.urls:
        ok(not re.match(r"^(https?:)?//", u.strip(), re.I) or u.strip().startswith(run.BASE), "external %s %s=%s" % (tag, k, u))
    for m in re.finditer(r"""(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s"'<>)]*""", html):
        s = m.group(0)
        ok(s.startswith(run.BASE) or "www.w3.org" in s, "external reference in page: %s" % s)
    ok("@import" not in html.lower() or "url(http" not in html.lower(), "css import")
    # no token required, no auth header needed, also with a bogus token header
    r = urllib.request.urlopen(urllib.request.Request(run.BASE + "/dashboard", headers={"Authorization": "Bearer nope"}), timeout=5)
    eq(r.status, 200)
    # page must not leak fleet data without a token
    reset()
    st_ok(rel("p", "1.0.0"), 201)
    st_ok(adv("SECRET-ADV", "p", [R()], 50, 1, 0), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 1), 200)
    html2 = urllib.request.urlopen(run.BASE + "/dashboard", timeout=5).read().decode("utf8")
    ok("SECRET-ADV" not in html2 and T1 not in html2 and O not in html2, "dashboard HTML contains fleet data or tokens before opening")

@p2("D.2")
def dashboard_browser():
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        raise Fail("INCONCLUSIVE: playwright not installed; browser probes need it")
    reset(all_open_deps(2))
    for e, v in (("heron", "1.0"), ("crane", "1.0"), ("plain", "1.0.0")):
        st_ok(relx(e, "libz", v), 201)
    st_ok(advx("heron", "A1", "libz", [R()], 95, 0), 201)
    st_ok(advx("crane", "A2", "libz", [R()], 10, 0), 201)
    st_ok(advx("plain", "A3", "libz", [R()], 50, 0), 201)
    st_ok(scanx("d1", [("heron", "libz", "1.0"), ("crane", "libz", "1.0"), ("plain", "libz", "1.0.0")], 1), 200)
    st_ok(call("POST", "/advisories/A3/exploited", {"day": 9}, F), 200)    # day 9 > fix_by(A1)=7 -> overdue
    with sync_playwright() as pw:
        b = pw.chromium.launch(); pg = b.new_page()
        reqs = []
        pg.on("request", lambda r: reqs.append(r.url))
        pg.goto(run.BASE + "/dashboard")
        t = lambda i: pg.locator('[data-testid="%s"]' % i)
        ok(not t("summary-day").is_visible(), "summary hidden before open")
        ok(t("exposures").locator("> *").count() == 0 or not t("exposures").is_visible(), "no rows before open")
        t("dashboard-token").fill("wrong"); t("dashboard-open").click(); pg.wait_for_timeout(500)
        ok(t("dashboard-error").is_visible() and t("dashboard-error").inner_text().strip(), "error shown")
        ok(not t("summary-day").is_visible(), "no fleet with bad token")
        t("dashboard-token").fill(O); t("dashboard-open").click(); pg.wait_for_timeout(500)
        ok(not t("dashboard-error").count() or not t("dashboard-error").is_visible(), "error cleared")
        s = summ()
        for k, tid in (("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                       ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")):
            eq(t(tid).inner_text().strip(), str(s[k]), tid)
        rows = t("exposures").locator("> *")
        eq(rows.count(), 6 if False else len(exp_list()))
        r = pg.locator('[data-testid="exposure-d1/A1-package"]'); eq(r.inner_text().strip(), "heron libz")
        eq(pg.locator('[data-testid="exposure-d1/A1-version"]').inner_text().strip(), "1.0")
        eq(pg.locator('[data-testid="exposure-d1/A1-due"]').inner_text().strip(), "7")
        eq(pg.locator('[data-testid="exposure-d1/A1-state"]').inner_text().strip(), "overdue")
        eq(pg.locator('[data-testid="exposure-d1/A3-state"]').inner_text().strip(), "exploited")
        eq(pg.locator('[data-testid="exposure-d1/A2-state"]').inner_text().strip(), "open")
        t("exposures-ecosystem").select_option("crane"); pg.wait_for_timeout(500)
        eq(t("exposures").locator("> *").count(), 1)
        t("exposures-ecosystem").select_option(""); pg.wait_for_timeout(500)
        st_ok(relx("plain", "n", "1.0.0", 10), 201)
        t("dashboard-refresh").click(); pg.wait_for_timeout(500)
        eq(t("summary-day").inner_text().strip(), "10", "refresh re-reads")
        ok(all(u.startswith(run.BASE) or u.startswith("data:") for u in reqs), "external request: %r" % [u for u in reqs if not u.startswith(run.BASE)][:3])
        b.close()

@p2("D.1")
def dashboard_rows_limit_static():
    # server-side check only: 60 exposures exist; the page must be served regardless of fleet size
    reset(all_open_deps(1))
    st_ok(rel("p", "1.0.0"), 201)
    for i in range(60):
        st_ok(adv("A%03d" % i, "p", [R()], 10, 1, 0), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 1), 200)
    eq(len(exp_list(limit=500)), 60)
    t0 = time.time()
    r = urllib.request.urlopen(run.BASE + "/dashboard", timeout=5)
    eq(r.status, 200)
    ok((time.time() - t0) < 1.0, "dashboard slow")

if __name__ == "__main__":
    sys.exit(run.main())
