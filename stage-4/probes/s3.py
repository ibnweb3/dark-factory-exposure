#!/usr/bin/env python3
"""Stage-3 probes = stage-1 + stage-2 regression (s2.py/run.py, ecosystem "plain", "via" and empty "requires"
stripped where those older probes compare exact shapes) + stage-3 probes: requires, via, dependency-aware plans,
as_of, stage-2 export import.

  python probes/s3.py http://127.0.0.1:18080 [-k substring] [--no-large]

Use 127.0.0.1, not localhost (on Windows localhost costs ~2 s per request). RESTART_CMD as in run.py.
The stage-2 import probe starts ../../stage-2/server.py itself, or uses STAGE2_URL.
Expected values come from the stage-1/2/3 spec text only.
"""
import sys, os, json, time, subprocess, tempfile, urllib.request, urllib.error, urllib.parse
import run, s2
from run import (call, reset, cfg, rel, adv, scan, plan, exps, summ, dep, exp_list, R, ok, eq, err, st_ok, Fail, uid,
                 F, S, O, T1, T2, probe, clause)
from s2 import relx, advx, scanx, yank, freeze, all_open_deps, free_port

for _c, _t in [
 ("R.1", "release requires: <=10 entries {package, range}; validation (unknown fields, own package, duplicates, bounds in ecosystem order, introduced<fixed)"),
 ("R.2", "release record always shows requires ([] default), text kept as written; replay/idempotency incl. requires"),
 ("T.1", "via: top-level packages reaching the exposure's package (direct, chain, diamond, multiple, self)"),
 ("T.2", "via: listing counts even when the requirement does not hold; packages not run / other ecosystems ignored; cycles"),
 ("T.3", "via follows scans (current), sorted by package name, no repeats"),
 ("Q.1", "plan rule 3: requirements of and on upgraded packages hold after simultaneous upgrades"),
 ("Q.2", "plan rule 4 over sets of upgrades of one deployment (spec example 3 slots / 2 slots)"),
 ("Q.3", "plan with requires: slot sharing across deployments, per-deployment independence, version choice respects requirers"),
 ("A.1", "as_of validation: integer 0..highest, else 422; works on exposures, summary, deployment"),
 ("A.2", "as_of exposures/summary reproduce the fleet at the end of that day (version, via, exploited, overdue, weights)"),
 ("A.3", "as_of deployment: criticality/windows/packages/last_scan_day as of that day"),
 ("A.4", "as_of combines with other exposures params and team scoping; history is stable under later events"),
 ("A.5", "history survives restart and export/import round trip"),
 ("U.2", "stage-2 export imports: requires empty, ecosystems kept, responses repeated exactly, as_of floor = highest day"),
 ("S.1", "scale: requires/via/plan/as_of within 1 s at volume"),
]:
    clause(_c, _t)

def p3(*clauses, **kw):
    def deco(fn):
        def wrapped():
            run.STRIP[0] = 3
            try:
                fn()
            finally:
                run.STRIP[0] = 1
        wrapped.__name__ = fn.__name__
        return probe(*clauses, **kw)(wrapped)
    return deco

def rl(eco, pkg, ver, day=0, requires=None, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco: b["ecosystem"] = eco
    if requires is not None: b["requires"] = requires
    return call("POST", "/releases", b, F, **kw)

def rq(pkg, i=None, f=None):
    return {"package": pkg, "range": {"introduced": i, "fixed": f}}

def one_dep(extra_crit=1):
    return [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]

# ------------------------------------------------------------------ requires
@p3("R.1", "R.2")
def requires_validation():
    reset()
    r = st_ok(rl("wren", "app", "2.1.0", 3, [rq("libz", "1.2.0", "2.0.0")]), 201)
    eq(r["release"], {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3, "requires": [rq("libz", "1.2.0", "2.0.0")]}, "echo")
    r = st_ok(rl("wren", "app", "2.2.0", 3), 201)
    eq(r["release"]["requires"], [], "default []")
    r = st_ok(rl("wren", "app", "2.3.0", 3, []), 201)
    eq(r["release"]["requires"], [])
    r = st_ok(rl(None, "plainapp", "1.0.0", 3, [rq("nolib"), rq("other", None, "1.0.0"), rq("third", "1.0.0", None)]), 201)
    eq(r["release"]["requires"], [rq("nolib"), rq("other", None, "1.0.0"), rq("third", "1.0.0", None)], "order and null bounds kept")
    eq(r["release"]["ecosystem"], "plain")
    # up to 10
    ten = [rq("p%d" % i) for i in range(10)]
    st_ok(rl("plain", "ten", "1.0.0", 3, ten), 201)
    err(rl("plain", "eleven", "1.0.0", 3, ten + [rq("p10")]), 422, "validation_failed", "11 requirements")
    bad = {
        "own package": [rq("selfpkg")],
        "duplicate package": [rq("a"), rq("a", "1.0.0", "2.0.0")],
        "unknown field in requirement": [{"package": "a", "range": {"introduced": None, "fixed": None}, "x": 1}],
        "ecosystem field in requirement": [{"ecosystem": "plain", "package": "a", "range": {"introduced": None, "fixed": None}}],
        "unknown field in range": [{"package": "a", "range": {"introduced": None, "fixed": None, "x": 1}}],
        "missing range": [{"package": "a"}],
        "missing package": [{"range": {"introduced": None, "fixed": None}}],
        "range not object": [{"package": "a", "range": "1.0.0"}],
        "range missing fixed": [{"package": "a", "range": {"introduced": None}}],
        "bad package name": [rq("A")],
        "bad package name 2": [rq("-a")],
        "bad bound text": [rq("a", "1.0", None)],
        "bad bound text 2": [rq("a", None, "01.0.0")],
        "introduced == fixed": [rq("a", "1.0.0", "1.0.0")],
        "introduced > fixed": [rq("a", "2.0.0", "1.0.0")],
        "not a list": {"package": "a"},
        "null": None,
        "string": "x",
        "element not object": ["a"],
        "package not string": [rq(5)],
    }
    for name, v in bad.items():
        b = {"package": "selfpkg", "version": "1.0.0", "day": 3, "requires": v}
        err(call("POST", "/releases", b, F), 422, "validation_failed", name)
    # bounds in the ecosystem's order
    st_ok(rl("wren", "w", "1.0.0", 3, [rq("lib", "1.0.0-rc.1", "1.0.0")]), 201)
    err(rl("wren", "w2", "1.0.0", 3, [rq("lib", "1.0.0", "1.0.0-rc.1")]), 422, "validation_failed", "wren pre-release is older")
    err(rl("wren", "w3", "1.0.0", 3, [rq("lib", "1.0.0+a", "1.0.0+b")]), 422, "validation_failed", "build ignored: equal")
    st_ok(rl("heron", "h", "1.0", 3, [rq("lib", "1.0rc1", "1.0")]), 201)
    err(rl("heron", "h2", "1.0", 3, [rq("lib", "1.0", "1.0.0")]), 422, "validation_failed", "heron 1.0 == 1.0.0")
    err(rl("heron", "h3", "1.0", 3, [rq("lib", "1.0.0-rc.1", None)]), 422, "validation_failed", "wren text in heron release")
    err(rl("plain", "p3", "1.0.0", 3, [rq("lib", "1.0.0-rc.1", None)]), 422, "validation_failed", "wren text in plain release")
    st_ok(rl("crane", "c", "1.0", 3, [rq("lib", "1.0~rc1", "1.0-1")]), 201)
    err(rl("crane", "c2", "1.0", 3, [rq("lib", "1.0-1", "1.0")]), 422, "validation_failed")
    # same version is still already_released whatever the requires say
    err(rl("wren", "app", "2.1.0", 3, []), 409, "already_released")
    err(rl("wren", "app", "2.1.0+x", 3, [rq("other")]), 409, "already_released")
    # refused releases leave nothing behind: same package/version can still be released
    st_ok(rl("plain", "selfpkg", "1.0.0", 3, [rq("a")]), 201)
    # requirement may name an unreleased package; and a package of another ecosystem with same name is a different package
    st_ok(rl("crane", "selfpkg", "1.0", 3, [rq("selfpkg2")]), 201)
    # unknown top-level field still rejected
    err(call("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 3, "require": []}, F), 422, "validation_failed")

@p3("R.2", "12.2")
def requires_idempotency():
    reset()
    k = uid()
    body = [rq("libz", "1.0.0", "2.0.0")]
    r1 = rl("plain", "app", "1.0.0", 0, body, key=k)
    eq(r1[0], 201)
    eq(rl("plain", "app", "1.0.0", 0, body, key=k), r1, "replay with requires")
    err(rl("plain", "app", "1.0.0", 0, [], key=k), 409, "idempotency_key_reuse", "different requires = different body")
    err(rl("plain", "app", "1.0.0", 0, None, key=k), 409, "idempotency_key_reuse", "absent vs present requires")
    k2 = uid()
    r = rl("plain", "app2", "1.0.0", 0, key=k2)
    eq(r[1]["release"]["requires"], [])

# ------------------------------------------------------------------ via
def seed_graph(eco="plain"):
    """libz <- api, libz <- worker; app -> mid -> libz; solo has no requirements"""
    reset(one_dep())
    v = "1.0.0" if eco in ("plain", "wren") else "1.0"
    vs = {"plain": ("1.0.0", "1.1.0"), "wren": ("1.0.0", "1.1.0"), "heron": ("1.0", "1.1"), "crane": ("1.0", "1.1")}[eco]
    return vs

def via_of(eco=None, advisory=None):
    es = exp_list()
    return {(e["package"], e["advisory_id"]): e["via"] for e in es}

@p3("T.1", "T.2", "T.3")
def via_graph_cases():
    reset(one_dep())
    # packages: libz (vulnerable); api, worker require libz; app -> mid -> libz ; solo ; hub requires libz and api (hub is top-level, api is not)
    st_ok(rl("plain", "libz", "1.0.0"), 201)
    st_ok(rl("plain", "api", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(rl("plain", "worker", "1.0.0", 0, [rq("libz", "5.0.0", None)]), 201)       # does not hold (libz 1.0.0): still requires
    st_ok(rl("plain", "mid", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(rl("plain", "app", "1.0.0", 0, [rq("mid")]), 201)
    st_ok(rl("plain", "solo", "1.0.0"), 201)
    st_ok(rl("plain", "hub", "1.0.0", 0, [rq("libz"), rq("api"), rq("ghost")]), 201)   # ghost: not run
    for p in ("libz", "api", "mid", "solo"):
        st_ok(adv("A-" + p, p, [R()], 50, 1, 0), 201)
    st_ok(adv("A-app", "app", [R()], 50, 1, 0), 201)
    st_ok(adv("A-hub", "hub", [R()], 50, 1, 0), 201)
    st_ok(adv("A-worker", "worker", [R()], 50, 1, 0), 201)
    # 1: only libz, api, worker, mid, app, solo, hub
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0"), ("mid", "1.0.0"), ("app", "1.0.0"), ("solo", "1.0.0"), ("hub", "1.0.0")], 1), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v["A-libz"], ["app", "hub", "worker"], "libz reached from top-levels app (via mid), hub, worker; api is required by hub so not top-level; sorted")
    eq(v["A-api"], ["hub"], "api required by hub: via hub")
    eq(v["A-mid"], ["app"], "chain")
    eq(v["A-app"], ["app"], "top-level includes itself")
    eq(v["A-hub"], ["hub"])
    eq(v["A-solo"], ["solo"])
    eq(v["A-worker"], ["worker"], "worker's requirement does not hold, irrelevant for itself")
    # 2: drop hub: now api is top-level again, ghost irrelevant
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0"), ("mid", "1.0.0"), ("app", "1.0.0"), ("solo", "1.0.0")], 2), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v["A-libz"], ["api", "app", "worker"], "api top-level again")
    eq(v["A-api"], ["api"])
    ok("A-hub" not in v, "hub not run")
    # 3: remove app: mid becomes top-level
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("mid", "1.0.0")], 3), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v["A-libz"], ["api", "mid"])
    eq(v["A-mid"], ["mid"])
    # 4: libz alone
    st_ok(scan("d1", [("libz", "1.0.0")], 4), 200)
    eq([e["via"] for e in exp_list()], [["libz"]])
    # 5: a package no top-level reaches: cycle a <-> b, both require libz
    st_ok(rl("plain", "ca", "1.0.0", 5, [rq("cb"), rq("libz")]), 201)
    st_ok(rl("plain", "cb", "1.0.0", 5, [rq("ca")]), 201)
    st_ok(adv("A-ca", "ca", [R()], 50, 1, 5), 201)
    st_ok(scan("d1", [("libz", "1.0.0"), ("ca", "1.0.0"), ("cb", "1.0.0")], 6), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v["A-libz"], [], "libz is required (by ca) so not top-level; nothing top-level reaches it")
    eq(v["A-ca"], [], "cycle: no top-level")
    # 6: a top-level plus the cycle
    st_ok(rl("plain", "top", "1.0.0", 7, [rq("ca")]), 201)
    st_ok(scan("d1", [("libz", "1.0.0"), ("ca", "1.0.0"), ("cb", "1.0.0"), ("top", "1.0.0")], 8), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v["A-libz"], ["top"])
    eq(v["A-ca"], ["top"])

@p3("T.2")
def via_uses_running_release_and_ecosystem():
    # requirement edges come from the release of the version the deployment runs
    reset(one_dep())
    st_ok(rl("plain", "libz", "1.0.0"), 201)
    st_ok(rl("plain", "api", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(rl("plain", "api", "2.0.0", 0), 201)      # newer api requires nothing
    st_ok(adv("A", "libz", [R()], 50, 1, 0), 201)
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 1), 200)
    eq(exp_list()[0]["via"], ["api"])
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "2.0.0")], 2), 200)
    eq(exp_list()[0]["via"], ["libz"], "api 2.0.0 requires nothing: libz is top-level again")
    eq(exp_list()[0]["opened_day"], 1, "same exposure continues")
    # requirements name the same ecosystem only
    reset(one_dep())
    st_ok(rl("wren", "libz", "1.0.0"), 201)
    st_ok(rl("crane", "libz", "1.0"), 201)
    st_ok(rl("wren", "api", "1.0.0", 0, [rq("libz")]), 201)    # requires wren libz
    st_ok(advx("crane", "AC", "libz", [R()], 50), 201)
    st_ok(advx("wren", "AW", "libz", [R()], 50), 201)
    st_ok(scanx("d1", [("wren", "api", "1.0.0"), ("crane", "libz", "1.0")], 1), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v, {"AC": ["libz"]}, "wren api's requirement does not touch crane libz")
    st_ok(scanx("d1", [("wren", "api", "1.0.0"), ("crane", "libz", "1.0"), ("wren", "libz", "1.0.0")], 2), 200)
    v = {e["advisory_id"]: e["via"] for e in exp_list()}
    eq(v, {"AC": ["libz"], "AW": ["api"]})
    # via needs no running requirer to hold: listed requirement counts also across versions of same version text
    # exposure fields
    e = exp_list()[0]
    eq(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue", "via"})
    # filter keeps via
    eq([x["via"] for x in exp_list(ecosystem="wren")], [["api"]])
    eq([x["via"] for x in exp_list(T1)], [["libz"], ["api"]])

@p3("T.3")
def via_sorted_and_deduped():
    reset(one_dep())
    names = ["zeta", "alpha", "a-b", "a0", "a1", "mid2"]
    st_ok(rl("plain", "libz", "1.0.0"), 201)
    for n in names:
        st_ok(rl("plain", n, "1.0.0", 0, [rq("libz")]), 201)
    st_ok(adv("A", "libz", [R()], 50, 1, 0), 201)
    st_ok(scan("d1", [("libz", "1.0.0")] + [(n, "1.0.0") for n in names], 1), 200)
    eq(exp_list()[0]["via"], sorted(names), "string order, no repeats")
    # diamond: two paths to same top-level -> once
    reset(one_dep())
    st_ok(rl("plain", "libz", "1.0.0"), 201)
    st_ok(rl("plain", "m1", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(rl("plain", "m2", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(rl("plain", "app", "1.0.0", 0, [rq("m1"), rq("m2"), rq("libz")]), 201)
    st_ok(adv("A", "libz", [R()], 50, 1, 0), 201)
    st_ok(scan("d1", [("libz", "1.0.0"), ("m1", "1.0.0"), ("m2", "1.0.0"), ("app", "1.0.0")], 1), 200)
    eq(exp_list()[0]["via"], ["app"], "diamond counted once")

# ------------------------------------------------------------------ consistency checker for plans
def vk(eco, v):
    """simple versions only: dotted digits (plain/wren w/o pre-release, heron/crane w/o suffix)"""
    parts = [int(x) for x in v.split(".")]
    return tuple(parts + [0] * (5 - len(parts)))

def inr(eco, v, rng):
    k = vk(eco, v)
    return (rng["introduced"] is None or k >= vk(eco, rng["introduced"])) and (rng["fixed"] is None or k < vk(eco, rng["fixed"]))

def plan_ok(plan_, running, rels, label=""):
    """running: {dep: {(eco,pkg): ver}}; rels: {(eco,pkg,vkey): requires}. Returns None or raises Fail"""
    by = {}
    for u in plan_["upgrades"]:
        by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
    for d, ups in by.items():
        new = dict(running[d])
        for k, v in ups.items():
            ok(k in running[d], "%s upgrade of package not run %r" % (label, k))
            ok(vk(k[0], v) > vk(k[0], running[d][k]), "%s not newer %r" % (label, (d, k, v)))
            new[k] = v
        for q, v in new.items():
            reqs = rels.get((q[0], q[1], vk(q[0], v)), [])
            for r in reqs:
                x = (q[0], r["package"])
                if q in ups or x in ups:
                    ok(x in new and inr(q[0], new[x], r["range"]),
                       "%s after upgrades on %s: requirement of %s %s on %s %s does not hold (running %s)" % (label, d, q[1], v, r["package"], r["range"], new.get(x)))
    return by

def slot_count(upgrades):
    plain = [u for u in upgrades if u["ecosystem"] == "plain"]
    grp = {(u["ecosystem"], u["package"], u["version"]) for u in upgrades if u["ecosystem"] != "plain"}
    return len(plain) + len(grp)

def mk(eco, pkg, ver, req=None):
    return rl(eco, pkg, ver, 0, req)

def spec_example_setup(eco="plain", slots_dep=None):
    reset(one_dep())
    for p, v, rq_ in (("libz", "1.0.0", []), ("libz", "1.1.0", []), ("libz", "2.0.0", []),
                      ("api", "1.0.0", [rq("libz", None, "1.1.0")]), ("worker", "1.0.0", [rq("libz", None, "1.1.0")]),
                      ("api", "2.0.0", [rq("libz", "1.1.0", None)]), ("worker", "2.0.0", [rq("libz", "1.1.0", "2.0.0")])):
        st_ok(rl(eco, p, v, 0, rq_), 201)
    st_ok(advx(eco, "A", "libz", [R(None, "1.1.0")], 50), 201)
    st_ok(scanx("d1", [(eco, "libz", "1.0.0"), (eco, "api", "1.0.0"), (eco, "worker", "1.0.0")], 1), 200)

@p3("Q.2", "Q.1")
def plan_spec_example():
    for eco in ("plain", "wren"):
        spec_example_setup(eco)
        p = st_ok(plan(7, 3), 201)["plan"]
        got = sorted((u["package"], u["version"]) for u in p["upgrades"])
        eq(got, [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], "%s: 3 slots: the one consistent closing set" % eco)
        ok(slot_count(p["upgrades"]) == 3)
        for u in p["upgrades"]:
            eq(u["ecosystem"], eco)
        # 2 slots: no consistent set fits; any consistent plan is empty
        spec_example_setup(eco)
        p = st_ok(plan(7, 2), 201)["plan"]
        eq(p["upgrades"], [], "%s: 2 slots: nothing consistent fits" % eco)
        spec_example_setup(eco)
        eq(st_ok(plan(7, 1), 201)["plan"]["upgrades"], [], "%s 1 slot" % eco)
        spec_example_setup(eco)
        eq(st_ok(plan(7, 0), 201)["plan"]["upgrades"], [])
        # plenty of slots: same set, never libz 2.0.0
        spec_example_setup(eco)
        p = st_ok(plan(7, 50), 201)["plan"]
        got = sorted((u["package"], u["version"]) for u in p["upgrades"])
        eq(got, [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], "%s: 50 slots" % eco)
        # after the team carries it out (scan), the exposure is closed and the next plan is empty
        st_ok(scanx("d1", [(eco, "libz", "1.1.0"), (eco, "api", "2.0.0"), (eco, "worker", "2.0.0")], 8), 200)
        eq(exp_list(), [])
        eq(st_ok(plan(14, 50), 201)["plan"]["upgrades"], [], "no more exposures")

@p3("Q.1")
def plan_requirements_directions():
    # (a) requirement ON an upgraded package from a non-upgraded one limits the version
    reset(one_dep())
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        st_ok(rl("plain", "lib", v), 201)
    st_ok(rl("plain", "api", "1.0.0", 0, [rq("lib", None, "3.0.0")]), 201)
    st_ok(adv("A", "lib", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.0.0"), ("api", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 5), 201)["plan"]
    eq([(u["package"], u["version"]) for u in p["upgrades"]], [("lib", "2.0.0")], "3.0.0 would break api's requirement; 2.0.0 closes A")
    # (b) requirement OF an upgraded package must hold: app 2.0.0 needs lib >= 1.5.0
    reset(one_dep())
    for v in ("1.0.0", "1.5.0"):
        st_ok(rl("plain", "lib", v), 201)
    st_ok(rl("plain", "app", "1.0.0"), 201)
    st_ok(rl("plain", "app", "2.0.0", 0, [rq("lib", "1.5.0", None)]), 201)
    st_ok(adv("A", "lib", [R(None, "1.5.0")], 50, 1, 0), 201)
    st_ok(adv("B", "app", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.0.0"), ("app", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 1), 201)["plan"]
    eq([(u["package"], u["version"]) for u in p["upgrades"]], [("lib", "1.5.0")], "slots 1: only lib (app alone breaks its requirement)")
    reset(one_dep())
    for v in ("1.0.0", "1.5.0"):
        st_ok(rl("plain", "lib", v), 201)
    st_ok(rl("plain", "app", "1.0.0"), 201)
    st_ok(rl("plain", "app", "2.0.0", 0, [rq("lib", "1.5.0", None)]), 201)
    st_ok(adv("A", "lib", [R(None, "1.5.0")], 50, 1, 0), 201)
    st_ok(adv("B", "app", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.0.0"), ("app", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 2), 201)["plan"]
    eq(sorted((u["package"], u["version"]) for u in p["upgrades"]), [("app", "2.0.0"), ("lib", "1.5.0")], "slots 2: together; rule 4 forces the pair")
    # (c) requirement of the upgraded package on a package the deployment does not run does not hold
    reset(one_dep())
    st_ok(rl("plain", "app", "1.0.0"), 201)
    st_ok(rl("plain", "app", "2.0.0", 0, [rq("ghost")]), 201)
    st_ok(adv("B", "app", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("app", "1.0.0")], 1), 200)
    eq(st_ok(plan(7, 5), 201)["plan"]["upgrades"], [], "ghost not run: requirement does not hold (literal reading of 'holds')")
    # (d) requirement of the upgraded package already holding: upgrade alone allowed
    reset(one_dep())
    st_ok(rl("plain", "lib", "1.6.0"), 201)
    st_ok(rl("plain", "app", "1.0.0"), 201)
    st_ok(rl("plain", "app", "2.0.0", 0, [rq("lib", "1.5.0", None)]), 201)
    st_ok(adv("B", "app", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.6.0"), ("app", "1.0.0")], 1), 200)
    eq([(u["package"], u["version"]) for u in st_ok(plan(7, 1), 201)["plan"]["upgrades"]], [("app", "2.0.0")])
    # (e) requirement ON the upgraded package from a package that is not run is irrelevant
    reset(one_dep())
    st_ok(rl("plain", "lib", "1.0.0"), 201); st_ok(rl("plain", "lib", "2.0.0"), 201)
    st_ok(rl("plain", "other", "1.0.0", 0, [rq("lib", None, "2.0.0")]), 201)   # released but not run
    st_ok(adv("A", "lib", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.0.0")], 1), 200)
    eq([(u["package"], u["version"]) for u in st_ok(plan(7, 1), 201)["plan"]["upgrades"]], [("lib", "2.0.0")])
    # (f) requirements are about the version the deployment runs, not about the newest release
    reset(one_dep())
    st_ok(rl("plain", "lib", "1.0.0"), 201); st_ok(rl("plain", "lib", "2.0.0"), 201)
    st_ok(rl("plain", "api", "1.0.0", 0, []), 201)
    st_ok(rl("plain", "api", "3.0.0", 0, [rq("lib", None, "1.0.0")]), 201)     # unrelated newer release
    st_ok(adv("A", "lib", [R(None, "2.0.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("lib", "1.0.0"), ("api", "1.0.0")], 1), 200)
    eq([(u["package"], u["version"]) for u in st_ok(plan(7, 1), 201)["plan"]["upgrades"]], [("lib", "2.0.0")])

@p3("Q.3", "Q.1")
def plan_slot_sharing_with_requires():
    # two deployments run wren libz; d2 also runs api needing a coordinated upgrade; libz 1.1.0 shared across deployments = one slot
    deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": list(range(7))},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": list(range(7))}]
    def setup():
        reset(deps)
        for p, v, r_ in (("libz", "1.0.0", []), ("libz", "1.1.0", []), ("api", "1.0.0", [rq("libz", None, "1.1.0")]), ("api", "2.0.0", [rq("libz", "1.1.0", None)])):
            st_ok(rl("wren", p, v, 0, r_), 201)
        st_ok(advx("wren", "A", "libz", [R(None, "1.1.0")], 50), 201)
        st_ok(scanx("d1", [("wren", "libz", "1.0.0")], 1), 200)
        st_ok(scanx("d2", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")], 1), 200)
    setup()
    p = st_ok(plan(7, 2), 201)["plan"]
    eq(sorted((u["deployment_id"], u["package"], u["version"]) for u in p["upgrades"]),
       [("d1", "libz", "1.1.0"), ("d2", "api", "2.0.0"), ("d2", "libz", "1.1.0")], "libz 1.1.0 on d1 and d2 share one slot; api 2.0.0 the second")
    ok(slot_count(p["upgrades"]) == 2)
    setup()
    p = st_ok(plan(7, 1), 201)["plan"]
    ok(slot_count(p["upgrades"]) <= 1, "at most one slot")
    by = {u["deployment_id"] for u in p["upgrades"]}
    eq(by, {"d1"}, "d2 needs two slots; one slot serves d1 (libz 1.1.0); empty would break rule 4: got %r" % p["upgrades"])
    eq(len(p["upgrades"]), 1)
    # plain: no sharing: d1 libz, d2 libz+api = 3 slots
    deps2 = deps
    reset(deps2)
    for p_, v, r_ in (("libz", "1.0.0", []), ("libz", "1.1.0", []), ("api", "1.0.0", [rq("libz", None, "1.1.0")]), ("api", "2.0.0", [rq("libz", "1.1.0", None)])):
        st_ok(rl("plain", p_, v, 0, r_), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 50, 1, 0), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 1), 200)
    st_ok(scan("d2", [("libz", "1.0.0"), ("api", "1.0.0")], 1), 200)
    p = st_ok(plan(7, 3), 201)["plan"]
    eq(len(p["upgrades"]), 3, "plain: three upgrades, three slots, all consistent")
    p = st_ok(plan(8, 2), 201)["plan"]
    ok(slot_count(p["upgrades"]) <= 2)
    ok(len(p["upgrades"]) in (1, 2), "slots 2: either d1 alone (1) or d2's pair (2); never d2.libz alone: %r" % p["upgrades"])
    ds = {(u["deployment_id"], u["package"]) for u in p["upgrades"]}
    ok(ds in ({("d1", "libz")}, {("d2", "libz"), ("d2", "api")}), "got %r" % ds)
    # dependency of one deployment does not hold the other back
    eq(sorted(u["deployment_id"] for u in st_ok(plan(9, 10), 201)["plan"]["upgrades"]), ["d1", "d2", "d2"])

@p3("Q.1", "Q.2")
def plan_consistency_generic():
    """random-ish graphs over 3 deployments, check every plan with the independent consistency checker and the slot bound"""
    import random
    rnd = random.Random(11)
    for trial in range(6):
        deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1 + i, "windows": list(range(7))} for i in range(1, 4)]
        reset(deps)
        pk = ["pa", "pb", "pc", "pd", "pe"]
        rels = {}
        for p in pk:
            for v in ("1.0.0", "1.1.0", "2.0.0", "3.0.0"):
                others = [x for x in pk if x != p]
                reqs = []
                for x in rnd.sample(others, rnd.randrange(0, 3)):
                    a = rnd.choice([None, "1.0.0", "1.1.0", "2.0.0"])
                    b = rnd.choice([None, "2.0.0", "3.0.0"])
                    if a and b and vk("plain", a) >= vk("plain", b):
                        a = None
                    reqs.append(rq(x, a, b))
                st_ok(rl("plain", p, v, 0, reqs), 201)
                rels[("plain", p, vk("plain", v))] = reqs
        for p in pk[:3]:
            st_ok(adv("A-" + p, p, [R(None, "2.0.0")], 50, 1, 0), 201)
        running = {}
        for d in deps:
            ps = rnd.sample(pk, rnd.randrange(2, 5))
            m = {("plain", p): "1.0.0" if rnd.random() < .6 else "1.1.0" for p in ps}
            running[d["deployment_id"]] = m
            st_ok(scan(d["deployment_id"], [(k[1], v) for k, v in m.items()], 1), 200)
        for slots, day in ((1, 7), (2, 8), (3, 9), (6, 10), (50, 11)):
            p = st_ok(plan(day, slots), 201)["plan"]
            plan_ok(p, running, rels, "trial %d slots %d" % (trial, slots))
            ok(slot_count(p["upgrades"]) <= slots, "slot count %d > %d" % (slot_count(p["upgrades"]), slots))
            seen = set()
            for u in p["upgrades"]:
                k = (u["deployment_id"], u["package"])
                ok(k not in seen, "dup"); seen.add(k)

# ------------------------------------------------------------------ as_of
def timeline():
    """Builds the timeline used by the as_of probes. Returns nothing; model() gives the expectation."""
    reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        st_ok(rl("plain", "libz", v, 0), 201)
    st_ok(rl("plain", "api", "1.0.0", 0, [rq("libz")]), 201)
    st_ok(adv("A", "libz", [R(None, "1.1.0")], 80, 1, 1), 201)
    st_ok(scan("d1", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d2", [("libz", "1.0.0")], 2), 200)
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 3), 200)
    st_ok(call("POST", "/deployments/d1/changes", {"day": 5, "criticality": 5}, O), 200)
    st_ok(call("POST", "/deployments/d1/changes", {"day": 6, "windows": [1, 4]}, O), 200)
    st_ok(call("POST", "/advisories/A/exploited", {"day": 8}, F), 200)
    st_ok(scan("d1", [("libz", "1.1.0"), ("api", "1.0.0")], 10), 200)
    st_ok(scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 12), 200)
    st_ok(adv("B", "libz", [R(None, "2.0.0")], 95, 1, 20), 201)
    st_ok(rel("zzz", "1.0.0", 45), 201)

def model(n):
    """expected exposures at end of day n for timeline(); (d, adv, opened, fix_by, version, via)"""
    ex = []
    def add(d, a, opened, fix, via, closed=None):
        if opened <= n and (closed is None or n < closed):
            ex.append({"deployment_id": d, "advisory_id": a, "opened": opened, "fix_by": fix, "via": via})
    # A (sev 80 -> +30)
    add("d1", "A", 2, 32, ["libz"] if n < 3 else ["api"], closed=10)
    add("d1", "A", 12, 42, ["api"])
    add("d2", "A", 2, 32, ["libz"])
    # B (sev 95 -> +7), published 20; d1/d2 run libz 1.0.0
    add("d1", "B", 20, 27, ["api"])
    add("d2", "B", 20, 27, ["libz"])
    ex.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    sev = {"A": 80, "B": 95}
    expl = {"A": 8, "B": None}
    out = []; risk = 0; over = 0; xo = 0
    crit = {"d1": 3 if n < 5 else 5, "d2": 1}
    for e in ex:
        a = e["advisory_id"]
        exploited = expl[a] is not None and expl[a] <= n
        overdue = n > e["fix_by"]
        w = crit[e["deployment_id"]] * sev[a] * (10 if exploited else 1) * (5 if overdue else 1)
        risk += w; over += overdue; xo += exploited
        out.append(dict(e, exploited=exploited, overdue=overdue))
    return out, {"day": n, "open_exposures": len(out), "overdue": over, "exploited_open": xo, "risk": risk}

def get_asof(n, tok=O, **q):
    q = dict(q, as_of=n)
    return exps(tok, **q)

DAYS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 19, 20, 26, 27, 28, 31, 32, 33, 41, 42, 43, 44, 45]

def check_asof_all(days=DAYS, label=""):
    for n in days:
        want_e, want_s = model(n)
        got = st_ok(get_asof(n), 200, "%s as_of=%d" % (label, n))
        eq(got["has_more"], False)
        g = got["exposures"]
        eq([(e["deployment_id"], e["advisory_id"]) for e in g], [(e["deployment_id"], e["advisory_id"]) for e in want_e], "%s as_of=%d: open set" % (label, n))
        for ge, we in zip(g, want_e):
            ctx = "%s as_of=%d %s/%s" % (label, n, we["deployment_id"], we["advisory_id"])
            eq((ge["opened_day"], ge["fix_by"], ge["exploited"], ge["overdue"]), (we["opened"], we["fix_by"], we["exploited"], we["overdue"]), ctx)
            eq(ge["via"], we["via"], ctx + " via then")
            eq((ge["ecosystem"], ge["package"], ge["version"]), ("plain", "libz", "1.0.0"), ctx)
        s = st_ok(call("GET", "/summary?as_of=%d" % n, None, O), 200)
        eq(s, want_s, "%s summary as_of=%d" % (label, n))

@p3("A.2", "A.4", "11.1", "9.4")
def asof_exposures_and_summary():
    timeline()
    check_asof_all()
    # as_of = highest accepted day equals the current view
    cur = st_ok(exps(O), 200)
    eq(cur, st_ok(get_asof(45), 200), "as_of = highest day == no as_of")
    eq(summ(), st_ok(call("GET", "/summary?as_of=45", None, O), 200))
    eq(summ()["day"], 45)
    # later events do not change the past
    st_ok(call("POST", "/deployments/d2/changes", {"day": 50, "criticality": 5}, O), 200)
    st_ok(scan("d2", [], 51), 200)
    st_ok(call("POST", "/advisories/B/exploited", {"day": 52}, F), 200)
    check_asof_all([2, 8, 12, 20, 33, 45], "after later events")
    st_ok(rel("zzz", "1.1.0", 60), 201)
    got = st_ok(get_asof(51), 200)["exposures"]
    eq([(e["deployment_id"], e["advisory_id"]) for e in got], [("d1", "A"), ("d1", "B")], "d2 left at 51")
    got = st_ok(get_asof(50), 200)["exposures"]
    eq(len(got), 4)
    s = st_ok(call("GET", "/summary?as_of=52", None, O), 200)
    eq((s["open_exposures"], s["exploited_open"]), (2, 2), "as of 52: d1/A and d1/B, both exploited")

@p3("A.1")
def asof_validation():
    timeline()
    for bad in ("abc", "-1", "1.5", "", "46", "1000", "0x3", "1e1", "true", "null"):
        for path in ("/exposures", "/summary"):
            r = call("GET", path + "?as_of=" + urllib.parse.quote(bad, safe=""), None, O)
            err(r, 422, "validation_failed", "%s as_of=%r" % (path, bad))
        err(call("GET", "/deployments/d1?as_of=" + urllib.parse.quote(bad, safe=""), None, O), 422, "validation_failed", "dep as_of=%r" % bad)
    # bounds
    st_ok(call("GET", "/exposures?as_of=0", None, O), 200)
    st_ok(call("GET", "/exposures?as_of=45", None, O), 200)
    st_ok(call("GET", "/summary?as_of=0", None, O), 200)
    st_ok(call("GET", "/deployments/d1?as_of=45", None, O), 200)
    err(call("GET", "/exposures?as_of=46", None, O), 422, "validation_failed", "above highest")
    # duplicate parameter: not a day pair; accept either behaviour? skip. Order with other params still 422
    err(call("GET", "/exposures?limit=5&as_of=abc", None, O), 422, "validation_failed")
    err(call("GET", "/exposures?limit=0&as_of=3", None, O), 422, "validation_failed")
    err(call("GET", "/exposures?after=zz&as_of=3", None, O), 422, "validation_failed")
    # the highest day moves: 46 becomes valid after a day-46 request
    st_ok(rel("zzz", "1.2.0", 46), 201)
    st_ok(call("GET", "/exposures?as_of=46", None, O), 200)
    eq(st_ok(call("GET", "/summary?as_of=46", None, O), 200)["day"], 46)
    # roles unchanged
    err(call("GET", "/summary?as_of=3", None, T1), 403, "forbidden")
    err(call("GET", "/summary?as_of=3", None, "nope"), 401, "unauthenticated")
    err(call("GET", "/exposures?as_of=3", None, S), 403, "forbidden")
    err(call("GET", "/deployments/nope?as_of=3", None, O), 404, "not_found")
    err(call("GET", "/deployments/d3?as_of=3", None, T1), 404, "not_found")
    # refused/failed requests do not move the highest day
    err(rel("zzz", "bad", 90), 422, "validation_failed")
    err(call("GET", "/exposures?as_of=90", None, O), 422, "validation_failed")

@p3("A.3")
def asof_deployment():
    timeline()
    def d(n, tok=O, did="d1"):
        return st_ok(call("GET", "/deployments/%s?as_of=%d" % (did, n), None, tok), 200)["deployment"]
    base = {"deployment_id": "d1", "team_id": "t1"}
    eq(d(0), dict(base, criticality=3, windows=[0, 3], packages=[], last_scan_day=None), "as_of 0")
    eq(d(1), dict(base, criticality=3, windows=[0, 3], packages=[], last_scan_day=None))
    eq(d(2), dict(base, criticality=3, windows=[0, 3], packages=[{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], last_scan_day=2))
    full = [{"ecosystem": "plain", "package": "api", "version": "1.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    eq(d(3), dict(base, criticality=3, windows=[0, 3], packages=full, last_scan_day=3))
    eq(d(4), dict(base, criticality=3, windows=[0, 3], packages=full, last_scan_day=3), "scan from day 3 still latest")
    eq(d(5)["criticality"], 5, "change on day 5 applies at the end of day 5")
    eq(d(5)["windows"], [0, 3])
    eq(d(6)["windows"], [1, 4], "change on day 6")
    eq(d(9)["last_scan_day"], 3)
    x = d(10)
    eq((x["last_scan_day"], x["packages"][1]["version"]), (10, "1.1.0"))
    eq(d(11)["packages"][1]["version"], "1.1.0")
    eq(d(12)["packages"][1]["version"], "1.0.0")
    eq(d(45), st_ok(dep("d1"), 200)["deployment"], "as_of highest == current")
    eq(d(1, did="d2")["packages"], [])
    eq(d(2, did="d2")["last_scan_day"], 2)
    eq(d(2, T1, "d2")["last_scan_day"], 2, "team own")
    # a later scan does not change the past; unscanned deployment
    st_ok(scan("d1", [], 50), 200)
    eq(d(45)["packages"], full, "as_of 45 still shows the day-12 scan")
    eq(d(12)["packages"][1]["version"], "1.0.0")
    eq(st_ok(call("GET", "/deployments/d1", None, O), 200)["deployment"]["packages"], [])
    eq(st_ok(call("GET", "/deployments/d1?as_of=50", None, O), 200)["deployment"]["last_scan_day"], 50)
    eq(st_ok(call("GET", "/deployments/d3?as_of=0", None, O), 200)["deployment"]["last_scan_day"], None)

@p3("A.4")
def asof_with_other_params():
    timeline()
    st_ok(rel("zzz", "1.0.0", 45) if False else rel("zzz", "1.5.0", 45), 201)
    n = 43
    want_e, _ = model(n)
    ids = [(e["deployment_id"], e["advisory_id"]) for e in want_e]
    eq(len(ids), 4)
    r = st_ok(get_asof(n, limit=2), 200)
    eq([(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]], ids[:2])
    eq(r["has_more"], True)
    r = st_ok(get_asof(n, after="%s/%s" % ids[1]), 200)
    eq([(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]], ids[2:])
    r = st_ok(get_asof(n, deployment_id="d2"), 200)
    eq([(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]], [i for i in ids if i[0] == "d2"])
    r = st_ok(get_asof(n, ecosystem="plain"), 200)
    eq(len(r["exposures"]), 4)
    r = st_ok(get_asof(n, ecosystem="wren"), 200)
    eq(r["exposures"], [])
    err(get_asof(n, ecosystem="npm"), 422, "validation_failed")
    r = st_ok(get_asof(n, T1), 200)
    eq(len(r["exposures"]), 4, "team sees own")
    r = st_ok(get_asof(n, T2), 200)
    eq(r["exposures"], [])
    err(get_asof(n, T1, deployment_id="d3"), 404, "not_found")
    err(get_asof(n, O, deployment_id="nope"), 404, "not_found")
    # pagination as_of walk equals set
    seen = []; after = None
    for _ in range(10):
        q = {"limit": 1}
        if after: q["after"] = after
        r = st_ok(get_asof(n, **q), 200)
        seen += [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]
        if not r["has_more"]: break
        after = "%s/%s" % seen[-1]
    eq(seen, ids)

@p3("A.2")
def asof_open_via_advisory_and_scan_same_day():
    reset()
    st_ok(rel("p", "1.0.0", 0), 201)
    st_ok(scan("d1", [("p", "1.0.0")], 3), 200)
    st_ok(adv("A", "p", [R()], 10, 1, 4), 201)       # opens at publication on day 4
    st_ok(scan("d1", [], 4), 200)                    # same day: closes again at the end of day 4
    st_ok(scan("d1", [("p", "1.0.0")], 6), 200)      # reopens
    st_ok(rel("p", "1.0.1", 9), 201)
    def n_at(n):
        return [(e["opened_day"], e["fix_by"]) for e in st_ok(get_asof(n), 200)["exposures"]]
    eq(n_at(3), [])
    eq(n_at(4), [], "end of day 4 state: closed by the later day-4 scan")
    eq(n_at(5), [])
    eq(n_at(6), [(6, 186)], "new exposure opened day 6")
    eq(n_at(9), [(6, 186)])
    eq(st_ok(call("GET", "/summary?as_of=4", None, O), 200), {"day": 4, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    eq(st_ok(call("GET", "/summary?as_of=6", None, O), 200)["risk"], 3 * 10)

# ------------------------------------------------------------------ restart / import
@p3("A.5", "12.5", needs_restart=True)
def history_survives_restart():
    timeline()
    snap = {n: (st_ok(get_asof(n), 200), st_ok(call("GET", "/summary?as_of=%d" % n, None, O), 200),
                st_ok(call("GET", "/deployments/d1?as_of=%d" % n, None, O), 200)) for n in DAYS}
    k = uid()
    r1 = rl("plain", "withreq", "1.0.0", 45, [rq("libz", "1.0.0", "2.0.0")], key=k)
    eq(r1[0], 201)
    run.do_restart()
    for n in DAYS:
        got = (st_ok(get_asof(n), 200), st_ok(call("GET", "/summary?as_of=%d" % n, None, O), 200), st_ok(call("GET", "/deployments/d1?as_of=%d" % n, None, O), 200))
        eq(got, snap[n], "as_of=%d after restart" % n)
    eq(rl("plain", "withreq", "1.0.0", 45, [rq("libz", "1.0.0", "2.0.0")], key=k), r1, "release with requires replayed after restart")
    check_asof_all([2, 20, 43], "post-restart")

@p3("A.5")
def history_survives_export_import():
    timeline()
    snap = {n: (st_ok(get_asof(n), 200), st_ok(call("GET", "/summary?as_of=%d" % n, None, O), 200),
                st_ok(call("GET", "/deployments/d1?as_of=%d" % n, None, O), 200)) for n in DAYS}
    cur = (exp_list(), summ())
    st, doc = call("GET", "/_test/export")
    eq(st, 200)
    reset()
    st_ok(rel("junk", "1.0.0", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204)
    for n in DAYS:
        got = (st_ok(get_asof(n), 200), st_ok(call("GET", "/summary?as_of=%d" % n, None, O), 200), st_ok(call("GET", "/deployments/d1?as_of=%d" % n, None, O), 200))
        eq(got, snap[n], "as_of=%d after import of own export" % n)
    eq((exp_list(), summ()), cur)
    # own export has full history: no minimum
    st_ok(call("GET", "/exposures?as_of=0", None, O), 200, "no floor after importing own export")

def start_stage2():
    here = os.path.dirname(os.path.abspath(__file__))
    srv = os.path.normpath(os.path.join(here, "..", "..", "stage-2", "server.py"))
    if not os.path.exists(srv):
        return None, None
    port = free_port()
    d = tempfile.mkdtemp(prefix="s2data")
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

@p3("U.2")
def import_stage2_export():
    base = os.environ.get("STAGE2_URL"); pr = None
    if not base:
        pr, base = start_stage2()
    if not base:
        raise Fail("INCONCLUSIVE: no stage-2 service (set STAGE2_URL or keep stage-2/server.py beside stage-3)")
    try:
        c = lambda m, p, b=None, t=None, k=None: s2.s1call(base, m, p, b, t, k)
        eq(c("POST", "/_test/reset", cfg())[0], 204)
        z = []
        z.append(c("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, F, "x-r1"))
        z.append(c("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}, F, "x-r2"))
        z.append(c("POST", "/releases", {"package": "plib", "version": "1.0.0", "day": 1}, F, "x-r3"))
        z.append(c("POST", "/releases", {"package": "plib", "version": "2.0.0", "day": 1}, F, "x-r4"))
        z.append(c("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [R(None, "2.0")], "severity": 80, "likelihood": 5, "day": 2}, F, "x-a1"))
        z.append(c("POST", "/advisories", {"advisory_id": "A2", "package": "plib", "ranges": [R(None, "2.0.0")], "severity": 95, "likelihood": 5, "day": 2}, F, "x-a2"))
        z.append(c("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}, {"package": "plib", "version": "1.0.0"}]}, S, "x-s1"))
        z.append(c("POST", "/deployments/d3/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, S, "x-s3"))
        z.append(c("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 5}, F, "x-y1"))
        z.append(c("POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 10, "day": 6}, O, "x-f1"))
        z.append(c("POST", "/advisories/A1/exploited", {"day": 7}, F, "x-e1"))
        z.append(c("POST", "/plans", {"day": 7, "slots": 2}, O, "x-p1"))
        z.append(c("POST", "/deployments/d1/changes", {"day": 7, "criticality": 4}, O, "x-c1"))
        for r in z:
            ok(r[0] in (200, 201), "stage-2 setup step failed: %r" % (r,))
        refusal = c("POST", "/releases", {"package": "plib", "version": "1.0.0", "day": 7}, F, "x-refuse")
        eq(refusal[0], 409)
        st, doc = c("GET", "/_test/export")
        eq(st, 200)
        replays = [("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, F, "x-r1", z[0]),
                   ("POST", "/plans", {"day": 7, "slots": 2}, O, "x-p1", z[11]),
                   ("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 5}, F, "x-y1", z[8]),
                   ("POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 10, "day": 6}, O, "x-f1", z[9]),
                   ("POST", "/releases", {"package": "plib", "version": "1.0.0", "day": 7}, F, "x-refuse", refusal)]
        s2_exposures = c("GET", "/exposures", None, O)[1]
        s2_summary = c("GET", "/summary", None, O)[1]
    finally:
        if pr: pr.kill()
    reset()
    st_ok(rel("junk", "1.0.0", 0), 201)
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204, "import stage-2 export")
    # state carried over; every exposure gains via; releases require nothing
    es = st_ok(exps(O), 200)["exposures"]
    eq([(e["deployment_id"], e["advisory_id"], e["ecosystem"], e["opened_day"], e["fix_by"]) for e in es],
       [(e["deployment_id"], e["advisory_id"], e["ecosystem"], e["opened_day"], e["fix_by"]) for e in s2_exposures["exposures"]], "same exposures")
    ok(all(isinstance(e["via"], list) for e in es), "via present")
    eq([e["via"] for e in es], [[e["package"]] for e in es], "no requirements: every package is top-level")
    eq({k: v for k, v in summ().items()}, s2_summary, "summary equal")
    eq(summ()["day"], 7)
    # replays exactly as stage 2 sent them (no requires/via keys added)
    for m, p, b, t, k, first in replays:
        got = call(m, p, b, t, key=k)
        eq(got, first, "replay %s exactly as completed before the export" % p)
    err(plan(7, 1), 409, "already_planned")
    err(yank("heron", "libz", "2.0", 7), 409, "already_yanked")
    err(rel("zz", "1.0.0", 3), 409, "stale_time")
    # as_of floor: at least the highest day the document records (7)
    for n in (0, 3, 6):
        err(call("GET", "/exposures?as_of=%d" % n, None, O), 422, "validation_failed", "as_of=%d below the floor" % n)
        err(call("GET", "/summary?as_of=%d" % n, None, O), 422, "validation_failed")
        err(call("GET", "/deployments/d1?as_of=%d" % n, None, O), 422, "validation_failed")
    st_ok(call("GET", "/exposures?as_of=7", None, O), 200)
    eq(st_ok(call("GET", "/summary?as_of=7", None, O), 200), s2_summary)
    d = st_ok(call("GET", "/deployments/d1?as_of=7", None, O), 200)["deployment"]
    eq(d["criticality"], 4)
    # state continues: new events later, floor stays, as_of at the new day works
    st_ok(rl("heron", "libz", "3.0", 9, [rq("other")]), 201)
    st_ok(call("GET", "/exposures?as_of=9", None, O), 200)
    err(call("GET", "/exposures?as_of=6", None, O), 422, "validation_failed", "floor persists")
    # frozen day respected from imported freeze: d1 frozen on day 10
    p = st_ok(plan(10, 10), 201)["plan"]     # day 10 mod 7 = 3: in d1's windows, but d1 is frozen on 10
    ok(all(u["deployment_id"] != "d1" for u in p["upgrades"]), "imported freeze respected: %r" % p["upgrades"])
    # yanked heron 2.0 never planned
    ok(all(not (u["ecosystem"] == "heron" and u["version"] == "2.0") for u in p["upgrades"]), "imported yank respected")
    # a stage-3 doc exported after this import keeps working through another import (floor may stay)
    st, doc3 = call("GET", "/_test/export")
    eq(st, 200)
    st_ok(call("POST", "/_test/import", doc3), 204)
    st_ok(call("GET", "/exposures?as_of=9", None, O), 200)

@p3("U.2")
def import_garbage_still_rejected():
    timeline()
    snap = (exp_list(), summ())
    for b in ({}, [], "x", {"format": "exposure-state"}, {"format": "exposure-state", "version": 99, "checksum": "x", "entries": []}):
        err(call("POST", "/_test/import", b), 422, "validation_failed")
    eq((exp_list(), summ()), snap)
    check_asof_all([2, 20], "after rejected imports")

# ------------------------------------------------------------------ scale
@p3("S.1", slow=True)
def scale_requires_via_asof_plan():
    import random
    from concurrent.futures import ThreadPoolExecutor
    rnd = random.Random(5)
    teams = [{"team_id": "team%02d" % i, "token": "tt%02d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep%03d" % i, "team_id": "team%02d" % (i % 20), "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(300)]
    reset(deps, teams)
    pk = ["pkg%03d" % i for i in range(100)]
    vers = ["1.%d.0" % j for j in range(30)]
    req_of = {}
    jobs = []
    for pi, p in enumerate(pk):
        for v in vers:
            reqs = []
            if pi > 0:
                deep = os.environ.get("SCALE_DEEP") == "1"
                pick = rnd.sample(pk[:pi], min(pi, 10 if deep else rnd.randrange(0, 4)))
                if deep and pk[pi - 1] not in pick:
                    pick[0] = pk[pi - 1]                      # a chain through every package
                for x in pick:     # acyclic: only earlier packages
                    a = rnd.randrange(0, 12); b = rnd.randrange(a + 1, 31)
                    reqs.append(rq(x, "1.%d.0" % a, "1.%d.0" % b) if rnd.random() < .6 else rq(x))
            req_of[(p, v)] = reqs
            jobs.append({"package": p, "version": v, "day": 0, "requires": reqs})
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(lambda b: call("POST", "/releases", b, F), jobs))
    ok(all(r[0] == 201 for r in res), "3000 releases with requires: %r" % [r for r in res if r[0] != 201][:2])
    advs = {}
    jobs = []
    for i in range(600):
        p = rnd.choice(pk); a = rnd.randrange(0, 28); b = rnd.randrange(a + 1, 30)
        advs["adv%03d" % i] = (p, a, b)
        jobs.append({"advisory_id": "adv%03d" % i, "package": p, "ranges": [R("1.%d.0" % a, "1.%d.0" % b)], "severity": rnd.randrange(0, 101), "likelihood": 1, "day": 0})
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(lambda b: call("POST", "/advisories", b, F), jobs))
    ok(all(r[0] == 201 for r in res), "advisories")
    run_state = {}
    scans = []
    for d in deps:
        ps = sorted(rnd.sample(pk, 30))
        m = {p: "1.%d.0" % rnd.randrange(0, 30) for p in ps}
        run_state[d["deployment_id"]] = m
        scans.append((d["deployment_id"], {"day": 1, "packages": [{"package": p, "version": v} for p, v in m.items()]}))
    with ThreadPoolExecutor(40) as ex:
        res = list(ex.map(lambda a: call("POST", "/deployments/%s/scans" % a[0], a[1], S), scans))
    ok(all(r[0] == 200 for r in res), "scans")
    # independent via model for every exposure
    def via_model(d, pkg):
        m = run_state[d]
        required = set()
        for p, v in m.items():
            for r in req_of[(p, v)]:
                if r["package"] in m:
                    required.add(r["package"])
        top = [p for p in m if p not in required]
        # reverse reachability: top-levels from which pkg is reachable
        out = []
        for t in top:
            seen = {t}; stack = [t]
            while stack:
                x = stack.pop()
                for r in req_of[(x, m[x])]:
                    y = r["package"]
                    if y in m and y not in seen:
                        seen.add(y); stack.append(y)
            if pkg in seen:
                out.append(t)
        return sorted(out)
    got = []; after = None; worst = 0
    while True:
        q = {"limit": 500}
        if after: q["after"] = after
        r = exps(O, **q); worst = max(worst, run.LAST_MS[0])
        j = st_ok(r, 200)
        got += j["exposures"]
        if not j["has_more"]: break
        after = "%s/%s" % (got[-1]["deployment_id"], got[-1]["advisory_id"])
    ok(worst < 1000, "exposures page %.0f ms" % worst)
    ok(len(got) > 100, "fixture has exposures (%d)" % len(got))
    for e in got[:: max(1, len(got) // 400)]:
        eq(e["via"], via_model(e["deployment_id"], e["package"]), "via for %s/%s" % (e["deployment_id"], e["advisory_id"]))
    # as_of at volume
    r = call("GET", "/summary?as_of=1", None, O); ok(r[0] == 200 and run.LAST_MS[0] < 1000, "summary as_of %.0f ms" % run.LAST_MS[0])
    eq(r[1]["open_exposures"], len(got))
    r = call("GET", "/exposures?as_of=0&limit=500", None, O) if False else call("GET", "/exposures?as_of=0&limit=500", None, O)
    eq(r[1]["exposures"], [])
    # plan at slots 1000, consistency, timing
    rels = {("plain", p, vk("plain", v)): rr for (p, v), rr in req_of.items()}
    running = {d: {("plain", p): v for p, v in m.items()} for d, m in run_state.items()}
    pl = plan(7, 1000)
    print("      plan slots=1000: %.0f ms" % run.LAST_MS[0])
    ok(run.LAST_MS[0] < 1000, "plan took %.0f ms" % run.LAST_MS[0])
    p = st_ok(pl, 201)["plan"]
    plan_ok(p, running, rels, "scale")
    ok(slot_count(p["upgrades"]) <= 1000)
    ok(len(p["upgrades"]) > 0, "something upgraded")
    for slots, day in ((1, 8), (5, 9), (40, 10)):
        t0 = time.time()
        p = st_ok(plan(day, slots), 201)["plan"]
        print("      plan slots=%d: %.0f ms" % (slots, run.LAST_MS[0]))
        ok(run.LAST_MS[0] < 1000, "plan slots=%d took %.0f ms" % (slots, run.LAST_MS[0]))
        plan_ok(p, running, rels, "scale slots %d" % slots)
        ok(slot_count(p["upgrades"]) <= slots)
    # export/import within 10 s keeps as_of
    t0 = time.time()
    st, doc = call("GET", "/_test/export", timeout=15)
    ok(st == 200 and time.time() - t0 < 10, "export time")
    t0 = time.time()
    st_ok(call("POST", "/_test/import", doc, timeout=15), 204)
    ok(time.time() - t0 < 10, "import %.1fs" % (time.time() - t0))
    eq(st_ok(call("GET", "/summary?as_of=1", None, O), 200)["open_exposures"], len(got))

# ------------------------------------------------------------------ rule 3 / rule 4 independent cross-check
clause("Q.4", "rule 3 consistency and rule 4 completeness checked by brute force on small random instances (independent checker)")
clause("Q.5", "rule 3 consistency and rule 4 (singleton additions) checked on a larger random instance, plan within 1 s")

def consistent(running_d, ups, rels):
    """True when, after upgrades `ups` ((eco,pkg)->version) on a deployment running `running_d`, every requirement of an
    upgraded package and every requirement on an upgraded package holds."""
    new = dict(running_d); new.update(ups)
    for q, v in new.items():
        for r in rels.get((q[0], q[1], vk(q[0], v)), []):
            x = (q[0], r["package"])
            if q in ups or x in ups:
                if x not in new or not inr(q[0], new[x], r["range"]):
                    return False
    return True

def covers(eco, v, advs_for_pkg):
    return [a for a in advs_for_pkg if inr(eco, v, a)]

def rule4_violation(plan_, running, rels, released, advs, slots, brute=True):
    """Looks for a set of extra upgrades of ONE deployment that rule 3 allows together with the plan (<= slots slots) and that
    closes an open exposure. advs: {(eco,pkg): [range,...]-per-advisory list of ranges-lists}. Returns a description or None.
    brute=False: only singleton additions (sound, incomplete)."""
    import itertools
    used = slot_count(plan_["upgrades"])
    if used >= slots:
        return None
    by = {}
    for u in plan_["upgrades"]:
        by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
    def slots_with(extra_by_dep):
        ups = list(plan_["upgrades"])
        for d, m in extra_by_dep.items():
            for k, v in m.items():
                ups.append({"deployment_id": d, "ecosystem": k[0], "package": k[1], "version": v})
        return slot_count(ups)
    for d, run_d in running.items():
        U = by.get(d, {})
        cand = {}
        for k, cur in run_d.items():
            if k in U:
                continue
            newer = [w for w in released.get(k, []) if vk(k[0], w) > vk(k[0], cur)]
            if newer:
                cand[k] = newer
        keys = sorted(cand)
        def closes(P, w):
            cur = run_d[P]
            for rngs in advs.get(P, []):
                if any(inr(P[0], cur, r) for r in rngs):
                    if not any(inr(P[0], w, r) for r in rngs):
                        return True
            return False
        if brute:
            choices = [[None] + cand[k] for k in keys]
            for combo in itertools.product(*choices):
                X = {k: w for k, w in zip(keys, combo) if w is not None}
                if not X or not any(closes(k, w) for k, w in X.items()):
                    continue
                allu = dict(U); allu.update(X)
                if consistent(run_d, allu, rels) and slots_with({d: X}) <= slots:
                    return "deployment %s: adding %r closes an exposure within %d slots (plan used %d)" % (d, X, slots, used)
        else:
            for k in keys:
                for w in cand[k]:
                    if closes(k, w):
                        allu = dict(U); allu[k] = w
                        if consistent(run_d, allu, rels) and slots_with({d: {k: w}}) <= slots:
                            return "deployment %s: adding %r closes an exposure within %d slots (plan used %d)" % (d, {k: w}, slots, used)
    return None

@p3("Q.4", "Q.1")
def plan_rule3_rule4_bruteforce_small():
    import random
    rnd = random.Random(2024)
    for trial in range(45):
        eco = rnd.choice(["plain", "wren"])
        nd = rnd.choice([1, 2])
        deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1 + i, "windows": list(range(7))} for i in range(1, nd + 1)]
        reset(deps)
        pk = ["pa", "pb", "pc", "pd"][:rnd.choice([3, 4])]
        vers = ["1.0.0", "1.5.0", "2.0.0", "3.0.0"][:rnd.choice([3, 4])]
        rels = {}; released = {}
        for p in pk:
            for v in vers:
                reqs = []
                for x in rnd.sample([y for y in pk if y != p], rnd.randrange(0, 3)):
                    a = rnd.choice([None, "1.0.0", "1.5.0", "2.0.0"]); b = rnd.choice([None, "2.0.0", "3.0.0"])
                    if a and b and vk(eco, a) >= vk(eco, b):
                        a = None
                    reqs.append(rq(x, a, b))
                st_ok(rl(eco, p, v, 0, reqs), 201)
                rels[(eco, p, vk(eco, v))] = reqs
            released[(eco, p)] = list(vers)
        advs = {}
        n_adv = rnd.randrange(2, 5)
        for i in range(n_adv):
            p = rnd.choice(pk)
            b = rnd.choice(["1.5.0", "2.0.0", "3.0.0"]); a = rnd.choice([None, "1.0.0"])
            if a and vk(eco, a) >= vk(eco, b):
                a = None
            st_ok(advx(eco, "A%d" % i, p, [R(a, b)], 10 + 10 * i), 201)
            advs.setdefault((eco, p), []).append([R(a, b)])
        running = {}
        for d in deps:
            ps = rnd.sample(pk, rnd.randrange(2, len(pk) + 1))
            running[d["deployment_id"]] = {(eco, p): rnd.choice(vers[:3]) for p in ps}
            st_ok(scanx(d["deployment_id"], [(eco, k[1], v) for k, v in running[d["deployment_id"]].items()], 1), 200)
        for slots, day in ((1, 7), (2, 8), (3, 9), (5, 10), (40, 11)):
            p = st_ok(plan(day, slots), 201)["plan"]
            label = "trial %d eco %s slots %d" % (trial, eco, slots)
            plan_ok(p, running, rels, label)
            ok(slot_count(p["upgrades"]) <= slots, "%s: slot count %d" % (label, slot_count(p["upgrades"])))
            for u in p["upgrades"]:
                ok(u["version"] in released[(u["ecosystem"], u["package"])], "%s: unreleased version" % label)
            v = rule4_violation(p, running, rels, released, advs, slots, brute=True)
            ok(v is None, "%s: rule 4 violated: %s; plan=%r" % (label, v, p["upgrades"]))

@p3("Q.5", slow=True)
def plan_rule3_rule4_medium_random():
    import random
    rnd = random.Random(77)
    from concurrent.futures import ThreadPoolExecutor
    for eco in ("plain", "wren"):
        deps = [{"deployment_id": "dep%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(40)]
        reset(deps)
        pk = ["pkg%02d" % i for i in range(40)]
        vers = ["1.%d.0" % j for j in range(12)]
        rels = {}; released = {}
        jobs = []
        for pi, p in enumerate(pk):
            for v in vers:
                reqs = []
                if pi:
                    for x in rnd.sample(pk[:pi], min(pi, rnd.randrange(0, 4))):
                        a = rnd.randrange(0, 8); b = rnd.randrange(a + 1, 13)
                        reqs.append(rq(x, "1.%d.0" % a, "1.%d.0" % b) if rnd.random() < .7 else rq(x))
                jobs.append({"ecosystem": eco, "package": p, "version": v, "day": 0, "requires": reqs})
                rels[(eco, p, vk(eco, v))] = reqs
            released[(eco, p)] = list(vers)
        with ThreadPoolExecutor(30) as ex:
            res = list(ex.map(lambda b: call("POST", "/releases", b, F), jobs))
        ok(all(r[0] == 201 for r in res), "releases")
        advs = {}
        jobs = []
        for i in range(120):
            p = rnd.choice(pk); a = rnd.randrange(0, 9); b = rnd.randrange(a + 1, 12)
            advs.setdefault((eco, p), []).append([R("1.%d.0" % a, "1.%d.0" % b)])
            jobs.append({"advisory_id": "adv%03d" % i, "ecosystem": eco, "package": p, "ranges": [R("1.%d.0" % a, "1.%d.0" % b)], "severity": rnd.randrange(0, 101), "likelihood": 1, "day": 0})
        with ThreadPoolExecutor(30) as ex:
            res = list(ex.map(lambda b: call("POST", "/advisories", b, F), jobs))
        ok(all(r[0] == 201 for r in res), "advisories")
        running = {}
        scans = []
        for d in deps:
            ps = sorted(rnd.sample(pk, 12))
            m = {(eco, p): "1.%d.0" % rnd.randrange(0, 12) for p in ps}
            running[d["deployment_id"]] = m
            scans.append((d["deployment_id"], {"day": 1, "packages": [{"ecosystem": eco, "package": k[1], "version": v} for k, v in m.items()]}))
        with ThreadPoolExecutor(30) as ex:
            res = list(ex.map(lambda a: call("POST", "/deployments/%s/scans" % a[0], a[1], S), scans))
        ok(all(r[0] == 200 for r in res), "scans")
        for slots, day in ((1000, 7), (30, 8), (200, 9)):
            pl = plan(day, slots)
            ok(run.LAST_MS[0] < 1000, "%s plan slots=%d took %.0f ms" % (eco, slots, run.LAST_MS[0]))
            p = st_ok(pl, 201)["plan"]
            label = "%s medium slots %d" % (eco, slots)
            plan_ok(p, running, rels, label)
            ok(slot_count(p["upgrades"]) <= slots)
            v = rule4_violation(p, running, rels, released, advs, slots, brute=False)
            ok(v is None, "%s: rule 4 violated (singleton addition): %s" % (label, v))

if __name__ == "__main__":
    sys.exit(run.main())
