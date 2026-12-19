"""Spec-derived unit tests for stage-1/validation.py and stage-1/domain.py."""

import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest

STAGE1_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE1_DIR not in sys.path:
    sys.path.insert(0, STAGE1_DIR)

import domain
import validation
from domain import ApiError, Domain


def make_reset_cfg(teams=None, deployments=None):
    if teams is None:
        teams = [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ]
    if deployments is None:
        deployments = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
        ]
    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def check_plan_invariants(d: Domain, day: int, slots: int, resp: dict):
    """Assert Spec §1 Rules 3 & 4 and response structure for any plan."""
    plan = resp["plan"]
    assert plan["day"] == day
    assert plan["slots"] == slots
    upgrades = plan["upgrades"]
    assert len(upgrades) <= slots
    seen_pairs = set()
    for u in upgrades:
        dep_id, pkg, target_ver = u["deployment_id"], u["package"], u["version"]
        pair = (dep_id, pkg)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)
        dep = d._deployments[dep_id]
        assert (day % 7) in dep.window_set, f"{dep_id} not in window on day {day}"
        assert pkg in dep.packages, f"{dep_id} does not run {pkg}"
        assert (pkg, target_ver) in d._releases_set, f"{pkg}@{target_ver} not released"
        curr_t = dep.packages[pkg][1]
        target_t = validation.parse_version(target_ver)
        assert target_t > curr_t, f"{target_ver} not newer than {dep.packages[pkg][0]}"
        # Verify it closes at least one open exposure on (dep_id, pkg).
        open_on_pkg = [
            d._advisories[aid]
            for aid in d._dep_exposures[dep_id]
            if d._advisories[aid].package == pkg
        ]
        assert any(not adv.matches(target_t) for adv in open_on_pkg), (
            f"upgrade {u} closes no open exposure"
        )

    # Rule 4: if len(upgrades) < slots, no further allowed upgrade closes an open exposure.
    if len(upgrades) < slots:
        for dep_id, dep in d._deployments.items():
            if (day % 7) not in dep.window_set:
                continue
            for pkg, (_, curr_t) in dep.packages.items():
                if (dep_id, pkg) in seen_pairs:
                    continue
                open_on_pkg = [
                    d._advisories[aid]
                    for aid in d._dep_exposures[dep_id]
                    if d._advisories[aid].package == pkg
                ]
                if not open_on_pkg:
                    continue
                for ver_t, _ in d._pkg_releases.get(pkg, ()):
                    if ver_t > curr_t and any(not adv.matches(ver_t) for adv in open_on_pkg):
                        raise AssertionError(
                            f"Rule 4 violated: ({dep_id}, {pkg}) could upgrade to {ver_t}"
                        )


class TestImports(unittest.TestCase):
    def test_either_import_order(self):
        for stmt in ("import domain, validation", "import validation, domain"):
            proc = subprocess.run(
                [sys.executable, "-c", stmt],
                cwd=STAGE1_DIR,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


class TestValidation(unittest.TestCase):
    def assert422(self, fn, *args):
        with self.assertRaises(ApiError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_versions(self):
        self.assertEqual(validation.parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(validation.parse_version("1.9.0"), (1, 9, 0))
        self.assertEqual(validation.parse_version("1.10.0"), (1, 10, 0))
        self.assertGreater(
            validation.parse_version("1.10.0"), validation.parse_version("1.9.0")
        )
        self.assertEqual(
            validation.parse_version("999999999.0.123456789"),
            (999999999, 0, 123456789),
        )
        bad = [
            "",
            "1.0",
            "1.0.0.0",
            "01.0.0",
            "1.00.0",
            "1.0.01",
            "1000000000.0.0",
            "-1.0.0",
            "+1.0.0",
            "1.0.0-alpha",
            " 1.0.0",
            "1.0.0 ",
            "1.0.0\n",
            "١.0.0",
            None,
            100,
            True,
        ]
        for v in bad:
            self.assert422(validation.parse_version, v)

    def test_package_and_id_names(self):
        self.assertEqual(validation.validate_package("a"), "a")
        self.assertEqual(validation.validate_package("0"), "0")
        self.assertEqual(validation.validate_package("a" + "-b" * 31 + "c"), "a" + "-b" * 31 + "c")
        for bad_pkg in ["", "-a", "A", "lib_z", "lib.z", "a" * 65, "libz\n", 123]:
            self.assert422(validation.validate_package, bad_pkg)

        self.assertEqual(validation.validate_id("A1_b.c:d-9"), "A1_b.c:d-9")
        self.assertEqual(validation.validate_id("x" * 64), "x" * 64)
        for bad_id in ["", "a/b", "a b", "x" * 65, "id\n", None]:
            self.assert422(validation.validate_id, bad_id)

    def test_validate_reset(self):
        cfg = make_reset_cfg()
        out = validation.validate_reset(cfg)
        self.assertEqual(out, cfg)
        self.assertIsNot(out, cfg)

        # Empty teams and deployments allowed.
        empty_cfg = make_reset_cfg(teams=[], deployments=[])
        self.assertEqual(validation.validate_reset(empty_cfg), empty_cfg)

        # Unknown field at top level, team, deployment.
        c = copy.deepcopy(cfg)
        c["extra"] = 1
        self.assert422(validation.validate_reset, c)

        c = copy.deepcopy(cfg)
        c["teams"][0]["extra"] = 1
        self.assert422(validation.validate_reset, c)

        c = copy.deepcopy(cfg)
        c["deployments"][0]["extra"] = 1
        self.assert422(validation.validate_reset, c)

        # Duplicate tokens (across roles and teams).
        c = copy.deepcopy(cfg)
        c["ops_token"] = c["feed_token"]
        self.assert422(validation.validate_reset, c)

        c = copy.deepcopy(cfg)
        c["teams"][1]["token"] = c["scanner_token"]
        self.assert422(validation.validate_reset, c)

        # Empty token.
        c = copy.deepcopy(cfg)
        c["feed_token"] = ""
        self.assert422(validation.validate_reset, c)

        # Duplicate team_id / deployment_id / unlisted team_id.
        c = copy.deepcopy(cfg)
        c["teams"][1]["team_id"] = "t1"
        self.assert422(validation.validate_reset, c)

        c = copy.deepcopy(cfg)
        c["deployments"][1]["deployment_id"] = "d1"
        self.assert422(validation.validate_reset, c)

        c = copy.deepcopy(cfg)
        c["deployments"][0]["team_id"] = "t999"
        self.assert422(validation.validate_reset, c)

        # Criticality and windows boundaries & bools.
        for bad_crit in [0, 6, True, False, 3.0, "3", None]:
            c = copy.deepcopy(cfg)
            c["deployments"][0]["criticality"] = bad_crit
            self.assert422(validation.validate_reset, c)

        for bad_win in [[], [0, 0], [-1], [7], [True], [1.0], "0"]:
            c = copy.deepcopy(cfg)
            c["deployments"][0]["windows"] = bad_win
            self.assert422(validation.validate_reset, c)

    def test_validate_release_exploited_plan(self):
        self.assertEqual(
            validation.validate_release({"package": "libz", "version": "1.2.0", "day": 0}),
            {"package": "libz", "version": "1.2.0", "day": 0},
        )
        self.assert422(
            validation.validate_release, {"package": "libz", "version": "1.2.0", "day": -1}
        )
        self.assert422(
            validation.validate_release, {"package": "libz", "version": "1.2.0", "day": True}
        )
        self.assert422(
            validation.validate_release,
            {"package": "libz", "version": "1.2.0", "day": 0, "x": 1},
        )

        self.assertEqual(validation.validate_exploited({"day": 5}), {"day": 5})
        self.assert422(validation.validate_exploited, {"day": 5, "extra": 1})
        self.assert422(validation.validate_exploited, {})

        self.assertEqual(validation.validate_plan({"day": 0, "slots": 0}), {"day": 0, "slots": 0})
        self.assertEqual(
            validation.validate_plan({"day": 7, "slots": 1000}), {"day": 7, "slots": 1000}
        )
        self.assert422(validation.validate_plan, {"day": 7, "slots": -1})
        self.assert422(validation.validate_plan, {"day": 7, "slots": 1001})
        self.assert422(validation.validate_plan, {"day": 7, "slots": False})

    def test_validate_advisory(self):
        base = {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 3,
        }
        self.assertEqual(validation.validate_advisory(base), base)

        # Both null, single null, and 10 ranges allowed.
        c = copy.deepcopy(base)
        c["ranges"] = [{"introduced": None, "fixed": None}] * 10
        self.assertEqual(len(validation.validate_advisory(c)["ranges"]), 10)

        # 0 ranges or 11 ranges rejected.
        c = copy.deepcopy(base)
        c["ranges"] = []
        self.assert422(validation.validate_advisory, c)
        c["ranges"] = [{"introduced": None, "fixed": None}] * 11
        self.assert422(validation.validate_advisory, c)

        # introduced >= fixed (including numeric 1.10.0 > 1.9.0).
        for intro, fixed in [("1.2.0", "1.2.0"), ("1.10.0", "1.9.0")]:
            c = copy.deepcopy(base)
            c["ranges"] = [{"introduced": intro, "fixed": fixed}]
            self.assert422(validation.validate_advisory, c)

        # Missing fixed or extra field in range.
        c = copy.deepcopy(base)
        c["ranges"] = [{"introduced": "1.0.0"}]
        self.assert422(validation.validate_advisory, c)
        c["ranges"] = [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}]
        self.assert422(validation.validate_advisory, c)

        # Severity & likelihood boundaries.
        for bad_sev in [-1, 101, True, 50.0]:
            c = copy.deepcopy(base)
            c["severity"] = bad_sev
            self.assert422(validation.validate_advisory, c)
        for bad_lik in [-1, 1001, False, 10.0]:
            c = copy.deepcopy(base)
            c["likelihood"] = bad_lik
            self.assert422(validation.validate_advisory, c)

    def test_validate_scan_and_change(self):
        self.assertEqual(
            validation.validate_scan({"day": 0, "packages": []}),
            {"day": 0, "packages": []},
        )
        # Duplicate package in scan rejected.
        self.assert422(
            validation.validate_scan,
            {
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.1.0"},
                ],
            },
        )
        # Extra field inside package item.
        self.assert422(
            validation.validate_scan,
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
        )

        # Change requires at least one of criticality or windows.
        self.assert422(validation.validate_change, {"day": 5})
        self.assert422(validation.validate_change, {"day": 5, "criticality": None})
        self.assert422(validation.validate_change, {"day": 5, "windows": None})
        self.assertEqual(
            validation.validate_change({"day": 5, "criticality": 1}),
            {"day": 5, "criticality": 1},
        )
        self.assertEqual(
            validation.validate_change({"day": 5, "windows": [6, 0]}),
            {"day": 5, "windows": [6, 0]},
        )


class TestDomainLifecycleAndWeights(unittest.TestCase):
    def setUp(self):
        self.d = Domain()
        self.d.reset(validation.validate_reset(make_reset_cfg()))

    def test_releases_and_scans_atomicity(self):
        # Before first scan, last_scan_day is None and packages is [].
        dep = self.d.get_deployment("d1")["deployment"]
        self.assertIsNone(dep["last_scan_day"])
        self.assertEqual(dep["packages"], [])

        self.d.release({"package": "libb", "version": "1.0.0", "day": 1})
        self.d.release({"package": "liba", "version": "2.0.0", "day": 1})
        with self.assertRaises(ApiError) as ctx:
            self.d.release({"package": "liba", "version": "2.0.0", "day": 5})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_released"))
        self.assertEqual(self.d.day, 1)  # atomic: day did not advance

        # Scan with one valid and one unreleased package fails atomically.
        with self.assertRaises(ApiError) as ctx:
            self.d.scan(
                "d1",
                {
                    "day": 10,
                    "packages": [
                        {"package": "libb", "version": "1.0.0"},
                        {"package": "liba", "version": "9.9.9"},
                    ],
                },
            )
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "unknown_release"))
        self.assertEqual(self.d.day, 1)
        self.assertIsNone(self.d.get_deployment("d1")["deployment"]["last_scan_day"])

        # Valid scan returns packages sorted by package name.
        res = self.d.scan(
            "d1",
            {
                "day": 4,
                "packages": [
                    {"package": "libb", "version": "1.0.0"},
                    {"package": "liba", "version": "2.0.0"},
                ],
            },
        )
        self.assertEqual(
            res["deployment"]["packages"],
            [
                {"package": "liba", "version": "2.0.0"},
                {"package": "libb", "version": "1.0.0"},
            ],
        )
        self.assertEqual(res["deployment"]["last_scan_day"], 4)
        self.assertEqual(self.d.day, 4)

    def test_exposure_open_close_reopen_and_sla_boundaries(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            self.d.release({"package": "libz", "version": v, "day": 0})
        # Advisory published BEFORE any release for pkg2 is allowed.
        self.d.advisory(
            {
                "advisory_id": "A-future",
                "package": "pkg2",
                "ranges": [{"introduced": None, "fixed": None}],
                "severity": 0,
                "likelihood": 0,
                "day": 0,
            }
        )
        # SLA boundary advisories on libz.
        for aid, sev in [("S90", 90), ("S89", 89), ("S70", 70), ("S69", 69), ("S40", 40), ("S39", 39)]:
            self.d.advisory(
                {
                    "advisory_id": aid,
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": sev,
                    "likelihood": 50,
                    "day": 2,
                }
            )
        # Scan d1 with 1.0.0 on day 4 -> opens all 6 advisories.
        self.d.scan("d1", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual(exps["S90"]["fix_by"], 4 + 7)
        self.assertEqual(exps["S89"]["fix_by"], 4 + 30)
        self.assertEqual(exps["S70"]["fix_by"], 4 + 30)
        self.assertEqual(exps["S69"]["fix_by"], 4 + 90)
        self.assertEqual(exps["S40"]["fix_by"], 4 + 90)
        self.assertEqual(exps["S39"]["fix_by"], 4 + 180)

        # Advisory published while deployment ALREADY runs in-range opens on publish day.
        self.d.advisory(
            {
                "advisory_id": "A-pub",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                "severity": 100,
                "likelihood": 500,
                "day": 6,
            }
        )
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual(exps["A-pub"]["opened_day"], 6)
        self.assertEqual(exps["A-pub"]["fix_by"], 13)

        # Scan d1 with 1.1.0 (still in-range!) on day 10 -> keeps original opened_day/fix_by, updates version.
        self.d.scan("d1", {"day": 10, "packages": [{"package": "libz", "version": "1.1.0"}]})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual(exps["S90"]["opened_day"], 4)
        self.assertEqual(exps["S90"]["fix_by"], 11)
        self.assertEqual(exps["S90"]["version"], "1.1.0")
        self.assertFalse(exps["S90"]["overdue"])

        # At day 11 == fix_by: still NOT overdue.
        self.d.plan({"day": 11, "slots": 0})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertFalse(exps["S90"]["overdue"])

        # At day 12 > fix_by: overdue becomes True.
        self.d.plan({"day": 12, "slots": 0})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertTrue(exps["S90"]["overdue"])

        # Scan d1 with 1.2.0 (exact fixed boundary -> outside half-open [1.0.0, 1.2.0)) -> closes all!
        self.d.scan("d1", {"day": 15, "packages": [{"package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.d.exposures(None, "d1", None, None)["exposures"], [])

        # Re-scan with 1.0.0 on day 20 -> NEW exposure with opened_day=20, fix_by=27.
        self.d.scan("d1", {"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual(exps["S90"]["opened_day"], 20)
        self.assertEqual(exps["S90"]["fix_by"], 27)
        self.assertFalse(exps["S90"]["overdue"])

        # Empty scan removes all packages and closes all exposures.
        self.d.scan("d1", {"day": 21, "packages": []})
        self.assertEqual(self.d.exposures(None, "d1", None, None)["exposures"], [])

    def test_weights_changes_exploited_and_summary(self):
        self.d.release({"package": "libz", "version": "1.0.0", "day": 0})
        self.d.advisory(
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 90,
                "likelihood": 100,
                "day": 0,
            }
        )
        self.d.advisory(
            {
                "advisory_id": "A0",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 0,
                "likelihood": 100,
                "day": 0,
            }
        )
        self.d.scan("d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # d1 crit=3, A1 sev=90 (fix_by=7), A0 sev=0 (fix_by=180).
        self.assertEqual(
            self.d.summary(),
            {"day": 0, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 270},
        )

        # Flag A1 exploited on day 5 -> weight = 3 * 90 * 10 = 2700; fix_by unchanged (7).
        self.d.exploited("A1", {"day": 5})
        with self.assertRaises(ApiError) as ctx:
            self.d.exploited("A1", {"day": 6})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_exploited"))
        self.assertEqual(
            self.d.summary(),
            {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 2700},
        )

        # Change d1 criticality to 5 on day 8 (> fix_by=7!) -> fix_by stays 7, overdue=1, weight=5*90*10*5=22500.
        self.d.change("d1", {"day": 8, "criticality": 5})
        self.assertEqual(self.d._deployments["d1"].criticality_on(7), 3)
        self.assertEqual(self.d._deployments["d1"].criticality_on(8), 5)
        self.assertEqual(
            self.d.summary(),
            {"day": 8, "open_exposures": 2, "overdue": 1, "exploited_open": 1, "risk": 22500},
        )
        exp_a1 = [
            e for e in self.d.exposures(None, "d1", None, None)["exposures"] if e["advisory_id"] == "A1"
        ][0]
        self.assertEqual(exp_a1["fix_by"], 7)
        self.assertTrue(exp_a1["overdue"])
        self.assertTrue(exp_a1["exploited"])


class TestExposuresPaginationAndScoping(unittest.TestCase):
    def setUp(self):
        self.d = Domain()
        self.d.reset(validation.validate_reset(make_reset_cfg()))
        self.d.release({"package": "libz", "version": "1.0.0", "day": 0})
        for aid in ("A1", "A2", "A10"):
            self.d.advisory(
                {
                    "advisory_id": aid,
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                }
            )
        self.d.scan("d1", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.d.scan("d2", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})

    def test_ordering_pagination_and_scoping(self):
        # Character-by-character ordering: A1 < A10 < A2.
        full = self.d.exposures(None, None, None, None)
        keys = [(e["deployment_id"], e["advisory_id"]) for e in full["exposures"]]
        self.assertEqual(
            keys,
            [
                ("d1", "A1"),
                ("d1", "A10"),
                ("d1", "A2"),
                ("d2", "A1"),
                ("d2", "A10"),
                ("d2", "A2"),
            ],
        )
        self.assertFalse(full["has_more"])

        # Paginate with limit=2 across entire set.
        collected = []
        after = None
        pages = 0
        while True:
            res = self.d.exposures(None, None, "2", after)
            pages += 1
            collected.extend((e["deployment_id"], e["advisory_id"]) for e in res["exposures"])
            if not res["has_more"]:
                break
            last = res["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        self.assertEqual(collected, keys)
        self.assertEqual(pages, 3)  # exact multiple: 6 / 2 = 3, last page has_more=False

        # Team t1 sees only d1; asking for d2 returns 404.
        t1_res = self.d.exposures("t1", None, None, None)
        self.assertEqual(len(t1_res["exposures"]), 3)
        self.assertTrue(all(e["deployment_id"] == "d1" for e in t1_res["exposures"]))
        with self.assertRaises(ApiError) as ctx:
            self.d.exposures("t1", "d2", None, None)
        self.assertEqual(ctx.exception.status, 404)

        # Invalid limit / after returns 422 even if deployment_id is unknown.
        for bad_lim in ("0", "-1", "501", "", "10.0", "+1", " 1", "abc", False):
            with self.assertRaises(ApiError) as ctx:
                self.d.exposures(None, "unknown", bad_lim, None)
            self.assertEqual(ctx.exception.status, 422)

        for bad_after in ("", "d1", "d1/", "/A1", "d1/A1/extra", "d1/bad id"):
            with self.assertRaises(ApiError) as ctx:
                self.d.exposures(None, "unknown", "10", bad_after)
            self.assertEqual(ctx.exception.status, 422)

        # Valid after pointing to a non-existent/closed pair works cleanly.
        res = self.d.exposures(None, None, "10", "d1/A15")
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in res["exposures"]],
            [("d1", "A2"), ("d2", "A1"), ("d2", "A10"), ("d2", "A2")],
        )


class TestPlannerRulesAndOptimization(unittest.TestCase):
    def test_smart_version_avoids_trap_and_closes_all(self):
        d = Domain()
        d.reset(
            validation.validate_reset(
                make_reset_cfg(
                    deployments=[
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0]}
                    ]
                )
            )
        )
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            d.release({"package": "libz", "version": v, "day": 0})
        # A1 affects [1.0.0, 1.1.0), A2 affects [1.0.0, 1.2.0), A3 trap affects [1.1.0, 1.2.0).
        d.advisory(
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 60,
                "likelihood": 100,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "A3",
                "package": "libz",
                "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}],
                "severity": 100,
                "likelihood": 900,
                "day": 0,
            }
        )
        d.scan("d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        resp = d.plan({"day": 0, "slots": 5})
        check_plan_invariants(d, 0, 5, resp)
        # Must pick 1.3.0 (newest clean release outside A1, A2, and A3), not 1.1.0!
        self.assertEqual(
            resp["plan"]["upgrades"],
            [{"deployment_id": "d1", "package": "libz", "version": "1.3.0"}],
        )
        # Plan does NOT mutate what d1 runs (Rule 1).
        self.assertEqual(
            d.get_deployment("d1")["deployment"]["packages"],
            [{"package": "libz", "version": "1.0.0"}],
        )
        # Second plan on same day -> 409 already_planned.
        with self.assertRaises(ApiError) as ctx:
            d.plan({"day": 0, "slots": 1})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_planned"))

    def test_rule4_includes_negative_delta_and_zero_sev_when_slots_available(self):
        d = Domain()
        d.reset(
            validation.validate_reset(
                make_reset_cfg(
                    deployments=[
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
                    ]
                )
            )
        )
        for pkg in ("pkg-good", "pkg-trap", "pkg-zero", "pkg-unfixable"):
            d.release({"package": pkg, "version": "1.0.0", "day": 0})
            d.release({"package": pkg, "version": "2.0.0", "day": 0})
        # pkg-good: closes sev 50, clean on 2.0.0
        d.advisory(
            {
                "advisory_id": "AG",
                "package": "pkg-good",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            }
        )
        # pkg-trap: 2.0.0 closes sev 10 but opens sev 90 -> negative net delta, still closes AG-like!
        d.advisory(
            {
                "advisory_id": "AT1",
                "package": "pkg-trap",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 10,
                "likelihood": 0,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "AT2",
                "package": "pkg-trap",
                "ranges": [{"introduced": "2.0.0", "fixed": None}],
                "severity": 90,
                "likelihood": 500,
                "day": 0,
            }
        )
        # pkg-zero: closes sev 0 exposure
        d.advisory(
            {
                "advisory_id": "AZ",
                "package": "pkg-zero",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 0,
                "likelihood": 0,
                "day": 0,
            }
        )
        # pkg-unfixable: affects all versions >= 1.0.0 (2.0.0 does NOT close it)
        d.advisory(
            {
                "advisory_id": "AU",
                "package": "pkg-unfixable",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 95,
                "likelihood": 900,
                "day": 0,
            }
        )
        d.scan(
            "d1",
            {
                "day": 0,
                "packages": [
                    {"package": "pkg-good", "version": "1.0.0"},
                    {"package": "pkg-trap", "version": "1.0.0"},
                    {"package": "pkg-zero", "version": "1.0.0"},
                    {"package": "pkg-unfixable", "version": "1.0.0"},
                ],
            },
        )
        # With 1 slot: must pick pkg-good.
        d_one = copy.deepcopy(d)
        r1 = d_one.plan({"day": 0, "slots": 1})
        check_plan_invariants(d_one, 0, 1, r1)
        self.assertEqual([u["package"] for u in r1["plan"]["upgrades"]], ["pkg-good"])

        # With 10 slots: must pick pkg-good, pkg-zero, pkg-trap (in that order) and NOT pkg-unfixable!
        r10 = d.plan({"day": 0, "slots": 10})
        check_plan_invariants(d, 0, 10, r10)
        self.assertEqual(
            [u["package"] for u in r10["plan"]["upgrades"]],
            ["pkg-good", "pkg-zero", "pkg-trap"],
        )

    def test_window_gap_and_quarter_loss_beats_baseline(self):
        """Simulate a 60-day quarter and verify our planner strictly beats §14 baseline."""
        rng = random.Random(42)
        teams = [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(4)]
        deployments = []
        for i in range(24):
            # Mix of weekly-only windows and frequent windows.
            win = [i % 7] if i % 2 == 0 else [(i % 7), (i + 1) % 7, (i + 2) % 7, (i + 3) % 7]
            deployments.append(
                {
                    "deployment_id": f"d{i:02d}",
                    "team_id": f"t{i % 4}",
                    "criticality": rng.randint(1, 5),
                    "windows": sorted(set(win)),
                }
            )
        cfg = make_reset_cfg(teams=teams, deployments=deployments)

        def run_baseline_plan(dom: Domain, day: int, slots: int) -> list[dict]:
            dow = day % 7
            rows = []
            for (dep_id, adv_id), exp in dom._open_exposures.items():
                dep = dom._deployments[dep_id]
                if dow not in dep.window_set:
                    continue
                adv = dom._advisories[adv_id]
                curr_t = dep.packages[adv.package][1]
                target = None
                for ver_t, ver_s in dom._pkg_releases.get(adv.package, ()):
                    if ver_t > curr_t and not adv.matches(ver_t):
                        target = ver_s
                        break
                if target is None:
                    continue
                w = domain._exposure_weight(dep.criticality_on(day), adv, exp, day)
                rows.append((-w, dep_id, adv_id, adv.package, target))
            rows.sort()
            chosen = []
            seen = set()
            for _, dep_id, _, pkg, target in rows:
                if len(chosen) >= slots:
                    break
                if (dep_id, pkg) in seen:
                    continue
                seen.add((dep_id, pkg))
                chosen.append({"deployment_id": dep_id, "package": pkg, "version": target})
            return chosen

        # Generate deterministic scenario: 8 packages, 6 versions each, multiple overlapping advisories.
        pkgs = [f"pkg{i}" for i in range(8)]
        versions = [f"1.{v}.0" for v in range(6)]
        init_scans = {
            dep["deployment_id"]: [
                {"package": p, "version": versions[rng.randint(0, 2)]}
                for p in rng.sample(pkgs, 4)
            ]
            for dep in deployments
        }
        advisories = []
        for idx in range(30):
            pkg = pkgs[idx % len(pkgs)]
            lo = rng.randint(0, 3)
            hi = rng.randint(lo + 1, 5)
            advisories.append(
                {
                    "advisory_id": f"A{idx:02d}",
                    "package": pkg,
                    "ranges": [{"introduced": versions[lo], "fixed": versions[hi]}],
                    "severity": rng.choice([30, 55, 75, 95]),
                    "likelihood": rng.choice([50, 300, 800]),
                    "day": rng.randint(0, 35),
                }
            )
        advisories.sort(key=lambda a: (a["day"], a["advisory_id"]))
        exploits = [
            (a["advisory_id"], a["day"] + rng.randint(2, 12))
            for a in advisories
            if a["likelihood"] >= 300 and rng.random() < 0.5
        ]

        def simulate(use_smart: bool) -> int:
            dom = Domain()
            dom.reset(validation.validate_reset(cfg))
            for p in pkgs:
                for v in versions:
                    dom.release({"package": p, "version": v, "day": 0})
            for dep_id, pkg_list in sorted(init_scans.items()):
                dom.scan(dep_id, {"day": 0, "packages": pkg_list})
            adv_by_day = {}
            for a in advisories:
                adv_by_day.setdefault(a["day"], []).append(a)
            exp_by_day = {}
            for aid, eday in exploits:
                exp_by_day.setdefault(eday, []).append(aid)

            total_loss = 0
            for day in range(60):
                for a in adv_by_day.get(day, ()):
                    dom.advisory(a)
                for aid in exp_by_day.get(day, ()):
                    if dom.has_advisory(aid):
                        dom.exploited(aid, {"day": day})
                slots = 3
                if use_smart:
                    resp = dom.plan({"day": day, "slots": slots})
                    check_plan_invariants(dom, day, slots, resp)
                    upgrades = resp["plan"]["upgrades"]
                else:
                    upgrades = run_baseline_plan(dom, day, slots)
                    dom.day = max(dom.day, day)
                # Apply planned upgrades via scanner on the same day.
                by_dep = {}
                for u in upgrades:
                    by_dep.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                for dep_id, changes in sorted(by_dep.items()):
                    cur = dom.get_deployment(dep_id)["deployment"]["packages"]
                    updated = [
                        {"package": p["package"], "version": changes.get(p["package"], p["version"])}
                        for p in cur
                    ]
                    dom.scan(dep_id, {"day": day, "packages": updated})
                total_loss += dom.summary()["risk"]
            return total_loss

        smart_loss = simulate(use_smart=True)
        base_loss = simulate(use_smart=False)
        self.assertLess(smart_loss, base_loss, f"smart={smart_loss} not < base={base_loss}")

    def test_multi_range_downgrade_slots0_and_fix_by_cliff(self):
        d = Domain()
        d.reset(
            validation.validate_reset(
                make_reset_cfg(
                    deployments=[
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [3]},
                        {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [3]},
                    ]
                )
            )
        )
        for v in ("1.0.0", "1.2.0", "1.5.0", "2.0.0", "2.2.0"):
            d.release({"package": "libm", "version": v, "day": 0})
        # Two disjoint ranges: [1.0.0, 1.5.0) and [2.0.0, null)
        d.advisory(
            {
                "advisory_id": "AM",
                "package": "libm",
                "ranges": [
                    {"introduced": "1.0.0", "fixed": "1.5.0"},
                    {"introduced": "2.0.0", "fixed": None},
                ],
                "severity": 50,
                "likelihood": 0,
                "day": 0,
            }
        )
        # d1 starts at 1.2.0 -> exposed (opened_day=0, fix_by=90).
        d.scan("d1", {"day": 0, "packages": [{"package": "libm", "version": "1.2.0"}]})
        # On day 3 (3 % 7 == 3), only clean newer version is 1.5.0 (2.0.0/2.2.0 are in range 2!).
        p3 = d.plan({"day": 3, "slots": 5})
        check_plan_invariants(d, 3, 5, p3)
        self.assertEqual(
            p3["plan"]["upgrades"],
            [{"deployment_id": "d1", "package": "libm", "version": "1.5.0"}],
        )
        # Jumping directly from range 1 (1.2.0) to range 2 (2.2.0) keeps exposure continuously open.
        d.scan("d1", {"day": 5, "packages": [{"package": "libm", "version": "2.2.0"}]})
        exp = d.exposures(None, "d1", None, None)["exposures"][0]
        self.assertEqual(exp["opened_day"], 0)
        self.assertEqual(exp["fix_by"], 90)
        self.assertEqual(exp["version"], "2.2.0")

        # Now d1 is at 2.2.0 (latest, inside [2.0.0, null)); 1.5.0 is clean but OLDER -> no downgrade!
        p10 = d.plan({"day": 10, "slots": 5})
        check_plan_invariants(d, 10, 5, p10)
        self.assertEqual(p10["plan"]["upgrades"], [])

        # slots == 0 still consumes the day's plan slot.
        p11 = d.plan({"day": 11, "slots": 0})
        self.assertEqual(p11["plan"]["upgrades"], [])
        with self.assertRaises(ApiError) as ctx:
            d.plan({"day": 11, "slots": 1})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_planned"))

        # Multiple criticality changes on same day + windows-only change.
        d.change("d2", {"day": 12, "criticality": 4})
        d.change("d2", {"day": 12, "criticality": 2})
        d.change("d2", {"day": 13, "windows": [3]})
        self.assertEqual(d._deployments["d2"].criticality_on(11), 1)
        self.assertEqual(d._deployments["d2"].criticality_on(12), 2)
        self.assertEqual(d.get_deployment("d2")["deployment"]["criticality"], 2)
        self.assertEqual(d.get_deployment("d2")["deployment"]["windows"], [3])

        # Fix-by cliff anticipation over a 7-day window gap.
        d2 = Domain()
        d2.reset(
            validation.validate_reset(
                make_reset_cfg(
                    deployments=[
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [3]},
                        {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [3]},
                    ]
                )
            )
        )
        for pkg in ("p1", "p2"):
            d2.release({"package": pkg, "version": "1.0.0", "day": 0})
            d2.release({"package": pkg, "version": "2.0.0", "day": 0})
        # A1 sev=90 on day 3 -> fix_by=10 (cliff hits day 11..16 inside 7-day gap!).
        d2.advisory(
            {
                "advisory_id": "A1",
                "package": "p1",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90,
                "likelihood": 0,
                "day": 3,
            }
        )
        # A2 sev=100 on day 10 -> fix_by=17 (no overdue day during days 10..16!).
        d2.advisory(
            {
                "advisory_id": "A2",
                "package": "p2",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 100,
                "likelihood": 0,
                "day": 10,
            }
        )
        d2.scan("d1", {"day": 3, "packages": [{"package": "p1", "version": "1.0.0"}]})
        d2.scan("d2", {"day": 10, "packages": [{"package": "p2", "version": "1.0.0"}]})
        # On day 10 (10 % 7 == 3), d1's weight today is 90 < d2's 100,
        # but over days 10..16 d1 costs 90*(1 + 6*5) = 2790 vs d2's 100*7 = 700!
        p_cliff = d2.plan({"day": 10, "slots": 1})
        check_plan_invariants(d2, 10, 1, p_cliff)
        self.assertEqual(p_cliff["plan"]["upgrades"][0]["deployment_id"], "d1")


class TestDeterminismPerformanceAndServerIntegration(unittest.TestCase):
    def test_exact_replay_determinism(self):
        def run_seq():
            d = Domain()
            d.reset(validation.validate_reset(make_reset_cfg()))
            for v in ("1.0.0", "1.1.0", "1.2.0"):
                d.release({"package": "libz", "version": v, "day": 0})
            d.advisory(
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 80,
                    "likelihood": 200,
                    "day": 1,
                }
            )
            d.scan("d1", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]})
            d.scan("d2", {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]})
            d.exploited("A1", {"day": 3})
            p = d.plan({"day": 3, "slots": 5})
            return json.dumps(
                {
                    "plan": p,
                    "summary": d.summary(),
                    "exposures": d.exposures(None, None, None, None),
                    "d1": d.get_deployment("d1"),
                    "a1": d.get_advisory("A1"),
                },
                sort_keys=True,
            )

        self.assertEqual(run_seq(), run_seq())

    def test_determinism_and_max_scale_latency(self):
        rng = random.Random(7)
        teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20:02d}",
                "criticality": (i % 5) + 1,
                "windows": [i % 7, (i + 3) % 7],
            }
            for i in range(300)
        ]
        cfg = validation.validate_reset(make_reset_cfg(teams=teams, deployments=deployments))

        d = Domain()
        d.reset(cfg)
        pkgs = [f"pkg-{i:03d}" for i in range(100)]
        for p in pkgs:
            for v in range(30):
                d.release({"package": p, "version": f"1.{v}.0", "day": 0})
        for i in range(600):
            p = pkgs[i % 100]
            lo = rng.randint(0, 20)
            hi = rng.randint(lo + 1, 29)
            d.advisory(
                {
                    "advisory_id": f"ADV-{i:04d}",
                    "package": p,
                    "ranges": [{"introduced": f"1.{lo}.0", "fixed": f"1.{hi}.0"}],
                    "severity": rng.randint(0, 100),
                    "likelihood": rng.randint(0, 1000),
                    "day": 1,
                }
            )
        for i in range(300):
            chosen = rng.sample(pkgs, 30)
            d.scan(
                f"d{i:03d}",
                {
                    "day": 2,
                    "packages": [{"package": p, "version": f"1.{rng.randint(0, 15)}.0"} for p in chosen],
                },
            )

        t0 = time.perf_counter()
        plan_resp = d.plan({"day": 3, "slots": 50})
        plan_ms = (time.perf_counter() - t0) * 1000.0
        check_plan_invariants(d, 3, 50, plan_resp)

        t1 = time.perf_counter()
        summary_resp = d.summary()
        summary_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        exp_resp = d.exposures(None, None, "500", None)
        exp_ms = (time.perf_counter() - t2) * 1000.0

        self.assertLess(plan_ms, 500.0, f"plan took {plan_ms:.1f}ms")
        self.assertLess(summary_ms, 500.0, f"summary took {summary_ms:.1f}ms")
        self.assertLess(exp_ms, 500.0, f"exposures took {exp_ms:.1f}ms")
        self.assertGreater(summary_resp["open_exposures"], 0)
        self.assertEqual(len(exp_resp["exposures"]), 500)

    def test_integration_with_server_service_and_replay(self):
        import server

        def close_svc(svc):
            if getattr(svc.journal, "_fh", None):
                svc.journal._fh.close()
                svc.journal._fh = None

        with tempfile.TemporaryDirectory() as tmp:
            svc = server.Service(tmp)
            svc2 = None
            try:
                cfg = make_reset_cfg()
                status, _ = svc.handle("POST", "/_test/reset", {}, json.dumps(cfg).encode())
                self.assertEqual(status, 204)

                h_feed = {"Authorization": "Bearer tok-feed", "Idempotency-Key": "k1"}
                st, body = svc.handle(
                    "POST",
                    "/releases",
                    h_feed,
                    json.dumps({"package": "libz", "version": "1.0.0", "day": 0}).encode(),
                )
                self.assertEqual(st, 201)
                self.assertEqual(body["release"]["version"], "1.0.0")

                st, _ = svc.handle(
                    "POST",
                    "/releases",
                    {"Authorization": "Bearer tok-feed", "Idempotency-Key": "k2"},
                    json.dumps({"package": "libz", "version": "1.2.0", "day": 0}).encode(),
                )
                self.assertEqual(st, 201)

                st, _ = svc.handle(
                    "POST",
                    "/advisories",
                    {"Authorization": "Bearer tok-feed", "Idempotency-Key": "k3"},
                    json.dumps(
                        {
                            "advisory_id": "A1",
                            "package": "libz",
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                            "severity": 90,
                            "likelihood": 500,
                            "day": 1,
                        }
                    ).encode(),
                )
                self.assertEqual(st, 201)

                st, _ = svc.handle(
                    "POST",
                    "/deployments/d1/scans",
                    {"Authorization": "Bearer tok-scanner", "Idempotency-Key": "k4"},
                    json.dumps(
                        {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}
                    ).encode(),
                )
                self.assertEqual(st, 200)

                st, plan_body = svc.handle(
                    "POST",
                    "/plans",
                    {"Authorization": "Bearer tok-ops", "Idempotency-Key": "k5"},
                    json.dumps({"day": 3, "slots": 5}).encode(),
                )
                self.assertEqual(st, 201)
                self.assertEqual(
                    plan_body["plan"]["upgrades"],
                    [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
                )

                st, exp_doc = svc.handle("GET", "/_test/export", {}, b"")
                self.assertEqual(st, 200)

                # Restart / replay from disk journal and re-import into fresh Service.
                svc2 = server.Service(tmp)
                st, sum1 = svc.handle("GET", "/summary", {"Authorization": "Bearer tok-ops"}, b"")
                st2, sum2 = svc2.handle("GET", "/summary", {"Authorization": "Bearer tok-ops"}, b"")
                self.assertEqual((st, sum1), (st2, sum2))
                self.assertEqual(sum1["open_exposures"], 1)

                with tempfile.TemporaryDirectory() as tmp2:
                    svc3 = server.Service(tmp2)
                    try:
                        st3, _ = svc3.handle(
                            "POST", "/_test/import", {}, json.dumps(exp_doc).encode()
                        )
                        self.assertEqual(st3, 204)
                        _, sum3 = svc3.handle(
                            "GET", "/summary", {"Authorization": "Bearer tok-ops"}, b""
                        )
                        self.assertEqual(sum3, sum1)
                    finally:
                        close_svc(svc3)
            finally:
                close_svc(svc)
                if svc2 is not None:
                    close_svc(svc2)


if __name__ == "__main__":
    unittest.main()
