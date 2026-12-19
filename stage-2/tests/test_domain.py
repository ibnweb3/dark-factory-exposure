"""Spec-derived unit tests for stage-2/validation.py and stage-2/domain.py."""

import copy
import os
import random
import subprocess
import sys
import time
import unittest

STAGE2_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE2_DIR not in sys.path:
    sys.path.insert(0, STAGE2_DIR)

import domain
import validation
import versions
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


def count_plan_slots(upgrades: list[dict]) -> int:
    """Count slots per Stage-2 rules: non-plain shares (eco, pkg, ver_key); plain takes 1 each."""
    plain_count = 0
    shared = set()
    for u in upgrades:
        eco = u["ecosystem"]
        pkg = u["package"]
        ver_key = validation.parse_version(eco, u["version"])
        if eco == "plain":
            plain_count += 1
        else:
            shared.add((eco, pkg, ver_key))
    return plain_count + len(shared)


def check_plan_invariants(d: Domain, day: int, slots: int, resp: dict):
    """Assert Stage-2 Rules 3 & 4 (slot counting, freezes, yanks, released text) for any plan."""
    plan = resp["plan"]
    assert plan["day"] == day
    assert plan["slots"] == slots
    upgrades = plan["upgrades"]
    used_slots = count_plan_slots(upgrades)
    assert used_slots <= slots, f"used {used_slots} > slots {slots}"

    seen_dep_pkgs = set()
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "ecosystem", "package", "version"}
        dep_id = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        target_ver = u["version"]
        pkg_key = (eco, pkg)
        pair = (dep_id, pkg_key)
        assert pair not in seen_dep_pkgs, f"duplicate upgrade for {pair}"
        seen_dep_pkgs.add(pair)

        dep = d._deployments[dep_id]
        assert (day % 7) in dep.window_set, f"{dep_id} not in window on day {day}"
        assert not dep.is_frozen(day), f"{dep_id} is frozen on day {day}"
        assert pkg_key in dep.packages, f"{dep_id} does not run {pkg_key}"

        target_key = validation.parse_version(eco, target_ver)
        rel_map = d._releases_by_pkg.get(pkg_key, {})
        assert target_key in rel_map, f"{pkg_key}@{target_ver} not released"
        assert rel_map[target_key] == target_ver, (
            f"upgrade version {target_ver!r} != released text {rel_map[target_key]!r}"
        )
        assert target_key not in d._yanked_by_pkg.get(pkg_key, set()), (
            f"upgrade targets yanked release {pkg_key}@{target_ver}"
        )

        curr_key = dep.packages[pkg_key][1]
        assert target_key > curr_key, f"{target_ver} not newer than {dep.packages[pkg_key][0]}"

        open_on_pkg = [
            d._advisories[aid]
            for aid in d._dep_exposures[dep_id]
            if d._advisories[aid].pkg_key == pkg_key
        ]
        assert any(not adv.matches(target_key) for adv in open_on_pkg), (
            f"upgrade {u} closes no open exposure"
        )

    # Rule 4: if used_slots < slots, no further allowed upgrade closes an open exposure.
    if used_slots < slots:
        for dep_id, dep in d._deployments.items():
            if (day % 7) not in dep.window_set or dep.is_frozen(day):
                continue
            for pkg_key, (_, curr_key) in dep.packages.items():
                if (dep_id, pkg_key) in seen_dep_pkgs:
                    continue
                open_on_pkg = [
                    d._advisories[aid]
                    for aid in d._dep_exposures[dep_id]
                    if d._advisories[aid].pkg_key == pkg_key
                ]
                if not open_on_pkg:
                    continue
                yanked = d._yanked_by_pkg.get(pkg_key, set())
                for ver_key, ver_str in d._pkg_releases.get(pkg_key, ()):
                    if ver_key in yanked:
                        continue
                    if ver_key > curr_key and any(not adv.matches(ver_key) for adv in open_on_pkg):
                        raise AssertionError(
                            f"Rule 4 violated (used_slots={used_slots} < {slots}): "
                            f"({dep_id}, {pkg_key}) could upgrade to {ver_str}"
                        )


class TestImports(unittest.TestCase):
    def test_either_import_order(self):
        for stmt in (
            "import domain, validation",
            "import validation, domain",
            "import versions, domain, validation",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", stmt],
                cwd=STAGE2_DIR,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


class TestValidationStage2(unittest.TestCase):
    def assert422(self, fn, *args):
        with self.assertRaises(ApiError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_plain_versions(self):
        pv = lambda v: validation.parse_version("plain", v)
        self.assertEqual(pv("0.0.0"), (0, 0, 0))
        self.assertGreater(pv("1.10.0"), pv("1.9.0"))
        self.assertEqual(pv("999999999.0.123456789"), (999999999, 0, 123456789))
        for bad in (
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
            "1.0.0\r",
            None,
            100,
            True,
        ):
            self.assert422(validation.parse_version, "plain", bad)

    def test_wren_versions_and_ordering(self):
        pv = lambda v: validation.parse_version("wren", v)
        # Spec literal rule 3: numeric pre-release identifier is NEWER than alphanumeric!
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-rc.1",
            "1.0.0-rc.2",
            "1.0.0-rc.10",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0",
            "1.0.1-a",
            "1.0.1",
        ]
        for a, b in zip(ordered, ordered[1:]):
            self.assertLess(pv(a), pv(b), f"expected {a} < {b}")

        # Build metadata ignored -> equal version keys.
        self.assertEqual(pv("1.4.0"), pv("1.4.0+exp.7"))
        self.assertEqual(pv("1.4.0-rc.2+a"), pv("1.4.0-rc.2+001.xyz"))
        # Leading zero allowed in alphanumeric identifier (not numeric) and in build metadata.
        self.assertLess(pv("1.0.0-01a"), pv("1.0.0-1"))
        # Hashable keys.
        self.assertEqual(len({pv("1.4.0+a"), pv("1.4.0+b")}), 1)

        # Invalid wren versions.
        for bad in (
            "1.0",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-a..b",
            "1.0.0-01",  # numeric pre-release with leading zero
            "1.0.0-1000000000",  # >9 digit numeric pre-release
            "1.0.0+a_b",  # underscore forbidden
            "1.0.0\n",
            "1.0.0-" + "a" * 60,  # >64 chars
        ):
            self.assert422(validation.parse_version, "wren", bad)

    def test_heron_versions_and_ordering(self):
        pv = lambda v: validation.parse_version("heron", v)
        ordered = [
            "1.0.dev0",
            "1.0.dev1",
            "1.0a0",
            "1.0a2",
            "1.0a10",
            "1.0b1",
            "1.0rc0",
            "1.0rc1",
            "1.0",
            "1.0.post0",
            "1.0.post3",
            "1.0.0.0.1",
            "1!0.1.dev0",
            "1!0.1",
            "2!0",
        ]
        for a, b in zip(ordered, ordered[1:]):
            self.assertLess(pv(a), pv(b), f"expected {a} < {b}")

        # Equivalent forms: epoch default 0, zero-padded release up to 5 components.
        self.assertEqual(pv("2"), pv("2.0"))
        self.assertEqual(pv("2.0"), pv("2.0.0.0.0"))
        self.assertEqual(pv("0!2.0rc1"), pv("2.0.0rc1"))
        self.assertEqual(len({pv("2"), pv("0!2.0.0")}), 1)

        for bad in (
            "",
            "1.2.3.4.5.6",  # 6 components
            "01.0",  # leading zero
            "1.0a",  # missing suffix number
            "1.0a1.post1",  # two suffixes
            "1.0.a1",  # dot before a
            "1.0post1",  # missing dot before post
            "1.0\n",
            "1." + "0." * 32 + "1",
        ):
            self.assert422(validation.parse_version, "heron", bad)

    def test_crane_versions_and_ordering(self):
        pv = lambda v: validation.parse_version("crane", v)
        ordered = [
            "0.9~~",
            "0.9~",
            "0.9~rc1",
            "0.9~rc2",
            "0.9-0~",
            "0.9",
            "0.9-1",
            "0.9-10",
            "0.9-a",
            "0.9a",
            "0.9.0",
            "0.9+dfsg.1",
            "1.2",
            "1.10",
            "1:0.1",
            "2:0.9~rc1-1",
        ]
        for a, b in zip(ordered, ordered[1:]):
            self.assertLess(pv(a), pv(b), f"expected {a} < {b}")

        # Equivalent forms: epoch default 0, revision default 0, leading zeros in digit runs.
        self.assertEqual(pv("1.2"), pv("0:1.2"))
        self.assertEqual(pv("1.2"), pv("1.2-0"))
        self.assertEqual(pv("1.02"), pv("1.2-00"))
        self.assertEqual(pv("1a"), pv("1a0"))
        self.assertEqual(pv("1~"), pv("1~0"))
        # Crane keys MUST be hashable!
        self.assertEqual(len({pv("1.2"), pv("0:1.2-0"), pv("1.02-00")}), 1)

        for bad in (
            "",
            "a1.0",  # upstream must start with digit
            ":1.0",  # empty epoch
            "01:1.0",  # epoch is a number (no leading zero)
            "1.0-",  # empty revision
            "1.0-1-2",  # two dashes
            "1.0_1",  # underscore forbidden
            "1000000000",  # 10-digit run
            "1.0-1000000000",  # 10-digit run in revision
            "1.0\n",
            "1" + ".0" * 35,  # >64 chars
        ):
            self.assert422(validation.parse_version, "crane", bad)

    def test_validate_ecosystem_fields_and_stage1_preservation(self):
        # Omitted ecosystem stays omitted in validated output (for exact Stage-1 sig compat).
        r = validation.validate_release({"package": "libz", "version": "1.2.0", "day": 0})
        self.assertEqual(r, {"package": "libz", "version": "1.2.0", "day": 0})
        self.assertNotIn("ecosystem", r)

        # Explicit ecosystem preserved.
        r2 = validation.validate_release(
            {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
        )
        self.assertEqual(
            r2, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
        )

        # Invalid or null ecosystem -> 422.
        for bad_eco in (None, "", "semver", "PLAIN", 123, True):
            self.assert422(
                validation.validate_release,
                {"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
            )
            self.assert422(
                validation.validate_yank,
                {"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
            )

        # Advisory range validated in advisory's ecosystem; same version written differently fails introduced < fixed.
        for eco, intro, fixed in (
            ("heron", "2.0", "2.0.0"),
            ("wren", "1.0.0+a", "1.0.0+b"),
            ("crane", "1.0", "0:1.0-0"),
            ("wren", "1.0.0-1", "1.0.0-alpha"),  # numeric > alphanumeric in wren!
        ):
            self.assert422(
                validation.validate_advisory,
                {
                    "advisory_id": "A1",
                    "ecosystem": eco,
                    "package": "libz",
                    "ranges": [{"introduced": intro, "fixed": fixed}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            )

        # Valid advisory in wren using numeric > alphanumeric.
        adv = validation.validate_advisory(
            {
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0-1"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            }
        )
        self.assertEqual(adv["ecosystem"], "wren")

    def test_validate_scan_yank_freeze(self):
        # Scan allows same package name in DIFFERENT ecosystems.
        s = validation.validate_scan(
            {
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            }
        )
        self.assertEqual(len(s["packages"]), 3)
        self.assertNotIn("ecosystem", s["packages"][2])

        # Duplicate (plain, libz) via explicit plain + omitted ecosystem -> 422.
        self.assert422(
            validation.validate_scan,
            {
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "plain", "package": "libz", "version": "1.1.0"},
                ],
            },
        )

        # Validate yank.
        y = validation.validate_yank(
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}
        )
        self.assertEqual(
            y, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}
        )
        y_plain = validation.validate_yank({"package": "libz", "version": "1.0.0", "day": 0})
        self.assertNotIn("ecosystem", y_plain)
        self.assert422(
            validation.validate_yank,
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
        )

        # Validate freeze: from >= day, until >= from.
        f = validation.validate_freeze(
            {"deployment_id": "d1", "from": 10, "until": 10, "day": 10}
        )
        self.assertEqual(f, {"deployment_id": "d1", "from": 10, "until": 10, "day": 10})
        self.assert422(
            validation.validate_freeze,
            {"deployment_id": "d1", "from": 9, "until": 12, "day": 10},
        )
        self.assert422(
            validation.validate_freeze,
            {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
        )
        self.assert422(
            validation.validate_freeze,
            {"deployment_id": "d1", "from": True, "until": 12, "day": 0},
        )
        self.assert422(
            validation.validate_freeze,
            {"deployment_id": "d1", "from": 10, "until": 12, "day": 10, "x": 1},
        )


class TestEcosystemsSameVersionYanksFreezes(unittest.TestCase):
    def setUp(self):
        self.d = Domain()
        self.d.reset(validation.validate_reset(make_reset_cfg()))

    def test_ecosystems_isolation_ordering_and_same_version_text(self):
        # Release libz in all 4 ecosystems.
        r_w = self.d.release(
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build1", "day": 0}
        )
        self.assertEqual(
            r_w,
            {"release": {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build1", "day": 0}},
        )
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 0})
        self.d.release({"ecosystem": "crane", "package": "libz", "version": "1.2", "day": 0})
        self.d.release({"package": "libz", "version": "1.0.0", "day": 0})

        # Same version written differently -> 409 already_released (and day does not advance).
        for body in (
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build2", "day": 5},
            {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 5},
            {"ecosystem": "crane", "package": "libz", "version": "0:1.02-0", "day": 5},
        ):
            with self.assertRaises(ApiError) as ctx:
                self.d.release(body)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_released"))
            self.assertEqual(self.d.day, 0)

        # Advisory on heron libz does NOT affect crane/wren/plain libz.
        adv_resp = self.d.advisory(
            {
                "advisory_id": "AH1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "3.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 1,
            }
        )
        self.assertEqual(adv_resp["advisory"]["ecosystem"], "heron")

        # Scan d1 with all 4 ecosystems, writing heron 2.0 as "2.0.0" and crane 1.2 as "0:1.2-0".
        scan_resp = self.d.scan(
            "d1",
            {
                "day": 2,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "0:1.2-0"},
                ],
            },
        )
        # Deployment packages sorted by ecosystem name then package name: crane < heron < plain < wren.
        self.assertEqual(
            scan_resp["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "libz", "version": "0:1.2-0"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        )

        # Only heron exposure opened; its version keeps the scan text "2.0.0".
        exps = self.d.exposures(None, "d1", None, None)["exposures"]
        self.assertEqual(len(exps), 1)
        self.assertEqual(exps[0]["ecosystem"], "heron")
        self.assertEqual(exps[0]["version"], "2.0.0")
        self.assertEqual(exps[0]["opened_day"], 2)

        # Re-scanning same version written as "2.0.0.0" keeps original opened_day/fix_by and updates text.
        self.d.scan(
            "d1",
            {
                "day": 5,
                "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0.0"}],
            },
        )
        exps2 = self.d.exposures(None, "d1", None, None)["exposures"]
        self.assertEqual(exps2[0]["opened_day"], 2)
        self.assertEqual(exps2[0]["fix_by"], 32)
        self.assertEqual(exps2[0]["version"], "2.0.0.0")

        # Plan on day 7 (7 % 7 == 0, in d1 windows [0, 3]) upgrades to "3.0" (released text, NOT "3.0.0").
        p = self.d.plan({"day": 7, "slots": 5})
        check_plan_invariants(self.d, 7, 5, p)
        self.assertEqual(
            p["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0"}],
        )

    def test_yank_lifecycle_and_plan_exclusion(self):
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0})
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 0})
        self.d.advisory(
            {
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 0,
            }
        )
        self.d.scan(
            "d1",
            {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
        )

        # Unknown release yank -> 409 unknown_release (atomic).
        with self.assertRaises(ApiError) as ctx:
            self.d.yank({"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 5})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "unknown_release"))
        self.assertEqual(self.d.day, 1)

        # Yank 3.0 using "3.0.0" -> response names "3.0" (as released).
        yr = self.d.yank({"ecosystem": "heron", "package": "libz", "version": "3.0.0", "day": 2})
        self.assertEqual(
            yr,
            {"yank": {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 2}},
        )

        # Re-yanking same version -> 409 already_yanked.
        with self.assertRaises(ApiError) as ctx:
            self.d.yank({"ecosystem": "heron", "package": "libz", "version": "0!3", "day": 4})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_yanked"))
        self.assertEqual(self.d.day, 2)

        # Plan on day 3 skips yanked 3.0 and picks 2.0!
        p3 = self.d.plan({"day": 3, "slots": 5})
        check_plan_invariants(self.d, 3, 5, p3)
        self.assertEqual(
            p3["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}],
        )

        # Yank 2.0 too -> now NO non-yanked release fixes A1 -> plan on day 7 has no upgrades!
        self.d.yank({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 4})
        p7 = self.d.plan({"day": 7, "slots": 5})
        check_plan_invariants(self.d, 7, 5, p7)
        self.assertEqual(p7["plan"]["upgrades"], [])

        # A scan MAY still report a yanked release (3.0) and even upgrade from it later.
        self.d.scan(
            "d1",
            {"day": 8, "packages": [{"ecosystem": "heron", "package": "libz", "version": "3.0.0"}]},
        )
        self.assertEqual(
            self.d.get_deployment("d1")["deployment"]["packages"],
            [{"ecosystem": "heron", "package": "libz", "version": "3.0.0"}],
        )
        # Advisory covering 3.0 + new non-yanked 4.0 -> plan upgrades off yanked 3.0 to 4.0!
        self.d.advisory(
            {
                "advisory_id": "A2",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "3.0", "fixed": "4.0"}],
                "severity": 70,
                "likelihood": 100,
                "day": 9,
            }
        )
        self.d.release({"ecosystem": "heron", "package": "libz", "version": "4.0", "day": 9})
        p10 = self.d.plan({"day": 10, "slots": 5})
        check_plan_invariants(self.d, 10, 5, p10)
        self.assertEqual(
            p10["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "4.0"}],
        )

    def test_freeze_scoping_boundaries_and_anticipation(self):
        # Team t1 cannot freeze d2 (owned by t2) or unknown deployment.
        with self.assertRaises(ApiError) as ctx:
            self.d.freeze(
                {"deployment_id": "d2", "from": 5, "until": 10, "day": 1}, team_id="t1"
            )
        self.assertEqual((ctx.exception.status, ctx.exception.code), (404, "not_found"))
        with self.assertRaises(ApiError) as ctx:
            self.d.freeze(
                {"deployment_id": "unknown", "from": 5, "until": 10, "day": 1}, team_id=None
            )
        self.assertEqual((ctx.exception.status, ctx.exception.code), (404, "not_found"))

        # Team t1 freezes d1 for [10, 14]; ops freezes d1 for [14, 17].
        fr1 = self.d.freeze(
            {"deployment_id": "d1", "from": 10, "until": 14, "day": 2}, team_id="t1"
        )
        self.assertEqual(
            fr1, {"freeze": {"deployment_id": "d1", "from": 10, "until": 14, "day": 2}}
        )
        self.d.freeze({"deployment_id": "d1", "from": 14, "until": 17, "day": 2}, team_id=None)

        self.d.release({"package": "libz", "version": "1.0.0", "day": 2})
        self.d.release({"package": "libz", "version": "2.0.0", "day": 2})
        self.d.advisory(
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 2,
            }
        )
        self.d.scan("d1", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # Day 7 (d1 window 0, before freeze) -> upgraded!
        p7 = self.d.plan({"day": 7, "slots": 5})
        check_plan_invariants(self.d, 7, 5, p7)
        self.assertEqual(len(p7["plan"]["upgrades"]), 1)

        # Days 10 (window 3, start of freeze), 14 (window 0, overlap), 17 (window 3, end of freeze) -> NO upgrade!
        for frozen_day in (10, 14, 17):
            pf = self.d.plan({"day": frozen_day, "slots": 5})
            check_plan_invariants(self.d, frozen_day, 5, pf)
            self.assertEqual(pf["plan"]["upgrades"], [], f"expected no upgrade on day {frozen_day}")

        # Day 21 (window 0, after freeze ends) -> upgraded again!
        p21 = self.d.plan({"day": 21, "slots": 5})
        check_plan_invariants(self.d, 21, 5, p21)
        self.assertEqual(len(p21["plan"]["upgrades"]), 1)

        # Freeze anticipation: d_a and d_b both in window today (day 0), same weight;
        # d_b is frozen days 1..20 so fixing d_b today prevents 21 days of exposure vs d_a's 1 day!
        d2 = Domain()
        d2.reset(
            validation.validate_reset(
                make_reset_cfg(
                    deployments=[
                        {"deployment_id": "da", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "db", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    ]
                )
            )
        )
        for p in ("pa", "pb"):
            d2.release({"package": p, "version": "1.0.0", "day": 0})
            d2.release({"package": p, "version": "2.0.0", "day": 0})
            d2.advisory(
                {
                    "advisory_id": f"A-{p}",
                    "package": p,
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 70,
                    "likelihood": 100,
                    "day": 0,
                }
            )
        d2.scan("da", {"day": 0, "packages": [{"package": "pa", "version": "1.0.0"}]})
        d2.scan("db", {"day": 0, "packages": [{"package": "pb", "version": "1.0.0"}]})
        d2.freeze({"deployment_id": "db", "from": 1, "until": 20, "day": 0})
        p0 = d2.plan({"day": 0, "slots": 1})
        check_plan_invariants(d2, 0, 1, p0)
        self.assertEqual(p0["plan"]["upgrades"][0]["deployment_id"], "db")

    def test_exposures_ecosystem_filter_and_validation(self):
        for eco, ver in (("plain", "1.0.0"), ("wren", "1.0.0-a"), ("heron", "1.0"), ("crane", "1.0")):
            self.d.release({"ecosystem": eco, "package": "libz", "version": ver, "day": 0})
            self.d.advisory(
                {
                    "advisory_id": f"A-{eco}",
                    "ecosystem": eco,
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50,
                    "likelihood": 50,
                    "day": 0,
                }
            )
        self.d.scan(
            "d1",
            {
                "day": 1,
                "packages": [
                    {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-a"},
                    {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                ],
            },
        )
        # Filter by each ecosystem.
        for eco in versions.ECOSYSTEMS:
            res = self.d.exposures(None, None, None, None, eco)
            self.assertEqual([e["advisory_id"] for e in res["exposures"]], [f"A-{eco}"])
            self.assertFalse(res["has_more"])

        # Filter combined with team_id and deployment_id.
        self.assertEqual(len(self.d.exposures("t1", "d1", "10", None, "heron")["exposures"]), 1)
        self.assertEqual(len(self.d.exposures("t2", None, "10", None, "heron")["exposures"]), 0)

        # Invalid ecosystem raises 422 even before 404 deployment check.
        for bad in ("", "npm", "HERON", 42, True):
            with self.assertRaises(ApiError) as ctx:
                self.d.exposures(None, "unknown-dep", None, None, bad)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (422, "validation_failed"))


class TestSlotSharingPlanner(unittest.TestCase):
    def test_spec_slot_counting_and_shared_slot_aggregation(self):
        """d1, d2, d3 upgrading heron libz -> 2.0 share 1 slot and outbid 1 plain upgrade."""
        deps = [
            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 2, "windows": [0]}
            for i in range(1, 5)
        ]
        d = Domain()
        d.reset(validation.validate_reset(make_reset_cfg(deployments=deps)))

        for v in ("1.0", "2.0", "2.1"):
            d.release({"ecosystem": "heron", "package": "libz", "version": v, "day": 0})
        for v in ("1.0", "2.0"):
            d.release({"ecosystem": "crane", "package": "libz", "version": v, "day": 0})
        for v in ("1.0.0", "2.0.0"):
            d.release({"ecosystem": "plain", "package": "solo", "version": v, "day": 0})

        d.advisory(
            {
                "advisory_id": "AH1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 40,
                "likelihood": 100,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "AH2",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "2.0", "fixed": "2.1"}],
                "severity": 40,
                "likelihood": 100,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "AC1",
                "ecosystem": "crane",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 30,
                "likelihood": 100,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "AP1",
                "ecosystem": "plain",
                "package": "solo",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 100,
                "day": 0,
            }
        )

        # d1, d2, d3 run heron 1.0; d4 runs heron 2.0 + crane 1.0 + plain solo 1.0.0.
        # Notice: heron 2.1 closes AH1 on d1,d2,d3 AND AH2 on d4 -> ALL FOUR share ONE slot at 2.1!
        for did in ("d1", "d2", "d3"):
            d.scan(
                did,
                {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
            )
        d.scan(
            "d4",
            {
                "day": 0,
                "packages": [
                    {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                    {"ecosystem": "plain", "package": "solo", "version": "1.0.0"},
                ],
            },
        )

        # With slots=1: heron libz -> 2.1 upgrades ALL 4 deployments in 1 slot (4 * 80 = 320 > plain solo 190)!
        d_one = copy.deepcopy(d)
        p1 = d_one.plan({"day": 0, "slots": 1})
        check_plan_invariants(d_one, 0, 1, p1)
        self.assertEqual(count_plan_slots(p1["plan"]["upgrades"]), 1)
        self.assertEqual(len(p1["plan"]["upgrades"]), 4)
        self.assertTrue(
            all(
                u["ecosystem"] == "heron" and u["package"] == "libz" and u["version"] == "2.1"
                for u in p1["plan"]["upgrades"]
            )
        )

        # With slots=3: must take ALL 3 slots (heron 2.1 x4 = 1 slot, plain solo = 1 slot, crane 2.0 = 1 slot) = 6 upgrades!
        p3 = d.plan({"day": 0, "slots": 3})
        check_plan_invariants(d, 0, 3, p3)
        self.assertEqual(count_plan_slots(p3["plan"]["upgrades"]), 3)
        self.assertEqual(len(p3["plan"]["upgrades"]), 6)

    def test_plain_never_shares_slots(self):
        deps = [
            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3, "windows": [0]}
            for i in range(1, 5)
        ]
        d = Domain()
        d.reset(validation.validate_reset(make_reset_cfg(deployments=deps)))
        d.release({"package": "libz", "version": "1.0.0", "day": 0})
        d.release({"package": "libz", "version": "2.0.0", "day": 0})
        d.advisory(
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 0,
            }
        )
        for i in range(1, 5):
            d.scan(f"d{i}", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})

        p = d.plan({"day": 0, "slots": 2})
        check_plan_invariants(d, 0, 2, p)
        self.assertEqual(len(p["plan"]["upgrades"]), 2)
        self.assertEqual(count_plan_slots(p["plan"]["upgrades"]), 2)

    def test_rule4_with_mixed_positive_and_negative_on_same_shared_release(self):
        """d1 has positive net score for heron 2.0; d2 has negative net score for heron 2.0."""
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
        ]
        d = Domain()
        d.reset(validation.validate_reset(make_reset_cfg(deployments=deps)))
        for v in ("1.0", "1.5", "2.0"):
            d.release({"ecosystem": "heron", "package": "libz", "version": v, "day": 0})
        # A1 (sev=95) on [1.0, 1.5); A2 (sev=10) on [1.5, 2.0); A3 trap (sev=90) on [2.0, null).
        d.advisory(
            {
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "1.5"}],
                "severity": 95,
                "likelihood": 500,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "A2",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.5", "fixed": "2.0"}],
                "severity": 10,
                "likelihood": 0,
                "day": 0,
            }
        )
        d.advisory(
            {
                "advisory_id": "A3",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "2.0", "fixed": None}],
                "severity": 90,
                "likelihood": 500,
                "day": 0,
            }
        )
        # Note: d1 at 1.0 can cleanly move to 1.5 (closes A1, opens A2 sev 10 -> huge positive!),
        # whereas let's yank 1.5 so ONLY 2.0 is available!
        d.yank({"ecosystem": "heron", "package": "libz", "version": "1.5", "day": 0})
        d.scan("d1", {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]})
        d.scan("d2", {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.5"}]})

        # With slots=1: d1 gets heron 2.0 (net positive), used_slots==1==slots -> d2 (net negative) is spared!
        d_one = copy.deepcopy(d)
        p1 = d_one.plan({"day": 0, "slots": 1})
        check_plan_invariants(d_one, 0, 1, p1)
        self.assertEqual([u["deployment_id"] for u in p1["plan"]["upgrades"]], ["d1"])

        # With slots=2: used_slots=1 < 2 -> Rule 4 requires adding d2 -> heron 2.0 as well!
        p2 = d.plan({"day": 0, "slots": 2})
        check_plan_invariants(d, 0, 2, p2)
        self.assertEqual(sorted(u["deployment_id"] for u in p2["plan"]["upgrades"]), ["d1", "d2"])
        self.assertEqual(count_plan_slots(p2["plan"]["upgrades"]), 1)

    def test_stage2_quarter_loss_beats_starting_policy(self):
        """60-day multi-ecosystem quarter with slot sharing, yanks, and freezes."""
        rng = random.Random(2026)
        teams = [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(4)]
        deployments = []
        for i in range(28):
            win = [i % 7] if i % 2 == 0 else sorted({(i + k) % 7 for k in range(3)})
            deployments.append(
                {
                    "deployment_id": f"d{i:02d}",
                    "team_id": f"t{i % 4}",
                    "criticality": rng.randint(1, 5),
                    "windows": win,
                }
            )
        cfg = make_reset_cfg(teams=teams, deployments=deployments)

        def run_starting_policy(dom: Domain, day: int, slots: int) -> list[dict]:
            dow = day % 7
            rows = []
            for (dep_id, adv_id), exp in dom._open_exposures.items():
                dep = dom._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue
                adv = dom._advisories[adv_id]
                w = domain._exposure_weight(dep.criticality_on(day), adv, exp, day)
                rows.append((-w, dep_id, adv_id))
            rows.sort()

            chosen = []
            seen_dep_pkg = set()
            plain_used = 0
            shared_used = set()
            for _, dep_id, adv_id in rows:
                adv = dom._advisories[adv_id]
                pkg_key = adv.pkg_key
                if (dep_id, pkg_key) in seen_dep_pkg:
                    continue
                dep = dom._deployments[dep_id]
                curr_key = dep.packages[pkg_key][1]
                yanked = dom._yanked_by_pkg.get(pkg_key, set())
                target = None
                for ver_key, ver_str in dom._pkg_releases.get(pkg_key, ()):
                    if ver_key in yanked or ver_key <= curr_key:
                        continue
                    if not adv.matches(ver_key):
                        # Check if adding this upgrade keeps slots <= budget.
                        if adv.ecosystem == "plain":
                            new_slots = plain_used + 1 + len(shared_used)
                        else:
                            new_slots = plain_used + len(shared_used | {(adv.ecosystem, adv.package, ver_key)})
                        if new_slots <= slots:
                            target = (ver_key, ver_str)
                            break
                if target is None:
                    continue
                ver_key, ver_str = target
                seen_dep_pkg.add((dep_id, pkg_key))
                if adv.ecosystem == "plain":
                    plain_used += 1
                else:
                    shared_used.add((adv.ecosystem, adv.package, ver_key))
                chosen.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": ver_str,
                    }
                )
            return chosen

        pkg_specs = [
            ("plain", "p0", ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "2.0.0"]),
            ("plain", "p1", ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "2.0.0"]),
            ("wren", "w0", ["1.0.0-alpha", "1.0.0-1", "1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0"]),
            ("wren", "w1", ["1.0.0-alpha", "1.0.0-1", "1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0"]),
            ("heron", "h0", ["1.0.dev0", "1.0a1", "1.0", "1.0.post1", "2.0", "1!0.1"]),
            ("heron", "h1", ["1.0.dev0", "1.0a1", "1.0", "1.0.post1", "2.0", "1!0.1"]),
            ("crane", "c0", ["1.0~rc1", "1.0", "1.0-1", "1.0a", "1.0+dfsg", "1:0.1"]),
            ("crane", "c1", ["1.0~rc1", "1.0", "1.0-1", "1.0a", "1.0+dfsg", "1:0.1"]),
        ]

        init_scans = {
            dep["deployment_id"]: [
                {"ecosystem": eco, "package": pkg, "version": vers[rng.randint(0, 2)]}
                for eco, pkg, vers in rng.sample(pkg_specs, 5)
            ]
            for dep in deployments
        }

        advisories = []
        for idx in range(36):
            eco, pkg, vers = pkg_specs[idx % len(pkg_specs)]
            lo = rng.randint(0, 3)
            hi = rng.randint(lo + 1, 5)
            advisories.append(
                {
                    "advisory_id": f"A{idx:02d}",
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": vers[lo], "fixed": vers[hi]}],
                    "severity": rng.choice([30, 55, 75, 95]),
                    "likelihood": rng.choice([50, 300, 800]),
                    "day": rng.randint(0, 35),
                }
            )
        advisories.sort(key=lambda a: (a["day"], a["advisory_id"]))

        exploits = [
            (a["advisory_id"], a["day"] + rng.randint(2, 10))
            for a in advisories
            if a["likelihood"] >= 300 and rng.random() < 0.5
        ]
        yanks = [
            (5, "heron", "h0", "1.0.post1"),
            (15, "crane", "c0", "1.0a"),
            (25, "wren", "w0", "1.1.0-rc.1"),
        ]
        freezes = [
            (8, "d00", 10, 18),
            (12, "d03", 14, 22),
            (20, "d07", 21, 29),
        ]

        def simulate(use_smart: bool) -> int:
            dom = Domain()
            dom.reset(validation.validate_reset(cfg))
            for eco, pkg, vers in pkg_specs:
                for v in vers:
                    dom.release({"ecosystem": eco, "package": pkg, "version": v, "day": 0})
            for dep_id, plist in sorted(init_scans.items()):
                dom.scan(dep_id, {"day": 0, "packages": plist})

            adv_by_day = {}
            for a in advisories:
                adv_by_day.setdefault(a["day"], []).append(a)
            exp_by_day = {}
            for aid, eday in exploits:
                exp_by_day.setdefault(eday, []).append(aid)
            yank_by_day = {}
            for yday, eco, pkg, ver in yanks:
                yank_by_day.setdefault(yday, []).append((eco, pkg, ver))
            frz_by_day = {}
            for fday, did, frm, until in freezes:
                frz_by_day.setdefault(fday, []).append((did, frm, until))

            total_loss = 0
            for day in range(60):
                for a in adv_by_day.get(day, ()):
                    dom.advisory(a)
                for aid in exp_by_day.get(day, ()):
                    if dom.has_advisory(aid):
                        dom.exploited(aid, {"day": day})
                for eco, pkg, ver in yank_by_day.get(day, ()):
                    dom.yank({"ecosystem": eco, "package": pkg, "version": ver, "day": day})
                for did, frm, until in frz_by_day.get(day, ()):
                    dom.freeze({"deployment_id": did, "from": frm, "until": until, "day": day})

                slots = 2
                if use_smart:
                    resp = dom.plan({"day": day, "slots": slots})
                    check_plan_invariants(dom, day, slots, resp)
                    upgrades = resp["plan"]["upgrades"]
                else:
                    upgrades = run_starting_policy(dom, day, slots)
                    dom.day = max(dom.day, day)

                by_dep = {}
                for u in upgrades:
                    by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
                for dep_id, changes in sorted(by_dep.items()):
                    cur = dom.get_deployment(dep_id)["deployment"]["packages"]
                    updated = [
                        {
                            "ecosystem": p["ecosystem"],
                            "package": p["package"],
                            "version": changes.get((p["ecosystem"], p["package"]), p["version"]),
                        }
                        for p in cur
                    ]
                    dom.scan(dep_id, {"day": day, "packages": updated})
                total_loss += dom.summary()["risk"]
            return total_loss

        smart_loss = simulate(use_smart=True)
        base_loss = simulate(use_smart=False)
        self.assertLess(smart_loss, base_loss, f"smart={smart_loss} not < base={base_loss}")


class TestStage1ReplayAndScale(unittest.TestCase):
    def test_stage1_bodies_without_ecosystem_replay_cleanly(self):
        d = Domain()
        d.reset(validation.validate_reset(make_reset_cfg()))
        # Stage-1 bodies (no "ecosystem" key anywhere).
        r = d.release({"package": "libz", "version": "1.0.0", "day": 0})
        self.assertEqual(r["release"]["ecosystem"], "plain")
        d.release({"package": "libz", "version": "2.0.0", "day": 0})
        a = d.advisory(
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 100,
                "day": 1,
            }
        )
        self.assertEqual(a["advisory"]["ecosystem"], "plain")
        s = d.scan("d1", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(
            s["deployment"]["packages"],
            [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        )
        # Continue with Stage-2 ops (yank plain without ecosystem, add heron package).
        y = d.yank({"package": "libz", "version": "2.0.0", "day": 3})
        self.assertEqual(y["yank"]["ecosystem"], "plain")
        p = d.plan({"day": 3, "slots": 5})
        check_plan_invariants(d, 3, 5, p)
        self.assertEqual(p["plan"]["upgrades"], [])

        # Release a new non-yanked plain version + a heron package.
        d.release({"package": "libz", "version": "2.1.0", "day": 4})
        d.release({"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 4})
        p7 = d.plan({"day": 7, "slots": 5})
        check_plan_invariants(d, 7, 5, p7)
        self.assertEqual(
            p7["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.1.0"}],
        )

    def test_max_scale_performance(self):
        """300 deployments, 100 packages across 4 ecosystems, 3000 releases, 600 advisories."""
        rng = random.Random(7)
        teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20:02d}",
                "criticality": (i % 5) + 1,
                "windows": sorted({i % 7, (i + 3) % 7}),
            }
            for i in range(300)
        ]
        d = Domain()
        d.reset(validation.validate_reset(make_reset_cfg(teams=teams, deployments=deployments)))

        ecos = list(versions.ECOSYSTEMS)
        pkg_list = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(100)]
        vers_by_eco = {
            "plain": [f"1.{j}.0" for j in range(30)],
            "wren": [f"1.{j}.0" if j % 2 == 0 else f"1.{j}.0-rc.1" for j in range(30)],
            "heron": [f"1.{j}" if j % 3 else f"1.{j}.post1" for j in range(30)],
            "crane": [f"1.{j}-0" if j % 2 == 0 else f"1.{j}~rc1" for j in range(30)],
        }
        # Ensure each ecosystem version list is strictly ascending for range construction.
        for eco in ecos:
            vers_by_eco[eco].sort(key=lambda v: validation.parse_version(eco, v))

        for eco, pkg in pkg_list:
            for v in vers_by_eco[eco]:
                d.release({"ecosystem": eco, "package": pkg, "version": v, "day": 0})

        for i in range(600):
            eco, pkg = pkg_list[i % 100]
            vs = vers_by_eco[eco]
            lo = rng.randint(0, 20)
            hi = rng.randint(lo + 1, 29)
            d.advisory(
                {
                    "advisory_id": f"ADV-{i:04d}",
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": vs[lo], "fixed": vs[hi]}],
                    "severity": rng.randint(10, 100),
                    "likelihood": rng.randint(0, 1000),
                    "day": 0,
                }
            )

        for dep in deployments:
            chosen = rng.sample(pkg_list, 30)
            d.scan(
                dep["deployment_id"],
                {
                    "day": 1,
                    "packages": [
                        {
                            "ecosystem": eco,
                            "package": pkg,
                            "version": vers_by_eco[eco][rng.randint(0, 15)],
                        }
                        for eco, pkg in chosen
                    ],
                },
            )

        # Add some yanks and freezes.
        for idx in range(0, 100, 5):
            eco, pkg = pkg_list[idx]
            d.yank({"ecosystem": eco, "package": pkg, "version": vers_by_eco[eco][-1], "day": 2})
        for idx in range(0, 300, 10):
            d.freeze({"deployment_id": f"d{idx:03d}", "from": 3, "until": 7, "day": 2})

        t0 = time.perf_counter()
        resp = d.plan({"day": 3, "slots": 50})
        t_plan = time.perf_counter() - t0
        check_plan_invariants(d, 3, 50, resp)

        t1 = time.perf_counter()
        s = d.summary()
        t_sum = time.perf_counter() - t1

        t2 = time.perf_counter()
        e = d.exposures(None, None, "500", None, "heron")
        t_exp = time.perf_counter() - t2

        self.assertGreater(s["open_exposures"], 0)
        self.assertLessEqual(len(e["exposures"]), 500)
        self.assertLess(t_plan, 0.5, f"plan took {t_plan:.3f}s")
        self.assertLess(t_sum, 0.2, f"summary took {t_sum:.3f}s")
        self.assertLess(t_exp, 0.2, f"exposures took {t_exp:.3f}s")


class TestStage1Regressions(unittest.TestCase):
    def setUp(self):
        self.d = Domain()
        self.d.reset(validation.validate_reset(make_reset_cfg()))

    def test_exposure_sla_boundaries_reopen_and_empty_scan(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.d.release({"package": "libz", "version": v, "day": 0})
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
        self.d.scan("d1", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual(exps["S90"]["fix_by"], 11)
        self.assertEqual(exps["S89"]["fix_by"], 34)
        self.assertEqual(exps["S70"]["fix_by"], 34)
        self.assertEqual(exps["S69"]["fix_by"], 94)
        self.assertEqual(exps["S40"]["fix_by"], 94)
        self.assertEqual(exps["S39"]["fix_by"], 184)

        # Day 11 == fix_by -> not overdue; day 12 > fix_by -> overdue.
        self.d.plan({"day": 11, "slots": 0})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertFalse(exps["S90"]["overdue"])
        self.d.plan({"day": 12, "slots": 0})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertTrue(exps["S90"]["overdue"])

        # Close via fixed boundary, then reopen -> new opened_day & fix_by.
        self.d.scan("d1", {"day": 15, "packages": [{"package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.d.exposures(None, "d1", None, None)["exposures"], [])
        self.d.scan("d1", {"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]})
        exps = {e["advisory_id"]: e for e in self.d.exposures(None, "d1", None, None)["exposures"]}
        self.assertEqual((exps["S90"]["opened_day"], exps["S90"]["fix_by"]), (20, 27))
        self.d.scan("d1", {"day": 21, "packages": []})
        self.assertEqual(self.d.exposures(None, "d1", None, None)["exposures"], [])

    def test_weights_criticality_history_exploited_and_pagination(self):
        self.d.release({"package": "libz", "version": "1.0.0", "day": 0})
        for aid, sev in (("A1", 90), ("A10", 50), ("A2", 0)):
            self.d.advisory(
                {
                    "advisory_id": aid,
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": sev,
                    "likelihood": 100,
                    "day": 0,
                }
            )
        self.d.scan("d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.d.exploited("A1", {"day": 5})
        self.d.change("d1", {"day": 8, "criticality": 5})
        self.assertEqual(self.d._deployments["d1"].criticality_on(7), 3)
        self.assertEqual(self.d._deployments["d1"].criticality_on(8), 5)
        # Day 8: A1 overdue (fix_by=7) & exploited -> 5*90*10*5=22500; A10 -> 5*50=250; A2 -> 0.
        self.assertEqual(
            self.d.summary(),
            {"day": 8, "open_exposures": 3, "overdue": 1, "exploited_open": 1, "risk": 22750},
        )
        # Character-by-character ordering A1 < A10 < A2 + pagination with limit=2.
        p1 = self.d.exposures("t1", None, "2", None)
        self.assertEqual([e["advisory_id"] for e in p1["exposures"]], ["A1", "A10"])
        self.assertTrue(p1["has_more"])
        p2 = self.d.exposures("t1", None, "2", "d1/A10")
        self.assertEqual([e["advisory_id"] for e in p2["exposures"]], ["A2"])
        self.assertFalse(p2["has_more"])

    def test_multi_range_no_downgrade_and_already_planned(self):
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            self.d.release({"package": "libm", "version": v, "day": 0})
        self.d.advisory(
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
        self.d.scan("d1", {"day": 0, "packages": [{"package": "libm", "version": "2.0.0"}]})
        # 1.5.0 is clean but older -> no downgrade!
        p = self.d.plan({"day": 0, "slots": 5})
        check_plan_invariants(self.d, 0, 5, p)
        self.assertEqual(p["plan"]["upgrades"], [])
        with self.assertRaises(ApiError) as ctx:
            self.d.plan({"day": 0, "slots": 1})
        self.assertEqual((ctx.exception.status, ctx.exception.code), (409, "already_planned"))


if __name__ == "__main__":
    unittest.main()
