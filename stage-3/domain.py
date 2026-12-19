"""Pure in-memory domain logic for the Exposure Stage-3 service.

No I/O, no HTTP, no clock or randomness. All operations are deterministic and
atomic (on ApiError no state is mutated), and all risk/weight arithmetic uses
exact Python integers.

Stage-3 additions over Stage-2:
- Releases may declare `requires`: up to 10 requirements on other packages in
  the same ecosystem with version ranges in that ecosystem's order. Release
  records always echo `requires` ([] when empty); earlier-stage replays without
  `requires` default to [].
- Every exposure carries `via`: the sorted, deduplicated package names of all
  top-level packages on the deployment that reach the exposed package via
  requirement edges between currently running packages (including the package
  itself when top-level; [] when no top-level package reaches it).
- Exact point-in-time reads via `as_of` on `exposures`, `summary`, and
  `get_deployment`, bounded by `min_as_of <= as_of <= day`. Server sets
  `min_as_of = day` after replaying a stage-1 or stage-2 import; `reset()`
  restores `min_as_of = 0`.
- Dependency-aware planner enforcing simultaneous-upgrade Rule 3 (every
  requirement of and on an upgraded package holds after all upgrades on that
  deployment are carried out together) and Rule 4 (fewer than `slots` slots
  used only when no Rule-3-valid upgrade set of any single deployment can close
  an open exposure), preserving Stage-2 shared slots, yanks, and freezes.
"""

from bisect import bisect_left, bisect_right
from fractions import Fraction
import heapq
import re


class ApiError(Exception):
    """Domain or validation error carrying HTTP status, error code, and text."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


# Imported after ApiError is defined so either import order works cleanly.
import validation  # noqa: E402

_INT_RE = re.compile(r"[0-9]+", re.ASCII)
_HORIZON_CAP = 30
_CSP_NODE_LIMIT = 8000


def _sla_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _in_range(ver_key: tuple, intro: tuple | None, fixed: tuple | None) -> bool:
    return (intro is None or ver_key >= intro) and (fixed is None or ver_key < fixed)


def _history_lookup(hist: list[tuple], day: int):
    """Return the last entry in monotonic day-keyed `hist` with entry[0] <= day, or None."""
    if not hist or day < hist[0][0]:
        return None
    if day >= hist[-1][0]:
        return hist[-1]
    lo, hi = 0, len(hist) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if hist[mid][0] <= day:
            lo = mid
        else:
            hi = mid - 1
    return hist[lo]


def _compute_via_map(
    packages: dict[tuple[str, str], tuple[str, tuple]],
    release_reqs: dict[tuple[str, str], dict[tuple, tuple]],
) -> dict[tuple[str, str], list[str]]:
    """Compute `via` (sorted top-level reaching package names) for every running package."""
    if not packages:
        return {}
    rev: dict[tuple[str, str], list[tuple[str, str]]] = {pk: [] for pk in packages}
    in_deg: dict[tuple[str, str], int] = {pk: 0 for pk in packages}
    for u, (_, u_vk) in packages.items():
        pkg_reqs = release_reqs.get(u)
        if not pkg_reqs:
            continue
        reqs = pkg_reqs.get(u_vk)
        if not reqs:
            continue
        for v, _, _ in reqs:
            if v in packages:
                rev[v].append(u)
                in_deg[v] += 1

    top_level = {pk for pk, deg in in_deg.items() if deg == 0}
    via_map: dict[tuple[str, str], list[str]] = {}
    for target in packages:
        seen = {target}
        stack = [target]
        tops: list[str] = []
        while stack:
            cur = stack.pop()
            if cur in top_level:
                tops.append(cur[1])
            for parent in rev[cur]:
                if parent not in seen:
                    seen.add(parent)
                    stack.append(parent)
        tops.sort()
        via_map[target] = tops
    return via_map


class _Deployment:
    __slots__ = (
        "deployment_id",
        "team_id",
        "criticality",
        "crit_history",
        "windows",
        "window_set",
        "win_history",
        "packages",
        "via_map",
        "freezes",
        "last_scan_day",
        "scan_history",
    )

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        # Monotonic day-keyed histories for exact end-of-day `as_of` lookups.
        self.crit_history: list[tuple[int, int]] = [(0, criticality)]
        self.windows: list[int] = list(windows)
        self.window_set: frozenset[int] = frozenset(windows)
        self.win_history: list[tuple[int, list[int]]] = [(0, list(windows))]
        # (ecosystem, package) -> (version_str, version_key)
        self.packages: dict[tuple[str, str], tuple[str, tuple]] = {}
        self.via_map: dict[tuple[str, str], list[str]] = {}
        # Inclusive freeze intervals (from_day, until_day).
        self.freezes: list[tuple[int, int]] = []
        self.last_scan_day: int | None = None
        # Entries: (scan_day, packages_dict, via_map_dict)
        self.scan_history: list[tuple[int, dict, dict]] = []

    def criticality_on(self, day: int) -> int:
        entry = _history_lookup(self.crit_history, day)
        return self.crit_history[0][1] if entry is None else entry[1]

    def windows_on(self, day: int) -> list[int]:
        entry = _history_lookup(self.win_history, day)
        return self.win_history[0][1] if entry is None else entry[1]

    def scan_on(self, day: int) -> tuple[int | None, dict, dict]:
        entry = _history_lookup(self.scan_history, day)
        if entry is None:
            return (None, {}, {})
        return entry

    def set_criticality(self, day: int, criticality: int) -> None:
        self.criticality = criticality
        if self.crit_history[-1][0] == day:
            self.crit_history[-1] = (day, criticality)
        else:
            self.crit_history.append((day, criticality))

    def set_windows(self, day: int, windows: list[int]) -> None:
        wcopy = list(windows)
        self.windows = wcopy
        self.window_set = frozenset(wcopy)
        if self.win_history[-1][0] == day:
            self.win_history[-1] = (day, list(wcopy))
        else:
            self.win_history.append((day, list(wcopy)))

    def record_scan(self, day: int, packages: dict, via_map: dict) -> None:
        self.packages = packages
        self.via_map = via_map
        self.last_scan_day = day
        if self.scan_history and self.scan_history[-1][0] == day:
            self.scan_history[-1] = (day, packages, via_map)
        else:
            self.scan_history.append((day, packages, via_map))

    def is_frozen(self, day: int) -> bool:
        for frm, until in self.freezes:
            if frm <= day <= until:
                return True
        return False

    def next_opportunity_gap(self, day: int) -> int:
        """Days until the deployment's next non-frozen maintenance window (1.._HORIZON_CAP)."""
        ws = self.window_set
        freezes = self.freezes
        if not freezes:
            for k in range(1, 8):
                if (day + k) % 7 in ws:
                    return k
            return 7  # pragma: no cover (windows is always non-empty)
        for k in range(1, _HORIZON_CAP + 1):
            d = day + k
            if d % 7 in ws and not self.is_frozen(d):
                return k
        return _HORIZON_CAP

    def to_dict(self, day: int | None = None) -> dict:
        if day is None:
            crit = self.criticality
            windows = list(self.windows)
            pkgs = self.packages
            scan_day = self.last_scan_day
        else:
            crit = self.criticality_on(day)
            windows = list(self.windows_on(day))
            scan_day, pkgs, _ = self.scan_on(day)
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": crit,
            "windows": windows,
            "packages": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": pkgs[(eco, pkg)][0],
                }
                for eco, pkg in sorted(pkgs)
            ],
            "last_scan_day": scan_day,
        }


class _Advisory:
    __slots__ = (
        "advisory_id",
        "ecosystem",
        "package",
        "pkg_key",
        "ranges",
        "parsed_ranges",
        "severity",
        "likelihood",
        "published_day",
        "exploited_day",
    )

    def __init__(
        self,
        advisory_id: str,
        ecosystem: str,
        package: str,
        ranges: list[dict],
        severity: int,
        likelihood: int,
        published_day: int,
    ):
        self.advisory_id = advisory_id
        self.ecosystem = ecosystem
        self.package = package
        self.pkg_key = (ecosystem, package)
        self.ranges = [dict(r) for r in ranges]
        self.parsed_ranges = [
            (
                None
                if r["introduced"] is None
                else validation.parse_version(ecosystem, r["introduced"]),
                None
                if r["fixed"] is None
                else validation.parse_version(ecosystem, r["fixed"]),
            )
            for r in ranges
        ]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day: int | None = None

    def matches(self, version_key: tuple) -> bool:
        for intro, fixed in self.parsed_ranges:
            if (intro is None or version_key >= intro) and (
                fixed is None or version_key < fixed
            ):
                return True
        return False

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [dict(r) for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


class _Exposure:
    __slots__ = ("deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day")

    def __init__(self, deployment_id: str, advisory_id: str, opened_day: int, fix_by: int):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.closed_day: int | None = None

    def is_open_on(self, day: int) -> bool:
        return self.opened_day <= day and (self.closed_day is None or day < self.closed_day)


def _exposure_weight(crit: int, adv: _Advisory, exp: _Exposure, day: int) -> int:
    exp_mult = 10 if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
    over_mult = 5 if day > exp.fix_by else 1
    return crit * adv.severity * exp_mult * over_mult


def _horizon_score(crit: int, adv: _Advisory, fix_by: int, day: int, gap: int) -> int:
    """Exact integer score of holding an exposure over [day, day + gap - 1].

    Uses exact integer arithmetic scaled by 1000 so exploited advisories carry
    a 10_000 multiplier and unexploited advisories carry (1_000 + likelihood),
    while accounting for any fix_by -> overdue (5x) crossing within the window gap.
    """
    if adv.exploited_day is not None and adv.exploited_day <= day:
        eff_mult = 10_000
    else:
        eff_mult = 1_000 + adv.likelihood
    base = crit * adv.severity * eff_mult
    if base == 0:
        return 0
    first_over = fix_by + 1
    end = day + gap
    if first_over <= day:
        overdue_days = gap
    elif first_over >= end:
        overdue_days = 0
    else:
        overdue_days = end - first_over
    normal_days = gap - overdue_days
    return base * (normal_days + 5 * overdue_days)


def _opened_mask_cost(
    opened_mask: int,
    advs: list[_Advisory],
    crit: int,
    gap: int,
    day: int,
) -> tuple[int, int]:
    """Return (opened_horizon, opened_today) for newly opened advisory bits."""
    if opened_mask == 0:
        return (0, 0)
    opened_horizon = 0
    opened_today = 0
    m = opened_mask
    while m:
        lsb = m & -m
        adv = advs[lsb.bit_length() - 1]
        exp_mult = 10 if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
        opened_today += crit * adv.severity * exp_mult
        opened_horizon += _horizon_score(crit, adv, day + _sla_days(adv.severity), day, gap)
        m ^= lsb
    return (opened_horizon, opened_today)


def _parse_limit(limit) -> int:
    if limit is None:
        return 100
    if isinstance(limit, int) and not isinstance(limit, bool):
        val = limit
    elif isinstance(limit, str) and _INT_RE.fullmatch(limit) is not None:
        val = int(limit)
    else:
        raise ApiError(422, "validation_failed", "limit must be an integer 1..500")
    if not (1 <= val <= 500):
        raise ApiError(422, "validation_failed", "limit must be between 1 and 500")
    return val


def _parse_after(after) -> tuple[str, str] | None:
    if after is None:
        return None
    if not isinstance(after, str):
        raise ApiError(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
    parts = after.split("/")
    if (
        len(parts) != 2
        or validation.ID_RE.fullmatch(parts[0]) is None
        or validation.ID_RE.fullmatch(parts[1]) is None
    ):
        raise ApiError(422, "validation_failed", "after must be two ids joined by /")
    return (parts[0], parts[1])


def _parse_ecosystem_filter(ecosystem) -> str | None:
    if ecosystem is None:
        return None
    if not isinstance(ecosystem, str) or ecosystem not in validation.ECOSYSTEM_SET:
        raise ApiError(
            422,
            "validation_failed",
            f"ecosystem must be one of {', '.join(validation.ECOSYSTEMS)}",
        )
    return ecosystem


def _priority_key(net_h: int, net_t: int, cost: int, extra: tuple) -> tuple:
    """Min-heap key maximizing net_h / cost (with 0-cost free piggybacks first)."""
    if cost == 0:
        return (0, -net_h, -net_t, 0, extra)
    return (1, -net_h / cost, Fraction(-net_h, cost), -net_t / cost, Fraction(-net_t, cost), cost, extra)


class _DepPlanCtx:
    """Per-deployment planning state and dependency constraint helpers."""

    __slots__ = (
        "domain",
        "dep",
        "dep_id",
        "day",
        "crit",
        "gap",
        "curr",
        "fixed",
        "fixed_rev_reqs",
        "curr_rev_reqs",
        "open_mask_by_pkg",
        "open_scored_by_pkg",
        "open_totals_by_pkg",
        "exposed_pkgs",
        "ecos_with_reqs",
        "_eco_ranges_cache",
    )

    def __init__(
        self,
        domain_obj: "Domain",
        dep: _Deployment,
        day: int,
        adv_ids: set[str],
    ):
        self.domain = domain_obj
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        self.crit = dep.criticality_on(day)
        self.gap = dep.next_opportunity_gap(day)
        self.curr: dict[tuple[str, str], tuple] = {
            pk: vk for pk, (_, vk) in dep.packages.items()
        }
        # pkg_key -> (ver_key, ver_str) already committed to this plan
        self.fixed: dict[tuple[str, str], tuple[tuple, str]] = {}
        # target_pkg -> list[(src_pkg, intro, fixed)] from packages in `self.fixed`
        self.fixed_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        # target_pkg -> list[(src_pkg, intro, fixed)] from current versions in `self.curr`
        self.curr_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        self.ecos_with_reqs: set[str] = set()
        self._eco_ranges_cache: dict[str, dict[tuple[str, str], tuple]] = {}

        if domain_obj._any_requires:
            rel_reqs = domain_obj._release_reqs
            for w, w_vk in self.curr.items():
                w_reqs = rel_reqs.get(w, {}).get(w_vk, ())
                if w_reqs:
                    self.ecos_with_reqs.add(w[0])
                    for v, intro, fixed in w_reqs:
                        if v in self.curr:
                            self.curr_rev_reqs.setdefault(v, []).append((w, intro, fixed))
                # Also mark ecosystem if any newer non-yanked release of w has requirements.
                if w[0] not in self.ecos_with_reqs and w in rel_reqs:
                    _, active_keys, _, _, _, _ = domain_obj._get_pkg_masks(w)
                    first_newer = bisect_right(active_keys, w_vk)
                    pkg_req_map = rel_reqs[w]
                    for i in range(first_newer, len(active_keys)):
                        if pkg_req_map.get(active_keys[i]):
                            self.ecos_with_reqs.add(w[0])
                            break

        by_pkg: dict[tuple[str, str], list[tuple[_Advisory, _Exposure]]] = {}
        for adv_id in adv_ids:
            adv = domain_obj._advisories[adv_id]
            exp = domain_obj._open_exposures[(self.dep_id, adv_id)]
            by_pkg.setdefault(adv.pkg_key, []).append((adv, exp))

        self.open_mask_by_pkg: dict[tuple[str, str], int] = {}
        self.open_scored_by_pkg: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        self.open_totals_by_pkg: dict[tuple[str, str], tuple[int, int]] = {}
        self.exposed_pkgs: set[tuple[str, str]] = set()

        for pkg_key, open_items in by_pkg.items():
            _, _, _, _, _, adv_index = domain_obj._get_pkg_masks(pkg_key)
            curr_open_mask = 0
            open_scored: list[tuple[int, int, int]] = []
            tot_today = 0
            tot_horizon = 0
            for adv, exp in open_items:
                bit = 1 << adv_index[adv.advisory_id]
                curr_open_mask |= bit
                today_w = _exposure_weight(self.crit, adv, exp, day)
                h_score = _horizon_score(self.crit, adv, exp.fix_by, day, self.gap)
                open_scored.append((bit, today_w, h_score))
                tot_today += today_w
                tot_horizon += h_score
            self.open_mask_by_pkg[pkg_key] = curr_open_mask
            self.open_scored_by_pkg[pkg_key] = open_scored
            self.open_totals_by_pkg[pkg_key] = (tot_horizon, tot_today)
            self.exposed_pkgs.add(pkg_key)

    def reqs_of(self, pkg_key: tuple[str, str], ver_key: tuple) -> tuple:
        pkg_map = self.domain._release_reqs.get(pkg_key)
        if not pkg_map:
            return ()
        return pkg_map.get(ver_key, ())

    def eff_ver(self, pkg_key: tuple[str, str]) -> tuple:
        fx = self.fixed.get(pkg_key)
        return self.curr[pkg_key] if fx is None else fx[0]

    def commit(self, pkg_key: tuple[str, str], ver_key: tuple, ver_str: str) -> None:
        self.fixed[pkg_key] = (ver_key, ver_str)
        self.exposed_pkgs.discard(pkg_key)
        for v, intro, fixed in self.reqs_of(pkg_key, ver_key):
            if v in self.curr:
                self.fixed_rev_reqs.setdefault(v, []).append((pkg_key, intro, fixed))

    def eval_pkg_target(self, pkg_key: tuple[str, str], idx: int) -> tuple[int, int, bool]:
        """Return (net_horizon, net_today, closes_open) for upgrading pkg_key to active index idx."""
        _, _, masks, _, _, _ = self.domain._get_pkg_masks(pkg_key)
        cand_mask = masks[idx]
        advs = self.domain._advisories_by_pkg.get(pkg_key, ())
        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        if curr_open == 0:
            if cand_mask == 0:
                return (0, 0, False)
            oh, ot = _opened_mask_cost(cand_mask, advs, self.crit, self.gap, self.day)
            return (-oh, -ot, False)

        closed_mask = curr_open & ~cand_mask
        closes = closed_mask != 0
        if cand_mask == 0:
            tot_h, tot_t = self.open_totals_by_pkg[pkg_key]
            return (tot_h, tot_t, closes)

        saved_h = 0
        saved_t = 0
        if closes:
            for bit, today_w, h_score in self.open_scored_by_pkg[pkg_key]:
                if closed_mask & bit:
                    saved_h += h_score
                    saved_t += today_w
        opened_mask = cand_mask & ~curr_open
        oh, ot = _opened_mask_cost(opened_mask, advs, self.crit, self.gap, self.day)
        return (saved_h - oh, saved_t - ot, closes)

    def is_single_valid(self, pkg_key: tuple[str, str], ver_key: tuple) -> bool:
        """True iff adding `pkg_key -> ver_key` alone to `self.fixed` satisfies Rule 3."""
        if pkg_key in self.fixed:
            return False
        if pkg_key[0] not in self.ecos_with_reqs:
            return True
        # 1. All requirements of (pkg_key, ver_key) must hold.
        for v, intro, fixed in self.reqs_of(pkg_key, ver_key):
            if v not in self.curr:
                return False
            if not _in_range(self.eff_ver(v), intro, fixed):
                return False
        # 2. All requirements on pkg_key from un-upgraded packages must hold.
        for w, intro, fixed in self.curr_rev_reqs.get(pkg_key, ()):
            if w not in self.fixed and not _in_range(ver_key, intro, fixed):
                return False
        # 3. All requirements on pkg_key from already-upgraded packages must hold.
        for _, intro, fixed in self.fixed_rev_reqs.get(pkg_key, ()):
            if not _in_range(ver_key, intro, fixed):
                return False
        return True

    def _eco_ranges(self, eco: str) -> dict[tuple[str, str], tuple]:
        cached = self._eco_ranges_cache.get(eco)
        if cached is not None:
            return cached
        buckets: dict[tuple[str, str], set[tuple[tuple | None, tuple | None]]] = {}
        rel_reqs = self.domain._release_reqs
        for w, w_curr in self.curr.items():
            if w[0] != eco:
                continue
            pkg_req_map = rel_reqs.get(w)
            if not pkg_req_map:
                continue
            for v, intro, fixed in pkg_req_map.get(w_curr, ()):
                if v in self.curr:
                    buckets.setdefault(v, set()).add((intro, fixed))
            _, active_keys, _, _, _, _ = self.domain._get_pkg_masks(w)
            first_newer = bisect_right(active_keys, w_curr)
            for i in range(first_newer, len(active_keys)):
                for v, intro, fixed in pkg_req_map.get(active_keys[i], ()):
                    if v in self.curr:
                        buckets.setdefault(v, set()).add((intro, fixed))
        result = {pk: tuple(sorted(rset, key=lambda r: (r[0] is not None, r[0] or (), r[1] is not None, r[1] or ())))
                  for pk, rset in buckets.items()}
        self._eco_ranges_cache[eco] = result
        return result

    def _dedup_cands(
        self,
        pkg_key: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        ranges_on_pkg: tuple,
        must_close: bool,
    ) -> list[tuple]:
        """Deduplicated candidate list for `pkg_key` as tuples:
        `(idx, ver_key, ver_str, c_cost, net_h, net_t, cand_mask, reqs_tuple)`.
        """
        active_releases, active_keys, masks, _, _, _ = self.domain._get_pkg_masks(pkg_key)
        if not active_keys:
            return []
        curr_vk = self.curr[pkg_key]
        first_newer = bisect_right(active_keys, curr_vk)
        if first_newer >= len(active_keys):
            return []

        eco = pkg_key[0]
        is_plain = eco == "plain"
        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        fixed_reqs_on_p = self.fixed_rev_reqs.get(pkg_key, ())

        # Keep newest representative per behavioral equivalence signature.
        seen_sigs: set[tuple] = set()
        out: list[tuple] = []
        for idx in range(len(active_keys) - 1, first_newer - 1, -1):
            vk, vs = active_releases[idx]
            cand_mask = masks[idx]
            if must_close and (curr_open & ~cand_mask) == 0:
                continue
            reqs = self.reqs_of(pkg_key, vk)
            # Filter out versions requiring packages not running or incompatible with fixed upgrades.
            ok = True
            for v, intro, fixed in reqs:
                if v not in self.curr:
                    ok = False
                    break
                fx = self.fixed.get(v)
                if fx is not None and not _in_range(fx[0], intro, fixed):
                    ok = False
                    break
            if not ok:
                continue
            if fixed_reqs_on_p:
                for _, intro, fixed in fixed_reqs_on_p:
                    if not _in_range(vk, intro, fixed):
                        ok = False
                        break
                if not ok:
                    continue

            in_mask = 0
            for bit_i, (intro, fixed) in enumerate(ranges_on_pkg):
                if _in_range(vk, intro, fixed):
                    in_mask |= 1 << bit_i
            is_shared = (not is_plain) and ((pkg_key, vk) in opened_shared)
            sig = (cand_mask, reqs, in_mask, is_shared)
            if sig in seen_sigs:
                continue
            seen_sigs.add(sig)
            c_cost = 0 if is_shared else 1
            net_h, net_t, _ = self.eval_pkg_target(pkg_key, idx)
            out.append((idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs))

        if must_close:
            out.sort(key=lambda c: (-c[4], -c[5], c[3], c[6].bit_count(), -c[0]))
        else:
            out.sort(key=lambda c: (c[3], -c[4], -c[5], c[6].bit_count(), -c[0]))
        return out

    def solve_upgrade_set(
        self,
        p_target: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        max_cost: int,
        require_positive: bool = False,
        min_size: int = 1,
    ) -> tuple[int, int, int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
        """Find the best Rule-3-valid upgrade set closing an open exposure on `p_target`.

        Returns `(slot_cost, net_horizon, net_today, assign)` where
        `assign: {pkg_key: (idx, ver_key, ver_str)}`, or None if no valid set
        exists within `max_cost`.
        """
        if p_target in self.fixed or p_target not in self.open_mask_by_pkg:
            return None
        eco = p_target[0]
        eco_ranges = self._eco_ranges(eco) if eco in self.ecos_with_reqs else {}
        t_cands = self._dedup_cands(p_target, opened_shared, eco_ranges.get(p_target, ()), must_close=True)
        if not t_cands:
            return None

        # Fast path when this deployment's ecosystem has no requirement edges at all.
        if eco not in self.ecos_with_reqs:
            if min_size > 1:
                return None
            best = None
            for idx, vk, vs, c_cost, net_h, net_t, _, _ in t_cands:
                if c_cost > max_cost:
                    continue
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                cand_key = _priority_key(net_h, net_t, c_cost, (1, -idx))
                if best is None or cand_key < best[0]:
                    best = (cand_key, c_cost, net_h, net_t, {p_target: (idx, vk, vs)})
            if best is None:
                return None
            return (best[1], best[2], best[3], best[4])

        # Lazily cached candidate domains for companion packages in this solve.
        comp_cache: dict[tuple[str, str], list[tuple]] = {}

        def get_comp_cands(pk: tuple[str, str]) -> list[tuple]:
            res = comp_cache.get(pk)
            if res is None:
                res = self._dedup_cands(pk, opened_shared, eco_ranges.get(pk, ()), must_close=False)
                comp_cache[pk] = res
            return res

        eco_unfixed = sum(1 for pk in self.curr if pk[0] == eco and pk not in self.fixed)
        max_b = min(max_cost, eco_unfixed)
        if max_b < 0:
            return None

        dead_t_indices: set[int] = set()
        solved_masks: set[int] = set()
        best = None  # (priority_key, cost, net_h, net_t, assign_dict)

        def score_assign(assign: dict[tuple[str, str], tuple[int, tuple, str]]) -> tuple[int, int]:
            th = 0
            tt = 0
            for pk, (a_idx, _, _) in assign.items():
                nh, nt, _ = self.eval_pkg_target(pk, a_idx)
                th += nh
                tt += nt
            return (th, tt)

        def dfs(
            assign: dict[tuple[str, str], tuple[int, tuple, str]],
            assign_reqs: dict[tuple[str, str], tuple],
            used_cost: int,
            budget: int,
            nodes: list[int],
            pruned_budget: list[bool],
        ) -> tuple[int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
            nodes[0] += 1
            if nodes[0] > _CSP_NODE_LIMIT:
                pruned_budget[0] = True
                return None

            forced: set[tuple[str, str]] = set()
            # Scan violations across currently assigned packages.
            for u, (_, u_vk, _) in assign.items():
                for v, intro, fixed in assign_reqs[u]:
                    if v in assign:
                        if not _in_range(assign[v][1], intro, fixed):
                            return None
                    elif v in self.fixed:
                        if not _in_range(self.fixed[v][0], intro, fixed):
                            return None
                    else:
                        if not _in_range(self.curr[v], intro, fixed):
                            forced.add(v)
                for w, intro, fixed in self.curr_rev_reqs.get(u, ()):
                    if w not in assign and w not in self.fixed:
                        if not _in_range(u_vk, intro, fixed):
                            forced.add(w)

            if not forced:
                return (used_cost, dict(assign))

            # Filter domains for every forced package and check lower bound.
            compat: dict[tuple[str, str], list[tuple]] = {}
            rem = budget - used_cost
            lb = 0
            for p in forced:
                p_all = get_comp_cands(p)
                if not p_all:
                    return None
                # Collect requirements from `assign` onto `p`.
                inc_reqs: list[tuple[tuple | None, tuple | None]] = []
                for u, u_reqs in assign_reqs.items():
                    for v, intro, fixed in u_reqs:
                        if v == p:
                            inc_reqs.append((intro, fixed))
                p_compat: list[tuple] = []
                min_c = 2
                any_struct = False
                for cand in p_all:
                    _, vk, _, c_cost, _, _, _, c_reqs = cand
                    ok = True
                    for intro, fixed in inc_reqs:
                        if not _in_range(vk, intro, fixed):
                            ok = False
                            break
                    if not ok:
                        continue
                    for v, intro, fixed in c_reqs:
                        if v in assign and not _in_range(assign[v][1], intro, fixed):
                            ok = False
                            break
                    if not ok:
                        continue
                    any_struct = True
                    if c_cost <= rem:
                        p_compat.append(cand)
                        if c_cost < min_c:
                            min_c = c_cost
                    else:
                        pruned_budget[0] = True
                if not p_compat:
                    if any_struct:
                        pruned_budget[0] = True
                    return None
                compat[p] = p_compat
                lb += min_c

            if lb > rem:
                pruned_budget[0] = True
                return None

            p_next = min(forced, key=lambda p: (len(compat[p]), p))
            for cand in compat[p_next]:
                c_idx, c_vk, c_vs, c_cost, _, _, _, c_reqs = cand
                assign[p_next] = (c_idx, c_vk, c_vs)
                assign_reqs[p_next] = c_reqs
                res = dfs(assign, assign_reqs, used_cost + c_cost, budget, nodes, pruned_budget)
                del assign[p_next]
                del assign_reqs[p_next]
                if res is not None:
                    return res
            return None

        # Iterative deepening on incremental slot budget so minimal-slot sets
        # are always found first and impossible branches prune immediately.
        for budget in range(0, max_b + 1):
            any_live = False
            budget_solved: set[int] = set()
            for t_i, cand in enumerate(t_cands):
                if t_i in dead_t_indices:
                    continue
                idx, vk, vs, c_cost, cand_net_h, _, cand_mask, reqs = cand
                if cand_mask in solved_masks:
                    continue
                if c_cost > budget:
                    any_live = True
                    continue
                pruned_budget = [False]
                nodes = [0]
                res = dfs({p_target: (idx, vk, vs)}, {p_target: reqs}, c_cost, budget, nodes, pruned_budget)
                if res is None:
                    if not pruned_budget[0]:
                        dead_t_indices.add(t_i)
                    else:
                        any_live = True
                    continue
                actual_cost, assign = res
                if len(assign) < min_size:
                    continue
                net_h, net_t = score_assign(assign)
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                if net_h >= cand_net_h or not require_positive:
                    budget_solved.add(cand_mask)
                pkey = _priority_key(net_h, net_t, actual_cost, (len(assign), -idx))
                if best is None or pkey < best[0]:
                    best = (pkey, actual_cost, net_h, net_t, assign)
            solved_masks |= budget_solved
            if best is not None and not require_positive:
                # Phase 2: stop as soon as we have the best solution at the smallest budget.
                break
            if not any_live:
                break
            # In Phase 1, if we already solved a clean (cand_mask == 0) target at budget <= 1,
            # no higher budget can improve risk-per-slot.
            if best is not None and 0 in solved_masks and budget <= 1:
                break

        if best is None:
            return None
        return (best[1], best[2], best[3], best[4])


class Domain:
    """Pure deterministic domain state for Exposure Stage 3."""

    def __init__(self):
        self.day: int = 0
        self.min_as_of: int = 0
        self._teams: set[str] = set()
        self._deployments: dict[str, _Deployment] = {}
        self._team_deps: dict[str, list[str]] = {}
        self._deps_by_pkg: dict[tuple[str, str], set[str]] = {}

        # Releases indexed by (ecosystem, package).
        # _releases_by_pkg[pkg_key][ver_key] = original_released_version_str
        self._releases_by_pkg: dict[tuple[str, str], dict[tuple, str]] = {}
        self._pkg_releases: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
        self._pkg_release_keys: dict[tuple[str, str], list[tuple]] = {}
        # Parsed requirements: _release_reqs[pkg_key][ver_key] = tuple[(req_pkg_key, intro_key, fixed_key), ...]
        self._release_reqs: dict[tuple[str, str], dict[tuple, tuple]] = {}
        self._any_requires: bool = False
        # Yanked version keys per (ecosystem, package).
        self._yanked_by_pkg: dict[tuple[str, str], set[tuple]] = {}

        # Advisories indexed by id and by (ecosystem, package).
        self._advisories: dict[str, _Advisory] = {}
        self._advisories_by_pkg: dict[tuple[str, str], list[_Advisory]] = {}

        # Currently open exposures keyed by (deployment_id, advisory_id) plus per-deployment index.
        self._open_exposures: dict[tuple[str, str], _Exposure] = {}
        self._dep_exposures: dict[str, set[str]] = {}
        # Complete interval history of exposures per deployment for exact `as_of` queries.
        self._dep_exposure_history: dict[str, list[_Exposure]] = {}

        # Days that already have a plan.
        self._planned_days: set[int] = set()

        # Per-(ecosystem, package) bitmask cache for non-yanked releases;
        # invalidated on release, advisory, or yank.
        self._pkg_mask_cache: dict[tuple[str, str], tuple] = {}

    def reset(self, cfg: dict) -> None:
        self.day = 0
        self.min_as_of = 0
        self._teams = {t["team_id"] for t in cfg["teams"]}
        self._deployments = {}
        self._team_deps = {tid: [] for tid in self._teams}
        self._deps_by_pkg = {}
        self._releases_by_pkg = {}
        self._pkg_releases = {}
        self._pkg_release_keys = {}
        self._release_reqs = {}
        self._any_requires = False
        self._yanked_by_pkg = {}
        self._advisories = {}
        self._advisories_by_pkg = {}
        self._open_exposures = {}
        self._dep_exposures = {}
        self._dep_exposure_history = {}
        self._planned_days = set()
        self._pkg_mask_cache = {}

        for item in cfg["deployments"]:
            dep = _Deployment(
                deployment_id=item["deployment_id"],
                team_id=item["team_id"],
                criticality=item["criticality"],
                windows=item["windows"],
            )
            self._deployments[dep.deployment_id] = dep
            self._team_deps[dep.team_id].append(dep.deployment_id)
            self._dep_exposures[dep.deployment_id] = set()
            self._dep_exposure_history[dep.deployment_id] = []

    # -- lookup helpers ----------------------------------------------------
    def has_team(self, team_id: str) -> bool:
        return team_id in self._teams

    def has_deployment(self, deployment_id: str) -> bool:
        return deployment_id in self._deployments

    def deployment_team(self, deployment_id: str) -> str | None:
        dep = self._deployments.get(deployment_id)
        return None if dep is None else dep.team_id

    def has_advisory(self, advisory_id: str) -> bool:
        return advisory_id in self._advisories

    def _parse_as_of(self, as_of) -> int:
        if as_of is None:
            return self.day
        if isinstance(as_of, int) and not isinstance(as_of, bool):
            val = as_of
        elif isinstance(as_of, str) and _INT_RE.fullmatch(as_of) is not None:
            val = int(as_of)
        else:
            raise ApiError(
                422,
                "validation_failed",
                f"as_of must be an integer between {self.min_as_of} and {self.day}",
            )
        if val < 0 or val < self.min_as_of or val > self.day:
            raise ApiError(
                422,
                "validation_failed",
                f"as_of must be between {self.min_as_of} and {self.day}",
            )
        return val

    # -- state-changing operations -----------------------------------------
    def release(self, body: dict) -> dict:
        eco = body.get("ecosystem", "plain")
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        raw_requires = body.get("requires", [])
        pkg_key = (eco, pkg)
        ver_key = validation.parse_version(eco, ver)

        pkg_map = self._releases_by_pkg.get(pkg_key)
        if pkg_map is not None and ver_key in pkg_map:
            raise ApiError(409, "already_released", f"release {eco} {pkg}@{ver} already exists")

        parsed_reqs = tuple(
            (
                (eco, r["package"]),
                None
                if r["range"]["introduced"] is None
                else validation.parse_version(eco, r["range"]["introduced"]),
                None
                if r["range"]["fixed"] is None
                else validation.parse_version(eco, r["range"]["fixed"]),
            )
            for r in raw_requires
        )
        echo_reqs = [
            {"package": r["package"], "range": dict(r["range"])}
            for r in raw_requires
        ]

        if pkg_map is None:
            pkg_map = {}
            self._releases_by_pkg[pkg_key] = pkg_map
        pkg_map[ver_key] = ver

        if parsed_reqs:
            self._release_reqs.setdefault(pkg_key, {})[ver_key] = parsed_reqs
            self._any_requires = True

        rel_list = self._pkg_releases.setdefault(pkg_key, [])
        key_list = self._pkg_release_keys.setdefault(pkg_key, [])
        idx = bisect_left(key_list, ver_key)
        key_list.insert(idx, ver_key)
        rel_list.insert(idx, (ver_key, ver))
        self._pkg_mask_cache.pop(pkg_key, None)
        self.day = max(self.day, day)
        return {
            "release": {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "requires": echo_reqs,
            }
        }

    def yank(self, body: dict) -> dict:
        eco = body.get("ecosystem", "plain")
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        pkg_key = (eco, pkg)
        ver_key = validation.parse_version(eco, ver)

        pkg_map = self._releases_by_pkg.get(pkg_key)
        if pkg_map is None or ver_key not in pkg_map:
            raise ApiError(409, "unknown_release", f"unknown release {eco} {pkg}@{ver}")

        released_ver = pkg_map[ver_key]
        yanked = self._yanked_by_pkg.get(pkg_key)
        if yanked is not None and ver_key in yanked:
            raise ApiError(
                409,
                "already_yanked",
                f"release {eco} {pkg}@{released_ver} already yanked",
            )

        if yanked is None:
            yanked = set()
            self._yanked_by_pkg[pkg_key] = yanked
        yanked.add(ver_key)
        self._pkg_mask_cache.pop(pkg_key, None)
        self.day = max(self.day, day)
        return {
            "yank": {
                "ecosystem": eco,
                "package": pkg,
                "version": released_ver,
                "day": day,
            }
        }

    def freeze(self, body: dict, team_id: str | None = None) -> dict:
        dep_id = body["deployment_id"]
        dep = self._deployments.get(dep_id)
        if dep is None or (team_id is not None and dep.team_id != team_id):
            raise ApiError(404, "not_found", "unknown deployment")
        frm = body["from"]
        until = body["until"]
        day = body["day"]
        dep.freezes.append((frm, until))
        self.day = max(self.day, day)
        return {
            "freeze": {
                "deployment_id": dep_id,
                "from": frm,
                "until": until,
                "day": day,
            }
        }

    def advisory(self, body: dict) -> dict:
        adv_id = body["advisory_id"]
        if adv_id in self._advisories:
            raise ApiError(409, "already_exists", f"advisory {adv_id} already exists")
        eco = body.get("ecosystem", "plain")
        pkg = body["package"]
        day = body["day"]
        adv = _Advisory(
            advisory_id=adv_id,
            ecosystem=eco,
            package=pkg,
            ranges=body["ranges"],
            severity=body["severity"],
            likelihood=body["likelihood"],
            published_day=day,
        )
        self._advisories[adv_id] = adv
        self._advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv)
        self._pkg_mask_cache.pop(adv.pkg_key, None)

        # Open exposures for all deployments currently running this package in-range.
        sla = _sla_days(adv.severity)
        for dep_id in self._deps_by_pkg.get(adv.pkg_key, ()):
            dep = self._deployments[dep_id]
            ver_key = dep.packages[adv.pkg_key][1]
            if adv.matches(ver_key):
                exp = _Exposure(
                    deployment_id=dep_id,
                    advisory_id=adv_id,
                    opened_day=day,
                    fix_by=day + sla,
                )
                self._open_exposures[(dep_id, adv_id)] = exp
                self._dep_exposures[dep_id].add(adv_id)
                self._dep_exposure_history[dep_id].append(exp)

        self.day = max(self.day, day)
        return {"advisory": adv.to_dict()}

    def exploited(self, advisory_id: str, body: dict) -> dict:
        adv = self._advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if adv.exploited_day is not None:
            raise ApiError(409, "already_exploited", f"advisory {advisory_id} already exploited")
        day = body["day"]
        adv.exploited_day = day
        self.day = max(self.day, day)
        return {"advisory": adv.to_dict()}

    def scan(self, deployment_id: str, body: dict) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        # Atomicity: verify every (ecosystem, package)@version is released (by version key)
        # before mutating anything. Yanked releases remain valid in scans.
        parsed_pkgs: dict[tuple[str, str], tuple[str, tuple]] = {}
        for item in body["packages"]:
            eco = item.get("ecosystem", "plain")
            pkg = item["package"]
            ver = item["version"]
            pkg_key = (eco, pkg)
            ver_key = validation.parse_version(eco, ver)
            pkg_map = self._releases_by_pkg.get(pkg_key)
            if pkg_map is None or ver_key not in pkg_map:
                raise ApiError(409, "unknown_release", f"unknown release {eco} {pkg}@{ver}")
            parsed_pkgs[pkg_key] = (ver, ver_key)

        day = body["day"]
        old_pkgs = dep.packages
        for pkg_key in old_pkgs:
            if pkg_key not in parsed_pkgs:
                s = self._deps_by_pkg.get(pkg_key)
                if s is not None:
                    s.discard(deployment_id)
        for pkg_key in parsed_pkgs:
            if pkg_key not in old_pkgs:
                self._deps_by_pkg.setdefault(pkg_key, set()).add(deployment_id)

        via_map = _compute_via_map(parsed_pkgs, self._release_reqs)
        dep.record_scan(day, parsed_pkgs, via_map)

        # Reconcile exposures for this deployment: keep continuously exposed ones
        # with their original opened_day/fix_by, close non-matching, open new ones.
        now_matching: set[str] = set()
        for pkg_key, (_, ver_key) in parsed_pkgs.items():
            for adv in self._advisories_by_pkg.get(pkg_key, ()):
                if adv.matches(ver_key):
                    now_matching.add(adv.advisory_id)

        prev_open = self._dep_exposures[deployment_id]
        for adv_id in prev_open - now_matching:
            exp = self._open_exposures.pop((deployment_id, adv_id))
            exp.closed_day = day
        for adv_id in now_matching - prev_open:
            adv = self._advisories[adv_id]
            exp = _Exposure(
                deployment_id=deployment_id,
                advisory_id=adv_id,
                opened_day=day,
                fix_by=day + _sla_days(adv.severity),
            )
            self._open_exposures[(deployment_id, adv_id)] = exp
            self._dep_exposure_history[deployment_id].append(exp)
        self._dep_exposures[deployment_id] = now_matching

        self.day = max(self.day, day)
        return {"deployment": dep.to_dict()}

    def change(self, deployment_id: str, body: dict) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        day = body["day"]
        if "criticality" in body:
            dep.set_criticality(day, body["criticality"])
        if "windows" in body:
            dep.set_windows(day, body["windows"])
        self.day = max(self.day, day)
        return {"deployment": dep.to_dict()}

    def _get_pkg_masks(self, pkg_key: tuple[str, str]) -> tuple:
        cached = self._pkg_mask_cache.get(pkg_key)
        if cached is not None:
            return cached
        all_releases = self._pkg_releases.get(pkg_key, ())
        yanked = self._yanked_by_pkg.get(pkg_key)
        if yanked:
            active_releases = [(vk, vs) for vk, vs in all_releases if vk not in yanked]
        else:
            active_releases = list(all_releases)
        active_keys = [vk for vk, _ in active_releases]
        advs = self._advisories_by_pkg.get(pkg_key, ())
        n = len(active_keys)
        masks = [0] * n
        adv_index: dict[str, int] = {}
        for bit_idx, adv in enumerate(advs):
            adv_index[adv.advisory_id] = bit_idx
            bit = 1 << bit_idx
            for intro, fixed in adv.parsed_ranges:
                lo = 0 if intro is None else bisect_left(active_keys, intro)
                hi = n if fixed is None else bisect_left(active_keys, fixed)
                for i in range(lo, hi):
                    masks[i] |= bit

        max_clean_idx = -1
        seen_sigs: set[tuple] = set()
        distinct_newest: list[tuple[int, int]] = []
        pkg_req_map = self._release_reqs.get(pkg_key, {})
        for i in range(n - 1, -1, -1):
            m = masks[i]
            if m == 0 and max_clean_idx == -1 and not pkg_req_map.get(active_keys[i]):
                max_clean_idx = i
            sig = (m, pkg_req_map.get(active_keys[i], ()))
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                distinct_newest.append((i, m))

        result = (active_releases, active_keys, masks, max_clean_idx, distinct_newest, adv_index)
        self._pkg_mask_cache[pkg_key] = result
        return result

    def plan(self, body: dict) -> dict:
        day = body["day"]
        slots = body["slots"]
        if day in self._planned_days:
            raise ApiError(409, "already_planned", f"plan already exists for day {day}")

        upgrades: list[dict] = []
        if slots > 0:
            dow = day % 7
            ctxs: dict[str, _DepPlanCtx] = {}
            non_plain_deps_by_pkg: dict[tuple[str, str], list[str]] = {}
            for dep_id, adv_ids in self._dep_exposures.items():
                if not adv_ids:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue
                ctx = _DepPlanCtx(self, dep, day, adv_ids)
                ctxs[dep_id] = ctx
                for pkg_key in ctx.exposed_pkgs:
                    if pkg_key[0] != "plain":
                        non_plain_deps_by_pkg.setdefault(pkg_key, []).append(dep_id)

            used_slots = 0
            opened_shared: set[tuple[tuple[str, str], tuple]] = set()
            dep_gen: dict[str, int] = {dep_id: 0 for dep_id in ctxs}
            pkg_gen: dict[tuple[str, str], int] = {pk: 0 for pk in non_plain_deps_by_pkg}

            # Min-heap of candidate actions ordered by _priority_key.
            # Payload variants:
            #   ("shared", pkg_key, idx, ver_key, ver_str, gen, members)
            #   ("set", dep_id, p_target, d_gen, cost, assign)
            heap: list[tuple] = []

            def candidate_indices_for_shared(pkg_key: tuple[str, str], dep_ids: list[str]) -> list[int]:
                active_releases, active_keys, masks, max_clean_idx, distinct_newest, _ = self._get_pkg_masks(pkg_key)
                if not active_keys:
                    return []
                # Collect all requirement ranges on `pkg_key` across participating deployments
                # plus any already-opened shared versions of `pkg_key`.
                req_ranges: list[tuple[tuple | None, tuple | None]] = []
                any_reqs_on_pkg = False
                for dep_id in dep_ids:
                    ctx = ctxs[dep_id]
                    if pkg_key[0] in ctx.ecos_with_reqs:
                        for w, intro, fixed in ctx.curr_rev_reqs.get(pkg_key, ()):
                            if w not in ctx.fixed:
                                req_ranges.append((intro, fixed))
                                any_reqs_on_pkg = True
                        for _, intro, fixed in ctx.fixed_rev_reqs.get(pkg_key, ()):
                            req_ranges.append((intro, fixed))
                            any_reqs_on_pkg = True
                if not any_reqs_on_pkg and not self._release_reqs.get(pkg_key):
                    idxs = [i for i, _ in distinct_newest]
                    # Also include any already-opened shared version of pkg_key.
                    idx_set = set(idxs)
                    for i, (vk, _) in enumerate(active_releases):
                        if (pkg_key, vk) in opened_shared and i not in idx_set:
                            idxs.append(i)
                    return idxs
                # With requirements on or from pkg_key, deduplicate by (mask, reqs, req_ranges membership, is_shared).
                uniq_ranges = tuple(set(req_ranges))
                pkg_req_map = self._release_reqs.get(pkg_key, {})
                seen: set[tuple] = set()
                idxs: list[int] = []
                for i in range(len(active_keys) - 1, -1, -1):
                    vk = active_keys[i]
                    in_mask = 0
                    for bit_i, (intro, fixed) in enumerate(uniq_ranges):
                        if _in_range(vk, intro, fixed):
                            in_mask |= 1 << bit_i
                    is_sh = (pkg_key, vk) in opened_shared
                    sig = (masks[i], pkg_req_map.get(vk, ()), in_mask, is_sh)
                    if sig not in seen:
                        seen.add(sig)
                        idxs.append(i)
                return idxs

            def push_non_plain_pkg(pkg_key: tuple[str, str], gen: int) -> None:
                dep_ids = [d for d in non_plain_deps_by_pkg.get(pkg_key, ()) if pkg_key not in ctxs[d].fixed]
                if not dep_ids:
                    return
                active_releases, active_keys, _, _, _, _ = self._get_pkg_masks(pkg_key)
                if not active_keys:
                    return
                eco, pkg = pkg_key
                for idx in candidate_indices_for_shared(pkg_key, dep_ids):
                    vk, vs = active_releases[idx]
                    tot_h = 0
                    tot_t = 0
                    members: list[str] = []
                    for dep_id in dep_ids:
                        ctx = ctxs[dep_id]
                        if vk <= ctx.curr[pkg_key]:
                            continue
                        if not ctx.is_single_valid(pkg_key, vk):
                            continue
                        nh, nt, closes = ctx.eval_pkg_target(pkg_key, idx)
                        if not closes:
                            continue
                        if nh > 0 or (nh == 0 and nt >= 0):
                            tot_h += nh
                            tot_t += nt
                            members.append(dep_id)
                    if members:
                        members.sort()
                        cost = 0 if (pkg_key, vk) in opened_shared else 1
                        pkey = _priority_key(tot_h, tot_t, cost, (0, eco, pkg, vs, members[0]))
                        heapq.heappush(
                            heap,
                            (pkey, ("shared", pkg_key, idx, vk, vs, gen, members)),
                        )

            def push_dep_pkg_set(dep_id: str, pkg_key: tuple[str, str], max_budget: int, min_size: int = 1) -> None:
                ctx = ctxs[dep_id]
                if pkg_key in ctx.fixed or pkg_key not in ctx.open_mask_by_pkg:
                    return
                res = ctx.solve_upgrade_set(
                    pkg_key,
                    opened_shared,
                    max_cost=max_budget,
                    require_positive=True,
                    min_size=min_size,
                )
                if res is None:
                    return
                cost, net_h, net_t, assign = res
                eco, pkg = pkg_key
                pkey = _priority_key(net_h, net_t, cost, (1, dep_id, eco, pkg, len(assign)))
                heapq.heappush(heap, (pkey, ("set", dep_id, pkg_key, dep_gen[dep_id], cost, assign)))

            # Seed Phase 1 heap.
            for pkg_key in non_plain_deps_by_pkg:
                push_non_plain_pkg(pkg_key, 0)

            for dep_id, ctx in ctxs.items():
                for pkg_key in sorted(ctx.exposed_pkgs):
                    if pkg_key[0] == "plain":
                        push_dep_pkg_set(dep_id, pkg_key, slots, min_size=1)
                    elif pkg_key[0] in ctx.ecos_with_reqs:
                        # Multi-package dependency sets for non-plain packages.
                        push_dep_pkg_set(dep_id, pkg_key, slots, min_size=2)

            def commit_assign(dep_id: str, assign: dict[tuple[str, str], tuple[int, tuple, str]]) -> list[tuple[str, str]]:
                nonlocal used_slots
                ctx = ctxs[dep_id]
                newly_shared_pkgs: list[tuple[str, str]] = []
                for pk, (_, vk, vs) in assign.items():
                    eco, pkg = pk
                    ctx.commit(pk, vk, vs)
                    upgrades.append(
                        {
                            "deployment_id": dep_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": vs,
                        }
                    )
                    if eco == "plain":
                        used_slots += 1
                    elif (pk, vk) not in opened_shared:
                        opened_shared.add((pk, vk))
                        used_slots += 1
                        if pk in non_plain_deps_by_pkg:
                            newly_shared_pkgs.append(pk)
                dep_gen[dep_id] += 1
                return newly_shared_pkgs

            # Phase 1: Greedy max-value-per-slot loop (also accepts 0-cost shared piggybacks
            # even when used_slots == slots).
            while heap:
                _, payload = heapq.heappop(heap)
                rem_slots = slots - used_slots
                if payload[0] == "shared":
                    _, pkg_key, idx, vk, vs, gen, members = payload
                    if gen != pkg_gen[pkg_key]:
                        continue
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    if cost > rem_slots:
                        continue
                    # Verify every member is still eligible and Rule-3 valid.
                    valid_members = [
                        d for d in members
                        if pkg_key not in ctxs[d].fixed and ctxs[d].is_single_valid(pkg_key, vk)
                    ]
                    if len(valid_members) != len(members):
                        pkg_gen[pkg_key] += 1
                        push_non_plain_pkg(pkg_key, pkg_gen[pkg_key])
                        continue
                    eco, pkg = pkg_key
                    for dep_id in valid_members:
                        ctxs[dep_id].commit(pkg_key, vk, vs)
                        dep_gen[dep_id] += 1
                        upgrades.append(
                            {
                                "deployment_id": dep_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": vs,
                            }
                        )
                    if (pkg_key, vk) not in opened_shared:
                        opened_shared.add((pkg_key, vk))
                        used_slots += 1
                    pkg_gen[pkg_key] += 1
                    push_non_plain_pkg(pkg_key, pkg_gen[pkg_key])
                else:
                    _, dep_id, p_target, pushed_gen, _, assign = payload
                    ctx = ctxs[dep_id]
                    if p_target in ctx.fixed:
                        continue
                    if pushed_gen != dep_gen[dep_id]:
                        # Deployment changed since push; re-solve against updated fixed upgrades.
                        if p_target[0] != "plain" and p_target in pkg_gen:
                            pkg_gen[p_target] += 1
                            push_non_plain_pkg(p_target, pkg_gen[p_target])
                        min_sz = 1 if p_target[0] == "plain" else 2
                        push_dep_pkg_set(dep_id, p_target, rem_slots, min_size=min_sz)
                        continue
                    # Recompute exact incremental slot cost against current opened_shared.
                    actual_cost = 0
                    for pk, (_, vk, _) in assign.items():
                        if pk[0] == "plain" or (pk, vk) not in opened_shared:
                            actual_cost += 1
                    if actual_cost > rem_slots:
                        if rem_slots > 0:
                            min_sz = 1 if p_target[0] == "plain" else 2
                            push_dep_pkg_set(dep_id, p_target, rem_slots, min_size=min_sz)
                        continue
                    newly_shared = commit_assign(dep_id, assign)
                    for pk in newly_shared:
                        pkg_gen[pk] += 1
                        push_non_plain_pkg(pk, pkg_gen[pk])

            # Phase 1b: 0-cost piggybacking for any multi-package non-plain dependency sets
            # whose entire set is now covered by opened_shared (e.g. identical fleets).
            if opened_shared:
                changed = True
                while changed:
                    changed = False
                    for dep_id in sorted(ctxs):
                        ctx = ctxs[dep_id]
                        for pkg_key in sorted(list(ctx.exposed_pkgs)):
                            if pkg_key[0] == "plain" or pkg_key in ctx.fixed:
                                continue
                            res = ctx.solve_upgrade_set(
                                pkg_key,
                                opened_shared,
                                max_cost=0,
                                require_positive=True,
                                min_size=1,
                            )
                            if res is not None:
                                _, _, _, assign = res
                                commit_assign(dep_id, assign)
                                changed = True

            # Phase 2: Rule 4 completion when unused slots remain.
            # Keep adding the best Rule-3-valid upgrade set (including negative net delta)
            # of any single deployment closing an open exposure until either used_slots == slots
            # or no such set exists anywhere in the fleet.
            while used_slots < slots:
                rem_slots = slots - used_slots
                best_fb = None  # (pkey, dep_id, assign)
                for dep_id in sorted(ctxs):
                    ctx = ctxs[dep_id]
                    if not ctx.exposed_pkgs:
                        continue
                    for pkg_key in sorted(ctx.exposed_pkgs):
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                        )
                        if res is None:
                            continue
                        cost, net_h, net_t, assign = res
                        pkey = _priority_key(
                            net_h,
                            net_t,
                            cost,
                            (len(assign), dep_id, pkg_key[0], pkg_key[1]),
                        )
                        if best_fb is None or pkey < best_fb[0]:
                            best_fb = (pkey, dep_id, assign)
                if best_fb is None:
                    break
                _, dep_id, assign = best_fb
                commit_assign(dep_id, assign)

            upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))

        self._planned_days.add(day)
        self.day = max(self.day, day)
        return {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    # -- read operations ---------------------------------------------------
    def get_deployment(self, deployment_id: str, as_of=None) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if as_of is None:
            return {"deployment": dep.to_dict()}
        target_day = self._parse_as_of(as_of)
        return {"deployment": dep.to_dict(target_day)}

    def get_advisory(self, advisory_id: str) -> dict:
        adv = self._advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return {"advisory": adv.to_dict()}

    def exposures(
        self,
        team_id: str | None,
        deployment_id: str | None,
        limit,
        after,
        ecosystem=None,
        as_of=None,
    ) -> dict:
        limit_val = _parse_limit(limit)
        after_key = _parse_after(after)
        eco_filter = _parse_ecosystem_filter(ecosystem)
        target_day = self._parse_as_of(as_of)

        if deployment_id is not None:
            if not isinstance(deployment_id, str) or deployment_id not in self._deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            dep = self._deployments[deployment_id]
            if team_id is not None and dep.team_id != team_id:
                raise ApiError(404, "not_found", "unknown deployment")
            dep_ids = [deployment_id]
        elif team_id is not None:
            dep_ids = self._team_deps.get(team_id, ())
        else:
            dep_ids = None

        use_current = as_of is None or target_day == self.day
        if use_current:
            if dep_ids is not None:
                pairs = [
                    (d_id, adv_id)
                    for d_id in dep_ids
                    for adv_id in self._dep_exposures[d_id]
                ]
            else:
                pairs = list(self._open_exposures.keys())
            if eco_filter is not None:
                pairs = [p for p in pairs if self._advisories[p[1]].ecosystem == eco_filter]
            if after_key is not None:
                pairs = [p for p in pairs if p > after_key]
            pairs.sort()

            has_more = len(pairs) > limit_val
            page = pairs[:limit_val]
            items = []
            for dep_id, adv_id in page:
                dep = self._deployments[dep_id]
                adv = self._advisories[adv_id]
                exp = self._open_exposures[(dep_id, adv_id)]
                items.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": dep.packages[adv.pkg_key][0],
                        "via": list(dep.via_map.get(adv.pkg_key, ())),
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                        "exploited": adv.exploited_day is not None and adv.exploited_day <= target_day,
                        "overdue": target_day > exp.fix_by,
                    }
                )
            return {"exposures": items, "has_more": has_more}

        # Historical `as_of` query (< self.day).
        search_deps = self._deployments.keys() if dep_ids is None else dep_ids
        records: list[tuple[str, str, _Exposure]] = []
        for d_id in search_deps:
            for exp in self._dep_exposure_history[d_id]:
                if not exp.is_open_on(target_day):
                    continue
                adv_id = exp.advisory_id
                if eco_filter is not None and self._advisories[adv_id].ecosystem != eco_filter:
                    continue
                if after_key is not None and (d_id, adv_id) <= after_key:
                    continue
                records.append((d_id, adv_id, exp))
        records.sort(key=lambda r: (r[0], r[1]))

        has_more = len(records) > limit_val
        page_recs = records[:limit_val]
        scan_cache: dict[str, tuple[dict, dict]] = {}
        items = []
        for dep_id, adv_id, exp in page_recs:
            cached_scan = scan_cache.get(dep_id)
            if cached_scan is None:
                _, pkgs, via_map = self._deployments[dep_id].scan_on(target_day)
                cached_scan = (pkgs, via_map)
                scan_cache[dep_id] = cached_scan
            pkgs, via_map = cached_scan
            adv = self._advisories[adv_id]
            items.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": adv.ecosystem,
                    "package": adv.package,
                    "version": pkgs[adv.pkg_key][0],
                    "via": list(via_map.get(adv.pkg_key, ())),
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                    "exploited": adv.exploited_day is not None and adv.exploited_day <= target_day,
                    "overdue": target_day > exp.fix_by,
                }
            )
        return {"exposures": items, "has_more": has_more}

    def summary(self, as_of=None) -> dict:
        target_day = self._parse_as_of(as_of)
        use_current = as_of is None or target_day == self.day
        if use_current:
            open_count = len(self._open_exposures)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for (dep_id, adv_id), exp in self._open_exposures.items():
                dep = self._deployments[dep_id]
                adv = self._advisories[adv_id]
                if target_day > exp.fix_by:
                    overdue_count += 1
                if adv.exploited_day is not None and adv.exploited_day <= target_day:
                    exploited_count += 1
                risk += _exposure_weight(dep.criticality_on(target_day), adv, exp, target_day)
            return {
                "day": target_day,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }

        open_count = 0
        overdue_count = 0
        exploited_count = 0
        risk = 0
        for dep_id, hist in self._dep_exposure_history.items():
            if not hist:
                continue
            crit: int | None = None
            for exp in hist:
                if not exp.is_open_on(target_day):
                    continue
                if crit is None:
                    crit = self._deployments[dep_id].criticality_on(target_day)
                adv = self._advisories[exp.advisory_id]
                open_count += 1
                if target_day > exp.fix_by:
                    overdue_count += 1
                if adv.exploited_day is not None and adv.exploited_day <= target_day:
                    exploited_count += 1
                risk += _exposure_weight(crit, adv, exp, target_day)
        return {
            "day": target_day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": risk,
        }
