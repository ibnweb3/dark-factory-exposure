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
_CSP_NODE_LIMIT = 4000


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
    return (1, -net_h / cost, -net_t / cost, cost, extra)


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
        "fixed_gen",
        "fixed_rev_reqs",
        "curr_rev_reqs",
        "open_mask_by_pkg",
        "open_scored_by_pkg",
        "open_totals_by_pkg",
        "exposed_pkgs",
        "ecos_with_reqs",
        "infeasible_pkgs",
        "min_cost_fail",
        "_comp_cache",
        "_shared_comp_cache",
        "_max_ver_cache",
    )

    def __init__(
        self,
        domain_obj: "Domain",
        dep: _Deployment,
        day: int,
        adv_ids: set[str],
        adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int]],
    ):
        self.domain = domain_obj
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        crit = dep.criticality_on(day)
        gap = dep.next_opportunity_gap(day)
        self.crit = crit
        self.gap = gap
        self.curr: dict[tuple[str, str], tuple] = {
            pk: vk for pk, (_, vk) in dep.packages.items()
        }
        # pkg_key -> (ver_key, ver_str) already committed to this plan
        self.fixed: dict[tuple[str, str], tuple[tuple, str]] = {}
        self.fixed_gen: int = 0
        # target_pkg -> list[(src_pkg, intro, fixed)] from packages in `self.fixed`
        self.fixed_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        # target_pkg -> list[(src_pkg, intro, fixed)] from current versions in `self.curr`
        self.curr_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        self.ecos_with_reqs: set[str] = set()
        self.infeasible_pkgs: set[tuple[str, str]] = set()
        self.min_cost_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self._comp_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._shared_comp_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._max_ver_cache: dict[tuple[str, str], tuple] = {}

        if domain_obj._any_requires:
            eco_has_reqs = domain_obj._eco_has_reqs
            rel_reqs = domain_obj._release_reqs
            curr = self.curr
            curr_rev = self.curr_rev_reqs
            ecos_reqs = self.ecos_with_reqs
            for w, w_vk in curr.items():
                if w[0] in eco_has_reqs:
                    ecos_reqs.add(w[0])
                pkg_req_map = rel_reqs.get(w)
                if pkg_req_map:
                    w_reqs = pkg_req_map.get(w_vk)
                    if w_reqs:
                        for v, intro, fixed in w_reqs:
                            if v in curr:
                                lst = curr_rev.get(v)
                                if lst is None:
                                    curr_rev[v] = [(w, intro, fixed)]
                                else:
                                    lst.append((w, intro, fixed))

        open_mask_by_pkg: dict[tuple[str, str], int] = {}
        open_scored_by_pkg: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        open_exps = domain_obj._open_exposures
        dep_id = self.dep_id
        end = day + gap

        for adv_id in adv_ids:
            pkg_key, bit, sev, exp_mult, eff_mult = adv_meta[adv_id]
            fix_by = open_exps[(dep_id, adv_id)].fix_by
            cs = crit * sev
            today_w = cs * exp_mult * (5 if day > fix_by else 1)
            if cs == 0:
                h_score = 0
            else:
                first_over = fix_by + 1
                if first_over <= day:
                    overdue_days = gap
                elif first_over >= end:
                    overdue_days = 0
                else:
                    overdue_days = end - first_over
                h_score = cs * eff_mult * (gap + 4 * overdue_days)
            prev_mask = open_mask_by_pkg.get(pkg_key)
            if prev_mask is None:
                open_mask_by_pkg[pkg_key] = bit
                open_scored_by_pkg[pkg_key] = [(bit, today_w, h_score)]
            else:
                open_mask_by_pkg[pkg_key] = prev_mask | bit
                open_scored_by_pkg[pkg_key].append((bit, today_w, h_score))

        open_totals_by_pkg: dict[tuple[str, str], tuple[int, int]] = {}
        for pkg_key, scored in open_scored_by_pkg.items():
            th = 0
            tt = 0
            for _, tw, hs in scored:
                th += hs
                tt += tw
            open_totals_by_pkg[pkg_key] = (th, tt)

        self.open_mask_by_pkg = open_mask_by_pkg
        self.open_scored_by_pkg = open_scored_by_pkg
        self.open_totals_by_pkg = open_totals_by_pkg
        self.exposed_pkgs: set[tuple[str, str]] = set(open_mask_by_pkg)

    def reqs_of(self, pkg_key: tuple[str, str], ver_key: tuple) -> tuple:
        pkg_map = self.domain._release_reqs.get(pkg_key)
        if not pkg_map:
            return ()
        return pkg_map.get(ver_key, ())

    def eff_ver(self, pkg_key: tuple[str, str]) -> tuple:
        fx = self.fixed.get(pkg_key)
        return self.curr[pkg_key] if fx is None else fx[0]

    def max_ver(self, pkg_key: tuple[str, str]) -> tuple:
        mv = self._max_ver_cache.get(pkg_key)
        if mv is not None:
            return mv
        active_keys = self.domain._get_pkg_masks(pkg_key)[1]
        cv = self.curr[pkg_key]
        mv = active_keys[-1] if (active_keys and active_keys[-1] > cv) else cv
        self._max_ver_cache[pkg_key] = mv
        return mv

    def commit(self, pkg_key: tuple[str, str], ver_key: tuple, ver_str: str) -> None:
        self.fixed[pkg_key] = (ver_key, ver_str)
        self.fixed_gen += 1
        self.exposed_pkgs.discard(pkg_key)
        for v, intro, fixed in self.reqs_of(pkg_key, ver_key):
            if v in self.curr:
                self.fixed_rev_reqs.setdefault(v, []).append((pkg_key, intro, fixed))

    def eval_mask(self, pkg_key: tuple[str, str], cand_mask: int) -> tuple[int, int, bool]:
        """Return (net_horizon, net_today, closes_open) for upgrading pkg_key to a release with `cand_mask`."""
        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        if curr_open == 0:
            if cand_mask == 0:
                return (0, 0, False)
            advs = self.domain._advisories_by_pkg.get(pkg_key, ())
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
        if opened_mask == 0:
            return (saved_h, saved_t, closes)
        advs = self.domain._advisories_by_pkg.get(pkg_key, ())
        oh, ot = _opened_mask_cost(opened_mask, advs, self.crit, self.gap, self.day)
        return (saved_h - oh, saved_t - ot, closes)

    def eval_pkg_target(self, pkg_key: tuple[str, str], idx: int) -> tuple[int, int, bool]:
        """Return (net_horizon, net_today, closes_open) for upgrading pkg_key to active index idx."""
        masks = self.domain._get_pkg_masks(pkg_key)[2]
        return self.eval_mask(pkg_key, masks[idx])

    def is_single_valid(self, pkg_key: tuple[str, str], ver_key: tuple, reqs: tuple | None = None) -> bool:
        """True iff adding `pkg_key -> ver_key` alone to `self.fixed` satisfies Rule 3."""
        if pkg_key in self.fixed:
            return False
        if pkg_key[0] not in self.ecos_with_reqs:
            return True
        if reqs is None:
            reqs = self.reqs_of(pkg_key, ver_key)
        curr = self.curr
        fixed_map = self.fixed
        # 1. All requirements of (pkg_key, ver_key) must hold.
        for v, intro, fixed in reqs:
            if v not in curr:
                return False
            fx = fixed_map.get(v)
            v_eff = curr[v] if fx is None else fx[0]
            if (intro is not None and v_eff < intro) or (fixed is not None and v_eff >= fixed):
                return False
        # 2. All requirements on pkg_key from un-upgraded packages must hold.
        rev_curr = self.curr_rev_reqs.get(pkg_key)
        if rev_curr:
            for w, intro, fixed in rev_curr:
                if w not in fixed_map:
                    if (intro is not None and ver_key < intro) or (fixed is not None and ver_key >= fixed):
                        return False
        # 3. All requirements on pkg_key from already-upgraded packages must hold.
        rev_fix = self.fixed_rev_reqs.get(pkg_key)
        if rev_fix:
            for _, intro, fixed in rev_fix:
                if (intro is not None and ver_key < intro) or (fixed is not None and ver_key >= fixed):
                    return False
        return True

    def _dedup_cands(
        self,
        pkg_key: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_pkgs: set[tuple[str, str]],
        must_close: bool,
        shared_only: bool = False,
    ) -> list[tuple]:
        """Deduplicated candidate list for `pkg_key` as tuples:
        `(idx, ver_key, ver_str, c_cost, net_h, net_t, cand_mask, reqs_tuple)`.

        Keeps only the single highest-scoring candidate in each Rule-3 + cost
        equivalence class `(reqs, in_range_masks[idx], is_shared)`, which strictly
        dominates all other releases in that class for single-deployment CSP search.
        """
        has_shared = pkg_key[0] != "plain" and pkg_key in opened_shared_pkgs
        if shared_only and not has_shared:
            return []

        active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, in_range_masks = (
            self.domain._get_pkg_masks(pkg_key)
        )
        if not active_keys:
            return []
        curr = self.curr
        curr_vk = curr[pkg_key]
        first_newer = bisect_right(active_keys, curr_vk)
        if first_newer >= len(active_keys):
            return []

        if shared_only:
            cand_indices = [
                i
                for i in range(len(active_keys) - 1, first_newer - 1, -1)
                if (pkg_key, active_keys[i]) in opened_shared
            ]
        else:
            cand_indices = [i for i, _ in distinct_newest if i >= first_newer]
            if has_shared:
                idx_set = set(cand_indices)
                added = False
                for i in range(len(active_keys) - 1, first_newer - 1, -1):
                    if i not in idx_set and (pkg_key, active_keys[i]) in opened_shared:
                        cand_indices.append(i)
                        added = True
                if added:
                    cand_indices.sort(reverse=True)
        if not cand_indices:
            return []

        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        fixed_map = self.fixed
        fixed_reqs_on_p = self.fixed_rev_reqs.get(pkg_key, ())

        # Constraint+cost equivalence class -> (rank_tuple, cand_tuple).
        # `done_classes` records classes already won by a clean (cand_mask == 0)
        # newest release or proven infeasible by `reqs` / `fixed_reqs_on_p`.
        done_classes: set[tuple] = set()
        best_by_class: dict[tuple, tuple[tuple[int, int, int, int], tuple]] = {}
        for idx in cand_indices:
            cand_mask = masks[idx]
            if must_close and (curr_open & ~cand_mask) == 0:
                continue
            vk, vs = active_releases[idx]
            reqs = reqs_list[idx]
            is_shared = shared_only or (has_shared and ((pkg_key, vk) in opened_shared))
            cls_sig = (reqs, in_range_masks[idx], is_shared)
            if cls_sig in done_classes:
                continue
            ok = True
            for v, intro, fixed in reqs:
                if v not in curr:
                    ok = False
                    break
                fx = fixed_map.get(v)
                if fx is not None:
                    fv = fx[0]
                    if (intro is not None and fv < intro) or (fixed is not None and fv >= fixed):
                        ok = False
                        break
                else:
                    if fixed is not None and curr[v] >= fixed:
                        ok = False
                        break
                    if intro is not None and self.max_ver(v) < intro:
                        ok = False
                        break
            if not ok:
                done_classes.add(cls_sig)
                continue
            if fixed_reqs_on_p:
                for _, intro, fixed in fixed_reqs_on_p:
                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                        ok = False
                        break
                if not ok:
                    done_classes.add(cls_sig)
                    continue

            c_cost = 0 if is_shared else 1
            net_h, net_t, _ = self.eval_mask(pkg_key, cand_mask)
            rank = (net_h, net_t, -cand_mask.bit_count(), idx)
            prev = best_by_class.get(cls_sig)
            if prev is None or rank > prev[0]:
                best_by_class[cls_sig] = (
                    rank,
                    (idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs),
                )
            if cand_mask == 0:
                done_classes.add(cls_sig)

        out = [entry[1] for entry in best_by_class.values()]
        if len(out) > 1:
            if must_close:
                out.sort(key=lambda c: (-c[4], -c[5], c[3], c[6].bit_count(), -c[0]))
            else:
                out.sort(key=lambda c: (c[3], -c[4], -c[5], c[6].bit_count(), -c[0]))
        return out

    def get_comp_cands(
        self,
        pk: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_pkgs: set[tuple[str, str]],
        shared_pkg_ver: dict[tuple[str, str], int],
    ) -> list[tuple]:
        sv = shared_pkg_ver.get(pk, 0)
        cached = self._comp_cache.get(pk)
        if cached is not None and cached[0] == self.fixed_gen and cached[1] == sv:
            return cached[2]
        res = self._dedup_cands(pk, opened_shared, opened_shared_pkgs, must_close=False)
        self._comp_cache[pk] = (self.fixed_gen, sv, res)
        return res

    def get_shared_comp_cands(
        self,
        pk: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_pkgs: set[tuple[str, str]],
        shared_pkg_ver: dict[tuple[str, str], int],
    ) -> list[tuple]:
        if pk[0] == "plain" or pk not in opened_shared_pkgs:
            return []
        sv = shared_pkg_ver.get(pk, 0)
        cached = self._shared_comp_cache.get(pk)
        if cached is not None and cached[0] == self.fixed_gen and cached[1] == sv:
            return cached[2]
        res = self._dedup_cands(
            pk, opened_shared, opened_shared_pkgs, must_close=False, shared_only=True
        )
        self._shared_comp_cache[pk] = (self.fixed_gen, sv, res)
        return res

    def solve_upgrade_set(
        self,
        p_target: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_pkgs: set[tuple[str, str]],
        shared_pkg_ver: dict[tuple[str, str], int],
        max_cost: int,
        require_positive: bool = False,
        min_size: int = 1,
        eco_shared_ver: int = 0,
    ) -> tuple[int, int, int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
        """Find the best Rule-3-valid upgrade set closing an open exposure on `p_target`.

        Returns `(slot_cost, net_horizon, net_today, assign)` where
        `assign: {pkg_key: (idx, ver_key, ver_str)}`, or None if no valid set
        exists within `max_cost`.
        """
        if (
            p_target in self.fixed
            or p_target not in self.open_mask_by_pkg
            or p_target in self.infeasible_pkgs
        ):
            return None
        fc = self.min_cost_fail.get(p_target)
        if fc is not None and fc[0] == eco_shared_ver and max_cost <= fc[1]:
            return None
        eco = p_target[0]
        shared_only = max_cost == 0
        if shared_only and (eco == "plain" or p_target not in opened_shared_pkgs):
            return None
        t_cands = self._dedup_cands(
            p_target,
            opened_shared,
            opened_shared_pkgs,
            must_close=True,
            shared_only=shared_only,
        )
        if not t_cands:
            if not shared_only:
                self.infeasible_pkgs.add(p_target)
            else:
                self.min_cost_fail[p_target] = (eco_shared_ver, 0)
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

        # Fast skip for non-plain Phase-1 multi-package search when a clean 1-package
        # upgrade is already single-valid (handled by the shared pool at cost <= 1).
        if min_size > 1 and require_positive:
            for _, vk, _, _, _, _, cand_mask, reqs in t_cands:
                if cand_mask == 0 and self.is_single_valid(p_target, vk, reqs):
                    return None

        curr = self.curr
        fixed_map = self.fixed
        curr_rev_reqs = self.curr_rev_reqs
        eco_unfixed = sum(1 for pk in curr if pk[0] == eco and pk not in fixed_map)
        max_b = min(max_cost, eco_unfixed)
        if max_b < 0:
            return None

        dead_t_indices: set[int] = set()
        solved_masks: set[int] = set()
        best = None  # (priority_key, cost, net_h, net_t, assign_dict)
        total_nodes = [0]
        hit_limit = [False]
        any_valid_any_size = False

        # O(1) handling of single-valid target candidates without invoking DFS.
        for t_i, cand in enumerate(t_cands):
            idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs = cand
            if self.is_single_valid(p_target, vk, reqs):
                dead_t_indices.add(t_i)
                any_valid_any_size = True
                if min_size > 1 or c_cost > max_b:
                    continue
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                solved_masks.add(cand_mask)
                pkey = _priority_key(net_h, net_t, c_cost, (1, -idx))
                if best is None or pkey < best[0]:
                    best = (pkey, c_cost, net_h, net_t, {p_target: (idx, vk, vs)})

        if best is not None and (not require_positive or 0 in solved_masks):
            return (best[1], best[2], best[3], best[4])

        if len(dead_t_indices) == len(t_cands):
            if best is None:
                if not any_valid_any_size:
                    if not shared_only:
                        self.infeasible_pkgs.add(p_target)
                    else:
                        self.min_cost_fail[p_target] = (eco_shared_ver, 0)
                return None
            return (best[1], best[2], best[3], best[4])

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
            frontier: list[tuple[str, str]],
            pending_forced: set[tuple[str, str]],
            used_cost: int,
            budget: int,
            pruned_budget: list[bool],
            branched: list[bool],
        ) -> tuple[int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
            added_here: list[tuple[str, str]] = []
            forced = set(pending_forced)
            cur_frontier = frontier
            cur_cost = used_cost

            def undo() -> None:
                for pk in added_here:
                    del assign[pk]
                    del assign_reqs[pk]

            while True:
                total_nodes[0] += 1
                if total_nodes[0] > _CSP_NODE_LIMIT:
                    hit_limit[0] = True
                    undo()
                    return None

                # Propagate constraints from newly assigned frontier packages only.
                for u in cur_frontier:
                    u_vk = assign[u][1]
                    for v, intro, fixed in assign_reqs[u]:
                        if v in assign:
                            v_vk = assign[v][1]
                            if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                undo()
                                return None
                        elif v in fixed_map:
                            v_vk = fixed_map[v][0]
                            if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                undo()
                                return None
                        else:
                            v_vk = curr[v]
                            if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                forced.add(v)
                    rev_u = curr_rev_reqs.get(u)
                    if rev_u:
                        for w, intro, fixed in rev_u:
                            if w not in assign and w not in fixed_map:
                                if (intro is not None and u_vk < intro) or (fixed is not None and u_vk >= fixed):
                                    forced.add(w)

                if forced:
                    forced.difference_update(assign)
                if not forced:
                    res_assign = dict(assign)
                    undo()
                    return (cur_cost, res_assign)

                rem = budget - cur_cost
                if not opened_shared_pkgs:
                    if len(forced) > rem:
                        pruned_budget[0] = True
                        undo()
                        return None
                else:
                    cheap_lb = 0
                    for p in forced:
                        if p not in opened_shared_pkgs:
                            cheap_lb += 1
                    if cheap_lb > rem:
                        pruned_budget[0] = True
                        undo()
                        return None

                compat: dict[tuple[str, str], list[tuple]] = {}
                lb = 0
                units: list[tuple[tuple[str, str], tuple]] = []
                for p in forced:
                    if rem == 0:
                        p_all = self.get_shared_comp_cands(p, opened_shared, opened_shared_pkgs, shared_pkg_ver)
                        if not p_all:
                            if self.get_comp_cands(p, opened_shared, opened_shared_pkgs, shared_pkg_ver):
                                pruned_budget[0] = True
                            undo()
                            return None
                    else:
                        p_all = self.get_comp_cands(p, opened_shared, opened_shared_pkgs, shared_pkg_ver)
                        if not p_all:
                            undo()
                            return None
                    inc_reqs: list[tuple[tuple | None, tuple | None]] = []
                    for u_reqs in assign_reqs.values():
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
                            if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                ok = False
                                break
                        if not ok:
                            continue
                        for v, intro, fixed in c_reqs:
                            if v in assign:
                                av = assign[v][1]
                                if (intro is not None and av < intro) or (fixed is not None and av >= fixed):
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
                        if any_struct or rem == 0:
                            pruned_budget[0] = True
                        undo()
                        return None
                    compat[p] = p_compat
                    lb += min_c
                    if len(p_compat) == 1:
                        units.append((p, p_compat[0]))

                if lb > rem:
                    pruned_budget[0] = True
                    undo()
                    return None

                if units:
                    next_frontier: list[tuple[str, str]] = []
                    for p, cand in units:
                        c_idx, c_vk, c_vs, c_cost, _, _, _, c_reqs = cand
                        cur_cost += c_cost
                        if cur_cost > budget:
                            pruned_budget[0] = True
                            undo()
                            return None
                        assign[p] = (c_idx, c_vk, c_vs)
                        assign_reqs[p] = c_reqs
                        added_here.append(p)
                        next_frontier.append(p)
                    cur_frontier = next_frontier
                    continue

                # True branching: every forced variable has >= 2 compatible candidates.
                branched[0] = True
                p_next = min(forced, key=lambda p: (len(compat[p]), p))
                next_pending = forced - {p_next}
                for cand in compat[p_next]:
                    c_idx, c_vk, c_vs, c_cost, _, _, _, c_reqs = cand
                    assign[p_next] = (c_idx, c_vk, c_vs)
                    assign_reqs[p_next] = c_reqs
                    res = dfs(
                        assign,
                        assign_reqs,
                        [p_next],
                        next_pending,
                        cur_cost + c_cost,
                        budget,
                        pruned_budget,
                        branched,
                    )
                    del assign[p_next]
                    del assign_reqs[p_next]
                    if res is not None:
                        undo()
                        return res
                    if hit_limit[0]:
                        undo()
                        return None
                undo()
                return None

        def run_budget(budget: int) -> tuple[bool, int | None]:
            """Run DFS across live `t_cands` at `budget`; return (any_live, min_found_cost)."""
            nonlocal best, any_valid_any_size
            live = False
            min_found: int | None = None
            budget_solved: set[int] = set()
            for t_i, cand in enumerate(t_cands):
                if t_i in dead_t_indices:
                    continue
                idx, vk, vs, c_cost, cand_net_h, _, cand_mask, reqs = cand
                if cand_mask in solved_masks:
                    continue
                if c_cost > budget:
                    live = True
                    continue
                pruned_budget = [False]
                branched = [False]
                res = dfs(
                    {p_target: (idx, vk, vs)},
                    {p_target: reqs},
                    [p_target],
                    set(),
                    c_cost,
                    budget,
                    pruned_budget,
                    branched,
                )
                if hit_limit[0]:
                    break
                if res is None:
                    if not pruned_budget[0]:
                        dead_t_indices.add(t_i)
                    else:
                        live = True
                    continue
                actual_cost, assign = res
                any_valid_any_size = True
                is_unique = not branched[0] and not pruned_budget[0]
                if is_unique:
                    # Unique forced closure for this t_cand: no cheaper completion exists.
                    dead_t_indices.add(t_i)
                if len(assign) < min_size:
                    dead_t_indices.add(t_i)
                    continue
                if min_found is None or actual_cost < min_found:
                    min_found = actual_cost
                net_h, net_t = score_assign(assign)
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                if (is_unique or actual_cost <= min_budget) and (net_h >= cand_net_h or not require_positive):
                    budget_solved.add(cand_mask)
                pkey = _priority_key(net_h, net_t, actual_cost, (len(assign), -idx))
                if best is None or pkey < best[0]:
                    best = (pkey, actual_cost, net_h, net_t, assign)
            solved_masks.update(budget_solved)
            return (live, min_found)

        # Every remaining live candidate requires at least 1 companion (size >= 2).
        if eco == "plain" or not opened_shared_pkgs:
            min_budget = 2
        else:
            min_budget = min(c[3] for i, c in enumerate(t_cands) if i not in dead_t_indices)

        if max_b < min_budget:
            if best is None:
                if not any_valid_any_size:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
                return None
            return (best[1], best[2], best[3], best[4])

        # Exact minimal-cost search: solve at max_b first (fails fast in 1 pass when
        # infeasible within max_b, and finishes in 1 pass for unique forced closures),
        # then tighten downward from found_c - 1 only if branching candidates remain.
        any_live = True
        hi = max_b
        while hi >= min_budget and not hit_limit[0]:
            any_live, found_c = run_budget(hi)
            if hit_limit[0] or found_c is None:
                break
            if found_c <= min_budget or len(dead_t_indices) == len(t_cands):
                break
            if best is not None and (not require_positive or 0 in solved_masks):
                break
            hi = found_c - 1

        if best is None:
            if not any_valid_any_size and not hit_limit[0]:
                if not any_live and not shared_only:
                    self.infeasible_pkgs.add(p_target)
                else:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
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
        self._eco_has_reqs: set[str] = set()
        # All distinct requirement ranges ever placed on target pkg_key (for release equivalence masks).
        self._pkg_req_ranges: dict[tuple[str, str], list[tuple[tuple | None, tuple | None]]] = {}
        self._pkg_req_ranges_set: dict[tuple[str, str], set[tuple[tuple | None, tuple | None]]] = {}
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
        # invalidated on release, advisory, yank, or new incoming requirement range.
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
        self._eco_has_reqs = set()
        self._pkg_req_ranges = {}
        self._pkg_req_ranges_set = {}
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
            self._eco_has_reqs.add(eco)
            for v_key, intro, fixed in parsed_reqs:
                rng = (intro, fixed)
                rset = self._pkg_req_ranges_set.get(v_key)
                if rset is None:
                    self._pkg_req_ranges_set[v_key] = {rng}
                    self._pkg_req_ranges[v_key] = [rng]
                    self._pkg_mask_cache.pop(v_key, None)
                elif rng not in rset:
                    rset.add(rng)
                    self._pkg_req_ranges[v_key].append(rng)
                    self._pkg_mask_cache.pop(v_key, None)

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

        pkg_req_map = self._release_reqs.get(pkg_key)
        if pkg_req_map:
            reqs_list = [pkg_req_map.get(vk, ()) for vk in active_keys]
        else:
            reqs_list = [()] * n

        in_range_masks = [0] * n
        req_ranges = self._pkg_req_ranges.get(pkg_key)
        if req_ranges and n:
            for bit_idx, (intro, fixed) in enumerate(req_ranges):
                bit = 1 << bit_idx
                lo = 0 if intro is None else bisect_left(active_keys, intro)
                hi = n if fixed is None else bisect_left(active_keys, fixed)
                for i in range(lo, hi):
                    in_range_masks[i] |= bit

        max_clean_idx = -1
        seen_sigs: set[tuple] = set()
        distinct_newest: list[tuple[int, int]] = []
        for i in range(n - 1, -1, -1):
            m = masks[i]
            rq = reqs_list[i]
            if m == 0 and max_clean_idx == -1 and not rq:
                max_clean_idx = i
            sig = (m, rq, in_range_masks[i])
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                distinct_newest.append((i, m))

        result = (
            active_releases,
            active_keys,
            masks,
            max_clean_idx,
            distinct_newest,
            adv_index,
            reqs_list,
            in_range_masks,
        )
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
            # Precompute per-advisory metadata once across the fleet (<= 600 advisories).
            adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int]] = {}
            for pkg_key, advs in self._advisories_by_pkg.items():
                if not advs:
                    continue
                adv_index = self._get_pkg_masks(pkg_key)[5]
                for adv in advs:
                    adv_id = adv.advisory_id
                    ex_day = adv.exploited_day
                    is_exp = ex_day is not None and ex_day <= day
                    adv_meta[adv_id] = (
                        pkg_key,
                        1 << adv_index[adv_id],
                        adv.severity,
                        10 if is_exp else 1,
                        10_000 if is_exp else (1_000 + adv.likelihood),
                    )
            ctxs: dict[str, _DepPlanCtx] = {}
            non_plain_deps_by_pkg: dict[tuple[str, str], list[str]] = {}
            for dep_id, adv_ids in self._dep_exposures.items():
                if not adv_ids:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue
                ctx = _DepPlanCtx(self, dep, day, adv_ids, adv_meta)
                ctxs[dep_id] = ctx
                for pkg_key in ctx.exposed_pkgs:
                    if pkg_key[0] != "plain":
                        lst = non_plain_deps_by_pkg.get(pkg_key)
                        if lst is None:
                            non_plain_deps_by_pkg[pkg_key] = [dep_id]
                        else:
                            lst.append(dep_id)

            used_slots = 0
            opened_shared: set[tuple[tuple[str, str], tuple]] = set()
            opened_shared_pkgs: set[tuple[str, str]] = set()
            shared_pkg_ver: dict[tuple[str, str], int] = {}
            eco_shared_ver: dict[str, int] = {}
            dep_gen: dict[str, int] = {dep_id: 0 for dep_id in ctxs}
            pkg_gen: dict[tuple[str, str], int] = {pk: 0 for pk in non_plain_deps_by_pkg}

            # Min-heap of candidate actions ordered by _priority_key.
            # Payload variants:
            #   ("shared", pkg_key, idx, ver_key, ver_str, gen, members)
            #   ("lazy_set", dep_id, p_target, min_size)
            #   ("set", dep_id, p_target, d_gen, cost, assign)
            heap: list[tuple] = []

            def push_non_plain_pkg(pkg_key: tuple[str, str], gen: int) -> None:
                dep_ids = [d for d in non_plain_deps_by_pkg.get(pkg_key, ()) if pkg_key not in ctxs[d].fixed]
                if not dep_ids:
                    return
                active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, _ = self._get_pkg_masks(pkg_key)
                if not active_keys:
                    return
                idxs = [i for i, _ in distinct_newest]
                if pkg_key in opened_shared_pkgs:
                    idx_set = set(idxs)
                    for i, (vk, _) in enumerate(active_releases):
                        if (pkg_key, vk) in opened_shared and i not in idx_set:
                            idxs.append(i)
                eco, pkg = pkg_key
                for idx in idxs:
                    vk, vs = active_releases[idx]
                    reqs = reqs_list[idx]
                    cand_mask = masks[idx]
                    tot_h = 0
                    tot_t = 0
                    members: list[str] = []
                    for dep_id in dep_ids:
                        ctx = ctxs[dep_id]
                        if vk <= ctx.curr[pkg_key]:
                            continue
                        if not ctx.is_single_valid(pkg_key, vk, reqs):
                            continue
                        nh, nt, closes = ctx.eval_mask(pkg_key, cand_mask)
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

            def push_lazy_dep_pkg(dep_id: str, pkg_key: tuple[str, str], min_size: int) -> None:
                ctx = ctxs[dep_id]
                if pkg_key in ctx.fixed or pkg_key not in ctx.open_mask_by_pkg or pkg_key in ctx.infeasible_pkgs:
                    return
                tot_h, tot_t = ctx.open_totals_by_pkg[pkg_key]
                eco, pkg = pkg_key
                # Admissible optimistic upper bound (cost = 1) for any upgrade set of cost >= 1.
                pkey = _priority_key(tot_h, tot_t, 1, (1, dep_id, eco, pkg, min_size))
                heapq.heappush(heap, (pkey, ("lazy_set", dep_id, pkg_key, min_size)))

            # Seed Phase 1 heap: eager shared pools (small count of packages) + lazy per-deployment sets.
            for pkg_key in non_plain_deps_by_pkg:
                push_non_plain_pkg(pkg_key, 0)

            for dep_id, ctx in ctxs.items():
                for pkg_key in ctx.exposed_pkgs:
                    if pkg_key[0] == "plain":
                        push_lazy_dep_pkg(dep_id, pkg_key, 1)
                    elif pkg_key[0] in ctx.ecos_with_reqs:
                        push_lazy_dep_pkg(dep_id, pkg_key, 2)

            def notify_unblocked(dep_id: str, committed_pk: tuple[str, str]) -> None:
                ctx = ctxs[dep_id]
                if committed_pk[0] not in ctx.ecos_with_reqs or not ctx.exposed_pkgs:
                    return
                for v, _, _ in ctx.reqs_of(committed_pk, ctx.curr[committed_pk]):
                    if v in ctx.exposed_pkgs and v not in ctx.infeasible_pkgs:
                        push_lazy_dep_pkg(dep_id, v, 1)

            def commit_assign(
                dep_id: str,
                assign: dict[tuple[str, str], tuple[int, tuple, str]],
                requeue_unblocked: bool = False,
            ) -> list[tuple[str, str]]:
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
                        opened_shared_pkgs.add(pk)
                        shared_pkg_ver[pk] = shared_pkg_ver.get(pk, 0) + 1
                        eco_shared_ver[eco] = eco_shared_ver.get(eco, 0) + 1
                        used_slots += 1
                        if pk in non_plain_deps_by_pkg:
                            newly_shared_pkgs.append(pk)
                dep_gen[dep_id] += 1
                if requeue_unblocked:
                    for pk in assign:
                        notify_unblocked(dep_id, pk)
                return newly_shared_pkgs

            def piggyback_shared_assign(
                assign: dict[tuple[str, str], tuple[int, tuple, str]],
            ) -> None:
                if len(assign) < 2:
                    return
                anchor_deps: list[str] | None = None
                for pk in assign:
                    if pk[0] == "plain":
                        return
                    dlist = non_plain_deps_by_pkg.get(pk)
                    if dlist and (anchor_deps is None or len(dlist) < len(anchor_deps)):
                        anchor_deps = dlist
                if not anchor_deps:
                    return
                assign_items = []
                for pk, (idx, vk, vs) in assign.items():
                    pm = self._get_pkg_masks(pk)
                    assign_items.append((pk, idx, vk, vs, pm[2][idx], pm[6][idx]))
                reqs_by_pk = {item[0]: item[5] for item in assign_items}
                for other_dep in anchor_deps:
                    octx = ctxs[other_dep]
                    curr = octx.curr
                    fixed_map = octx.fixed
                    ok = True
                    for pk, _, vk, _, _, _ in assign_items:
                        if pk not in curr or pk in fixed_map or vk <= curr[pk]:
                            ok = False
                            break
                    if not ok:
                        continue
                    curr_rev = octx.curr_rev_reqs
                    fixed_rev = octx.fixed_rev_reqs
                    for pk, _, vk, _, _, reqs in assign_items:
                        for v, intro, fixed in reqs:
                            if v in assign:
                                v_vk = assign[v][1]
                            elif v in fixed_map:
                                v_vk = fixed_map[v][0]
                            elif v in curr:
                                v_vk = curr[v]
                            else:
                                ok = False
                                break
                            if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                ok = False
                                break
                        if not ok:
                            break
                        rev_c = curr_rev.get(pk)
                        if rev_c:
                            for w, intro, fixed in rev_c:
                                if w not in assign and w not in fixed_map:
                                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                        ok = False
                                        break
                        if not ok:
                            break
                        rev_f = fixed_rev.get(pk)
                        if rev_f:
                            for _, intro, fixed in rev_f:
                                if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                    ok = False
                                    break
                        if not ok:
                            break
                    if not ok:
                        continue
                    tot_h = 0
                    tot_t = 0
                    closing: set[tuple[str, str]] = set()
                    for pk, _, _, _, cmask, _ in assign_items:
                        nh, nt, closes = octx.eval_mask(pk, cmask)
                        if nh < 0:
                            ok = False
                            break
                        tot_h += nh
                        tot_t += nt
                        if closes:
                            closing.add(pk)
                    if not ok or not closing or not (tot_h > 0 or (tot_h == 0 and tot_t >= 0)):
                        continue
                    if len(closing) < len(assign):
                        # Verify every non-closing companion in assign is Rule-3-forced from closing.
                        reached = set(closing)
                        stack = list(closing)
                        while stack:
                            u = stack.pop()
                            u_vk = assign[u][1]
                            for v, intro, fixed in reqs_by_pk[u]:
                                if v in assign and v not in reached:
                                    cv = curr[v]
                                    if (intro is not None and cv < intro) or (fixed is not None and cv >= fixed):
                                        reached.add(v)
                                        stack.append(v)
                            rev_u = curr_rev.get(u)
                            if rev_u:
                                for w, intro, fixed in rev_u:
                                    if w in assign and w not in reached:
                                        if (intro is not None and u_vk < intro) or (fixed is not None and u_vk >= fixed):
                                            reached.add(w)
                                            stack.append(w)
                        if len(reached) != len(assign):
                            continue
                    commit_assign(other_dep, assign, requeue_unblocked=True)

            # Phase 1: Lazy branch-and-bound greedy max-value-per-slot loop
            # (also accepts 0-cost shared piggybacks when used_slots == slots).
            while heap:
                pkey, payload = heapq.heappop(heap)
                rem_slots = slots - used_slots
                if rem_slots <= 0 and pkey[0] != 0:
                    break
                kind = payload[0]
                if kind == "shared":
                    _, pkg_key, idx, vk, vs, gen, members = payload
                    if gen != pkg_gen[pkg_key]:
                        continue
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    if cost > rem_slots:
                        continue
                    reqs = self._get_pkg_masks(pkg_key)[6][idx]
                    valid_members = [
                        d for d in members
                        if pkg_key not in ctxs[d].fixed and ctxs[d].is_single_valid(pkg_key, vk, reqs)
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
                        notify_unblocked(dep_id, pkg_key)
                    if (pkg_key, vk) not in opened_shared:
                        opened_shared.add((pkg_key, vk))
                        opened_shared_pkgs.add(pkg_key)
                        shared_pkg_ver[pkg_key] = shared_pkg_ver.get(pkg_key, 0) + 1
                        eco_shared_ver[eco] = eco_shared_ver.get(eco, 0) + 1
                        used_slots += 1
                    pkg_gen[pkg_key] += 1
                    push_non_plain_pkg(pkg_key, pkg_gen[pkg_key])
                elif kind == "lazy_set":
                    _, dep_id, p_target, min_sz = payload
                    ctx = ctxs[dep_id]
                    if p_target in ctx.fixed or p_target in ctx.infeasible_pkgs:
                        continue
                    eco, pkg = p_target
                    res = ctx.solve_upgrade_set(
                        p_target,
                        opened_shared,
                        opened_shared_pkgs,
                        shared_pkg_ver,
                        max_cost=rem_slots,
                        require_positive=True,
                        min_size=min_sz,
                        eco_shared_ver=eco_shared_ver.get(eco, 0),
                    )
                    if res is None:
                        continue
                    cost, net_h, net_t, assign = res
                    real_pkey = _priority_key(net_h, net_t, cost, (1, dep_id, eco, pkg, len(assign)))
                    if cost <= rem_slots and (not heap or real_pkey <= heap[0][0]):
                        newly_shared = commit_assign(dep_id, assign, requeue_unblocked=True)
                        if newly_shared:
                            piggyback_shared_assign(assign)
                            for pk in newly_shared:
                                pkg_gen[pk] += 1
                                push_non_plain_pkg(pk, pkg_gen[pk])
                    else:
                        heapq.heappush(
                            heap,
                            (real_pkey, ("set", dep_id, p_target, dep_gen[dep_id], cost, assign)),
                        )
                else:
                    _, dep_id, p_target, pushed_gen, _, assign = payload
                    ctx = ctxs[dep_id]
                    if p_target in ctx.fixed or p_target in ctx.infeasible_pkgs:
                        continue
                    if pushed_gen != dep_gen[dep_id]:
                        min_sz = 1 if p_target[0] == "plain" else 2
                        push_lazy_dep_pkg(dep_id, p_target, min_sz)
                        continue
                    actual_cost = 0
                    for pk, (_, vk, _) in assign.items():
                        if pk[0] == "plain" or (pk, vk) not in opened_shared:
                            actual_cost += 1
                    if actual_cost > rem_slots:
                        if rem_slots > 0:
                            min_sz = 1 if p_target[0] == "plain" else 2
                            push_lazy_dep_pkg(dep_id, p_target, min_sz)
                        continue
                    newly_shared = commit_assign(dep_id, assign, requeue_unblocked=True)
                    if newly_shared:
                        piggyback_shared_assign(assign)
                        for pk in newly_shared:
                            pkg_gen[pk] += 1
                            push_non_plain_pkg(pk, pkg_gen[pk])

            # Phase 1b: 0-cost piggybacking for any multi-package non-plain dependency sets
            # whose entire set is already covered by opened_shared. Because opened_shared
            # never changes at max_cost=0, deployments are solved independently.
            if opened_shared_pkgs:
                for dep_id in sorted(ctxs):
                    ctx = ctxs[dep_id]
                    dep_changed = True
                    while dep_changed:
                        dep_changed = False
                        cand_pkgs = ctx.exposed_pkgs & opened_shared_pkgs
                        if not cand_pkgs:
                            break
                        for pkg_key in sorted(cand_pkgs):
                            if pkg_key in ctx.fixed or pkg_key in ctx.infeasible_pkgs:
                                continue
                            res = ctx.solve_upgrade_set(
                                pkg_key,
                                opened_shared,
                                opened_shared_pkgs,
                                shared_pkg_ver,
                                max_cost=0,
                                require_positive=True,
                                min_size=1,
                                eco_shared_ver=eco_shared_ver.get(pkg_key[0], 0),
                            )
                            if res is not None:
                                _, _, _, assign = res
                                commit_assign(dep_id, assign)
                                dep_changed = True

            # Phase 2: Rule 4 completion when unused slots remain.
            # Build a heap of Rule-3-valid fallback upgrade sets (including negative
            # net delta) once and re-solve only deployments whose state changed.
            while used_slots < slots:
                rem_slots = slots - used_slots
                start_shared_n = len(opened_shared)
                fb_heap: list[tuple] = []
                for dep_id in sorted(ctxs):
                    ctx = ctxs[dep_id]
                    if not ctx.exposed_pkgs:
                        continue
                    for pkg_key in sorted(ctx.exposed_pkgs):
                        if pkg_key in ctx.infeasible_pkgs:
                            continue
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            opened_shared_pkgs,
                            shared_pkg_ver,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                            eco_shared_ver=eco_shared_ver.get(pkg_key[0], 0),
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
                        heapq.heappush(fb_heap, (pkey, dep_id, pkg_key, dep_gen[dep_id], assign))
                if not fb_heap:
                    break
                while fb_heap and used_slots < slots:
                    rem_slots = slots - used_slots
                    _, dep_id, pkg_key, pushed_gen, assign = heapq.heappop(fb_heap)
                    ctx = ctxs[dep_id]
                    if pkg_key in ctx.fixed or pkg_key in ctx.infeasible_pkgs:
                        continue
                    if pushed_gen != dep_gen[dep_id]:
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            opened_shared_pkgs,
                            shared_pkg_ver,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                            eco_shared_ver=eco_shared_ver.get(pkg_key[0], 0),
                        )
                        if res is not None:
                            cost, net_h, net_t, new_assign = res
                            pkey = _priority_key(
                                net_h,
                                net_t,
                                cost,
                                (len(new_assign), dep_id, pkg_key[0], pkg_key[1]),
                            )
                            heapq.heappush(fb_heap, (pkey, dep_id, pkg_key, dep_gen[dep_id], new_assign))
                        continue
                    actual_cost = 0
                    for pk, (_, vk, _) in assign.items():
                        if pk[0] == "plain" or (pk, vk) not in opened_shared:
                            actual_cost += 1
                    if actual_cost > rem_slots:
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            opened_shared_pkgs,
                            shared_pkg_ver,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                            eco_shared_ver=eco_shared_ver.get(pkg_key[0], 0),
                        )
                        if res is not None:
                            cost, net_h, net_t, new_assign = res
                            pkey = _priority_key(
                                net_h,
                                net_t,
                                cost,
                                (len(new_assign), dep_id, pkg_key[0], pkg_key[1]),
                            )
                            heapq.heappush(fb_heap, (pkey, dep_id, pkg_key, dep_gen[dep_id], new_assign))
                        continue
                    commit_assign(dep_id, assign)
                if len(opened_shared) == start_shared_n:
                    break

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
