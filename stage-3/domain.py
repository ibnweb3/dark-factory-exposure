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
_CSP_CAND_NODES_P1 = 60
_CSP_TOTAL_NODES_P1 = 300
_CSP_CAND_NODES_P2 = 150
_CSP_TOTAL_NODES_P2 = 800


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
        "open_totals_by_pkg",
        "delta_mask_by_pkg",
        "deltas_by_pkg",
        "exposed_pkgs",
        "ecos_with_reqs",
        "infeasible_pkgs",
        "min_cost_fail",
        "p1_fail",
        "p1_zero_fail",
        "max_ver",
        "pinned_at_curr",
        "_base_comp_cache",
        "_target_cache",
        "_comp_cache",
        "_shared_comp_cache",
        "unit_cost_cache",
        "pkg_max_key",
    )

    def __init__(
        self,
        domain_obj: "Domain",
        dep: _Deployment,
        day: int,
        adv_ids: set[str],
        adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int, int]],
        unit_cost_cache: dict[tuple[tuple[str, str], int], dict[int, tuple[int, int]]],
        pkg_max_key: dict[tuple[str, str], tuple | None],
    ):
        self.domain = domain_obj
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        self.unit_cost_cache = unit_cost_cache
        self.pkg_max_key = pkg_max_key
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
        self.p1_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self.p1_zero_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self.max_ver: dict[tuple[str, str], tuple] | None = None
        self.pinned_at_curr: set[tuple[str, str]] = set()
        self._base_comp_cache: dict[tuple[str, str], tuple[int, list[tuple]]] = {}
        self._target_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._comp_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._shared_comp_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}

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
        open_th: dict[tuple[str, str], int] = {}
        open_tt: dict[tuple[str, str], int] = {}
        delta_mask_by_pkg: dict[tuple[str, str], int] = {}
        deltas_by_pkg: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        open_exps = domain_obj._open_exposures
        dep_id = self.dep_id
        end = day + gap

        for adv_id in adv_ids:
            pkg_key, bit, sev, exp_mult, eff_mult, sla = adv_meta[adv_id]
            fix_by = open_exps[(dep_id, adv_id)].fix_by
            cs = crit * sev
            is_over = day > fix_by
            today_w = cs * exp_mult * (5 if is_over else 1)
            if cs == 0:
                h_score = 0
                dh = 0
                dt = 0
            else:
                first_over = fix_by + 1
                if first_over <= day:
                    overdue_days = gap
                elif first_over >= end:
                    overdue_days = 0
                else:
                    overdue_days = end - first_over
                h_score = cs * eff_mult * (gap + 4 * overdue_days)
                new_first_over = day + sla + 1
                new_od = 0 if new_first_over >= end else (end - new_first_over)
                dh = cs * eff_mult * 4 * (new_od - overdue_days)
                dt = -4 * cs * exp_mult if is_over else 0
            prev_mask = open_mask_by_pkg.get(pkg_key)
            if prev_mask is None:
                open_mask_by_pkg[pkg_key] = bit
                open_th[pkg_key] = h_score
                open_tt[pkg_key] = today_w
            else:
                open_mask_by_pkg[pkg_key] = prev_mask | bit
                open_th[pkg_key] += h_score
                open_tt[pkg_key] += today_w
            if dh != 0 or dt != 0:
                dm = delta_mask_by_pkg.get(pkg_key)
                if dm is None:
                    delta_mask_by_pkg[pkg_key] = bit
                    deltas_by_pkg[pkg_key] = [(bit, dh, dt)]
                else:
                    delta_mask_by_pkg[pkg_key] = dm | bit
                    deltas_by_pkg[pkg_key].append((bit, dh, dt))

        self.open_mask_by_pkg = open_mask_by_pkg
        self.open_totals_by_pkg: dict[tuple[str, str], tuple[int, int]] = {
            pk: (open_th[pk], open_tt[pk]) for pk in open_mask_by_pkg
        }
        self.delta_mask_by_pkg = delta_mask_by_pkg
        self.deltas_by_pkg = deltas_by_pkg
        self.exposed_pkgs: set[tuple[str, str]] = set(open_mask_by_pkg)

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
        self.fixed_gen += 1
        self.exposed_pkgs.discard(pkg_key)
        for v, intro, fixed in self.reqs_of(pkg_key, ver_key):
            if v in self.curr:
                self.fixed_rev_reqs.setdefault(v, []).append((pkg_key, intro, fixed))

    def eval_mask(self, pkg_key: tuple[str, str], cand_mask: int) -> tuple[int, int, bool]:
        """Return (net_horizon, net_today, closes_open) for upgrading pkg_key to a release with `cand_mask`."""
        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        if cand_mask == 0:
            if curr_open == 0:
                return (0, 0, False)
            tot_h, tot_t = self.open_totals_by_pkg[pkg_key]
            return (tot_h, tot_t, True)

        uc_key = (pkg_key, self.gap)
        uc = self.unit_cost_cache.get(uc_key)
        if uc is None:
            uc = {}
            self.unit_cost_cache[uc_key] = uc
        unit = uc.get(cand_mask)
        if unit is None:
            advs = self.domain._advisories_by_pkg.get(pkg_key, ())
            unit = _opened_mask_cost(cand_mask, advs, 1, self.gap, self.day)
            uc[cand_mask] = unit

        crit = self.crit
        if curr_open == 0:
            return (-crit * unit[0], -crit * unit[1], False)

        tot_h, tot_t = self.open_totals_by_pkg[pkg_key]
        nh = tot_h - crit * unit[0]
        nt = tot_t - crit * unit[1]
        dmask = self.delta_mask_by_pkg.get(pkg_key, 0)
        if dmask & cand_mask:
            for b, dh, dt in self.deltas_by_pkg[pkg_key]:
                if cand_mask & b:
                    nh += dh
                    nt += dt
        return (nh, nt, (curr_open & ~cand_mask) != 0)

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

    def _ensure_max_ver(self) -> None:
        """Compute sound monotonic per-package maximum reachable version in this deployment."""
        if self.max_ver is not None:
            return
        curr = self.curr
        fixed_map = self.fixed
        pkg_max_key = self.pkg_max_key
        ecos_reqs = self.ecos_with_reqs
        max_ver: dict[tuple[str, str], tuple] = {}
        active_pkgs: list[tuple[str, str]] = []
        for pk, cvk in curr.items():
            fx = fixed_map.get(pk)
            if fx is not None:
                max_ver[pk] = fx[0]
            else:
                mv = pkg_max_key.get(pk)
                if mv is not None and mv > cvk:
                    max_ver[pk] = mv
                    if pk[0] in ecos_reqs:
                        active_pkgs.append(pk)
                else:
                    max_ver[pk] = cvk
                    self.pinned_at_curr.add(pk)
                    self.infeasible_pkgs.add(pk)

        if active_pkgs:
            get_masks = self.domain._get_pkg_masks
            pkg_data: dict[tuple[str, str], tuple[list[tuple], list[tuple[int, int]], list[tuple], tuple]] = {}
            for pk in active_pkgs:
                _, active_keys, _, _, distinct_newest, _, reqs_list, _, _, _ = get_masks(pk)
                pkg_data[pk] = (active_keys, distinct_newest, reqs_list, curr[pk])
            changed = True
            while changed:
                changed = False
                for pk in active_pkgs:
                    cur_max = max_ver[pk]
                    active_keys, distinct_newest, reqs_list, cvk = pkg_data[pk]
                    if cur_max <= cvk:
                        continue
                    new_max = cvk
                    for idx, _ in distinct_newest:
                        vk = active_keys[idx]
                        if vk <= cvk:
                            break
                        if vk > cur_max:
                            continue
                        reqs = reqs_list[idx]
                        ok = True
                        if reqs:
                            for v, intro, fixed in reqs:
                                cv = curr.get(v)
                                if cv is None:
                                    ok = False
                                    break
                                fx = fixed_map.get(v)
                                lo_v = fx[0] if fx is not None else cv
                                if fixed is not None and lo_v >= fixed:
                                    ok = False
                                    break
                                if intro is not None and max_ver[v] < intro:
                                    ok = False
                                    break
                        if ok:
                            new_max = vk
                            break
                    if new_max < cur_max:
                        max_ver[pk] = new_max
                        changed = True
                        if new_max == cvk:
                            self.pinned_at_curr.add(pk)
                            self.infeasible_pkgs.add(pk)
        self.max_ver = max_ver

    def _dedup_cands(
        self,
        pkg_key: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        must_close: bool,
        shared_only: bool = False,
    ) -> list[tuple]:
        """Deduplicated candidate list for `pkg_key` as tuples:
        `(idx, ver_key, ver_str, c_cost, net_h, net_t, cand_mask, reqs_tuple)`.

        Keeps only the single highest-scoring candidate in each Rule-3 + cost
        equivalence class `(reqs, in_range_masks[idx], is_shared)`, which strictly
        dominates all other releases in that class for single-deployment CSP search.
        """
        if pkg_key in self.pinned_at_curr:
            return []
        shared_idxs = opened_shared_idxs.get(pkg_key) if pkg_key[0] != "plain" else None
        if shared_only and not shared_idxs:
            return []

        active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, _, class_ids, _ = (
            self.domain._get_pkg_masks(pkg_key)
        )
        if not active_keys:
            return []
        curr = self.curr
        curr_vk = curr[pkg_key]
        first_newer = bisect_right(active_keys, curr_vk)
        if first_newer >= len(active_keys):
            return []

        max_ver_map = self.max_ver
        if max_ver_map is not None:
            mv_p = max_ver_map.get(pkg_key)
            if mv_p is not None and mv_p <= curr_vk:
                return []
            last_idx = len(active_keys) if mv_p is None else bisect_right(active_keys, mv_p)
            if first_newer >= last_idx:
                return []
        else:
            last_idx = len(active_keys)

        fixed_lo = None
        fixed_hi = None
        fixed_reqs_on_p = self.fixed_rev_reqs.get(pkg_key)
        if fixed_reqs_on_p:
            for _, intro, fixed in fixed_reqs_on_p:
                if intro is not None and (fixed_lo is None or intro > fixed_lo):
                    fixed_lo = intro
                if fixed is not None and (fixed_hi is None or fixed < fixed_hi):
                    fixed_hi = fixed
            if fixed_lo is not None and fixed_hi is not None and fixed_lo >= fixed_hi:
                return []
            if fixed_lo is not None:
                lo_idx = bisect_left(active_keys, fixed_lo)
                if lo_idx > first_newer:
                    first_newer = lo_idx
            if fixed_hi is not None:
                hi_idx = bisect_left(active_keys, fixed_hi)
                if hi_idx < last_idx:
                    last_idx = hi_idx
            if first_newer >= last_idx:
                return []

        if shared_only:
            cand_indices = [i for i in shared_idxs if first_newer <= i < last_idx]
        else:
            cand_indices = [i for i, _ in distinct_newest if first_newer <= i < last_idx]
            if shared_idxs:
                added = False
                for i in shared_idxs:
                    if first_newer <= i < last_idx and i not in cand_indices:
                        cand_indices.append(i)
                        added = True
                if added:
                    cand_indices.sort(reverse=True)
        if not cand_indices:
            return []

        shared_idx_set = set(shared_idxs) if (shared_idxs and not shared_only) else None
        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        tot_h_all, tot_t_all = self.open_totals_by_pkg.get(pkg_key, (0, 0))
        fixed_map = self.fixed
        pinned = self.pinned_at_curr
        upper_map = max_ver_map if max_ver_map is not None else self.pkg_max_key
        if must_close:
            uc_key = (pkg_key, self.gap)
            uc = self.unit_cost_cache.get(uc_key)
            if uc is None:
                uc = {}
                self.unit_cost_cache[uc_key] = uc
            advs_pkg = self.domain._advisories_by_pkg.get(pkg_key, ())
            dmask = self.delta_mask_by_pkg.get(pkg_key, 0)
            deltas = self.deltas_by_pkg.get(pkg_key) if dmask else None
            crit = self.crit
            gap = self.gap
            day = self.day

        # Integer constraint+cost equivalence class -> (sort_key, cand_tuple).
        # Minimizing `sort_key` within a class strictly maximizes (net_h, net_t, -bit_count, idx).
        done_classes: set[int] = set()
        best_by_class: dict[int, tuple[tuple, tuple]] = {}
        for idx in cand_indices:
            cand_mask = masks[idx]
            if must_close and (curr_open & ~cand_mask) == 0:
                continue
            vk, vs = active_releases[idx]
            is_shared = shared_only or (shared_idx_set is not None and idx in shared_idx_set)
            cls_sig = (class_ids[idx] << 1) | (1 if is_shared else 0)
            if cls_sig in done_classes:
                continue
            reqs = reqs_list[idx]
            if reqs:
                ok = True
                for v, intro, fixed in reqs:
                    if v not in curr:
                        ok = False
                        break
                    cv = curr[v]
                    if fixed_map and v in fixed_map:
                        fv = fixed_map[v][0]
                        if (intro is not None and fv < intro) or (fixed is not None and fv >= fixed):
                            ok = False
                            break
                    elif pinned and v in pinned:
                        if (intro is not None and cv < intro) or (fixed is not None and cv >= fixed):
                            ok = False
                            break
                    else:
                        if fixed is not None and cv >= fixed:
                            ok = False
                            break
                        if intro is not None and cv < intro:
                            mv = upper_map[v] if v in upper_map else None
                            if mv is None or mv < intro:
                                ok = False
                                break
                if not ok:
                    done_classes.add(cls_sig)
                    continue

            c_cost = 0 if is_shared else 1
            if must_close:
                if cand_mask == 0:
                    net_h = tot_h_all
                    net_t = tot_t_all
                    bc = 0
                else:
                    u = uc.get(cand_mask)
                    if u is None:
                        u = _opened_mask_cost(cand_mask, advs_pkg, 1, gap, day)
                        uc[cand_mask] = u
                    net_h = tot_h_all - crit * u[0]
                    net_t = tot_t_all - crit * u[1]
                    if dmask & cand_mask:
                        for b, dh, dt in deltas:
                            if cand_mask & b:
                                net_h += dh
                                net_t += dt
                    bc = cand_mask.bit_count()
                skey = (-net_h, -net_t, c_cost, len(reqs), bc, -idx)
                prev = best_by_class.get(cls_sig)
                if prev is None or skey < prev[0]:
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs),
                    )
                if cand_mask == 0:
                    done_classes.add(cls_sig)
            else:
                if cand_mask == 0:
                    skey = (c_cost, len(reqs), 0, -curr_open.bit_count() if curr_open else 0, -idx)
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, c_cost, tot_h_all, tot_t_all, 0, reqs),
                    )
                    done_classes.add(cls_sig)
                else:
                    opened_bc = (cand_mask & ~curr_open).bit_count() if curr_open else cand_mask.bit_count()
                    closed_bc = (curr_open & ~cand_mask).bit_count() if curr_open else 0
                    skey = (c_cost, len(reqs), opened_bc, -closed_bc, -idx)
                    prev = best_by_class.get(cls_sig)
                    if prev is None:
                        best_by_class[cls_sig] = (
                            skey,
                            (idx, vk, vs, c_cost, 0, 0, cand_mask, reqs),
                        )
                    else:
                        p_cand = prev[1]
                        p_mask = p_cand[6]
                        ph, pt, _ = self.eval_mask(pkg_key, p_mask)
                        ch, ct, _ = self.eval_mask(pkg_key, cand_mask)
                        if (ch, ct, -cand_mask.bit_count(), idx) > (ph, pt, -p_mask.bit_count(), p_cand[0]):
                            best_by_class[cls_sig] = (
                                skey,
                                (idx, vk, vs, c_cost, ch, ct, cand_mask, reqs),
                            )

        if not best_by_class:
            return []
        if len(best_by_class) == 1:
            return [next(iter(best_by_class.values()))[1]]
        items = list(best_by_class.values())
        items.sort()
        return [entry[1] for entry in items]

    def get_comp_cands(
        self,
        pk: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        shared_pkg_ver: dict[tuple[str, str], int],
    ) -> list[tuple]:
        if pk in self.pinned_at_curr:
            return []
        fgen = self.fixed_gen
        bc = self._base_comp_cache.get(pk)
        if bc is None or bc[0] != fgen:
            base = self._dedup_cands(pk, opened_shared, {}, must_close=False)
            self._base_comp_cache[pk] = (fgen, base)
        else:
            base = bc[1]
        if pk[0] == "plain" or pk not in opened_shared_idxs:
            return base
        sv = shared_pkg_ver.get(pk, 0)
        cached = self._comp_cache.get(pk)
        if cached is not None and cached[0] == fgen and cached[1] == sv:
            return cached[2]
        sh = self.get_shared_comp_cands(pk, opened_shared, opened_shared_idxs, shared_pkg_ver)
        if not sh:
            res = base
        else:
            sh_ids = {c[0] for c in sh}
            res = sh + [c for c in base if c[0] not in sh_ids]
        self._comp_cache[pk] = (fgen, sv, res)
        return res

    def get_shared_comp_cands(
        self,
        pk: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        shared_pkg_ver: dict[tuple[str, str], int],
    ) -> list[tuple]:
        if pk[0] == "plain" or pk not in opened_shared_idxs or pk in self.pinned_at_curr:
            return []
        sv = shared_pkg_ver.get(pk, 0)
        cached = self._shared_comp_cache.get(pk)
        if cached is not None and cached[0] == self.fixed_gen and cached[1] == sv:
            return cached[2]
        res = self._dedup_cands(
            pk, opened_shared, opened_shared_idxs, must_close=False, shared_only=True
        )
        self._shared_comp_cache[pk] = (self.fixed_gen, sv, res)
        return res

    def get_target_cands(
        self,
        pk: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        shared_pkg_ver: dict[tuple[str, str], int],
        shared_only: bool,
    ) -> list[tuple]:
        if shared_only:
            return self._dedup_cands(pk, opened_shared, opened_shared_idxs, must_close=True, shared_only=True)
        fgen = self.fixed_gen
        sv = shared_pkg_ver.get(pk, 0) if pk[0] != "plain" else 0
        cached = self._target_cache.get(pk)
        if cached is not None and cached[0] == fgen and cached[1] == sv:
            return cached[2]
        res = self._dedup_cands(pk, opened_shared, opened_shared_idxs, must_close=True, shared_only=False)
        self._target_cache[pk] = (fgen, sv, res)
        return res

    def solve_upgrade_set(
        self,
        p_target: tuple[str, str],
        opened_shared: set[tuple[tuple[str, str], tuple]],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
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
        if require_positive:
            pf = self.p1_fail.get(p_target)
            if pf is not None and pf[0] == self.fixed_gen and min_size >= pf[1]:
                return None
            if max_cost == 0:
                zf = self.p1_zero_fail.get(p_target)
                if zf is not None and zf[0] == self.fixed_gen and zf[1] == eco_shared_ver:
                    return None
        fc = self.min_cost_fail.get(p_target)
        if fc is not None and fc[0] == eco_shared_ver and max_cost <= fc[1]:
            return None
        eco = p_target[0]
        if eco in self.ecos_with_reqs:
            if self.max_ver is None:
                self._ensure_max_ver()
                if p_target in self.infeasible_pkgs:
                    return None
        shared_only = max_cost == 0
        shared_idxs = opened_shared_idxs.get(p_target) if eco != "plain" else None
        if shared_only and not shared_idxs:
            return None

        # O(1) / fast-scan path for single-valid upgrades BEFORE building and
        # sorting all deduplicated candidates in `_dedup_cands`.
        active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, _, _, clean_indices = (
            self.domain._get_pkg_masks(p_target)
        )
        if not active_keys:
            if not shared_only:
                self.infeasible_pkgs.add(p_target)
            else:
                self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            return None
        first_newer = bisect_right(active_keys, self.curr[p_target])
        if first_newer >= len(active_keys):
            if not shared_only:
                self.infeasible_pkgs.add(p_target)
            else:
                self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            return None
        if shared_only and shared_idxs[0] < first_newer:
            self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            return None

        if eco not in self.ecos_with_reqs:
            if min_size > 1:
                return None
            if clean_indices and clean_indices[0] >= first_newer:
                tot_h, tot_t = self.open_totals_by_pkg[p_target]
                if shared_idxs:
                    for idx in shared_idxs:
                        if idx < first_newer:
                            break
                        if masks[idx] == 0:
                            vk, vs = active_releases[idx]
                            return (0, tot_h, tot_t, {p_target: (idx, vk, vs)})
                elif not shared_only and max_cost >= 1:
                    idx = clean_indices[0]
                    vk, vs = active_releases[idx]
                    return (1, tot_h, tot_t, {p_target: (idx, vk, vs)})
        else:
            if min_size > 1 and require_positive and clean_indices and clean_indices[0] >= first_newer:
                for idx in clean_indices:
                    if idx < first_newer:
                        break
                    if self.is_single_valid(p_target, active_keys[idx], reqs_list[idx]):
                        return None

            if min_size == 1:
                fixed_map = self.fixed
                curr = self.curr
                rev_lo = None
                rev_hi = None
                rev_curr = self.curr_rev_reqs.get(p_target)
                if rev_curr:
                    for w, intro, fixed in rev_curr:
                        if w not in fixed_map:
                            if intro is not None and (rev_lo is None or intro > rev_lo):
                                rev_lo = intro
                            if fixed is not None and (rev_hi is None or fixed < rev_hi):
                                rev_hi = fixed
                rev_fix = self.fixed_rev_reqs.get(p_target)
                if rev_fix:
                    for _, intro, fixed in rev_fix:
                        if intro is not None and (rev_lo is None or intro > rev_lo):
                            rev_lo = intro
                        if fixed is not None and (rev_hi is None or fixed < rev_hi):
                            rev_hi = fixed
                lo_idx = first_newer
                if rev_lo is not None:
                    r_lo = bisect_left(active_keys, rev_lo)
                    if r_lo > lo_idx:
                        lo_idx = r_lo
                hi_idx = len(active_keys) if rev_hi is None else bisect_left(active_keys, rev_hi)
                if lo_idx < hi_idx:
                    curr_open = self.open_mask_by_pkg[p_target]
                    tot_h, tot_t = self.open_totals_by_pkg[p_target]
                    if shared_idxs:
                        sv0_best = None
                        other_shared_max_h = -1
                        for idx in shared_idxs:
                            if idx < lo_idx:
                                break
                            if idx >= hi_idx:
                                continue
                            cand_mask = masks[idx]
                            if (curr_open & ~cand_mask) == 0:
                                continue
                            reqs = reqs_list[idx]
                            ok = True
                            if reqs:
                                for v, intro, fixed in reqs:
                                    fx = fixed_map.get(v)
                                    if fx is not None:
                                        ve = fx[0]
                                    else:
                                        ve = curr.get(v)
                                        if ve is None:
                                            ok = False
                                            break
                                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                        ok = False
                                        break
                            if not ok:
                                if require_positive:
                                    if cand_mask == 0:
                                        other_shared_max_h = tot_h
                                    elif other_shared_max_h < tot_h:
                                        oh, _, _ = self.eval_mask(p_target, cand_mask)
                                        if oh > other_shared_max_h:
                                            other_shared_max_h = oh
                                continue
                            if cand_mask == 0:
                                vk, vs = active_releases[idx]
                                return (0, tot_h, tot_t, {p_target: (idx, vk, vs)})
                            nh, nt, _ = self.eval_mask(p_target, cand_mask)
                            if require_positive and not (nh > 0 or (nh == 0 and nt >= 0)):
                                continue
                            pkey = _priority_key(nh, nt, 0, (1, -idx))
                            if sv0_best is None or pkey < sv0_best[0]:
                                sv0_best = (pkey, nh, nt, idx)
                        if sv0_best is not None and (
                            not require_positive
                            or (sv0_best[1] > 0 and sv0_best[1] >= other_shared_max_h)
                        ):
                            _, b_nh, b_nt, b_idx = sv0_best
                            vk, vs = active_releases[b_idx]
                            return (0, b_nh, b_nt, {p_target: (b_idx, vk, vs)})
                    elif not shared_only and max_cost >= 1:
                        sv_best = None
                        for idx, cand_mask in distinct_newest:
                            if idx < lo_idx:
                                break
                            if idx >= hi_idx or (curr_open & ~cand_mask) == 0:
                                continue
                            reqs = reqs_list[idx]
                            if reqs:
                                ok = True
                                for v, intro, fixed in reqs:
                                    fx = fixed_map.get(v)
                                    if fx is not None:
                                        ve = fx[0]
                                    else:
                                        ve = curr.get(v)
                                        if ve is None:
                                            ok = False
                                            break
                                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                        ok = False
                                        break
                                if not ok:
                                    continue
                            if cand_mask == 0:
                                vk, vs = active_releases[idx]
                                return (1, tot_h, tot_t, {p_target: (idx, vk, vs)})
                            nh, nt, _ = self.eval_mask(p_target, cand_mask)
                            if require_positive and not (nh > 0 or (nh == 0 and nt >= 0)):
                                continue
                            pkey = _priority_key(nh, nt, 1, (1, -idx))
                            if sv_best is None or pkey < sv_best[0]:
                                sv_best = (pkey, nh, nt, idx)
                        if sv_best is not None:
                            _, b_nh, b_nt, b_idx = sv_best
                            if not require_positive or (
                                b_nh > 0
                                and (eco == "plain" or not opened_shared_idxs)
                                and b_nh * 2 >= tot_h
                            ):
                                vk, vs = active_releases[b_idx]
                                return (1, b_nh, b_nt, {p_target: (b_idx, vk, vs)})

        t_cands = self.get_target_cands(
            p_target,
            opened_shared,
            opened_shared_idxs,
            shared_pkg_ver,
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
        pinned = self.pinned_at_curr
        curr_rev_reqs = self.curr_rev_reqs
        eco_unfixed = sum(1 for pk in curr if pk[0] == eco and pk not in fixed_map and pk not in pinned)
        max_b = min(max_cost, eco_unfixed)
        if max_b < 0:
            return None

        cand_node_limit = _CSP_CAND_NODES_P1 if require_positive else _CSP_CAND_NODES_P2
        total_node_limit = _CSP_TOTAL_NODES_P1 if require_positive else _CSP_TOTAL_NODES_P2

        dead_t_indices: set[int] = set()
        solved_masks: set[int] = set()
        best = None  # (priority_key, cost, net_h, net_t, assign_dict)
        total_nodes = [0]
        any_hit_limit = [False]
        any_valid_any_size = False

        # O(1) handling of single-valid target candidates without invoking DFS.
        sv_rev_lo = None
        sv_rev_hi = None
        rev_curr_t = curr_rev_reqs.get(p_target)
        if rev_curr_t:
            for w, intro, fixed in rev_curr_t:
                if w not in fixed_map:
                    if intro is not None and (sv_rev_lo is None or intro > sv_rev_lo):
                        sv_rev_lo = intro
                    if fixed is not None and (sv_rev_hi is None or fixed < sv_rev_hi):
                        sv_rev_hi = fixed
        rev_fix_t = self.fixed_rev_reqs.get(p_target)
        if rev_fix_t:
            for _, intro, fixed in rev_fix_t:
                if intro is not None and (sv_rev_lo is None or intro > sv_rev_lo):
                    sv_rev_lo = intro
                if fixed is not None and (sv_rev_hi is None or fixed < sv_rev_hi):
                    sv_rev_hi = fixed
        if sv_rev_lo is None or sv_rev_hi is None or sv_rev_lo < sv_rev_hi:
            for t_i, cand in enumerate(t_cands):
                idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs = cand
                if (sv_rev_lo is not None and vk < sv_rev_lo) or (sv_rev_hi is not None and vk >= sv_rev_hi):
                    continue
                ok = True
                if reqs:
                    for v, intro, fixed in reqs:
                        fx = fixed_map.get(v)
                        ve = fx[0] if fx is not None else curr.get(v)
                        if ve is None or (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                            ok = False
                            break
                if ok:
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
                elif require_positive:
                    if not shared_only and max_cost >= eco_unfixed:
                        prev_pf = self.p1_fail.get(p_target)
                        if prev_pf is None or prev_pf[0] != self.fixed_gen or min_size < prev_pf[1]:
                            self.p1_fail[p_target] = (self.fixed_gen, min_size)
                    elif shared_only:
                        self.p1_zero_fail[p_target] = (self.fixed_gen, eco_shared_ver)
                return None
            return (best[1], best[2], best[3], best[4])

        # Every remaining live candidate requires at least 1 companion (size >= 2).
        if eco == "plain" or not opened_shared_idxs:
            min_budget = 2
        else:
            min_budget = min(c[3] for i, c in enumerate(t_cands) if i not in dead_t_indices)

        def can_any_live_beat(next_b: int) -> bool:
            if best is None:
                return True
            if not require_positive or 0 in solved_masks:
                return False
            best_cost, best_net_h = best[1], best[2]
            if best_cost == 0:
                if next_b > 0:
                    return False
                for t_i, c in enumerate(t_cands):
                    if t_i not in dead_t_indices and c[6] not in solved_masks and c[3] == 0:
                        if best_net_h <= 0 or c[4] > best_net_h:
                            return True
                return False
            if best_net_h <= 0:
                return True
            for t_i, c in enumerate(t_cands):
                if t_i not in dead_t_indices and c[6] not in solved_masks:
                    eff_c = next_b if next_b > c[3] else c[3]
                    if c[4] * best_cost > best_net_h * eff_c:
                        return True
            return False

        if max_b < min_budget or (best is not None and not can_any_live_beat(min_budget)):
            if best is None:
                if not any_valid_any_size:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
                return None
            return (best[1], best[2], best[3], best[4])

        pkg_mask_cache = self.domain._pkg_mask_cache
        open_totals = self.open_totals_by_pkg
        eval_mask = self.eval_mask

        def score_assign(
            assign: dict[tuple[str, str], tuple[int, tuple, str]],
            t_nh: int,
            t_nt: int,
        ) -> tuple[int, int]:
            th = t_nh
            tt = t_nt
            for pk, (a_idx, _, _) in assign.items():
                if pk == p_target:
                    continue
                cm = pkg_mask_cache[pk][2][a_idx]
                if cm == 0:
                    if pk in open_totals:
                        nh, nt = open_totals[pk]
                        th += nh
                        tt += nt
                else:
                    nh, nt, _ = eval_mask(pk, cm)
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
            cand_nodes: list[int],
            cand_hit_limit: list[bool],
        ) -> tuple[int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
            added_here: list[tuple[str, str]] = []
            forced = set(pending_forced) if pending_forced else set()
            cur_frontier = frontier
            cur_cost = used_cost

            def undo() -> None:
                for pk in added_here:
                    del assign[pk]
                    del assign_reqs[pk]

            while True:
                total_nodes[0] += 1
                cand_nodes[0] += 1
                if cand_nodes[0] > cand_node_limit or total_nodes[0] > total_node_limit:
                    cand_hit_limit[0] = True
                    any_hit_limit[0] = True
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
                        elif v in pinned:
                            v_vk = curr[v]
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
                                    if w in pinned:
                                        undo()
                                        return None
                                    forced.add(w)

                if forced:
                    forced.difference_update(assign)
                if not forced:
                    res_assign = dict(assign)
                    undo()
                    return (cur_cost, res_assign)

                rem = budget - cur_cost
                if not opened_shared_idxs:
                    if len(forced) > rem:
                        pruned_budget[0] = True
                        undo()
                        return None
                else:
                    cheap_lb = 0
                    for p in forced:
                        if p not in opened_shared_idxs:
                            cheap_lb += 1
                    if cheap_lb > rem:
                        pruned_budget[0] = True
                        undo()
                        return None

                compat: dict[tuple[str, str], list[tuple]] = {}
                lb = 0
                units: list[tuple[tuple[str, str], tuple]] = []
                best_p = None
                best_len = 1_000_000
                single_reqs = assign_reqs[p_target] if len(assign_reqs) == 1 else None
                for p in forced:
                    if rem == 0:
                        p_all = self.get_shared_comp_cands(p, opened_shared, opened_shared_idxs, shared_pkg_ver)
                        if not p_all:
                            if p not in pinned:
                                pruned_budget[0] = True
                            undo()
                            return None
                    else:
                        p_all = self.get_comp_cands(p, opened_shared, opened_shared_idxs, shared_pkg_ver)
                        if not p_all:
                            undo()
                            return None
                    req_lo = None
                    req_hi = None
                    if single_reqs is not None:
                        for v, intro, fixed in single_reqs:
                            if v == p:
                                if intro is not None and (req_lo is None or intro > req_lo):
                                    req_lo = intro
                                if fixed is not None and (req_hi is None or fixed < req_hi):
                                    req_hi = fixed
                    else:
                        for u_reqs in assign_reqs.values():
                            for v, intro, fixed in u_reqs:
                                if v == p:
                                    if intro is not None and (req_lo is None or intro > req_lo):
                                        req_lo = intro
                                    if fixed is not None and (req_hi is None or fixed < req_hi):
                                        req_hi = fixed
                    if req_lo is not None and req_hi is not None and req_lo >= req_hi:
                        undo()
                        return None
                    p_compat: list[tuple] = []
                    min_c = 2
                    any_struct = False
                    for cand in p_all:
                        _, vk, _, c_cost, _, _, _, c_reqs = cand
                        if (req_lo is not None and vk < req_lo) or (req_hi is not None and vk >= req_hi):
                            continue
                        if c_reqs:
                            ok = True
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
                            if require_positive and len(p_compat) >= 6:
                                break
                        else:
                            pruned_budget[0] = True
                            break
                    if not p_compat:
                        if any_struct or rem == 0:
                            pruned_budget[0] = True
                        undo()
                        return None
                    compat[p] = p_compat
                    lb += min_c
                    plen = len(p_compat)
                    if plen == 1:
                        units.append((p, p_compat[0]))
                    elif plen < best_len or (plen == best_len and (best_p is None or p < best_p)):
                        best_len = plen
                        best_p = p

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
                p_next = best_p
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
                        cand_nodes,
                        cand_hit_limit,
                    )
                    del assign[p_next]
                    del assign_reqs[p_next]
                    if res is not None:
                        undo()
                        return res
                    if cand_hit_limit[0]:
                        undo()
                        return None
                undo()
                return None

        def run_budget(budget: int, lb_cost: int) -> tuple[bool, int | None]:
            """Run DFS across live `t_cands` at `budget`; return (any_live, min_found_cost)."""
            nonlocal best, any_valid_any_size
            live = False
            min_found: int | None = None
            found_valid = 0
            for t_i, cand in enumerate(t_cands):
                if t_i in dead_t_indices:
                    continue
                idx, vk, vs, c_cost, cand_net_h, cand_net_t, cand_mask, reqs = cand
                if cand_mask in solved_masks:
                    continue
                if c_cost > budget:
                    live = True
                    continue
                if require_positive and best is not None:
                    best_cost, best_net_h = best[1], best[2]
                    if best_cost == 0:
                        if lb_cost > 0 or (best_net_h > 0 and cand_net_h <= best_net_h):
                            break
                        if c_cost > 0:
                            continue
                    elif best_net_h > 0:
                        if cand_net_h * best_cost <= best_net_h * lb_cost:
                            break
                        if c_cost > lb_cost and cand_net_h * best_cost <= best_net_h * c_cost:
                            continue
                if total_nodes[0] >= total_node_limit:
                    any_hit_limit[0] = True
                    live = True
                    break
                pruned_budget = [False]
                branched = [False]
                cand_nodes = [0]
                cand_hit_limit = [False]
                res = dfs(
                    {p_target: (idx, vk, vs)},
                    {p_target: reqs},
                    [p_target],
                    set(),
                    c_cost,
                    budget,
                    pruned_budget,
                    branched,
                    cand_nodes,
                    cand_hit_limit,
                )
                if cand_hit_limit[0]:
                    live = True
                    if total_nodes[0] >= total_node_limit:
                        break
                    continue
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
                net_h, net_t = score_assign(assign, cand_net_h, cand_net_t)
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                if (is_unique or actual_cost <= lb_cost) and (net_h >= cand_net_h or not require_positive):
                    solved_masks.add(cand_mask)
                pkey = _priority_key(net_h, net_t, actual_cost, (len(assign), -idx))
                if best is None or pkey < best[0]:
                    best = (pkey, actual_cost, net_h, net_t, assign)
                found_valid += 1
                if not require_positive:
                    if found_valid >= 2 or actual_cost <= min_budget:
                        break
                else:
                    if (
                        (cand_mask == 0 and actual_cost == 0 and net_h >= cand_net_h)
                        or (best[1] == 0 and found_valid >= 2)
                        or found_valid >= 3
                    ):
                        break
            return (live, min_found)

        # Small budgets first (exact minimum-cost search with aggressive budget pruning),
        # followed by a single max_b jump for deep forced chains or fast infeasibility.
        up_max = min(max_b, max(2, min_budget + 1))
        any_live = True
        b = min_budget
        stopped_early = False
        while b <= up_max and total_nodes[0] < total_node_limit:
            lb_c = min_budget if any_hit_limit[0] else b
            any_live, _ = run_budget(b, lb_c)
            if not any_live or len(dead_t_indices) == len(t_cands):
                stopped_early = True
                break
            if best is not None and not any_hit_limit[0] and not can_any_live_beat(b + 1):
                stopped_early = True
                break
            if best is not None and not require_positive:
                stopped_early = True
                break
            b += 1

        if (
            not stopped_early
            and max_b > up_max
            and any_live
            and len(dead_t_indices) < len(t_cands)
            and total_nodes[0] < total_node_limit
            and (best is None or any_hit_limit[0] or can_any_live_beat(up_max + 1))
        ):
            hi = max_b
            while hi > up_max and total_nodes[0] < total_node_limit:
                lb_c = min_budget if any_hit_limit[0] else (up_max + 1)
                any_live, found_c = run_budget(hi, lb_c)
                if found_c is None or found_c <= up_max + 1 or len(dead_t_indices) == len(t_cands):
                    break
                if best is not None and (not require_positive or 0 in solved_masks):
                    break
                if best is not None and not any_hit_limit[0] and not can_any_live_beat(up_max + 1):
                    break
                hi = found_c - 1

        if best is None:
            if not any_valid_any_size and not any_hit_limit[0]:
                if not any_live and not shared_only:
                    self.infeasible_pkgs.add(p_target)
                else:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
            if require_positive:
                if not shared_only and max_cost >= eco_unfixed:
                    prev_pf = self.p1_fail.get(p_target)
                    if prev_pf is None or prev_pf[0] != self.fixed_gen or min_size < prev_pf[1]:
                        self.p1_fail[p_target] = (self.fixed_gen, min_size)
                elif shared_only:
                    self.p1_zero_fail[p_target] = (self.fixed_gen, eco_shared_ver)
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
        clean_indices: list[int] = []
        class_id_map: dict[tuple, int] = {}
        class_ids = [0] * n
        for i in range(n - 1, -1, -1):
            m = masks[i]
            rq = reqs_list[i]
            irm = in_range_masks[i]
            if m == 0 and max_clean_idx == -1 and not rq:
                max_clean_idx = i
            ckey = (rq, irm)
            cid = class_id_map.get(ckey)
            if cid is None:
                cid = len(class_id_map)
                class_id_map[ckey] = cid
            class_ids[i] = cid
            sig = (m, cid)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                distinct_newest.append((i, m))
                if m == 0:
                    clean_indices.append(i)

        result = (
            active_releases,
            active_keys,
            masks,
            max_clean_idx,
            distinct_newest,
            adv_index,
            reqs_list,
            in_range_masks,
            class_ids,
            clean_indices,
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
            adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int, int]] = {}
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
                        _sla_days(adv.severity),
                    )
            pkg_max_key: dict[tuple[str, str], tuple | None] = {}
            for pkg_key in self._pkg_releases:
                ak = self._get_pkg_masks(pkg_key)[1]
                pkg_max_key[pkg_key] = ak[-1] if ak else None
            unit_cost_cache: dict[tuple[tuple[str, str], int], dict[int, tuple[int, int]]] = {}
            ctxs: dict[str, _DepPlanCtx] = {}
            non_plain_deps_by_pkg: dict[tuple[str, str], list[str]] = {}
            for dep_id, adv_ids in self._dep_exposures.items():
                if not adv_ids:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue
                ctx = _DepPlanCtx(self, dep, day, adv_ids, adv_meta, unit_cost_cache, pkg_max_key)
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
            opened_shared_idxs: dict[tuple[str, str], list[int]] = {}
            shared_pkg_ver: dict[tuple[str, str], int] = {}
            eco_shared_ver: dict[str, int] = {}
            dep_gen: dict[str, int] = {dep_id: 0 for dep_id in ctxs}
            lazy_queued_gen: dict[tuple[str, tuple[str, str], int], int] = {}

            def record_opened_shared(pk: tuple[str, str], a_idx: int, vk: tuple) -> None:
                opened_shared.add((pk, vk))
                lst = opened_shared_idxs.get(pk)
                if lst is None:
                    opened_shared_idxs[pk] = [a_idx]
                else:
                    lst.append(a_idx)
                    lst.sort(reverse=True)
                shared_pkg_ver[pk] = shared_pkg_ver.get(pk, 0) + 1
                eco_shared_ver[pk[0]] = eco_shared_ver.get(pk[0], 0) + 1

            # Min-heap of candidate actions ordered by _priority_key.
            # Payload variants:
            #   ("shared", pkg_key, idx, ver_key, ver_str, members)
            #   ("lazy_set", dep_id, p_target, min_size)
            #   ("set", dep_id, p_target, d_gen, cost, assign)
            heap: list[tuple] = []

            dep_order = sorted(ctxs)
            dep_bit_by_id = {d: 1 << i for i, d in enumerate(dep_order)}
            dep_ctx_by_idx = [ctxs[d] for d in dep_order]
            dep_crit = [c.crit for c in dep_ctx_by_idx]
            dep_gap = [c.gap for c in dep_ctx_by_idx]
            dep_ver_index: dict[tuple[str, str], tuple[list[tuple], list[int]]] = {}
            if self._any_requires and non_plain_deps_by_pkg:
                ver_entries: dict[tuple[str, str], list[tuple[tuple, int]]] = {}
                for i, dep_id in enumerate(dep_order):
                    bit = 1 << i
                    for pk, vk in dep_ctx_by_idx[i].curr.items():
                        if pk[0] != "plain":
                            lst = ver_entries.get(pk)
                            if lst is None:
                                ver_entries[pk] = [(vk, bit)]
                            else:
                                lst.append((vk, bit))
                for pk, lst in ver_entries.items():
                    lst.sort()
                    keys = [k for k, _ in lst]
                    pref = [0] * (len(lst) + 1)
                    acc = 0
                    for j, (_, b) in enumerate(lst):
                        acc |= b
                        pref[j + 1] = acc
                    dep_ver_index[pk] = (keys, pref)

            def seed_non_plain_pkg(pkg_key: tuple[str, str]) -> None:
                dep_ids = non_plain_deps_by_pkg.get(pkg_key)
                if not dep_ids:
                    return
                active_releases, active_keys, _, _, distinct_newest, _, reqs_list, _, _, _ = (
                    self._get_pkg_masks(pkg_key)
                )
                n_rel = len(active_keys)
                if not n_rel:
                    return
                eco, pkg = pkg_key
                eco_has_reqs = eco in self._eco_has_reqs
                advs_pkg = self._advisories_by_pkg.get(pkg_key, ())
                diff_bits = [0] * (n_rel + 1)
                n_deps = len(dep_order)
                open_masks = [0] * n_deps
                open_th = [0] * n_deps
                open_tt = [0] * n_deps
                delta_masks = [0] * n_deps
                dep_deltas: list[list[tuple[int, int, int]] | None] = [None] * n_deps
                any_dep = False
                any_deltas = False
                single_gap = -1
                same_gap = True
                for d in dep_ids:
                    ctx = ctxs[d]
                    lo_idx = bisect_right(active_keys, ctx.curr[pkg_key])
                    if lo_idx >= n_rel:
                        continue
                    hi_idx = n_rel
                    if eco_has_reqs:
                        rev_curr = ctx.curr_rev_reqs.get(pkg_key)
                        if rev_curr:
                            rev_lo = None
                            rev_hi = None
                            for _, intro, fixed in rev_curr:
                                if intro is not None and (rev_lo is None or intro > rev_lo):
                                    rev_lo = intro
                                if fixed is not None and (rev_hi is None or fixed < rev_hi):
                                    rev_hi = fixed
                            if rev_lo is not None:
                                r_lo = bisect_left(active_keys, rev_lo)
                                if r_lo > lo_idx:
                                    lo_idx = r_lo
                            if rev_hi is not None:
                                r_hi = bisect_left(active_keys, rev_hi)
                                if r_hi < hi_idx:
                                    hi_idx = r_hi
                    if lo_idx < hi_idx:
                        bit = dep_bit_by_id[d]
                        d_i = bit.bit_length() - 1
                        open_masks[d_i] = ctx.open_mask_by_pkg[pkg_key]
                        th_d, tt_d = ctx.open_totals_by_pkg[pkg_key]
                        open_th[d_i] = th_d
                        open_tt[d_i] = tt_d
                        dm = ctx.delta_mask_by_pkg.get(pkg_key, 0)
                        if dm:
                            delta_masks[d_i] = dm
                            dep_deltas[d_i] = ctx.deltas_by_pkg[pkg_key]
                            any_deltas = True
                        g = ctx.gap
                        if single_gap < 0:
                            single_gap = g
                        elif g != single_gap:
                            same_gap = False
                        diff_bits[lo_idx] ^= bit
                        diff_bits[hi_idx] ^= bit
                        any_dep = True
                if not any_dep:
                    return
                range_mask = [0] * n_rel
                cur_bits = 0
                for i in range(n_rel):
                    cur_bits ^= diff_bits[i]
                    range_mask[i] = cur_bits

                uc_single = None
                if same_gap:
                    uc_key = (pkg_key, single_gap)
                    uc_single = unit_cost_cache.get(uc_key)
                    if uc_single is None:
                        uc_single = {}
                        unit_cost_cache[uc_key] = uc_single

                req_mask_cache: dict[tuple, int] = {}
                for idx, cand_mask in distinct_newest:
                    valid_bits = range_mask[idx]
                    if not valid_bits:
                        continue
                    reqs = reqs_list[idx]
                    if reqs:
                        for req in reqs:
                            rm = req_mask_cache.get(req)
                            if rm is None:
                                v, intro, fixed = req
                                vi = dep_ver_index.get(v)
                                if vi is None:
                                    rm = 0
                                else:
                                    v_keys, v_pref = vi
                                    lo = 0 if intro is None else bisect_left(v_keys, intro)
                                    hi = len(v_keys) if fixed is None else bisect_left(v_keys, fixed)
                                    rm = (v_pref[hi] ^ v_pref[lo]) if lo < hi else 0
                                req_mask_cache[req] = rm
                            valid_bits &= rm
                            if not valid_bits:
                                break
                        if not valid_bits:
                            continue
                    tot_h = 0
                    tot_t = 0
                    members: list[str] = []
                    m_bits = valid_bits
                    if cand_mask == 0:
                        while m_bits:
                            lsb = m_bits & -m_bits
                            d_idx = lsb.bit_length() - 1
                            m_bits ^= lsb
                            tot_h += open_th[d_idx]
                            tot_t += open_tt[d_idx]
                            members.append(dep_order[d_idx])
                    elif same_gap:
                        inv_mask = ~cand_mask
                        u = uc_single.get(cand_mask)
                        if u is None:
                            u = _opened_mask_cost(cand_mask, advs_pkg, 1, single_gap, day)
                            uc_single[cand_mask] = u
                        uh, ut = u
                        if not any_deltas:
                            while m_bits:
                                lsb = m_bits & -m_bits
                                d_idx = lsb.bit_length() - 1
                                m_bits ^= lsb
                                if (open_masks[d_idx] & inv_mask) == 0:
                                    continue
                                cr = dep_crit[d_idx]
                                nh = open_th[d_idx] - cr * uh
                                nt = open_tt[d_idx] - cr * ut
                                if nh > 0 or (nh == 0 and nt >= 0):
                                    tot_h += nh
                                    tot_t += nt
                                    members.append(dep_order[d_idx])
                        else:
                            while m_bits:
                                lsb = m_bits & -m_bits
                                d_idx = lsb.bit_length() - 1
                                m_bits ^= lsb
                                if (open_masks[d_idx] & inv_mask) == 0:
                                    continue
                                cr = dep_crit[d_idx]
                                nh = open_th[d_idx] - cr * uh
                                nt = open_tt[d_idx] - cr * ut
                                if delta_masks[d_idx] & cand_mask:
                                    for b, dh, dt in dep_deltas[d_idx]:
                                        if cand_mask & b:
                                            nh += dh
                                            nt += dt
                                if nh > 0 or (nh == 0 and nt >= 0):
                                    tot_h += nh
                                    tot_t += nt
                                    members.append(dep_order[d_idx])
                    else:
                        inv_mask = ~cand_mask
                        unit_by_gap: dict[int, tuple[int, int]] = {}
                        while m_bits:
                            lsb = m_bits & -m_bits
                            d_idx = lsb.bit_length() - 1
                            m_bits ^= lsb
                            if (open_masks[d_idx] & inv_mask) == 0:
                                continue
                            g = dep_gap[d_idx]
                            u = unit_by_gap.get(g)
                            if u is None:
                                uc_g = unit_cost_cache.get((pkg_key, g))
                                if uc_g is None:
                                    uc_g = {}
                                    unit_cost_cache[(pkg_key, g)] = uc_g
                                u = uc_g.get(cand_mask)
                                if u is None:
                                    u = _opened_mask_cost(cand_mask, advs_pkg, 1, g, day)
                                    uc_g[cand_mask] = u
                                unit_by_gap[g] = u
                            cr = dep_crit[d_idx]
                            nh = open_th[d_idx] - cr * u[0]
                            nt = open_tt[d_idx] - cr * u[1]
                            if delta_masks[d_idx] & cand_mask:
                                for b, dh, dt in dep_deltas[d_idx]:
                                    if cand_mask & b:
                                        nh += dh
                                        nt += dt
                            if nh > 0 or (nh == 0 and nt >= 0):
                                tot_h += nh
                                tot_t += nt
                                members.append(dep_order[d_idx])
                    if members:
                        vk, vs = active_releases[idx]
                        pkey = _priority_key(tot_h, tot_t, 1, (0, eco, pkg, vs, members[0]))
                        heapq.heappush(
                            heap,
                            (pkey, ("shared", pkg_key, idx, vk, vs, members)),
                        )

            def push_single_shared_release(pkg_key: tuple[str, str], idx: int) -> None:
                dep_ids = non_plain_deps_by_pkg.get(pkg_key)
                if not dep_ids:
                    return
                active_releases, _, masks, _, _, _, reqs_list, _, _, _ = self._get_pkg_masks(pkg_key)
                vk, vs = active_releases[idx]
                reqs = reqs_list[idx]
                cand_mask = masks[idx]
                tot_h = 0
                tot_t = 0
                members: list[str] = []
                for dep_id in dep_ids:
                    ctx = ctxs[dep_id]
                    if pkg_key in ctx.fixed or vk <= ctx.curr[pkg_key]:
                        continue
                    if (ctx.open_mask_by_pkg[pkg_key] & ~cand_mask) == 0:
                        continue
                    if not ctx.is_single_valid(pkg_key, vk, reqs):
                        continue
                    nh, nt, _ = ctx.eval_mask(pkg_key, cand_mask)
                    if nh > 0 or (nh == 0 and nt >= 0):
                        tot_h += nh
                        tot_t += nt
                        members.append(dep_id)
                if members:
                    members.sort()
                    eco, pkg = pkg_key
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    pkey = _priority_key(tot_h, tot_t, cost, (0, eco, pkg, vs, members[0]))
                    heapq.heappush(
                        heap,
                        (pkey, ("shared", pkg_key, idx, vk, vs, members)),
                    )

            def push_lazy_dep_pkg(dep_id: str, pkg_key: tuple[str, str], min_size: int) -> None:
                ctx = ctxs[dep_id]
                if pkg_key in ctx.fixed or pkg_key not in ctx.open_mask_by_pkg or pkg_key in ctx.infeasible_pkgs:
                    return
                pf = ctx.p1_fail.get(pkg_key)
                if pf is not None and pf[0] == ctx.fixed_gen and min_size >= pf[1]:
                    return
                d_gen = dep_gen[dep_id]
                qkey = (dep_id, pkg_key, min_size)
                if lazy_queued_gen.get(qkey) == d_gen:
                    return
                lazy_queued_gen[qkey] = d_gen
                tot_h, tot_t = ctx.open_totals_by_pkg[pkg_key]
                eco, pkg = pkg_key
                # Admissible optimistic upper bound (cost = 1) for any upgrade set of cost >= 1.
                pkey = _priority_key(tot_h, tot_t, 1, (1, dep_id, eco, pkg, min_size))
                heapq.heappush(heap, (pkey, ("lazy_set", dep_id, pkg_key, min_size)))

            # Seed Phase 1 heap: eager shared pools (once per exposed non-plain package) + lazy per-deployment sets.
            for pkg_key in non_plain_deps_by_pkg:
                seed_non_plain_pkg(pkg_key)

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
            ) -> list[tuple[tuple[str, str], int]]:
                nonlocal used_slots
                ctx = ctxs[dep_id]
                newly_shared_rels: list[tuple[tuple[str, str], int]] = []
                for pk, (a_idx, vk, vs) in assign.items():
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
                        record_opened_shared(pk, a_idx, vk)
                        used_slots += 1
                        if pk in non_plain_deps_by_pkg:
                            newly_shared_rels.append((pk, a_idx))
                dep_gen[dep_id] += 1
                if requeue_unblocked:
                    for pk in assign:
                        notify_unblocked(dep_id, pk)
                return newly_shared_rels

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
                    _, pkg_key, idx, vk, vs, members = payload
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    if cost > rem_slots:
                        continue
                    pm = self._get_pkg_masks(pkg_key)
                    reqs = pm[6][idx]
                    valid_members = [
                        d for d in members
                        if dep_gen[d] == 0
                        or (pkg_key not in ctxs[d].fixed and ctxs[d].is_single_valid(pkg_key, vk, reqs))
                    ]
                    if not valid_members:
                        continue
                    eco, pkg = pkg_key
                    if len(valid_members) < len(members):
                        cand_mask = pm[2][idx]
                        tot_h = 0
                        tot_t = 0
                        for dep_id in valid_members:
                            nh, nt, _ = ctxs[dep_id].eval_mask(pkg_key, cand_mask)
                            tot_h += nh
                            tot_t += nt
                        new_pkey = _priority_key(tot_h, tot_t, cost, (0, eco, pkg, vs, valid_members[0]))
                        if heap and new_pkey > heap[0][0]:
                            heapq.heappush(
                                heap,
                                (new_pkey, ("shared", pkg_key, idx, vk, vs, valid_members)),
                            )
                            continue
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
                        record_opened_shared(pkg_key, idx, vk)
                        used_slots += 1
                elif kind == "lazy_set":
                    _, dep_id, p_target, min_sz = payload
                    lazy_queued_gen.pop((dep_id, p_target, min_sz), None)
                    ctx = ctxs[dep_id]
                    if p_target in ctx.fixed or p_target in ctx.infeasible_pkgs:
                        continue
                    eco, pkg = p_target
                    res = ctx.solve_upgrade_set(
                        p_target,
                        opened_shared,
                        opened_shared_idxs,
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
                            for pk, a_idx in newly_shared:
                                push_single_shared_release(pk, a_idx)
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
                        for pk, a_idx in newly_shared:
                            push_single_shared_release(pk, a_idx)

            # Phase 1b: 0-cost piggybacking for any multi-package non-plain dependency sets
            # whose entire set is already covered by opened_shared. Because opened_shared
            # never changes at max_cost=0, deployments are solved independently.
            if opened_shared_idxs:
                for dep_id in sorted(ctxs):
                    ctx = ctxs[dep_id]
                    dep_changed = True
                    while dep_changed:
                        dep_changed = False
                        cand_pkgs = ctx.exposed_pkgs & opened_shared_idxs.keys()
                        if not cand_pkgs:
                            break
                        for pkg_key in sorted(cand_pkgs):
                            if pkg_key in ctx.fixed or pkg_key in ctx.infeasible_pkgs:
                                continue
                            res = ctx.solve_upgrade_set(
                                pkg_key,
                                opened_shared,
                                opened_shared_idxs,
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
                            opened_shared_idxs,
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
                            opened_shared_idxs,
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
                            opened_shared_idxs,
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
