"""Pure in-memory domain logic for the Exposure Stage-4 service.

No I/O, no HTTP, no clock or randomness. All operations are deterministic and
atomic (on ApiError no state is mutated), and all risk/weight arithmetic uses
exact Python integers.

Stage-4 additions over Stage-3:
- Advisory amendments (`amend`) updating `ranges` and/or `severity` from the
  amendment moment onward, and withdrawals (`withdraw`) closing all exposures
  and matching nothing from the withdrawal moment onward (409 `withdrawn` on
  subsequent amend/withdraw/exploited). Advisory records always carry
  `amended_day` and `withdrawn_day` (null default).
- Retroactive exploitation (`exploited` with optional `since` in 0..day,
  409 `before_publication` if `since < published_day`).
- Moment-ordered timeline `(day, seq)` supporting late scans (dated up to 14
  days below `self.day`, applying until the next later-dated scan; opening,
  closing, or splitting exposures retroactively) and dynamic `fix_by` based on
  the advisory's severity on the day read.
- Bitemporal reads via `known` (paired with `as_of`, bounded by
  `max(as_of, min_known) <= known <= day`), replaying/memoizing only requests
  accepted before the first accepted request with `day > known`.
- Risk acceptances (`accept` with inclusive window `[day, until]`), setting
  `accepted_until` (highest covering `until` or null), `overdue = False`,
  weight 0, and ignored by planner Rule 4 and policy while accepted.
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
_KNOWN_CACHE_LIMIT = 50000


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


def _matches_ranges(ver_key: tuple, parsed_ranges: list[tuple] | None) -> bool:
    if parsed_ranges is None:
        return False
    for intro, fixed in parsed_ranges:
        if (intro is None or ver_key >= intro) and (fixed is None or ver_key < fixed):
            return True
    return False


def _history_lookup(hist: list[tuple], day: int, cutoff: int | None = None):
    """Return the last entry in monotonic (day, seq, ...) `hist` with d <= day (and seq < cutoff)."""
    if not hist:
        return None
    if cutoff is None:
        if day < hist[0][0]:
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
    if day < hist[0][0] or hist[0][1] >= cutoff:
        return None
    if day >= hist[-1][0] and hist[-1][1] < cutoff:
        return hist[-1]
    lo, hi = 0, len(hist) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if hist[mid][0] <= day and hist[mid][1] < cutoff:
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
        "scans_by_moment",
        "late_scans",
        "min_fix_by",
    )

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        # Monotonic (day, seq, val) histories for exact `as_of` and `known` lookups.
        self.crit_history: list[tuple[int, int, int]] = [(0, -1, criticality)]
        self.windows: list[int] = list(windows)
        self.window_set: frozenset[int] = frozenset(windows)
        self.win_history: list[tuple[int, int, list[int]]] = [(0, -1, list(windows))]
        # (ecosystem, package) -> (version_str, version_key) at latest moment
        self.packages: dict[tuple[str, str], tuple[str, tuple]] = {}
        self.via_map: dict[tuple[str, str], list[str]] = {}
        # Inclusive freeze intervals (from_day, until_day).
        self.freezes: list[tuple[int, int]] = []
        self.last_scan_day: int | None = None
        # Entries: (scan_day, seq, packages_dict, via_map_dict) sorted by (scan_day, seq).
        self.scans_by_moment: list[tuple[int, int, dict, dict]] = []
        # Late scans accepted with scan_day < running domain.day: (seq, scan_day).
        self.late_scans: list[tuple[int, int]] = []
        # Minimum fix_by across currently open exposures (10**18 when none, None when dirty).
        self.min_fix_by: int | None = 10**18

    def criticality_on(self, day: int, cutoff: int | None = None) -> int:
        entry = _history_lookup(self.crit_history, day, cutoff)
        return self.crit_history[0][2] if entry is None else entry[2]

    def windows_on(self, day: int, cutoff: int | None = None) -> list[int]:
        entry = _history_lookup(self.win_history, day, cutoff)
        return self.win_history[0][2] if entry is None else entry[2]

    def scan_on(self, day: int, cutoff: int | None = None) -> tuple[int | None, dict, dict]:
        scans = self.scans_by_moment
        if not scans or day < scans[0][0]:
            return (None, {}, {})
        # Find rightmost index with scan_day <= day.
        if day >= scans[-1][0]:
            hi = len(scans) - 1
        else:
            lo, hi = 0, len(scans) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if scans[mid][0] <= day:
                    lo = mid
                else:
                    hi = mid - 1
            hi = lo
        if cutoff is None:
            s_day, _, pkgs, via = scans[hi]
            return (s_day, pkgs, via)
        # Walk backwards past any late scans accepted at seq >= cutoff.
        while hi >= 0:
            s_day, s_seq, pkgs, via = scans[hi]
            if s_seq < cutoff:
                return (s_day, pkgs, via)
            hi -= 1
        return (None, {}, {})

    def set_criticality(self, day: int, seq: int, criticality: int) -> None:
        self.criticality = criticality
        self.crit_history.append((day, seq, criticality))

    def set_windows(self, day: int, seq: int, windows: list[int]) -> None:
        wcopy = list(windows)
        self.windows = wcopy
        self.window_set = frozenset(wcopy)
        self.win_history.append((day, seq, list(wcopy)))

    def record_scan(
        self,
        day: int,
        seq: int,
        packages: dict,
        via_map: dict,
        is_late: bool,
    ) -> tuple[int, dict]:
        """Insert scan in (day, seq) order; return (insert_idx, previous_scan_packages)."""
        entry = (day, seq, packages, via_map)
        scans = self.scans_by_moment
        if not is_late:
            prev_pkgs = scans[-1][2] if scans else {}
            idx = len(scans)
            scans.append(entry)
            self.packages = packages
            self.via_map = via_map
            self.last_scan_day = day
            return (idx, prev_pkgs)
        # Late scan: locate insertion position by (day, seq).
        self.late_scans.append((seq, day))
        lo, hi = 0, len(scans)
        key = (day, seq)
        while lo < hi:
            mid = (lo + hi) // 2
            if (scans[mid][0], scans[mid][1]) < key:
                lo = mid + 1
            else:
                hi = mid
        prev_pkgs = scans[lo - 1][2] if lo > 0 else {}
        scans.insert(lo, entry)
        last_day, _, last_pkgs, last_via = scans[-1]
        self.packages = last_pkgs
        self.via_map = last_via
        self.last_scan_day = last_day
        return (lo, prev_pkgs)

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

    def to_dict(self, day: int | None = None, cutoff: int | None = None) -> dict:
        if day is None and cutoff is None:
            crit = self.criticality
            windows = list(self.windows)
            pkgs = self.packages
            scan_day = self.last_scan_day
        else:
            crit = self.criticality_on(day, cutoff)
            windows = list(self.windows_on(day, cutoff))
            scan_day, pkgs, _ = self.scan_on(day, cutoff)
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
        "pub_seq",
        "exploited_day",
        "exploited_seq",
        "amended_day",
        "withdrawn_day",
        "withdrawn_seq",
        "range_history",
        "sev_history",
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
        pub_seq: int,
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
        self.pub_seq = pub_seq
        self.exploited_day: int | None = None
        self.exploited_seq: int | None = None
        self.amended_day: int | None = None
        self.withdrawn_day: int | None = None
        self.withdrawn_seq: int | None = None
        # (day, seq, raw_ranges, parsed_ranges_or_None_if_withdrawn)
        self.range_history: list[tuple[int, int, list[dict], list[tuple] | None]] = [
            (published_day, pub_seq, self.ranges, self.parsed_ranges)
        ]
        # (day, seq, severity)
        self.sev_history: list[tuple[int, int, int]] = [(published_day, pub_seq, severity)]

    def matches(self, version_key: tuple) -> bool:
        if self.withdrawn_day is not None:
            return False
        for intro, fixed in self.parsed_ranges:
            if (intro is None or version_key >= intro) and (
                fixed is None or version_key < fixed
            ):
                return True
        return False

    def severity_at(self, day: int, cutoff: int | None = None) -> int:
        entry = _history_lookup(self.sev_history, day, cutoff)
        return self.sev_history[0][2] if entry is None else entry[2]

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
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


class _Exposure:
    __slots__ = ("deployment_id", "advisory_id", "opened_day", "closed_day")

    def __init__(
        self,
        deployment_id: str,
        advisory_id: str,
        opened_day: int,
        closed_day: int | None = None,
    ):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.opened_day = opened_day
        self.closed_day: int | None = closed_day

    def is_open_on(self, day: int) -> bool:
        return self.opened_day <= day and (self.closed_day is None or day < self.closed_day)


def _compute_pair_exposures(
    dep_id: str,
    adv: _Advisory,
    scans: list[tuple[int, int, dict, dict]],
    range_hist: list[tuple[int, int, list[dict], list[tuple] | None]],
) -> list[_Exposure]:
    """Compute exact moment-ordered exposure intervals for `(dep_id, adv)`."""
    if not scans or not range_hist:
        return []
    pkg_key = adv.pkg_key
    n_s = len(scans)
    n_r = len(range_hist)
    i = 0
    j = 0
    cur_vk = None
    cur_ranges = None
    cur_exp: _Exposure | None = None
    out: list[_Exposure] = []

    while i < n_s or j < n_r:
        if j >= n_r or (
            i < n_s and (scans[i][0], scans[i][1]) < (range_hist[j][0], range_hist[j][1])
        ):
            m_day = scans[i][0]
            entry = scans[i][2].get(pkg_key)
            cur_vk = None if entry is None else entry[1]
            i += 1
        else:
            m_day = range_hist[j][0]
            cur_ranges = range_hist[j][3]
            j += 1

        holds = cur_vk is not None and _matches_ranges(cur_vk, cur_ranges)
        if holds:
            if cur_exp is None:
                cur_exp = _Exposure(dep_id, adv.advisory_id, m_day)
                out.append(cur_exp)
        else:
            if cur_exp is not None:
                cur_exp.closed_day = m_day
                cur_exp = None

    return out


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
        if adv.withdrawn_day is None:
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
        "eco_fixed_gen",
        "pkg_cache_gen",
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
        "eff_lo",
        "eff_hi",
        "_max_ver_ecos",
        "pinned_at_curr",
        "_target_cache",
        "_shared_target_cache",
        "_p1_target_cache",
        "_p1_shared_target_cache",
        "unit_cost_cache",
        "pkg_max_key",
        "last_hit_limit",
        "pkg_mask_cache",
        "rel_reqs",
        "advs_by_pkg",
        "eff_curr",
    )

    def __init__(
        self,
        domain_obj: "Domain",
        dep: _Deployment,
        day: int,
        dep_exps: dict[str, _Exposure],
        adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int]],
        unit_cost_cache: dict[tuple[tuple[str, str], int], dict[int, tuple[int, int]]],
        pkg_max_key: dict[tuple[str, str], tuple | None],
        adv_base_by_pkg: dict[tuple[str, str], tuple[list[int], list[int]]] | None = None,
        pkg_ver_open: dict[tuple[tuple[str, str], tuple], tuple[int, int, int]] | None = None,
        pkg_mask_base: dict[tuple[str, str], dict[int, tuple[int, int]]] | None = None,
        accepted_adv_ids: set[str] | tuple = (),
    ):
        self.domain = domain_obj
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        self.unit_cost_cache = unit_cost_cache
        self.pkg_max_key = pkg_max_key
        pm_cache = domain_obj._pkg_mask_cache
        rel_reqs = domain_obj._release_reqs
        advs_by_pkg = domain_obj._advisories_by_pkg
        self.pkg_mask_cache = pm_cache
        self.rel_reqs = rel_reqs
        self.advs_by_pkg = advs_by_pkg
        crit = dep.criticality_on(day)
        gap = dep.next_opportunity_gap(day)
        self.crit = crit
        self.gap = gap
        dep_pkgs = dep.packages
        # pkg_key -> (ver_key, ver_str) already committed to this plan
        self.fixed: dict[tuple[str, str], tuple[tuple, str]] = {}
        self.eco_fixed_gen: dict[str, int] = {}
        self.pkg_cache_gen: dict[tuple[str, str], int] = {}
        # target_pkg -> list[(src_pkg, intro, fixed)] from packages in `self.fixed`
        self.fixed_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        # target_pkg -> list[(src_pkg, intro, fixed)] from current versions in `self.curr`
        self.curr_rev_reqs: dict[tuple[str, str], list[tuple[tuple[str, str], tuple | None, tuple | None]]] = {}
        self.ecos_with_reqs: set[str] = set()
        self.infeasible_pkgs: set[tuple[str, str]] = set()
        self.min_cost_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self.p1_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self.p1_zero_fail: dict[tuple[str, str], tuple[int, int]] = {}
        self.eff_lo: dict[tuple[str, str], tuple] = {}
        self.eff_hi: dict[tuple[str, str], tuple] = {}
        self._max_ver_ecos: set[str] = set()
        self.pinned_at_curr: set[tuple[str, str]] = set()
        self._target_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._shared_target_cache: dict[tuple[str, str], tuple[int, int, list[tuple]]] = {}
        self._p1_target_cache: dict[tuple[str, str], tuple[int, int, list[tuple], bool]] = {}
        self._p1_shared_target_cache: dict[tuple[str, str], tuple[int, int, list[tuple], bool]] = {}
        self.last_hit_limit: bool = False

        end = day + gap
        end_m1 = end - 1
        cg = crit * gap
        delta_mask_by_pkg: dict[tuple[str, str], int] = {}
        deltas_by_pkg: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        open_mask_by_pkg: dict[tuple[str, str], int] = {}
        open_totals_by_pkg: dict[tuple[str, str], tuple[int, int]] = {}
        any_reqs = domain_obj._any_requires

        if (
            gap <= 8
            and not accepted_adv_ids
            and dep.min_fix_by is not None
            and dep.min_fix_by >= end_m1
            and adv_base_by_pkg is not None
            and pkg_ver_open is not None
            and pkg_mask_base is not None
        ):
            # Exact fast path: every open exposure on this deployment has fix_by >= end - 1
            # and gap <= 8 (all SLAs >= 7), so overdue_days == 0 and dh == dt == 0 for every
            # exposure. Build curr, curr_rev_reqs, and open_mask/totals in one cached pass.
            curr: dict[tuple[str, str], tuple] = {}
            pvo_get = pkg_ver_open.get
            eco_has_reqs = domain_obj._eco_has_reqs
            curr_rev = self.curr_rev_reqs
            curr_rev_get = curr_rev.get
            ecos_reqs = self.ecos_with_reqs
            for pk, (_, vk) in dep_pkgs.items():
                curr[pk] = vk
                pvk = (pk, vk)
                entry = pvo_get(pvk)
                if entry is None:
                    base_pair = adv_base_by_pkg.get(pk)
                    if base_pair is None:
                        m = 0
                        s_eff = 0
                        s_exp = 0
                    else:
                        pm = pm_cache.get(pk)
                        if pm is None:
                            pm = domain_obj._get_pkg_masks(pk)
                        ak = pm[1]
                        vi = bisect_left(ak, vk)
                        if vi < len(ak) and ak[vi] == vk:
                            m = pm[2][vi]
                        else:
                            m = 0
                            for bi, adv in enumerate(advs_by_pkg[pk]):
                                if adv.matches(vk):
                                    m |= 1 << bi
                        if m == 0:
                            s_eff = 0
                            s_exp = 0
                        else:
                            mb = pkg_mask_base.get(pk)
                            if mb is None:
                                mb = {}
                                pkg_mask_base[pk] = mb
                            se = mb.get(m)
                            if se is None:
                                effs, exps = base_pair
                                s_eff = 0
                                s_exp = 0
                                mm = m
                                while mm:
                                    lsb = mm & -mm
                                    bi = lsb.bit_length() - 1
                                    s_eff += effs[bi]
                                    s_exp += exps[bi]
                                    mm ^= lsb
                                se = (s_eff, s_exp)
                                mb[m] = se
                            else:
                                s_eff, s_exp = se
                    w_eco = pk[0]
                    if any_reqs and w_eco in eco_has_reqs:
                        pkg_req_map = rel_reqs.get(pk)
                        w_reqs = pkg_req_map.get(vk) if pkg_req_map else None
                        eco_tag = w_eco
                    else:
                        w_reqs = None
                        eco_tag = None
                    entry = (m, s_eff, s_exp, w_reqs, eco_tag)
                    pkg_ver_open[pvk] = entry
                m, s_eff, s_exp, w_reqs, eco_tag = entry
                if eco_tag is not None:
                    if eco_tag not in ecos_reqs:
                        ecos_reqs.add(eco_tag)
                    if w_reqs:
                        for v, intro, fixed in w_reqs:
                            if v in dep_pkgs:
                                lst = curr_rev_get(v)
                                if lst is None:
                                    curr_rev[v] = [(pk, intro, fixed)]
                                else:
                                    lst.append((pk, intro, fixed))
                if m:
                    open_mask_by_pkg[pk] = m
                    open_totals_by_pkg[pk] = (s_eff * cg, s_exp * crit)
            self.curr = curr
            self.eff_curr = curr.copy()
        else:
            curr = {pk: vk for pk, (_, vk) in dep_pkgs.items()}
            self.curr = curr
            self.eff_curr = curr.copy()
            if any_reqs:
                eco_has_reqs = domain_obj._eco_has_reqs
                curr_rev = self.curr_rev_reqs
                ecos_reqs = self.ecos_with_reqs
                rel_reqs_get = rel_reqs.get
                for w, w_vk in curr.items():
                    w_eco = w[0]
                    if w_eco in eco_has_reqs:
                        ecos_reqs.add(w_eco)
                        pkg_req_map = rel_reqs_get(w)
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
            open_acc: dict[tuple[str, str], list[int]] = {}
            extra_h: dict[tuple[str, str], int] = {}
            extra_t: dict[tuple[str, str], int] = {}
            acc_get = open_acc.get
            adv_get = adv_meta.__getitem__
            track_min_fb = (dep.min_fix_by is None) and not accepted_adv_ids
            min_fb = 10**18

            if gap <= 8:
                for adv_id, exp in dep_exps.items():
                    pkg_key, bit, base_exp, base_eff, sla = adv_get(adv_id)
                    fix_by = exp.opened_day + sla
                    if track_min_fb and fix_by < min_fb:
                        min_fb = fix_by
                    if fix_by >= end_m1:
                        entry = acc_get(pkg_key)
                        if entry is None:
                            open_acc[pkg_key] = [bit, base_eff, base_exp]
                        else:
                            entry[0] |= bit
                            entry[1] += base_eff
                            entry[2] += base_exp
                    else:
                        is_over = day > fix_by
                        today_w = crit * base_exp * (5 if is_over else 1)
                        if base_eff == 0:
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
                            h_score = crit * base_eff * (gap + 4 * overdue_days)
                            new_first_over = day + sla + 1
                            new_od = 0 if new_first_over >= end else (end - new_first_over)
                            dh = crit * base_eff * 4 * (new_od - overdue_days)
                            dt = -4 * crit * base_exp if is_over else 0
                        entry = acc_get(pkg_key)
                        if entry is None:
                            open_acc[pkg_key] = [bit, 0, 0]
                        else:
                            entry[0] |= bit
                        extra_h[pkg_key] = extra_h.get(pkg_key, 0) + h_score
                        extra_t[pkg_key] = extra_t.get(pkg_key, 0) + today_w
                        if dh != 0 or dt != 0:
                            dm = delta_mask_by_pkg.get(pkg_key)
                            if dm is None:
                                delta_mask_by_pkg[pkg_key] = bit
                                deltas_by_pkg[pkg_key] = [(bit, dh, dt)]
                            else:
                                delta_mask_by_pkg[pkg_key] = dm | bit
                                deltas_by_pkg[pkg_key].append((bit, dh, dt))
            else:
                for adv_id, exp in dep_exps.items():
                    pkg_key, bit, base_exp, base_eff, sla = adv_get(adv_id)
                    fix_by = exp.opened_day + sla
                    if track_min_fb and fix_by < min_fb:
                        min_fb = fix_by
                    is_over = day > fix_by
                    today_w = crit * base_exp * (5 if is_over else 1)
                    if base_eff == 0:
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
                        h_score = crit * base_eff * (gap + 4 * overdue_days)
                        new_first_over = day + sla + 1
                        new_od = 0 if new_first_over >= end else (end - new_first_over)
                        dh = crit * base_eff * 4 * (new_od - overdue_days)
                        dt = -4 * crit * base_exp if is_over else 0
                    entry = acc_get(pkg_key)
                    if entry is None:
                        open_acc[pkg_key] = [bit, 0, 0]
                    else:
                        entry[0] |= bit
                    extra_h[pkg_key] = extra_h.get(pkg_key, 0) + h_score
                    extra_t[pkg_key] = extra_t.get(pkg_key, 0) + today_w
                    if dh != 0 or dt != 0:
                        dm = delta_mask_by_pkg.get(pkg_key)
                        if dm is None:
                            delta_mask_by_pkg[pkg_key] = bit
                            deltas_by_pkg[pkg_key] = [(bit, dh, dt)]
                        else:
                            delta_mask_by_pkg[pkg_key] = dm | bit
                            deltas_by_pkg[pkg_key].append((bit, dh, dt))

            if accepted_adv_ids:
                for adv_id in accepted_adv_ids:
                    meta = adv_meta.get(adv_id)
                    if meta is None:
                        continue
                    pkg_key, bit, base_exp, base_eff, sla = meta
                    new_first_over = day + sla + 1
                    new_od = 0 if new_first_over >= end else (end - new_first_over)
                    dh = crit * base_eff * (gap + 4 * new_od)
                    dt = crit * base_exp
                    if dh != 0 or dt != 0:
                        dm = delta_mask_by_pkg.get(pkg_key)
                        if dm is None:
                            delta_mask_by_pkg[pkg_key] = bit
                            deltas_by_pkg[pkg_key] = [(bit, dh, dt)]
                        else:
                            delta_mask_by_pkg[pkg_key] = dm | bit
                            deltas_by_pkg[pkg_key].append((bit, dh, dt))

            if track_min_fb:
                dep.min_fix_by = min_fb

            if extra_h:
                for pk, acc in open_acc.items():
                    open_mask_by_pkg[pk] = acc[0]
                    open_totals_by_pkg[pk] = (
                        acc[1] * cg + extra_h.get(pk, 0),
                        acc[2] * crit + extra_t.get(pk, 0),
                    )
            else:
                for pk, acc in open_acc.items():
                    open_mask_by_pkg[pk] = acc[0]
                    open_totals_by_pkg[pk] = (acc[1] * cg, acc[2] * crit)

        self.open_mask_by_pkg = open_mask_by_pkg
        self.open_totals_by_pkg = open_totals_by_pkg
        self.delta_mask_by_pkg = delta_mask_by_pkg
        self.deltas_by_pkg = deltas_by_pkg
        self.exposed_pkgs: set[tuple[str, str]] = set(open_mask_by_pkg)

    def reqs_of(self, pkg_key: tuple[str, str], ver_key: tuple) -> tuple:
        pkg_map = self.rel_reqs.get(pkg_key)
        if not pkg_map:
            return ()
        return pkg_map.get(ver_key, ())

    def eff_ver(self, pkg_key: tuple[str, str]) -> tuple:
        fx = self.fixed.get(pkg_key)
        return self.curr[pkg_key] if fx is None else fx[0]

    def commit(
        self,
        pkg_key: tuple[str, str],
        ver_key: tuple,
        ver_str: str,
        reqs: tuple | None = None,
    ) -> None:
        self.fixed[pkg_key] = (ver_key, ver_str)
        self.eff_curr[pkg_key] = ver_key
        eco = pkg_key[0]
        self.eco_fixed_gen[eco] = self.eco_fixed_gen.get(eco, 0) + 1
        self.exposed_pkgs.discard(pkg_key)
        if eco in self._max_ver_ecos:
            self.eff_lo[pkg_key] = ver_key
            self.eff_hi[pkg_key] = ver_key
        if reqs is None:
            pkg_map = self.rel_reqs.get(pkg_key)
            reqs = pkg_map.get(ver_key, ()) if pkg_map else ()
        if reqs:
            curr = self.curr
            pgen = self.pkg_cache_gen
            fixed_rev = self.fixed_rev_reqs
            for v, intro, fixed in reqs:
                if v in curr:
                    lst = fixed_rev.get(v)
                    if lst is None:
                        fixed_rev[v] = [(pkg_key, intro, fixed)]
                    else:
                        lst.append((pkg_key, intro, fixed))
                    pgen[v] = pgen.get(v, 0) + 1

    def is_assign_still_valid(
        self, assign: dict[tuple[str, str], tuple[int, tuple, str]]
    ) -> bool:
        """Exact O(|assign|) check that a previously solved `assign` remains Rule-3 valid after new commits."""
        fixed_map = self.fixed
        fixed_rev = self.fixed_rev_reqs
        rel_reqs = self.rel_reqs
        for pk, (_, vk, _) in assign.items():
            if pk in fixed_map:
                return False
            rev_f = fixed_rev.get(pk)
            if rev_f:
                for _, intro, fixed in rev_f:
                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                        return False
            pm = rel_reqs.get(pk)
            if pm:
                reqs = pm.get(vk)
                if reqs:
                    for v, intro, fixed in reqs:
                        if v not in assign and v in fixed_map:
                            fv = fixed_map[v][0]
                            if (intro is not None and fv < intro) or (fixed is not None and fv >= fixed):
                                return False
        return True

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
            advs = self.advs_by_pkg.get(pkg_key, ())
            unit = _opened_mask_cost(cand_mask, advs, 1, self.gap, self.day)
            uc[cand_mask] = unit

        crit = self.crit
        if curr_open == 0:
            nh = -crit * unit[0]
            nt = -crit * unit[1]
            dmask = self.delta_mask_by_pkg.get(pkg_key, 0)
            if dmask & cand_mask:
                for b, dh, dt in self.deltas_by_pkg[pkg_key]:
                    if cand_mask & b:
                        nh += dh
                        nt += dt
            return (nh, nt, False)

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
        if reqs:
            eff_get = self.eff_curr.get
            # 1. All requirements of (pkg_key, ver_key) must hold.
            for v, intro, fixed in reqs:
                v_eff = eff_get(v)
                if v_eff is None or (intro is not None and v_eff < intro) or (fixed is not None and v_eff >= fixed):
                    return False
        # 2. All requirements on pkg_key from un-upgraded packages must hold.
        rev_curr = self.curr_rev_reqs.get(pkg_key)
        if rev_curr:
            fixed_map = self.fixed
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

    def _ensure_max_ver(self, eco: str) -> None:
        """Compute sound monotonic per-package maximum reachable version for `eco` in this deployment."""
        if eco in self._max_ver_ecos:
            return
        self._max_ver_ecos.add(eco)
        curr = self.curr
        fixed_map = self.fixed
        pkg_max_key = self.pkg_max_key
        eff_lo = self.eff_lo
        eff_hi = self.eff_hi
        active_pkgs: list[tuple[str, str]] = []
        for pk, cvk in curr.items():
            if pk[0] != eco:
                continue
            fx = fixed_map.get(pk)
            if fx is not None:
                fv = fx[0]
                eff_lo[pk] = fv
                eff_hi[pk] = fv
            else:
                eff_lo[pk] = cvk
                mv = pkg_max_key.get(pk)
                if mv is not None and mv > cvk:
                    eff_hi[pk] = mv
                    active_pkgs.append(pk)
                else:
                    eff_hi[pk] = cvk
                    self.pinned_at_curr.add(pk)
                    self.infeasible_pkgs.add(pk)

        if active_pkgs and eco in self.ecos_with_reqs:
            pm_cache = self.pkg_mask_cache
            get_masks = self.domain._get_pkg_masks
            pkg_data: dict[tuple[str, str], tuple[list[tuple], list[tuple[int, int]], list[tuple], tuple]] = {}
            for pk in active_pkgs:
                pm = pm_cache.get(pk)
                if pm is None:
                    pm = get_masks(pk)
                pkg_data[pk] = (pm[1], pm[4], pm[6], curr[pk])
            changed = True
            while changed:
                changed = False
                for pk in active_pkgs:
                    cur_max = eff_hi[pk]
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
                                lo_v = eff_lo.get(v)
                                if lo_v is None:
                                    ok = False
                                    break
                                if fixed is not None and lo_v >= fixed:
                                    ok = False
                                    break
                                if intro is not None and eff_hi[v] < intro:
                                    ok = False
                                    break
                        if ok:
                            new_max = vk
                            break
                    if new_max < cur_max:
                        eff_hi[pk] = new_max
                        changed = True
                        if new_max == cvk:
                            self.pinned_at_curr.add(pk)
                            self.infeasible_pkgs.add(pk)

    def _dedup_target_cands(
        self,
        pkg_key: tuple[str, str],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        shared_only: bool = False,
        positive_only: bool = False,
    ) -> tuple[list[tuple], bool]:
        """Deduplicated target candidate list (must_close=True) for `pkg_key` as tuples:
        `(idx, ver_key, ver_str, c_cost, net_h, net_t, cand_mask, reqs_tuple)`.

        Returns `(cands, has_neg)` where `has_neg` is True if `positive_only`
        skipped at least one candidate with non-positive net risk reduction.
        Keeps only the single highest-scoring candidate in each Rule-3 + cost
        equivalence class `(reqs, in_range_masks[idx], is_shared)`.
        """
        if pkg_key in self.pinned_at_curr:
            return ([], False)
        shared_idxs = opened_shared_idxs.get(pkg_key) if pkg_key[0] != "plain" else None
        if shared_only and not shared_idxs:
            return ([], False)

        pm = self.pkg_mask_cache.get(pkg_key)
        if pm is None:
            pm = self.domain._get_pkg_masks(pkg_key)
        active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, _, class_ids, _, mask_bc, _, _ = pm
        n_rel = len(active_keys)
        if not n_rel:
            return ([], False)
        curr = self.curr
        curr_vk = curr[pkg_key]
        first_newer = bisect_right(active_keys, curr_vk)
        if first_newer >= n_rel:
            return ([], False)

        eco = pkg_key[0]
        has_eff = eco in self._max_ver_ecos
        if has_eff:
            mv_p = self.eff_hi.get(pkg_key)
            if mv_p is not None and mv_p <= curr_vk:
                return ([], False)
            last_idx = n_rel if mv_p is None else bisect_right(active_keys, mv_p)
            if first_newer >= last_idx:
                return ([], False)
        else:
            last_idx = n_rel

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
                return ([], False)
            if fixed_lo is not None:
                lo_idx = bisect_left(active_keys, fixed_lo)
                if lo_idx > first_newer:
                    first_newer = lo_idx
            if fixed_hi is not None:
                hi_idx = bisect_left(active_keys, fixed_hi)
                if hi_idx < last_idx:
                    last_idx = hi_idx
            if first_newer >= last_idx:
                return ([], False)

        curr_open = self.open_mask_by_pkg.get(pkg_key, 0)
        tot_h_all, tot_t_all = self.open_totals_by_pkg.get(pkg_key, (0, 0))
        eff_lo = self.eff_lo
        eff_hi = self.eff_hi
        eff_lo_get = eff_lo.get
        uc_key = (pkg_key, self.gap)
        uc = self.unit_cost_cache.get(uc_key)
        if uc is None:
            uc = {}
            self.unit_cost_cache[uc_key] = uc
        uc_get = uc.get
        advs_pkg = self.advs_by_pkg.get(pkg_key, ())
        dmask = self.delta_mask_by_pkg.get(pkg_key, 0)
        deltas = self.deltas_by_pkg.get(pkg_key) if dmask else None
        crit = self.crit
        gap = self.gap
        day = self.day

        done_classes: set[int] = set()
        done_add = done_classes.add
        best_by_class: dict[int, tuple[tuple, tuple]] = {}
        best_get = best_by_class.get
        has_neg = False
        if shared_only:
            for idx in shared_idxs:
                if idx < first_newer:
                    break
                if idx >= last_idx:
                    continue
                cls_sig = class_ids[idx]
                if cls_sig in done_classes:
                    continue
                cand_mask = masks[idx]
                if (curr_open & ~cand_mask) == 0:
                    continue
                if cand_mask == 0:
                    net_h = tot_h_all
                    net_t = tot_t_all
                    bc = 0
                else:
                    u = uc_get(cand_mask)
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
                    if positive_only and (net_h < 0 or (net_h == 0 and net_t < 0)):
                        has_neg = True
                        continue
                    bc = mask_bc[idx]
                reqs = reqs_list[idx]
                if reqs and has_eff:
                    ok = True
                    for v, intro, fixed in reqs:
                        lo_v = eff_lo_get(v)
                        if lo_v is None:
                            ok = False
                            break
                        if fixed is not None and lo_v >= fixed:
                            ok = False
                            break
                        if intro is not None and eff_hi[v] < intro:
                            ok = False
                            break
                    if not ok:
                        done_add(cls_sig)
                        continue
                vk, vs = active_releases[idx]
                skey = (-net_h, -net_t, 0, len(reqs), bc, -idx)
                prev = best_get(cls_sig)
                if prev is None or skey < prev[0]:
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, 0, net_h, net_t, cand_mask, reqs),
                    )
                if cand_mask == 0:
                    done_add(cls_sig)
        elif not shared_idxs:
            mask_val: dict[int, tuple[int, int] | None] = {}
            mv_get = mask_val.get
            _M_MISS = ()
            for idx, cand_mask in distinct_newest:
                if idx < first_newer:
                    break
                if idx >= last_idx or (curr_open & ~cand_mask) == 0:
                    continue
                cls_sig = class_ids[idx]
                if cls_sig in done_classes:
                    continue
                if cand_mask == 0:
                    net_h = tot_h_all
                    net_t = tot_t_all
                    bc = 0
                else:
                    mv = mv_get(cand_mask, _M_MISS)
                    if mv is _M_MISS:
                        u = uc_get(cand_mask)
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
                        if positive_only and (net_h < 0 or (net_h == 0 and net_t < 0)):
                            mask_val[cand_mask] = None
                            has_neg = True
                            continue
                        mask_val[cand_mask] = (net_h, net_t)
                    elif mv is None:
                        has_neg = True
                        continue
                    else:
                        net_h, net_t = mv
                    bc = mask_bc[idx]
                prev = best_get(cls_sig)
                if prev is not None:
                    prev_sk = prev[0]
                    if -net_h > prev_sk[0] or (-net_h == prev_sk[0] and -net_t > prev_sk[1]):
                        continue
                    reqs = reqs_list[idx]
                    skey = (-net_h, -net_t, 1, len(reqs), bc, -idx)
                    if skey < prev_sk:
                        vk, vs = active_releases[idx]
                        best_by_class[cls_sig] = (
                            skey,
                            (idx, vk, vs, 1, net_h, net_t, cand_mask, reqs),
                        )
                else:
                    reqs = reqs_list[idx]
                    if reqs and has_eff:
                        ok = True
                        for v, intro, fixed in reqs:
                            lo_v = eff_lo_get(v)
                            if lo_v is None:
                                ok = False
                                break
                            if fixed is not None and lo_v >= fixed:
                                ok = False
                                break
                            if intro is not None and eff_hi[v] < intro:
                                ok = False
                                break
                        if not ok:
                            done_add(cls_sig)
                            continue
                    vk, vs = active_releases[idx]
                    skey = (-net_h, -net_t, 1, len(reqs), bc, -idx)
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, 1, net_h, net_t, cand_mask, reqs),
                    )
                if cand_mask == 0:
                    done_add(cls_sig)
        else:
            seen_idxs: set[int] = set()
            seen_add = seen_idxs.add
            for idx in shared_idxs:
                if idx < first_newer:
                    break
                if idx >= last_idx:
                    continue
                seen_add(idx)
                cls_sig = (class_ids[idx] << 1) | 1
                if cls_sig in done_classes:
                    continue
                cand_mask = masks[idx]
                if (curr_open & ~cand_mask) == 0:
                    continue
                if cand_mask == 0:
                    net_h = tot_h_all
                    net_t = tot_t_all
                    bc = 0
                else:
                    u = uc_get(cand_mask)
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
                    if positive_only and (net_h < 0 or (net_h == 0 and net_t < 0)):
                        has_neg = True
                        continue
                    bc = mask_bc[idx]
                reqs = reqs_list[idx]
                if reqs and has_eff:
                    ok = True
                    for v, intro, fixed in reqs:
                        lo_v = eff_lo_get(v)
                        if lo_v is None:
                            ok = False
                            break
                        if fixed is not None and lo_v >= fixed:
                            ok = False
                            break
                        if intro is not None and eff_hi[v] < intro:
                            ok = False
                            break
                    if not ok:
                        done_add(cls_sig)
                        continue
                vk, vs = active_releases[idx]
                skey = (-net_h, -net_t, 0, len(reqs), bc, -idx)
                prev = best_get(cls_sig)
                if prev is None or skey < prev[0]:
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, 0, net_h, net_t, cand_mask, reqs),
                    )
                if cand_mask == 0:
                    done_add(cls_sig)
            for idx, cand_mask in distinct_newest:
                if idx < first_newer:
                    break
                if idx >= last_idx or idx in seen_idxs or (curr_open & ~cand_mask) == 0:
                    continue
                cls_sig = class_ids[idx] << 1
                if cls_sig in done_classes:
                    continue
                if cand_mask == 0:
                    net_h = tot_h_all
                    net_t = tot_t_all
                    bc = 0
                else:
                    u = uc_get(cand_mask)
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
                    if positive_only and (net_h < 0 or (net_h == 0 and net_t < 0)):
                        has_neg = True
                        continue
                    bc = mask_bc[idx]
                reqs = reqs_list[idx]
                if reqs and has_eff:
                    ok = True
                    for v, intro, fixed in reqs:
                        lo_v = eff_lo_get(v)
                        if lo_v is None:
                            ok = False
                            break
                        if fixed is not None and lo_v >= fixed:
                            ok = False
                            break
                        if intro is not None and eff_hi[v] < intro:
                            ok = False
                            break
                    if not ok:
                        done_add(cls_sig)
                        continue
                vk, vs = active_releases[idx]
                skey = (-net_h, -net_t, 1, len(reqs), bc, -idx)
                prev = best_get(cls_sig)
                if prev is None or skey < prev[0]:
                    best_by_class[cls_sig] = (
                        skey,
                        (idx, vk, vs, 1, net_h, net_t, cand_mask, reqs),
                    )
                if cand_mask == 0:
                    done_add(cls_sig)

        if not best_by_class:
            return ([], has_neg)
        if len(best_by_class) == 1:
            return ([next(iter(best_by_class.values()))[1]], has_neg)
        items = list(best_by_class.values())
        items.sort()
        return ([entry[1] for entry in items], has_neg)

    def get_target_cands(
        self,
        pk: tuple[str, str],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        shared_pkg_ver: dict[tuple[str, str], int],
        shared_only: bool,
        positive_only: bool = False,
    ) -> tuple[list[tuple], bool]:
        pgen = self.pkg_cache_gen.get(pk, 0)
        sv = shared_pkg_ver.get(pk, 0) if pk[0] != "plain" else 0
        if positive_only:
            cache = self._p1_shared_target_cache if shared_only else self._p1_target_cache
            cached = cache.get(pk)
            if cached is not None and cached[0] == pgen and cached[1] == sv:
                return (cached[2], cached[3])
            res, has_neg = self._dedup_target_cands(
                pk, opened_shared_idxs, shared_only=shared_only, positive_only=True
            )
            cache[pk] = (pgen, sv, res, has_neg)
            return (res, has_neg)
        cache2 = self._shared_target_cache if shared_only else self._target_cache
        cached2 = cache2.get(pk)
        if cached2 is not None and cached2[0] == pgen and cached2[1] == sv:
            return (cached2[2], False)
        res, _ = self._dedup_target_cands(
            pk, opened_shared_idxs, shared_only=shared_only, positive_only=False
        )
        cache2[pk] = (pgen, sv, res)
        return (res, False)

    def _solve_shared_zero(
        self,
        p_target: tuple[str, str],
        opened_shared_idxs: dict[tuple[str, str], list[int]],
        require_positive: bool,
        min_size: int,
        eco_shared_ver: int,
        exact_unbounded: bool = False,
    ) -> tuple[int, int, int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
        """Dedicated exact cost-0 solver over already-opened shared releases only."""
        if (
            p_target in self.fixed
            or p_target not in self.open_mask_by_pkg
            or p_target in self.infeasible_pkgs
        ):
            return None
        eco = p_target[0]
        if eco == "plain":
            return None
        shared_idxs = opened_shared_idxs.get(p_target)
        if not shared_idxs:
            return None
        eco_gen = self.eco_fixed_gen.get(eco, 0)
        if require_positive:
            pf = self.p1_fail.get(p_target)
            if pf is not None and pf[0] == eco_gen and min_size >= pf[1]:
                return None
            zf = self.p1_zero_fail.get(p_target)
            if zf is not None and zf[0] == eco_gen and zf[1] == eco_shared_ver:
                return None
        fc = self.min_cost_fail.get(p_target)
        if fc is not None and fc[0] == eco_shared_ver and fc[1] >= 0:
            return None

        pm_cache = self.pkg_mask_cache
        pm_t = pm_cache.get(p_target)
        if pm_t is None:
            pm_t = self.domain._get_pkg_masks(p_target)
        active_releases, active_keys, masks, _, _, _, reqs_list, _, _, _, _, _, _ = pm_t
        if not active_keys:
            self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            return None
        curr = self.curr
        first_newer = bisect_right(active_keys, curr[p_target])
        if first_newer >= len(active_keys) or shared_idxs[0] < first_newer:
            self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            return None

        curr_open = self.open_mask_by_pkg[p_target]
        tot_h, tot_t = self.open_totals_by_pkg[p_target]
        gap = self.gap
        crit = self.crit
        day = self.day
        uc_all = self.unit_cost_cache
        uc_t = uc_all.get((p_target, gap))
        if uc_t is None:
            uc_t = {}
            uc_all[(p_target, gap)] = uc_t
        advs_t = self.advs_by_pkg.get(p_target, ())
        dmask_t = self.delta_mask_by_pkg.get(p_target, 0)
        deltas_t = self.deltas_by_pkg.get(p_target) if dmask_t else None

        if eco not in self.ecos_with_reqs:
            if min_size > 1:
                return None
            best_nh = 0
            best_nt = 0
            best_idx = -1
            p1_trunc = False
            for idx in shared_idxs:
                if idx < first_newer:
                    break
                cm = masks[idx]
                if (curr_open & ~cm) == 0:
                    continue
                if cm == 0:
                    vk, vs = active_releases[idx]
                    return (0, tot_h, tot_t, {p_target: (idx, vk, vs)})
                u = uc_t.get(cm)
                if u is None:
                    u = _opened_mask_cost(cm, advs_t, 1, gap, day)
                    uc_t[cm] = u
                nh = tot_h - crit * u[0]
                nt = tot_t - crit * u[1]
                if dmask_t & cm:
                    for b, dh, dt in deltas_t:
                        if cm & b:
                            nh += dh
                            nt += dt
                if require_positive and (nh < 0 or (nh == 0 and nt < 0)):
                    p1_trunc = True
                    continue
                if best_idx < 0 or nh > best_nh or (nh == best_nh and (nt > best_nt or (nt == best_nt and idx > best_idx))):
                    best_nh = nh
                    best_nt = nt
                    best_idx = idx
            if best_idx >= 0:
                vk, vs = active_releases[best_idx]
                return (0, best_nh, best_nt, {p_target: (best_idx, vk, vs)})
            if not p1_trunc:
                self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            if require_positive:
                self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
            return None

        fixed_map = self.fixed
        pinned = self.pinned_at_curr
        curr_rev_reqs = self.curr_rev_reqs
        fixed_rev_reqs = self.fixed_rev_reqs

        lo_t = first_newer
        hi_t = len(active_keys)
        rev_fix_t = fixed_rev_reqs.get(p_target)
        if rev_fix_t:
            f_lo = None
            f_hi = None
            for _, intro, fixed in rev_fix_t:
                if intro is not None and (f_lo is None or intro > f_lo):
                    f_lo = intro
                if fixed is not None and (f_hi is None or fixed < f_hi):
                    f_hi = fixed
            if f_lo is not None:
                r_lo = bisect_left(active_keys, f_lo)
                if r_lo > lo_t:
                    lo_t = r_lo
            if f_hi is not None:
                r_hi = bisect_left(active_keys, f_hi)
                if r_hi < hi_t:
                    hi_t = r_hi
        if lo_t >= hi_t or shared_idxs[0] < lo_t:
            self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            if require_positive:
                self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
            return None

        rev_curr_t = curr_rev_reqs.get(p_target)
        rc_lo = None
        rc_hi = None
        if rev_curr_t:
            for w, intro, fixed in rev_curr_t:
                if w not in fixed_map:
                    if intro is not None and (rc_lo is None or intro > rc_lo):
                        rc_lo = intro
                    if fixed is not None and (rc_hi is None or fixed < rc_hi):
                        rc_hi = fixed

        best = None  # (pkey, net_h, net_t, assign)
        multi_cands: list[tuple] = []
        p1_trunc = False
        any_valid_any_size = False
        eff_get = self.eff_curr.get
        uc_t_get = uc_t.get

        for idx in shared_idxs:
            if idx < lo_t:
                break
            if idx >= hi_t:
                continue
            cm = masks[idx]
            if (curr_open & ~cm) == 0:
                continue
            if cm == 0:
                nh = tot_h
                nt = tot_t
            else:
                u = uc_t_get(cm)
                if u is None:
                    u = _opened_mask_cost(cm, advs_t, 1, gap, day)
                    uc_t[cm] = u
                nh = tot_h - crit * u[0]
                nt = tot_t - crit * u[1]
                if dmask_t & cm:
                    for b, dh, dt in deltas_t:
                        if cm & b:
                            nh += dh
                            nt += dt
                if require_positive and (nh < 0 or (nh == 0 and nt < 0)):
                    p1_trunc = True
                    continue
            vk, vs = active_releases[idx]
            reqs = reqs_list[idx]
            r_forced: set[tuple[str, str]] | None = None
            dead = False
            if reqs:
                for v, intro, fixed in reqs:
                    ve = eff_get(v)
                    if ve is None:
                        dead = True
                        break
                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                        if v in fixed_map or v in pinned or v not in opened_shared_idxs:
                            dead = True
                            break
                        if r_forced is None:
                            r_forced = {v}
                        else:
                            r_forced.add(v)
            if dead:
                continue
            if rev_curr_t and ((rc_lo is not None and vk < rc_lo) or (rc_hi is not None and vk >= rc_hi)):
                for w, intro, fixed in rev_curr_t:
                    if w not in fixed_map:
                        if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                            if w in pinned or w not in opened_shared_idxs:
                                dead = True
                                break
                            if r_forced is None:
                                r_forced = {w}
                            else:
                                r_forced.add(w)
            if dead:
                continue
            if not r_forced:
                any_valid_any_size = True
                if min_size <= 1:
                    if cm == 0:
                        return (0, tot_h, tot_t, {p_target: (idx, vk, vs)})
                    pkey = _priority_key(nh, nt, 0, (1, -idx))
                    if best is None or pkey < best[0]:
                        best = (pkey, nh, nt, {p_target: (idx, vk, vs)})
                elif require_positive and cm == 0:
                    return None
            else:
                multi_cands.append((nh, nt, idx, vk, vs, cm, reqs, r_forced))

        if not multi_cands or (best is not None and not require_positive):
            self.last_hit_limit = False
            if best is not None:
                return (0, best[1], best[2], best[3])
            if not p1_trunc and not any_valid_any_size:
                self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            if require_positive:
                self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
            return None

        if len(multi_cands) > 1:
            multi_cands.sort(key=lambda c: (-c[0], -c[1], -c[2]))

        if exact_unbounded:
            cand_node_limit = 50_000
            total_node_limit = 200_000
        elif require_positive:
            cand_node_limit = _CSP_CAND_NODES_P1
            total_node_limit = _CSP_TOTAL_NODES_P1
        else:
            cand_node_limit = _CSP_CAND_NODES_P2
            total_node_limit = _CSP_TOTAL_NODES_P2

        total_nodes = [0]
        any_hit_limit = [False]
        get_masks = self.domain._get_pkg_masks
        open_mask_all = self.open_mask_by_pkg
        open_totals_all = self.open_totals_by_pkg
        dmask_all = self.delta_mask_by_pkg
        deltas_all = self.deltas_by_pkg
        advs_all = self.advs_by_pkg

        def dfs0(
            assign: dict[tuple[str, str], tuple[int, tuple, str]],
            assign_reqs: dict[tuple[str, str], tuple],
            frontier: list[tuple[str, str]] | None,
            pending_forced: set[tuple[str, str]],
            cand_nodes: list[int],
            cand_hit_limit: list[bool],
            fail_bounds: list[tuple | None],
        ) -> dict[tuple[str, str], tuple[int, tuple, str]] | None:
            added_here: list[tuple[str, str]] = []
            forced = set(pending_forced) if pending_forced else set()
            cur_frontier = frontier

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

                if cur_frontier:
                    for u in cur_frontier:
                        u_vk = assign[u][1]
                        for v, intro, fixed in assign_reqs[u]:
                            if v in assign:
                                v_vk = assign[v][1]
                                if intro is not None and v_vk < intro:
                                    if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                        fail_bounds[1] = intro
                                    undo()
                                    return None
                                if fixed is not None and v_vk >= fixed:
                                    if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                        fail_bounds[0] = fixed
                                    undo()
                                    return None
                            else:
                                v_vk = eff_get(v)
                                if v_vk is None:
                                    undo()
                                    return None
                                if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                    if v in fixed_map or v in pinned or v not in opened_shared_idxs:
                                        undo()
                                        return None
                                    forced.add(v)
                        rev_u = curr_rev_reqs.get(u)
                        if rev_u:
                            for w, intro, fixed in rev_u:
                                if w not in assign and w not in fixed_map:
                                    if (intro is not None and u_vk < intro) or (fixed is not None and u_vk >= fixed):
                                        if w in pinned or w not in opened_shared_idxs:
                                            undo()
                                            return None
                                        forced.add(w)
                    if forced:
                        forced.difference_update(assign)

                if not forced:
                    res_assign = dict(assign)
                    undo()
                    return res_assign

                n_forced = len(forced)
                single_reqs = assign_reqs[p_target] if len(assign_reqs) == 1 else None
                units: list[tuple[tuple[str, str], tuple]] = []
                best_p = None
                best_cands: list[tuple] | None = None
                best_len = 1_000_000

                for p in forced:
                    p_shared = opened_shared_idxs.get(p)
                    if not p_shared:
                        undo()
                        return None
                    pm_p = pm_cache.get(p)
                    if pm_p is None:
                        pm_p = get_masks(p)
                    p_rels, p_keys, p_masks, _, _, _, p_reqs_list, _, _, _, _, _, _ = pm_p
                    n_p = len(p_keys)
                    if not n_p:
                        undo()
                        return None
                    lo_idx = bisect_right(p_keys, curr[p])
                    if lo_idx >= n_p or p_shared[0] < lo_idx:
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
                    fix_rp = fixed_rev_reqs.get(p)
                    if fix_rp:
                        for _, intro, fixed in fix_rp:
                            if intro is not None and (req_lo is None or intro > req_lo):
                                req_lo = intro
                            if fixed is not None and (req_hi is None or fixed < req_hi):
                                req_hi = fixed
                    rev_p = curr_rev_reqs.get(p)
                    safe_lo = None
                    safe_hi = None
                    active_rev_p: list[tuple[tuple[str, str], tuple | None, tuple | None]] | None = None
                    if rev_p:
                        for w, intro, fixed in rev_p:
                            if w in assign or w in fixed_map:
                                continue
                            if w in pinned:
                                if intro is not None and (req_lo is None or intro > req_lo):
                                    req_lo = intro
                                if fixed is not None and (req_hi is None or fixed < req_hi):
                                    req_hi = fixed
                            else:
                                if active_rev_p is None:
                                    active_rev_p = [(w, intro, fixed)]
                                else:
                                    active_rev_p.append((w, intro, fixed))
                                if intro is not None and (safe_lo is None or intro > safe_lo):
                                    safe_lo = intro
                                if fixed is not None and (safe_hi is None or fixed < safe_hi):
                                    safe_hi = fixed
                    if req_lo is not None:
                        r_lo = bisect_left(p_keys, req_lo)
                        if r_lo > lo_idx:
                            lo_idx = r_lo
                    hi_idx = n_p if req_hi is None else bisect_left(p_keys, req_hi)
                    if lo_idx >= hi_idx or p_shared[0] < lo_idx:
                        undo()
                        return None
                    safe_lo_idx = lo_idx if safe_lo is None else max(lo_idx, bisect_left(p_keys, safe_lo))
                    safe_hi_idx = hi_idx if safe_hi is None else min(hi_idx, bisect_left(p_keys, safe_hi))

                    sh_zero: list[tuple] = []
                    sh_more: list[tuple] = []
                    first_z_dirty: tuple[int, tuple, str] | None = None
                    for idx in p_shared:
                        if idx < lo_idx:
                            break
                        if idx >= hi_idx:
                            continue
                        if first_z_dirty is not None and p_masks[idx] != 0:
                            continue
                        c_reqs = p_reqs_list[idx]
                        ok = True
                        nf = 0
                        if c_reqs:
                            for v, intro, fixed in c_reqs:
                                if v in assign:
                                    av = assign[v][1]
                                    if intro is not None and av < intro:
                                        if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                            fail_bounds[1] = intro
                                        ok = False
                                        break
                                    if fixed is not None and av >= fixed:
                                        if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                            fail_bounds[0] = fixed
                                        ok = False
                                        break
                                else:
                                    ve = eff_get(v)
                                    if ve is None:
                                        ok = False
                                        break
                                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                        if v in fixed_map or v in pinned or v not in opened_shared_idxs:
                                            ok = False
                                            break
                                        if v not in forced:
                                            nf += 1
                        if not ok:
                            continue
                        vk, vs = p_rels[idx]
                        if active_rev_p and (idx < safe_lo_idx or idx >= safe_hi_idx):
                            for w, intro, fixed in active_rev_p:
                                if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                    if w not in opened_shared_idxs:
                                        ok = False
                                        break
                                    if w not in forced:
                                        nf += 1
                            if not ok:
                                continue
                        if nf == 0:
                            if n_forced == 1:
                                if p_masks[idx] == 0 or not require_positive:
                                    assign[p] = (idx, vk, vs)
                                    res_assign = dict(assign)
                                    del assign[p]
                                    undo()
                                    return res_assign
                                if first_z_dirty is None:
                                    first_z_dirty = (idx, vk, vs)
                            else:
                                sh_zero.append((idx, vk, vs, c_reqs))
                        elif first_z_dirty is None:
                            sh_more.append((idx, vk, vs, c_reqs))
                    if first_z_dirty is not None:
                        assign[p] = first_z_dirty
                        res_assign = dict(assign)
                        del assign[p]
                        undo()
                        return res_assign
                    if not sh_zero and not sh_more:
                        undo()
                        return None
                    cands = sh_zero if not sh_more else (sh_more if not sh_zero else sh_zero + sh_more)
                    clen = len(cands)
                    if clen == 1:
                        units.append((p, cands[0]))
                    elif clen < best_len:
                        best_len = clen
                        best_p = p
                        best_cands = cands

                if units:
                    new_front: list[tuple[str, str]] = []
                    for p, (idx, vk, vs, c_reqs) in units:
                        assign[p] = (idx, vk, vs)
                        assign_reqs[p] = c_reqs
                        added_here.append(p)
                        forced.discard(p)
                        new_front.append(p)
                    cur_frontier = new_front
                    continue

                forced.remove(best_p)
                front_b = [best_p]
                for idx, vk, vs, c_reqs in best_cands:
                    assign[best_p] = (idx, vk, vs)
                    assign_reqs[best_p] = c_reqs
                    res = dfs0(assign, assign_reqs, front_b, forced, cand_nodes, cand_hit_limit, fail_bounds)
                    del assign[best_p]
                    del assign_reqs[best_p]
                    if res is not None:
                        undo()
                        return res
                    if cand_hit_limit[0]:
                        undo()
                        return None
                undo()
                return None

        root_fail0: dict[tuple[tuple, frozenset[tuple[str, str]]], list[tuple[tuple | None, tuple | None]]] = {}
        found_valid = 0
        for cand_nh, cand_nt, idx, vk, vs, cand_mask, reqs, r_forced in multi_cands:
            if require_positive and best is not None and best[1] > 0 and cand_nh <= best[1]:
                break
            rf_key = (reqs, frozenset(r_forced))
            rf_list = root_fail0.get(rf_key)
            if rf_list:
                skip_rf = False
                for fl, fh in rf_list:
                    if (fl is None or vk >= fl) and (fh is None or vk < fh):
                        skip_rf = True
                        break
                if skip_rf:
                    continue
            if total_nodes[0] >= total_node_limit:
                any_hit_limit[0] = True
                break
            cand_nodes = [0]
            cand_hit_limit = [False]
            fail_bounds0: list[tuple | None] = [None, None]
            assign = dfs0(
                {p_target: (idx, vk, vs)},
                {p_target: reqs},
                None,
                r_forced,
                cand_nodes,
                cand_hit_limit,
                fail_bounds0,
            )
            if cand_hit_limit[0]:
                if total_nodes[0] >= total_node_limit:
                    break
                continue
            if assign is None:
                fl, fh = fail_bounds0
                if fl is None and fh is None:
                    root_fail0[rf_key] = [(None, None)]
                elif rf_list is None:
                    root_fail0[rf_key] = [(fl, fh)]
                else:
                    rf_list.append((fl, fh))
                continue
            any_valid_any_size = True
            if len(assign) < min_size:
                continue
            # Inline score_assign over companions
            th = cand_nh
            tt = cand_nt
            for pk, (a_idx, _, _) in assign.items():
                if pk == p_target:
                    continue
                cm = pm_cache[pk][2][a_idx]
                if cm == 0:
                    ot = open_totals_all.get(pk)
                    if ot is not None:
                        th += ot[0]
                        tt += ot[1]
                else:
                    uc_p = uc_all.get((pk, gap))
                    if uc_p is None:
                        uc_p = {}
                        uc_all[(pk, gap)] = uc_p
                    u = uc_p.get(cm)
                    if u is None:
                        u = _opened_mask_cost(cm, advs_all.get(pk, ()), 1, gap, day)
                        uc_p[cm] = u
                    if pk in open_mask_all:
                        ot = open_totals_all[pk]
                        nh_p = ot[0] - crit * u[0]
                        nt_p = ot[1] - crit * u[1]
                        if dmask_all.get(pk, 0) & cm:
                            for b, dh, dt in deltas_all[pk]:
                                if cm & b:
                                    nh_p += dh
                                    nt_p += dt
                        th += nh_p
                        tt += nt_p
                    else:
                        th -= crit * u[0]
                        tt -= crit * u[1]
            if require_positive and not (th > 0 or (th == 0 and tt >= 0)):
                continue
            pkey = _priority_key(th, tt, 0, (len(assign), -idx))
            if best is None or pkey < best[0]:
                best = (pkey, th, tt, assign)
            found_valid += 1
            if not require_positive:
                break
            if (cand_mask == 0 and th >= cand_nh) or found_valid >= 2:
                break

        self.last_hit_limit = any_hit_limit[0]
        if best is None:
            if not any_hit_limit[0]:
                if not p1_trunc and not any_valid_any_size:
                    self.min_cost_fail[p_target] = (eco_shared_ver, 0)
                if require_positive:
                    self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
            return None
        return (0, best[1], best[2], best[3])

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
        exact_unbounded: bool = False,
    ) -> tuple[int, int, int, dict[tuple[str, str], tuple[int, tuple, str]]] | None:
        """Find the best Rule-3-valid upgrade set closing an open exposure on `p_target`.

        Returns `(slot_cost, net_horizon, net_today, assign)` where
        `assign: {pkg_key: (idx, ver_key, ver_str)}`, or None if no valid set
        exists within `max_cost`.
        """
        if max_cost == 0:
            return self._solve_shared_zero(
                p_target,
                opened_shared_idxs,
                require_positive,
                min_size,
                eco_shared_ver,
                exact_unbounded,
            )
        if (
            p_target in self.fixed
            or p_target not in self.open_mask_by_pkg
            or p_target in self.infeasible_pkgs
        ):
            return None
        eco = p_target[0]
        eco_gen = self.eco_fixed_gen.get(eco, 0)
        if require_positive:
            pf = self.p1_fail.get(p_target)
            if pf is not None and pf[0] == eco_gen and min_size >= pf[1]:
                return None
        fc = self.min_cost_fail.get(p_target)
        if fc is not None and fc[0] == eco_shared_ver and max_cost <= fc[1]:
            return None
        shared_only = False
        shared_idxs = opened_shared_idxs.get(p_target) if eco != "plain" else None

        # O(1) / fast-scan path for single-valid upgrades BEFORE `_ensure_max_ver`
        # and BEFORE building and sorting all deduplicated candidates in `_dedup_target_cands`.
        pm_t = self.pkg_mask_cache.get(p_target)
        if pm_t is None:
            pm_t = self.domain._get_pkg_masks(p_target)
        active_releases, active_keys, masks, _, distinct_newest, _, reqs_list, _, _, clean_indices, _, _, _ = pm_t
        if not active_keys:
            self.infeasible_pkgs.add(p_target)
            return None
        first_newer = bisect_right(active_keys, self.curr[p_target])
        if first_newer >= len(active_keys):
            self.infeasible_pkgs.add(p_target)
            return None

        sv_fallback: tuple[int, int, int] | None = None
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
                if not shared_only and max_cost >= 1:
                    idx = clean_indices[0]
                    vk, vs = active_releases[idx]
                    return (1, tot_h, tot_t, {p_target: (idx, vk, vs)})
        else:
            if min_size > 1 and require_positive:
                if clean_indices and clean_indices[0] >= first_newer:
                    for idx in clean_indices:
                        if idx < first_newer:
                            break
                        if self.is_single_valid(p_target, active_keys[idx], reqs_list[idx]):
                            return None
                if not shared_only:
                    fixed_map = self.fixed
                    pinned = self.pinned_at_curr
                    curr_open = self.open_mask_by_pkg[p_target]
                    cl_lo = first_newer
                    cl_hi = len(active_keys)
                    rev_fix_m = self.fixed_rev_reqs.get(p_target)
                    if rev_fix_m:
                        f_lo = None
                        f_hi = None
                        for _, intro, fixed in rev_fix_m:
                            if intro is not None and (f_lo is None or intro > f_lo):
                                f_lo = intro
                            if fixed is not None and (f_hi is None or fixed < f_hi):
                                f_hi = fixed
                        if f_lo is not None:
                            r_lo = bisect_left(active_keys, f_lo)
                            if r_lo > cl_lo:
                                cl_lo = r_lo
                        if f_hi is not None:
                            r_hi = bisect_left(active_keys, f_hi)
                            if r_hi < cl_hi:
                                cl_hi = r_hi
                    rev_curr_m = self.curr_rev_reqs.get(p_target)
                    rc_lo = None
                    rc_hi = None
                    if rev_curr_m:
                        for w, intro, fixed in rev_curr_m:
                            if w not in fixed_map:
                                if intro is not None and (rc_lo is None or intro > rc_lo):
                                    rc_lo = intro
                                if fixed is not None and (rc_hi is None or fixed < rc_hi):
                                    rc_hi = fixed
                    any_multi = False
                    any_sv = False
                    if cl_lo < cl_hi:
                        eff_get = self.eff_curr.get
                        for idx, cand_mask in distinct_newest:
                            if idx < cl_lo:
                                break
                            if idx >= cl_hi or (curr_open & ~cand_mask) == 0:
                                continue
                            reqs = reqs_list[idx]
                            dead = False
                            forces = False
                            if reqs:
                                for v, intro, fixed in reqs:
                                    ve = eff_get(v)
                                    if ve is None:
                                        dead = True
                                        break
                                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                        if v in fixed_map or v in pinned:
                                            dead = True
                                            break
                                        forces = True
                            if dead:
                                continue
                            if rev_curr_m:
                                vk = active_keys[idx]
                                if (rc_lo is not None and vk < rc_lo) or (rc_hi is not None and vk >= rc_hi):
                                    for w, intro, fixed in rev_curr_m:
                                        if w not in fixed_map:
                                            if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                                if w in pinned:
                                                    dead = True
                                                    break
                                                forces = True
                                    if dead:
                                        continue
                            if forces:
                                any_multi = True
                                break
                            any_sv = True
                    if not any_multi:
                        if not any_sv and not rev_curr_m:
                            self.infeasible_pkgs.add(p_target)
                        else:
                            prev_pf = self.p1_fail.get(p_target)
                            if prev_pf is None or prev_pf[0] != eco_gen or min_size < prev_pf[1]:
                                self.p1_fail[p_target] = (eco_gen, min_size)
                        return None

            if min_size == 1:
                fixed_map = self.fixed
                eff_get = self.eff_curr.get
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
                    other_shared_viable = False
                    if shared_idxs:
                        sv0_best = None
                        other_shared_max_h = -1
                        for idx in shared_idxs:
                            if idx < first_newer:
                                break
                            cand_mask = masks[idx]
                            if (curr_open & ~cand_mask) == 0:
                                continue
                            if idx < lo_idx or idx >= hi_idx:
                                other_shared_viable = True
                                continue
                            reqs = reqs_list[idx]
                            ok = True
                            if reqs:
                                for v, intro, fixed in reqs:
                                    ve = eff_get(v)
                                    if ve is None or (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                        ok = False
                                        break
                            if not ok:
                                other_shared_viable = True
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
                    if (not shared_only and max_cost >= 1) and (
                        not require_positive or not other_shared_viable
                    ):
                        # Check clean releases (~4 items) FIRST before touching dirty releases or eval_mask.
                        if clean_indices and clean_indices[0] >= lo_idx:
                            for idx in clean_indices:
                                if idx < lo_idx:
                                    break
                                if idx >= hi_idx:
                                    continue
                                reqs = reqs_list[idx]
                                if reqs:
                                    ok = True
                                    for v, intro, fixed in reqs:
                                        ve = eff_get(v)
                                        if ve is None or (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                            ok = False
                                            break
                                    if not ok:
                                        continue
                                vk, vs = active_releases[idx]
                                return (1, tot_h, tot_t, {p_target: (idx, vk, vs)})
                        # Only scan dirty releases if a dirty single-valid result can actually return.
                        if not require_positive or eco == "plain" or not opened_shared_idxs:
                            uc_key_sv = (p_target, self.gap)
                            uc_sv = self.unit_cost_cache.get(uc_key_sv)
                            if uc_sv is None:
                                uc_sv = {}
                                self.unit_cost_cache[uc_key_sv] = uc_sv
                            uc_sv_get = uc_sv.get
                            advs_sv = self.advs_by_pkg.get(p_target, ())
                            dmask_sv = self.delta_mask_by_pkg.get(p_target, 0)
                            deltas_sv = self.deltas_by_pkg.get(p_target) if dmask_sv else None
                            crit_sv = self.crit
                            gap_sv = self.gap
                            day_sv = self.day
                            has_sv_best = False
                            b_nh = 0
                            b_nt = 0
                            b_idx = -1
                            seen_sv_masks: set[int] = set()
                            seen_sv_add = seen_sv_masks.add
                            mask_val: dict[int, tuple[int, int]] = {}
                            mv_get = mask_val.get
                            for idx, cand_mask in distinct_newest:
                                if idx < lo_idx:
                                    break
                                if (
                                    idx >= hi_idx
                                    or cand_mask == 0
                                    or cand_mask in seen_sv_masks
                                    or (curr_open & ~cand_mask) == 0
                                ):
                                    continue
                                mv = mv_get(cand_mask)
                                if mv is None:
                                    u = uc_sv_get(cand_mask)
                                    if u is None:
                                        u = _opened_mask_cost(cand_mask, advs_sv, 1, gap_sv, day_sv)
                                        uc_sv[cand_mask] = u
                                    nh = tot_h - crit_sv * u[0]
                                    nt = tot_t - crit_sv * u[1]
                                    if dmask_sv & cand_mask:
                                        for b, dh, dt in deltas_sv:
                                            if cand_mask & b:
                                                nh += dh
                                                nt += dt
                                    if require_positive and (nh < 0 or (nh == 0 and nt < 0)):
                                        seen_sv_add(cand_mask)
                                        continue
                                    mask_val[cand_mask] = (nh, nt)
                                else:
                                    nh, nt = mv
                                if has_sv_best and (nh < b_nh or (nh == b_nh and nt <= b_nt)):
                                    seen_sv_add(cand_mask)
                                    continue
                                reqs = reqs_list[idx]
                                if reqs:
                                    ok = True
                                    for v, intro, fixed in reqs:
                                        ve = eff_get(v)
                                        if ve is None or (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                            ok = False
                                            break
                                    if not ok:
                                        continue
                                seen_sv_add(cand_mask)
                                has_sv_best = True
                                b_nh = nh
                                b_nt = nt
                                b_idx = idx
                            if has_sv_best:
                                if not require_positive or (b_nh > 0 and b_nh * 2 >= tot_h):
                                    vk, vs = active_releases[b_idx]
                                    return (1, b_nh, b_nt, {p_target: (b_idx, vk, vs)})
                                if eco == "plain" and b_nh > 0:
                                    sv_fallback = (b_idx, b_nh, b_nt)

            # Cost-0 all-shared fast path BEFORE building all non-shared candidates:
            # any cost-0 solution strictly beats every cost >= 1 solution in `_priority_key`.
            if shared_idxs and shared_idxs[0] >= first_newer:
                res0 = self._solve_shared_zero(
                    p_target,
                    opened_shared_idxs,
                    require_positive,
                    min_size,
                    eco_shared_ver,
                    exact_unbounded,
                )
                if res0 is not None:
                    return res0

            # Fast 2-package clean-target + companion path for plain packages
            # BEFORE `_ensure_max_ver` and full `_dedup_target_cands` over all dirty releases.
            if (
                eco == "plain"
                and max_cost >= 2
                and min_size <= 2
                and clean_indices
                and clean_indices[0] >= first_newer
            ):
                fixed_map = self.fixed
                curr = self.curr
                eff_get = self.eff_curr.get
                fix_lo = None
                fix_hi = None
                rev_fix_t = self.fixed_rev_reqs.get(p_target)
                if rev_fix_t:
                    for _, intro, fixed in rev_fix_t:
                        if intro is not None and (fix_lo is None or intro > fix_lo):
                            fix_lo = intro
                        if fixed is not None and (fix_hi is None or fixed < fix_hi):
                            fix_hi = fixed
                cl_lo = first_newer
                if fix_lo is not None:
                    r_lo = bisect_left(active_keys, fix_lo)
                    if r_lo > cl_lo:
                        cl_lo = r_lo
                cl_hi = len(active_keys) if fix_hi is None else bisect_left(active_keys, fix_hi)
                if cl_lo < cl_hi:
                    tot_h, tot_t = self.open_totals_by_pkg[p_target]
                    rev_curr_t = self.curr_rev_reqs.get(p_target)
                    curr_rev_all = self.curr_rev_reqs
                    fixed_rev_all = self.fixed_rev_reqs
                    open_totals_all = self.open_totals_by_pkg
                    pm_cache_b2 = self.pkg_mask_cache
                    get_masks_fn = self.domain._get_pkg_masks
                    best2 = None
                    for idx in clean_indices:
                        if idx < cl_lo:
                            break
                        if idx >= cl_hi:
                            continue
                        vk = active_keys[idx]
                        reqs = reqs_list[idx]
                        fq = None
                        ok = True
                        if reqs:
                            for v, intro, fixed in reqs:
                                ve = eff_get(v)
                                if ve is None:
                                    ok = False
                                    break
                                if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                    if v in fixed_map:
                                        ok = False
                                        break
                                    if fq is None:
                                        fq = v
                                    elif fq != v:
                                        ok = False
                                        break
                        if not ok:
                            continue
                        if rev_curr_t:
                            for w, intro, fixed in rev_curr_t:
                                if w not in fixed_map:
                                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                        if fq is None:
                                            fq = w
                                        elif fq != w:
                                            ok = False
                                            break
                        if not ok or fq is None:
                            continue
                        pm_q = pm_cache_b2.get(fq)
                        if pm_q is None:
                            pm_q = get_masks_fn(fq)
                        q_rels, q_keys, q_masks, _, _, _, q_reqs_list, _, _, q_clean, _, q_noreq, q_noreq_clean = pm_q
                        q_lo_idx = bisect_right(q_keys, curr[fq])
                        if q_lo_idx >= len(q_keys):
                            continue
                        q_req_lo = None
                        q_req_hi = None
                        if reqs:
                            for v, intro, fixed in reqs:
                                if v == fq:
                                    if intro is not None and (q_req_lo is None or intro > q_req_lo):
                                        q_req_lo = intro
                                    if fixed is not None and (q_req_hi is None or fixed < q_req_hi):
                                        q_req_hi = fixed
                        q_fix_r = fixed_rev_all.get(fq)
                        if q_fix_r:
                            for _, intro, fixed in q_fix_r:
                                if intro is not None and (q_req_lo is None or intro > q_req_lo):
                                    q_req_lo = intro
                                if fixed is not None and (q_req_hi is None or fixed < q_req_hi):
                                    q_req_hi = fixed
                        q_cur_r = curr_rev_all.get(fq)
                        if q_cur_r:
                            for w, intro, fixed in q_cur_r:
                                if w != p_target and w not in fixed_map:
                                    if intro is not None and (q_req_lo is None or intro > q_req_lo):
                                        q_req_lo = intro
                                    if fixed is not None and (q_req_hi is None or fixed < q_req_hi):
                                        q_req_hi = fixed
                        if q_req_lo is not None:
                            r_lo = bisect_left(q_keys, q_req_lo)
                            if r_lo > q_lo_idx:
                                q_lo_idx = r_lo
                        q_hi_idx = len(q_keys) if q_req_hi is None else bisect_left(q_keys, q_req_hi)
                        if q_lo_idx >= q_hi_idx:
                            continue
                        found_q_idx = -1
                        found_q_clean = False
                        if q_noreq_clean:
                            pos = bisect_left(q_noreq_clean, q_hi_idx) - 1
                            if pos >= 0 and q_noreq_clean[pos] >= q_lo_idx:
                                found_q_idx = q_noreq_clean[pos]
                                found_q_clean = True
                        if found_q_idx < 0 and q_clean and q_clean[0] >= q_lo_idx:
                            for q_cand in q_clean:
                                if q_cand < q_lo_idx:
                                    break
                                if q_cand >= q_hi_idx:
                                    continue
                                q_reqs = q_reqs_list[q_cand]
                                q_ok = True
                                if q_reqs:
                                    for v, intro, fixed in q_reqs:
                                        ve = vk if v == p_target else eff_get(v)
                                        if ve is None or (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                            q_ok = False
                                            break
                                if q_ok:
                                    found_q_idx = q_cand
                                    found_q_clean = True
                                    break
                        if found_q_idx < 0 and q_noreq:
                            pos = bisect_left(q_noreq, q_hi_idx) - 1
                            if pos >= 0 and q_noreq[pos] >= q_lo_idx:
                                found_q_idx = q_noreq[pos]
                        if found_q_idx >= 0:
                            q_vk, q_vs = q_rels[found_q_idx]
                            vs = active_releases[idx][1]
                            if found_q_clean:
                                q_nh, q_nt = open_totals_all.get(fq, (0, 0))
                            else:
                                q_cm = q_masks[found_q_idx]
                                if q_cm == 0:
                                    q_nh, q_nt = open_totals_all.get(fq, (0, 0))
                                else:
                                    q_nh, q_nt, _ = self.eval_mask(fq, q_cm)
                            if not require_positive:
                                return (2, tot_h + q_nh, tot_t + q_nt, {p_target: (idx, vk, vs), fq: (found_q_idx, q_vk, q_vs)})
                            if q_nh >= 0:
                                nh2 = tot_h + q_nh
                                nt2 = tot_t + q_nt
                                pkey2 = _priority_key(nh2, nt2, 2, (2, -idx))
                                if best2 is None or pkey2 < best2[0]:
                                    best2 = (pkey2, nh2, nt2, {p_target: (idx, vk, vs), fq: (found_q_idx, q_vk, q_vs)})
                    if best2 is not None:
                        return (2, best2[1], best2[2], best2[3])

        if eco in self.ecos_with_reqs and not shared_only:
            if eco not in self._max_ver_ecos:
                self._ensure_max_ver(eco)
                if p_target in self.infeasible_pkgs:
                    return None

        t_cands, p1_truncated = self.get_target_cands(
            p_target,
            opened_shared_idxs,
            shared_pkg_ver,
            shared_only=shared_only,
            positive_only=require_positive,
        )
        if not t_cands:
            if not p1_truncated:
                if not shared_only:
                    self.infeasible_pkgs.add(p_target)
                else:
                    self.min_cost_fail[p_target] = (eco_shared_ver, 0)
            if require_positive:
                if not shared_only:
                    prev_pf = self.p1_fail.get(p_target)
                    if prev_pf is None or prev_pf[0] != eco_gen or min_size < prev_pf[1]:
                        self.p1_fail[p_target] = (eco_gen, min_size)
                else:
                    self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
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
        fixed_rev_reqs = self.fixed_rev_reqs
        has_eff = eco in self._max_ver_ecos
        eff_lo = self.eff_lo
        eff_hi = self.eff_hi
        if shared_only:
            eco_unfixed = 0
            max_b = 0
        else:
            eco_unfixed = 0
            for pk in curr:
                if pk[0] == eco and pk not in fixed_map and pk not in pinned:
                    eco_unfixed += 1
            max_b = max_cost if max_cost < eco_unfixed else eco_unfixed
        if max_b < 0:
            return None

        if exact_unbounded:
            cand_node_limit = 50_000
            total_node_limit = 200_000
        elif require_positive:
            cand_node_limit = _CSP_CAND_NODES_P1
            total_node_limit = _CSP_TOTAL_NODES_P1
        else:
            cand_node_limit = _CSP_CAND_NODES_P2
            total_node_limit = _CSP_TOTAL_NODES_P2

        solved_masks: set[int] = set()
        best = None  # (priority_key, cost, net_h, net_t, assign_dict)
        total_nodes = [0]
        any_hit_limit = [False]
        any_valid_any_size = False
        sv_min_h2 = -1
        if sv_fallback is not None and min_size <= 1 and max_b >= 1:
            fb_idx, fb_nh, fb_nt = sv_fallback
            fb_vk, fb_vs = active_releases[fb_idx]
            best = (_priority_key(fb_nh, fb_nt, 1, (1, -fb_idx)), 1, fb_nh, fb_nt, {p_target: (fb_idx, fb_vk, fb_vs)})
            any_valid_any_size = True
            solved_masks.add(masks[fb_idx])
            sv_min_h2 = fb_nh * 2

        # Precompute single-valid + immediate root-forced lower bounds for every t_cand in one pass.
        rev_curr_t = curr_rev_reqs.get(p_target)
        rev_fix_t = fixed_rev_reqs.get(p_target)
        has_shared = eco != "plain" and bool(opened_shared_idxs)
        n_tc = len(t_cands)
        t_dead = [False] * n_tc
        n_dead = 0
        t_min_b = [0] * n_tc
        t_root_forced: list[set[tuple[str, str]] | None] = [None] * n_tc
        t_root_fkey: list[tuple[tuple, frozenset[tuple[str, str]]] | None] = [None] * n_tc

        sv_rev_lo = None
        sv_rev_hi = None
        if rev_curr_t:
            for w, intro, fixed in rev_curr_t:
                if w not in fixed_map:
                    if intro is not None and (sv_rev_lo is None or intro > sv_rev_lo):
                        sv_rev_lo = intro
                    if fixed is not None and (sv_rev_hi is None or fixed < sv_rev_hi):
                        sv_rev_hi = fixed
        if rev_fix_t:
            for _, intro, fixed in rev_fix_t:
                if intro is not None and (sv_rev_lo is None or intro > sv_rev_lo):
                    sv_rev_lo = intro
                if fixed is not None and (sv_rev_hi is None or fixed < sv_rev_hi):
                    sv_rev_hi = fixed

        eff_get = self.eff_curr.get
        min_budget = 1_000_000
        for t_i, cand in enumerate(t_cands):
            idx, vk, vs, c_cost, net_h, net_t, cand_mask, reqs = cand
            if sv_min_h2 >= 0 and net_h <= sv_min_h2:
                for rem_i in range(t_i, n_tc):
                    t_dead[rem_i] = True
                n_dead += n_tc - t_i
                break
            r_forced: set[tuple[str, str]] | None = None
            dead = False
            if reqs:
                for v, intro, fixed in reqs:
                    ve = eff_get(v)
                    if ve is None:
                        dead = True
                        break
                    if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                        if v in fixed_map or v in pinned:
                            dead = True
                            break
                        if r_forced is None:
                            r_forced = {v}
                        else:
                            r_forced.add(v)
            if dead:
                t_dead[t_i] = True
                n_dead += 1
                continue
            if rev_curr_t and (
                (sv_rev_lo is not None and vk < sv_rev_lo)
                or (sv_rev_hi is not None and vk >= sv_rev_hi)
            ):
                for w, intro, fixed in rev_curr_t:
                    if w not in fixed_map:
                        if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                            if w in pinned:
                                dead = True
                                break
                            if r_forced is None:
                                r_forced = {w}
                            else:
                                r_forced.add(w)
            if dead:
                t_dead[t_i] = True
                n_dead += 1
                continue
            if not r_forced:
                # Single-valid target candidate!
                t_dead[t_i] = True
                n_dead += 1
                any_valid_any_size = True
                if min_size > 1 or c_cost > max_b:
                    continue
                if require_positive and not (net_h > 0 or (net_h == 0 and net_t >= 0)):
                    continue
                solved_masks.add(cand_mask)
                pkey = _priority_key(net_h, net_t, c_cost, (1, -idx))
                if best is None or pkey < best[0]:
                    best = (pkey, c_cost, net_h, net_t, {p_target: (idx, vk, vs)})
            else:
                t_root_forced[t_i] = r_forced
                if not has_shared:
                    lb_r = c_cost + len(r_forced)
                else:
                    lb_r = c_cost
                    for fp in r_forced:
                        if fp not in opened_shared_idxs:
                            lb_r += 1
                t_min_b[t_i] = lb_r
                if lb_r < min_budget:
                    min_budget = lb_r

        if best is not None and (not require_positive or 0 in solved_masks):
            return (best[1], best[2], best[3], best[4])

        if n_dead == n_tc:
            if best is None:
                if not p1_truncated and not any_valid_any_size:
                    if not shared_only:
                        self.infeasible_pkgs.add(p_target)
                    else:
                        self.min_cost_fail[p_target] = (eco_shared_ver, 0)
                if require_positive:
                    if not shared_only and max_cost >= eco_unfixed:
                        prev_pf = self.p1_fail.get(p_target)
                        if prev_pf is None or prev_pf[0] != eco_gen or min_size < prev_pf[1]:
                            self.p1_fail[p_target] = (eco_gen, min_size)
                    elif shared_only:
                        self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
                return None
            return (best[1], best[2], best[3], best[4])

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
                    if not t_dead[t_i] and c[6] not in solved_masks and t_min_b[t_i] == 0:
                        if best_net_h <= 0 or c[4] > best_net_h:
                            return True
                return False
            if best_net_h <= 0:
                return True
            for t_i, c in enumerate(t_cands):
                if not t_dead[t_i] and c[6] not in solved_masks:
                    eff_c = next_b if next_b > t_min_b[t_i] else t_min_b[t_i]
                    if c[4] * best_cost > best_net_h * eff_c:
                        return True
            return False

        if max_b < min_budget or (best is not None and not can_any_live_beat(min_budget)):
            if best is None:
                if not p1_truncated and not any_valid_any_size:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
                if require_positive and shared_only:
                    self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
                return None
            return (best[1], best[2], best[3], best[4])

        pkg_mask_cache = self.pkg_mask_cache
        pkg_dependents = self.domain._pkg_dependents
        get_masks = self.domain._get_pkg_masks
        open_totals = self.open_totals_by_pkg
        eval_mask = self.eval_mask
        eff_lo_get = eff_lo.get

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
            frontier: list[tuple[str, str]] | None,
            pending_forced: set[tuple[str, str]],
            used_cost: int,
            budget: int,
            pruned_budget: list[bool],
            branched: list[bool],
            cand_nodes: list[int],
            cand_hit_limit: list[bool],
            fail_bounds: list[tuple | None],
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
                if cur_frontier:
                    for u in cur_frontier:
                        u_vk = assign[u][1]
                        for v, intro, fixed in assign_reqs[u]:
                            if v in assign:
                                v_vk = assign[v][1]
                                if intro is not None and v_vk < intro:
                                    if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                        fail_bounds[1] = intro
                                    undo()
                                    return None
                                if fixed is not None and v_vk >= fixed:
                                    if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                        fail_bounds[0] = fixed
                                    undo()
                                    return None
                            else:
                                v_vk = eff_get(v)
                                if v_vk is None:
                                    undo()
                                    return None
                                if (intro is not None and v_vk < intro) or (fixed is not None and v_vk >= fixed):
                                    if v in fixed_map or v in pinned:
                                        undo()
                                        return None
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
                n_forced = len(forced)
                if not has_shared:
                    forced_base_lb = n_forced
                else:
                    forced_base_lb = 0
                    for p in forced:
                        if p not in opened_shared_idxs:
                            forced_base_lb += 1
                if forced_base_lb > rem:
                    pruned_budget[0] = True
                    undo()
                    return None
                base_spare = rem - forced_base_lb

                compat: dict[tuple[str, str], list[tuple]] = {}
                lb = 0
                units: list[tuple[tuple[str, str], tuple]] = []
                best_p = None
                best_len = 1_000_000
                single_reqs = assign_reqs[p_target] if len(assign_reqs) == 1 else None
                for p in forced:
                    pm_p = pkg_mask_cache.get(p)
                    if pm_p is None:
                        pm_p = get_masks(p)
                    (
                        p_rels,
                        p_keys,
                        p_masks,
                        _,
                        _,
                        _,
                        p_reqs_list,
                        _,
                        p_class_ids,
                        p_clean,
                        p_mask_bc,
                        p_noreq,
                        p_noreq_clean,
                    ) = pm_p
                    n_p = len(p_keys)
                    if not n_p:
                        undo()
                        return None
                    lo_idx = bisect_right(p_keys, curr[p])
                    if lo_idx >= n_p:
                        undo()
                        return None
                    mv_p = eff_hi.get(p) if has_eff else None
                    hi_idx = n_p if mv_p is None else bisect_right(p_keys, mv_p)
                    if lo_idx >= hi_idx:
                        undo()
                        return None

                    # Intersect incoming requirements from `assign` and `fixed_map`.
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
                    fix_rp = fixed_rev_reqs.get(p)
                    if fix_rp:
                        for _, intro, fixed in fix_rp:
                            if intro is not None and (req_lo is None or intro > req_lo):
                                req_lo = intro
                            if fixed is not None and (req_hi is None or fixed < req_hi):
                                req_hi = fixed

                    rev_p = curr_rev_reqs.get(p)
                    safe_lo = None
                    safe_hi = None
                    active_rev_p: list[tuple[tuple[str, str], tuple | None, tuple | None]] | None = None
                    if rev_p:
                        for item in rev_p:
                            w, intro, fixed = item
                            if w in assign or w in fixed_map:
                                continue
                            if w in pinned:
                                if intro is not None and (req_lo is None or intro > req_lo):
                                    req_lo = intro
                                if fixed is not None and (req_hi is None or fixed < req_hi):
                                    req_hi = fixed
                            else:
                                if active_rev_p is None:
                                    active_rev_p = [item]
                                else:
                                    active_rev_p.append(item)
                                if intro is not None and (safe_lo is None or intro > safe_lo):
                                    safe_lo = intro
                                if fixed is not None and (safe_hi is None or fixed < safe_hi):
                                    safe_hi = fixed
                    if req_lo is not None:
                        r_lo = bisect_left(p_keys, req_lo)
                        if r_lo > lo_idx:
                            lo_idx = r_lo
                    if req_hi is not None:
                        r_hi = bisect_left(p_keys, req_hi)
                        if r_hi < hi_idx:
                            hi_idx = r_hi
                    if lo_idx >= hi_idx:
                        undo()
                        return None

                    safe_lo_idx = lo_idx if safe_lo is None else max(lo_idx, bisect_left(p_keys, safe_lo))
                    safe_hi_idx = hi_idx if safe_hi is None else min(hi_idx, bisect_left(p_keys, safe_hi))

                    p_shared = opened_shared_idxs.get(p) if has_shared else None

                    sh_zero: list[tuple] = []
                    sh_more: list[tuple] = []
                    sh_seen: set[int] | None = None
                    any_struct = False

                    if p_shared:
                        first_sh_z_dirty: tuple[int, tuple, str] | None = None
                        for idx in p_shared:
                            if idx < lo_idx:
                                break
                            if idx >= hi_idx:
                                continue
                            if first_sh_z_dirty is not None and p_masks[idx] != 0:
                                continue
                            c_reqs = p_reqs_list[idx]
                            ok = True
                            nf = 0
                            nns = 0
                            if c_reqs:
                                for v, intro, fixed in c_reqs:
                                    if v in assign:
                                        av = assign[v][1]
                                        if intro is not None and av < intro:
                                            if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                                fail_bounds[1] = intro
                                            ok = False
                                            break
                                        if fixed is not None and av >= fixed:
                                            if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                                fail_bounds[0] = fixed
                                            ok = False
                                            break
                                    elif has_eff:
                                        lo_v = eff_lo_get(v)
                                        if lo_v is None:
                                            ok = False
                                            break
                                        if fixed is not None and lo_v >= fixed:
                                            ok = False
                                            break
                                        if intro is not None and eff_hi[v] < intro:
                                            ok = False
                                            break
                                        if (intro is not None and lo_v < intro) or (fixed is not None and lo_v >= fixed):
                                            if v not in forced and v not in fixed_map and v not in pinned:
                                                nf += 1
                                                if v not in opened_shared_idxs:
                                                    nns += 1
                                    else:
                                        ve = eff_get(v)
                                        if ve is None:
                                            ok = False
                                            break
                                        if (intro is not None and ve < intro) or (fixed is not None and ve >= fixed):
                                            if v in fixed_map or v in pinned:
                                                ok = False
                                                break
                                            if v not in forced:
                                                nf += 1
                                                if v not in opened_shared_idxs:
                                                    nns += 1
                            if not ok:
                                continue
                            vk, vs = p_rels[idx]
                            if active_rev_p and (idx < safe_lo_idx or idx >= safe_hi_idx):
                                for w, intro, fixed in active_rev_p:
                                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                        if w not in forced:
                                            nf += 1
                                            if w not in opened_shared_idxs:
                                                nns += 1
                            any_struct = True
                            if nns > base_spare:
                                pruned_budget[0] = True
                                continue
                            if sh_seen is None:
                                sh_seen = {idx}
                            else:
                                sh_seen.add(idx)
                            if nf == 0:
                                if n_forced == 1:
                                    if p_masks[idx] == 0 or not require_positive:
                                        assign[p] = (idx, vk, vs)
                                        res_assign = dict(assign)
                                        del assign[p]
                                        undo()
                                        return (cur_cost, res_assign)
                                    if first_sh_z_dirty is None:
                                        first_sh_z_dirty = (idx, vk, vs)
                                else:
                                    sh_zero.append((idx, vk, vs, 0, c_reqs))
                            elif first_sh_z_dirty is None:
                                sh_more.append((idx, vk, vs, 0, c_reqs))
                        if first_sh_z_dirty is not None:
                            assign[p] = first_sh_z_dirty
                            res_assign = dict(assign)
                            del assign[p]
                            undo()
                            return (cur_cost, res_assign)

                    z_clean: list[tuple] = []
                    z_dirty: list[tuple] = []
                    m_clean: list[tuple] = []
                    m_dirty: list[tuple] = []
                    cost1_spare = base_spare - (1 if p_shared is not None else 0)
                    need_cost1 = rem >= 1 and cost1_spare >= 0
                    if need_cost1:
                        has_forced_dep = False
                        if n_forced > 1:
                            deps_p = pkg_dependents.get(p)
                            if deps_p:
                                for q_f in forced:
                                    if q_f != p and q_f in deps_p:
                                        has_forced_dep = True
                                        break
                        seen_cls: set[int] = set()
                        seen_cls_add = seen_cls.add
                        skip_scan = False
                        # Step 1: O(log R) check for a clean, req-free, reverse-safe release.
                        if safe_lo_idx < safe_hi_idx and p_noreq_clean:
                            pos = bisect_left(p_noreq_clean, safe_hi_idx) - 1
                            while pos >= 0:
                                cand_i = p_noreq_clean[pos]
                                if cand_i < safe_lo_idx:
                                    break
                                if sh_seen is None or cand_i not in sh_seen:
                                    any_struct = True
                                    vk, vs = p_rels[cand_i]
                                    if n_forced == 1 and not sh_zero and not sh_more:
                                        assign[p] = (cand_i, vk, vs)
                                        res_assign = dict(assign)
                                        del assign[p]
                                        undo()
                                        return (cur_cost + 1, res_assign)
                                    z_clean.append((cand_i, vk, vs, 1, ()))
                                    seen_cls_add(p_class_ids[cand_i])
                                    if require_positive and not has_forced_dep:
                                        skip_scan = True
                                    break
                                pos -= 1

                        # Step 2: Check clean releases (typically <= 5) before scanning all releases.
                        if not skip_scan and not z_clean and p_clean and p_clean[0] >= lo_idx:
                            for idx in p_clean:
                                if idx < lo_idx:
                                    break
                                if idx >= hi_idx or (sh_seen is not None and idx in sh_seen):
                                    continue
                                cid = p_class_ids[idx]
                                if cid in seen_cls:
                                    continue
                                c_reqs = p_reqs_list[idx]
                                ok = True
                                nf = 0
                                nns = 0
                                if c_reqs:
                                    for v, intro, fixed in c_reqs:
                                        if v in assign:
                                            av = assign[v][1]
                                            if intro is not None and av < intro:
                                                if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                                    fail_bounds[1] = intro
                                                ok = False
                                                break
                                            if fixed is not None and av >= fixed:
                                                if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                                    fail_bounds[0] = fixed
                                                ok = False
                                                break
                                        else:
                                            lo_v = eff_lo_get(v)
                                            if lo_v is None:
                                                ok = False
                                                break
                                            if fixed is not None and lo_v >= fixed:
                                                ok = False
                                                break
                                            if intro is not None and eff_hi[v] < intro:
                                                ok = False
                                                break
                                            if intro is not None and lo_v < intro:
                                                if v not in forced and v not in fixed_map and v not in pinned:
                                                    nf += 1
                                                    if not has_shared or v not in opened_shared_idxs:
                                                        nns += 1
                                if not ok:
                                    seen_cls_add(cid)
                                    continue
                                vk, vs = p_rels[idx]
                                if active_rev_p and (idx < safe_lo_idx or idx >= safe_hi_idx):
                                    for w, intro, fixed in active_rev_p:
                                        if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                            if w not in forced:
                                                nf += 1
                                                if not has_shared or w not in opened_shared_idxs:
                                                    nns += 1
                                any_struct = True
                                if nns > cost1_spare:
                                    pruned_budget[0] = True
                                    continue
                                seen_cls_add(cid)
                                if nf == 0:
                                    if n_forced == 1 and not sh_zero and not sh_more:
                                        assign[p] = (idx, vk, vs)
                                        res_assign = dict(assign)
                                        del assign[p]
                                        undo()
                                        return (cur_cost + 1, res_assign)
                                    z_clean.append((idx, vk, vs, 1, c_reqs))
                                    if require_positive and not has_forced_dep:
                                        skip_scan = True
                                        break
                                else:
                                    m_clean.append((idx, vk, vs, 1, c_reqs))

                        # Step 3: O(log R) check for req-free reverse-safe release in p_noreq.
                        if not skip_scan and not z_clean and safe_lo_idx < safe_hi_idx and p_noreq:
                            pos = bisect_left(p_noreq, safe_hi_idx) - 1
                            if pos >= 0 and p_noreq[pos] >= safe_lo_idx:
                                if not require_positive:
                                    while pos >= 0:
                                        cand_i = p_noreq[pos]
                                        if cand_i < safe_lo_idx:
                                            break
                                        if sh_seen is None or cand_i not in sh_seen:
                                            any_struct = True
                                            vk, vs = p_rels[cand_i]
                                            if n_forced == 1 and not sh_zero and not sh_more:
                                                assign[p] = (cand_i, vk, vs)
                                                res_assign = dict(assign)
                                                del assign[p]
                                                undo()
                                                return (cur_cost + 1, res_assign)
                                            z_dirty.append((cand_i, vk, vs, 1, ()))
                                            seen_cls_add(p_class_ids[cand_i])
                                            break
                                        pos -= 1
                                else:
                                    best_nr_idx = -1
                                    best_nr_bc = 1_000_000
                                    checked_nr = 0
                                    while pos >= 0 and checked_nr < 4:
                                        cand_i = p_noreq[pos]
                                        if cand_i < safe_lo_idx:
                                            break
                                        if sh_seen is None or cand_i not in sh_seen:
                                            bc = p_mask_bc[cand_i]
                                            if bc < best_nr_bc:
                                                best_nr_bc = bc
                                                best_nr_idx = cand_i
                                            checked_nr += 1
                                        pos -= 1
                                    if best_nr_idx >= 0:
                                        any_struct = True
                                        vk, vs = p_rels[best_nr_idx]
                                        if n_forced == 1 and not sh_zero and not sh_more:
                                            assign[p] = (best_nr_idx, vk, vs)
                                            res_assign = dict(assign)
                                            del assign[p]
                                            undo()
                                            return (cur_cost + 1, res_assign)
                                        z_dirty.append((best_nr_idx, vk, vs, 1, ()))
                                        seen_cls_add(p_class_ids[best_nr_idx])
                                        if not has_forced_dep:
                                            skip_scan = True

                        # Step 3b: O(log R) req-free endpoints in [lo_idx, hi_idx) when active_rev_p
                        # leaves [safe_lo_idx, safe_hi_idx) empty or without req-free releases.
                        if not skip_scan and not z_clean and not z_dirty and active_rev_p and p_noreq:
                            nr_cands: list[int] = []
                            if p_noreq_clean:
                                p_lo = bisect_left(p_noreq_clean, lo_idx)
                                if p_lo < len(p_noreq_clean) and p_noreq_clean[p_lo] < hi_idx:
                                    nr_cands.append(p_noreq_clean[p_lo])
                                p_hi = bisect_left(p_noreq_clean, hi_idx) - 1
                                if p_hi >= 0 and p_noreq_clean[p_hi] >= lo_idx and p_noreq_clean[p_hi] not in nr_cands:
                                    nr_cands.append(p_noreq_clean[p_hi])
                            p_lo = bisect_left(p_noreq, lo_idx)
                            if p_lo < len(p_noreq) and p_noreq[p_lo] < hi_idx and p_noreq[p_lo] not in nr_cands:
                                nr_cands.append(p_noreq[p_lo])
                            p_hi = bisect_left(p_noreq, hi_idx) - 1
                            if p_hi >= 0 and p_noreq[p_hi] >= lo_idx and p_noreq[p_hi] not in nr_cands:
                                nr_cands.append(p_noreq[p_hi])
                            for cand_i in nr_cands:
                                if sh_seen is not None and cand_i in sh_seen:
                                    continue
                                cid = p_class_ids[cand_i]
                                if cid in seen_cls:
                                    continue
                                vk, vs = p_rels[cand_i]
                                nf = 0
                                nns = 0
                                for w, intro, fixed in active_rev_p:
                                    if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                        if w not in forced:
                                            nf += 1
                                            if not has_shared or w not in opened_shared_idxs:
                                                nns += 1
                                any_struct = True
                                if nns > cost1_spare:
                                    pruned_budget[0] = True
                                    continue
                                seen_cls_add(cid)
                                is_clean = p_masks[cand_i] == 0
                                if nf == 0:
                                    if n_forced == 1 and not sh_zero and not sh_more and (is_clean or not require_positive):
                                        assign[p] = (cand_i, vk, vs)
                                        res_assign = dict(assign)
                                        del assign[p]
                                        undo()
                                        return (cur_cost + 1, res_assign)
                                    if is_clean:
                                        z_clean.append((cand_i, vk, vs, 1, ()))
                                    else:
                                        z_dirty.append((cand_i, vk, vs, 1, ()))
                                    if require_positive and not has_forced_dep:
                                        skip_scan = True
                                        break
                                else:
                                    if is_clean:
                                        m_clean.append((cand_i, vk, vs, 1, ()))
                                    else:
                                        m_dirty.append((cand_i, vk, vs, 1, ()))
                                    if require_positive and not has_forced_dep and safe_lo_idx >= safe_hi_idx and nf == 1 and is_clean:
                                        skip_scan = True
                                        break
                            if not skip_scan and require_positive and not has_forced_dep and safe_lo_idx >= safe_hi_idx and m_dirty:
                                skip_scan = True

                        # Step 4: Fallback scan only if fast O(log R) paths did not already settle p.
                        if not skip_scan:
                            scan_lo = lo_idx
                            scan_hi = hi_idx
                            if cost1_spare == 0 and not has_shared and active_rev_p:
                                all_rev_outside = True
                                for w, _, _ in active_rev_p:
                                    if w in forced:
                                        all_rev_outside = False
                                        break
                                if all_rev_outside:
                                    scan_lo = safe_lo_idx
                                    scan_hi = safe_hi_idx
                                    if scan_lo >= scan_hi:
                                        pruned_budget[0] = True
                            for idx in range(scan_hi - 1, scan_lo - 1, -1):
                                if sh_seen is not None and idx in sh_seen:
                                    continue
                                cid = p_class_ids[idx]
                                if cid in seen_cls:
                                    continue
                                c_reqs = p_reqs_list[idx]
                                ok = True
                                nf = 0
                                nns = 0
                                if c_reqs:
                                    for v, intro, fixed in c_reqs:
                                        if v in assign:
                                            av = assign[v][1]
                                            if intro is not None and av < intro:
                                                if v == p_target and (fail_bounds[1] is None or intro < fail_bounds[1]):
                                                    fail_bounds[1] = intro
                                                ok = False
                                                break
                                            if fixed is not None and av >= fixed:
                                                if v == p_target and (fail_bounds[0] is None or fixed > fail_bounds[0]):
                                                    fail_bounds[0] = fixed
                                                ok = False
                                                break
                                        else:
                                            lo_v = eff_lo_get(v)
                                            if lo_v is None:
                                                ok = False
                                                break
                                            if fixed is not None and lo_v >= fixed:
                                                ok = False
                                                break
                                            if intro is not None and eff_hi[v] < intro:
                                                ok = False
                                                break
                                            if intro is not None and lo_v < intro:
                                                if v not in forced and v not in fixed_map and v not in pinned:
                                                    nf += 1
                                                    if not has_shared or v not in opened_shared_idxs:
                                                        nns += 1
                                if not ok:
                                    seen_cls_add(cid)
                                    continue
                                vk, vs = p_rels[idx]
                                if active_rev_p and (idx < safe_lo_idx or idx >= safe_hi_idx):
                                    for w, intro, fixed in active_rev_p:
                                        if (intro is not None and vk < intro) or (fixed is not None and vk >= fixed):
                                            if w not in forced:
                                                nf += 1
                                                if not has_shared or w not in opened_shared_idxs:
                                                    nns += 1
                                any_struct = True
                                if nns > cost1_spare:
                                    pruned_budget[0] = True
                                    seen_cls_add(cid)
                                    continue
                                is_clean = p_masks[idx] == 0
                                if not require_positive or is_clean:
                                    seen_cls_add(cid)
                                if nf == 0 and n_forced == 1 and not sh_zero and not sh_more:
                                    assign[p] = (idx, vk, vs)
                                    res_assign = dict(assign)
                                    del assign[p]
                                    undo()
                                    return (cur_cost + 1, res_assign)
                                entry = (idx, vk, vs, 1, c_reqs)
                                if nf == 0:
                                    if is_clean:
                                        z_clean.append(entry)
                                    else:
                                        z_dirty.append(entry)
                                else:
                                    if is_clean:
                                        m_clean.append(entry)
                                    else:
                                        m_dirty.append(entry)
                                if require_positive:
                                    if z_clean or len(z_dirty) >= 2:
                                        break
                                    if len(m_clean) + len(m_dirty) >= 6:
                                        break
                    elif p_shared is not None and rem >= 1 and cost1_spare < 0:
                        pruned_budget[0] = True

                    if n_forced == 1 and not sh_zero and not sh_more:
                        if z_clean:
                            c0 = z_clean[0]
                            assign[p] = (c0[0], c0[1], c0[2])
                            res_assign = dict(assign)
                            del assign[p]
                            undo()
                            return (cur_cost + 1, res_assign)
                        if z_dirty:
                            c0 = z_dirty[0]
                            assign[p] = (c0[0], c0[1], c0[2])
                            res_assign = dict(assign)
                            del assign[p]
                            undo()
                            return (cur_cost + 1, res_assign)

                    if sh_zero or sh_more:
                        min_c = 0
                    elif z_clean or z_dirty or m_clean or m_dirty:
                        min_c = 1
                    else:
                        if any_struct or rem == 0 or cost1_spare < 0:
                            pruned_budget[0] = True
                        undo()
                        return None

                    p_compat = sh_zero + sh_more + z_clean + z_dirty + m_clean + m_dirty
                    if require_positive and len(p_compat) > 6:
                        p_compat = p_compat[:6]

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
                        c_idx, c_vk, c_vs, c_cost, c_reqs = cand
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
                    c_idx, c_vk, c_vs, c_cost, c_reqs = cand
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
                        fail_bounds,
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

        root_fail: dict[
            tuple[tuple, frozenset[tuple[str, str]]],
            list[tuple[tuple | None, tuple | None, bool, int]],
        ] = {}

        def run_budget(budget: int, lb_cost: int) -> tuple[bool, int | None]:
            """Run DFS across live `t_cands` at `budget`; return (any_live, min_found_cost)."""
            nonlocal best, any_valid_any_size, n_dead
            live = False
            min_found: int | None = None
            found_valid = 0
            for t_i, cand in enumerate(t_cands):
                if t_dead[t_i]:
                    continue
                idx, vk, vs, c_cost, cand_net_h, cand_net_t, cand_mask, reqs = cand
                if cand_mask in solved_masks:
                    continue
                t_lb = t_min_b[t_i]
                if t_lb > budget:
                    live = True
                    continue
                if require_positive and best is not None:
                    best_cost, best_net_h = best[1], best[2]
                    if best_cost == 0:
                        if lb_cost > 0 or (best_net_h > 0 and cand_net_h <= best_net_h):
                            break
                        if t_lb > 0:
                            continue
                    elif best_net_h > 0:
                        if cand_net_h * best_cost <= best_net_h * lb_cost:
                            break
                        if t_lb > lb_cost and cand_net_h * best_cost <= best_net_h * t_lb:
                            continue
                rf_key = t_root_fkey[t_i]
                if rf_key is None:
                    rf_key = (reqs, frozenset(t_root_forced[t_i]))
                    t_root_fkey[t_i] = rf_key
                rem_b = budget - c_cost
                rf_list = root_fail.get(rf_key)
                if rf_list:
                    cached_dead = False
                    cached_pruned = False
                    for fl, fh, is_d, f_rem in rf_list:
                        if (fl is None or vk >= fl) and (fh is None or vk < fh):
                            if is_d:
                                cached_dead = True
                                break
                            if f_rem >= rem_b:
                                cached_pruned = True
                    if cached_dead:
                        t_dead[t_i] = True
                        n_dead += 1
                        continue
                    if cached_pruned:
                        if budget + 1 > t_min_b[t_i]:
                            t_min_b[t_i] = budget + 1
                        live = True
                        continue
                if total_nodes[0] >= total_node_limit:
                    any_hit_limit[0] = True
                    live = True
                    break
                pruned_budget = [False]
                branched = [False]
                cand_nodes = [0]
                cand_hit_limit = [False]
                fail_bounds: list[tuple | None] = [None, None]
                res = dfs(
                    {p_target: (idx, vk, vs)},
                    {p_target: reqs},
                    None,
                    t_root_forced[t_i],
                    c_cost,
                    budget,
                    pruned_budget,
                    branched,
                    cand_nodes,
                    cand_hit_limit,
                    fail_bounds,
                )
                if cand_hit_limit[0]:
                    live = True
                    if total_nodes[0] >= total_node_limit:
                        break
                    continue
                if res is None:
                    is_d = not pruned_budget[0]
                    fl, fh = fail_bounds
                    if fl is None and fh is None and is_d:
                        root_fail[rf_key] = [(None, None, True, rem_b)]
                    elif rf_list is None:
                        root_fail[rf_key] = [(fl, fh, is_d, rem_b)]
                    else:
                        rf_list.append((fl, fh, is_d, rem_b))
                    if is_d:
                        t_dead[t_i] = True
                        n_dead += 1
                    else:
                        if budget + 1 > t_min_b[t_i]:
                            t_min_b[t_i] = budget + 1
                        live = True
                    continue
                actual_cost, assign = res
                any_valid_any_size = True
                is_unique = not branched[0] and not pruned_budget[0]
                if is_unique:
                    # Unique forced closure for this t_cand: no cheaper completion exists.
                    t_dead[t_i] = True
                    n_dead += 1
                if len(assign) < min_size:
                    if not t_dead[t_i]:
                        t_dead[t_i] = True
                        n_dead += 1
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
                        (cand_mask == 0 and actual_cost <= lb_cost and net_h >= cand_net_h)
                        or (best[1] == 0 and found_valid >= 2)
                        or found_valid >= 2
                    ):
                        break
            return (live, min_found)

        # Small budgets first (exact minimum-cost search with aggressive budget pruning),
        # followed by a max_b jump for deep forced chains or fast infeasibility.
        up_max = min(max_b, max(2, min_budget + 1))
        any_live = True
        b = min_budget
        stopped_early = False
        while b <= up_max and total_nodes[0] < total_node_limit:
            lb_c = min_budget if any_hit_limit[0] else b
            any_live, _ = run_budget(b, lb_c)
            if not any_live or n_dead == n_tc:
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
            and n_dead < n_tc
            and total_nodes[0] < total_node_limit
            and (best is None or any_hit_limit[0] or can_any_live_beat(up_max + 1))
        ):
            hi = max_b
            while hi > up_max and total_nodes[0] < total_node_limit:
                lb_c = min_budget if any_hit_limit[0] else (up_max + 1)
                any_live, found_c = run_budget(hi, lb_c)
                if found_c is None or found_c <= up_max + 1 or n_dead == n_tc:
                    break
                if best is not None and (not require_positive or 0 in solved_masks):
                    break
                if best is not None and not any_hit_limit[0] and not can_any_live_beat(up_max + 1):
                    break
                hi = found_c - 1

        self.last_hit_limit = any_hit_limit[0]
        if best is None:
            if not p1_truncated and not any_valid_any_size and not any_hit_limit[0]:
                if not any_live and not shared_only:
                    self.infeasible_pkgs.add(p_target)
                else:
                    prev_fc = self.min_cost_fail.get(p_target)
                    if prev_fc is None or prev_fc[0] != eco_shared_ver or max_cost > prev_fc[1]:
                        self.min_cost_fail[p_target] = (eco_shared_ver, max_cost)
            if require_positive:
                if not shared_only and max_cost >= eco_unfixed:
                    prev_pf = self.p1_fail.get(p_target)
                    if prev_pf is None or prev_pf[0] != eco_gen or min_size < prev_pf[1]:
                        self.p1_fail[p_target] = (eco_gen, min_size)
                elif shared_only:
                    self.p1_zero_fail[p_target] = (eco_gen, eco_shared_ver)
            return None
        return (best[1], best[2], best[3], best[4])


class Domain:
    """Pure deterministic domain state for Exposure Stage 4."""

    def __init__(self):
        self.day: int = 0
        self.min_as_of: int = 0
        self.min_known: int = 0
        self._seq: int = 0
        # Records (day, seq) whenever an accepted request strictly raises self.day.
        self._day_jumps: list[tuple[int, int]] = []
        self._day_jump_days: list[int] = []
        self._teams: set[str] = set()
        self._deployments: dict[str, _Deployment] = {}
        self._team_deps: dict[str, list[str]] = {}
        self._deps_by_pkg: dict[tuple[str, str], set[str]] = {}
        self._late_scan_deps: set[str] = set()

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
        # Static package-level dependents: _pkg_dependents[v_key] = {u_key having any release requiring v_key}.
        self._pkg_dependents: dict[tuple[str, str], set[tuple[str, str]]] = {}
        # Yanked version keys per (ecosystem, package).
        self._yanked_by_pkg: dict[tuple[str, str], set[tuple]] = {}

        # Advisories indexed by id and by (ecosystem, package).
        self._advisories: dict[str, _Advisory] = {}
        self._advisories_by_pkg: dict[tuple[str, str], list[_Advisory]] = {}

        # Currently open exposures keyed by (deployment_id, advisory_id) plus per-deployment dict.
        self._open_exposures: dict[tuple[str, str], _Exposure] = {}
        self._dep_exposures: dict[str, dict[str, _Exposure]] = {}
        # Complete interval history of exposures per deployment for exact `as_of` queries.
        self._dep_exposure_history: dict[str, list[_Exposure]] = {}
        # Acceptances: dep_id -> adv_id -> list[(from_day, until_day, seq)] (monotonic in from_day, seq).
        self._dep_acceptances: dict[str, dict[str, list[tuple[int, int, int]]]] = {}
        # Memo of replayed per-deployment exposure history for `known` cutoffs: (dep_id, cutoff) -> list[_Exposure].
        self._known_dep_cache: dict[tuple[str, int], list[_Exposure]] = {}

        # Days that already have a plan.
        self._planned_days: set[int] = set()

        # Per-(ecosystem, package) bitmask cache for non-yanked releases;
        # invalidated on release, advisory, amend, withdraw, yank, or new incoming requirement range.
        self._pkg_mask_cache: dict[tuple[str, str], tuple] = {}

    def reset(self, cfg: dict) -> None:
        self.day = 0
        self.min_as_of = 0
        self.min_known = 0
        self._seq = 0
        self._day_jumps = []
        self._day_jump_days = []
        self._teams = {t["team_id"] for t in cfg["teams"]}
        self._deployments = {}
        self._team_deps = {tid: [] for tid in self._teams}
        self._deps_by_pkg = {}
        self._late_scan_deps = set()
        self._releases_by_pkg = {}
        self._pkg_releases = {}
        self._pkg_release_keys = {}
        self._release_reqs = {}
        self._any_requires = False
        self._eco_has_reqs = set()
        self._pkg_req_ranges = {}
        self._pkg_req_ranges_set = {}
        self._pkg_dependents = {}
        self._yanked_by_pkg = {}
        self._advisories = {}
        self._advisories_by_pkg = {}
        self._open_exposures = {}
        self._dep_exposures = {}
        self._dep_exposure_history = {}
        self._dep_acceptances = {}
        self._known_dep_cache = {}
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
            self._dep_exposures[dep.deployment_id] = {}
            self._dep_exposure_history[dep.deployment_id] = []
            self._dep_acceptances[dep.deployment_id] = {}

    # -- acceptance-order & temporal helpers -------------------------------
    def _record_acceptance(self, day: int) -> int:
        seq = self._seq
        if day > self.day:
            self._day_jumps.append((day, seq))
            self._day_jump_days.append(day)
            self.day = day
        self._seq = seq + 1
        return seq

    def note_day(self, day: int) -> None:
        """Record an accepted non-domain request (e.g. token rotation) in acceptance order."""
        self._record_acceptance(day)

    def _known_cutoff(self, known_day: int) -> int:
        """Return the exclusive acceptance-seq cutoff before the first accepted request with day > known_day."""
        idx = bisect_right(self._day_jump_days, known_day)
        if idx < len(self._day_jumps):
            return self._day_jumps[idx][1]
        return self._seq

    def _accepted_until(
        self,
        dep_id: str,
        adv_id: str,
        target_day: int,
        cutoff: int,
    ) -> int | None:
        dep_acc = self._dep_acceptances.get(dep_id)
        if not dep_acc:
            return None
        lst = dep_acc.get(adv_id)
        if not lst:
            return None
        best: int | None = None
        for frm, until, seq in lst:
            if seq >= cutoff or frm > target_day:
                break
            if target_day <= until:
                if best is None or until > best:
                    best = until
        return best

    def _dirty_deps_for_known(self, target_day: int, cutoff: int) -> set[str]:
        """Deployments that received a late scan at seq >= cutoff affecting <= target_day."""
        if not self._late_scan_deps or cutoff >= self._seq:
            return set()
        dirty: set[str] = set()
        for dep_id in self._late_scan_deps:
            dep = self._deployments[dep_id]
            for s_seq, s_day in dep.late_scans:
                if s_seq >= cutoff and s_day <= target_day:
                    dirty.add(dep_id)
                    break
        return dirty

    def _get_dep_history_at_cutoff(self, dep_id: str, cutoff: int) -> list[_Exposure]:
        key = (dep_id, cutoff)
        cached = self._known_dep_cache.get(key)
        if cached is not None:
            return cached
        dep = self._deployments[dep_id]
        scans = [s for s in dep.scans_by_moment if s[1] < cutoff]
        pkgs: set[tuple[str, str]] = set()
        for _, _, s_pkgs, _ in scans:
            pkgs.update(s_pkgs)
        hist: list[_Exposure] = []
        for pk in pkgs:
            for adv in self._advisories_by_pkg.get(pk, ()):
                if adv.pub_seq >= cutoff:
                    continue
                rh = adv.range_history
                if rh[-1][1] >= cutoff:
                    rh = [r for r in rh if r[1] < cutoff]
                if rh:
                    hist.extend(_compute_pair_exposures(dep_id, adv, scans, rh))
        if len(self._known_dep_cache) >= _KNOWN_CACHE_LIMIT:
            self._known_dep_cache.clear()
        self._known_dep_cache[key] = hist
        return hist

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

    def advisory_ecosystem(self, advisory_id: str) -> str | None:
        adv = self._advisories.get(advisory_id)
        return None if adv is None else adv.ecosystem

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

    def _parse_as_of_and_known(self, as_of, known) -> tuple[int, int | None]:
        target_day = self._parse_as_of(as_of)
        if known is None:
            return (target_day, None)
        if as_of is None:
            raise ApiError(422, "validation_failed", "known requires as_of")
        if isinstance(known, int) and not isinstance(known, bool):
            val = known
        elif isinstance(known, str) and _INT_RE.fullmatch(known) is not None:
            val = int(known)
        else:
            raise ApiError(
                422,
                "validation_failed",
                f"known must be an integer between {max(target_day, self.min_known)} and {self.day}",
            )
        if val < target_day or val < self.min_known or val > self.day:
            raise ApiError(
                422,
                "validation_failed",
                f"known must be between {max(target_day, self.min_known)} and {self.day}",
            )
        return (target_day, val)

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
                dset = self._pkg_dependents.get(v_key)
                if dset is None:
                    self._pkg_dependents[v_key] = {pkg_key}
                else:
                    dset.add(pkg_key)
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
        self._record_acceptance(day)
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
        self._record_acceptance(day)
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
        self._record_acceptance(day)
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
        seq = self._record_acceptance(day)
        adv = _Advisory(
            advisory_id=adv_id,
            ecosystem=eco,
            package=pkg,
            ranges=body["ranges"],
            severity=body["severity"],
            likelihood=body["likelihood"],
            published_day=day,
            pub_seq=seq,
        )
        self._advisories[adv_id] = adv
        self._advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv)
        self._pkg_mask_cache.pop(adv.pkg_key, None)

        # Open exposures for all deployments currently running this package in-range.
        sla = _sla_days(adv.severity)
        fb = day + sla
        for dep_id in self._deps_by_pkg.get(adv.pkg_key, ()):
            dep = self._deployments[dep_id]
            ver_key = dep.packages[adv.pkg_key][1]
            if adv.matches(ver_key):
                exp = _Exposure(
                    deployment_id=dep_id,
                    advisory_id=adv_id,
                    opened_day=day,
                )
                self._open_exposures[(dep_id, adv_id)] = exp
                self._dep_exposures[dep_id][adv_id] = exp
                self._dep_exposure_history[dep_id].append(exp)
                if dep.min_fix_by is not None and fb < dep.min_fix_by:
                    dep.min_fix_by = fb

        return {"advisory": adv.to_dict()}

    def amend(self, advisory_id: str, body: dict) -> dict:
        adv = self._advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        new_ranges: list[dict] | None = None
        new_parsed: list[tuple] | None = None
        if "ranges" in body:
            new_ranges = validation.validate_ranges_for_ecosystem(body["ranges"], adv.ecosystem)
            new_parsed = [
                (
                    None
                    if r["introduced"] is None
                    else validation.parse_version(adv.ecosystem, r["introduced"]),
                    None
                    if r["fixed"] is None
                    else validation.parse_version(adv.ecosystem, r["fixed"]),
                )
                for r in new_ranges
            ]
        if adv.withdrawn_day is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} has been withdrawn")

        day = body["day"]
        seq = self._record_acceptance(day)

        if "severity" in body:
            adv.severity = body["severity"]
            adv.sev_history.append((day, seq, adv.severity))
            for dep_id in self._deps_by_pkg.get(adv.pkg_key, ()):
                if advisory_id in self._dep_exposures[dep_id]:
                    self._deployments[dep_id].min_fix_by = None

        if new_ranges is not None and new_parsed is not None:
            adv.ranges = [dict(r) for r in new_ranges]
            adv.parsed_ranges = new_parsed
            adv.range_history.append((day, seq, adv.ranges, adv.parsed_ranges))
            sla = _sla_days(adv.severity)
            fb = day + sla
            for dep_id in self._deps_by_pkg.get(adv.pkg_key, ()):
                dep = self._deployments[dep_id]
                ver_key = dep.packages[adv.pkg_key][1]
                now_exposed = adv.matches(ver_key)
                dep_open = self._dep_exposures[dep_id]
                was_open = advisory_id in dep_open
                if was_open and not now_exposed:
                    exp = dep_open.pop(advisory_id)
                    del self._open_exposures[(dep_id, advisory_id)]
                    exp.closed_day = day
                    dep.min_fix_by = None if dep_open else 10**18
                elif now_exposed and not was_open:
                    exp = _Exposure(
                        deployment_id=dep_id,
                        advisory_id=advisory_id,
                        opened_day=day,
                    )
                    self._open_exposures[(dep_id, advisory_id)] = exp
                    dep_open[advisory_id] = exp
                    self._dep_exposure_history[dep_id].append(exp)
                    if dep.min_fix_by is not None and fb < dep.min_fix_by:
                        dep.min_fix_by = fb

        adv.amended_day = day
        self._pkg_mask_cache.pop(adv.pkg_key, None)
        return {"advisory": adv.to_dict()}

    def withdraw(self, advisory_id: str, body: dict) -> dict:
        adv = self._advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if adv.withdrawn_day is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} has been withdrawn")

        day = body["day"]
        seq = self._record_acceptance(day)
        adv.withdrawn_day = day
        adv.withdrawn_seq = seq
        adv.range_history.append((day, seq, [], None))

        for dep_id in self._deps_by_pkg.get(adv.pkg_key, ()):
            dep_open = self._dep_exposures[dep_id]
            exp = dep_open.pop(advisory_id, None)
            if exp is not None:
                del self._open_exposures[(dep_id, advisory_id)]
                exp.closed_day = day
                self._deployments[dep_id].min_fix_by = None if dep_open else 10**18

        self._pkg_mask_cache.pop(adv.pkg_key, None)
        return {"advisory": adv.to_dict()}

    def exploited(self, advisory_id: str, body: dict) -> dict:
        adv = self._advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if adv.withdrawn_day is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} has been withdrawn")
        if adv.exploited_day is not None:
            raise ApiError(409, "already_exploited", f"advisory {advisory_id} already exploited")
        day = body["day"]
        eff_day = body["since"] if "since" in body else day
        if eff_day < adv.published_day:
            raise ApiError(
                409,
                "before_publication",
                f"since day {eff_day} is before advisory publication day {adv.published_day}",
            )
        seq = self._record_acceptance(day)
        adv.exploited_day = eff_day
        adv.exploited_seq = seq
        return {"advisory": adv.to_dict()}

    def accept(self, body: dict, team_id: str | None = None) -> dict:
        dep_id = body["deployment_id"]
        adv_id = body["advisory_id"]
        day = body["day"]
        until = body["until"]
        dep = self._deployments.get(dep_id)
        if dep is None or (team_id is not None and dep.team_id != team_id):
            raise ApiError(404, "not_found", "unknown deployment")
        if (dep_id, adv_id) not in self._open_exposures:
            raise ApiError(
                409,
                "not_exposed",
                f"deployment {dep_id} has no open exposure to advisory {adv_id}",
            )
        seq = self._record_acceptance(day)
        self._dep_acceptances[dep_id].setdefault(adv_id, []).append((day, until, seq))
        return {
            "acceptance": {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "from": day,
                "until": until,
            }
        }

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
        is_late = day < self.day
        seq = self._record_acceptance(day)
        via_map = _compute_via_map(parsed_pkgs, self._release_reqs)
        old_last_pkgs = dep.packages
        _, prev_pkgs = dep.record_scan(day, seq, parsed_pkgs, via_map, is_late=is_late)

        # Keep _deps_by_pkg synced with dep's latest-moment packages.
        new_last_pkgs = dep.packages
        if new_last_pkgs is not old_last_pkgs:
            for pkg_key in old_last_pkgs:
                if pkg_key not in new_last_pkgs:
                    s = self._deps_by_pkg.get(pkg_key)
                    if s is not None:
                        s.discard(deployment_id)
            for pkg_key in new_last_pkgs:
                if pkg_key not in old_last_pkgs:
                    self._deps_by_pkg.setdefault(pkg_key, set()).add(deployment_id)

        if not is_late:
            # Fast incremental reconciliation: (day, seq) is strictly after all prior moments.
            now_matching: set[str] = set()
            for pkg_key, (_, ver_key) in parsed_pkgs.items():
                for adv in self._advisories_by_pkg.get(pkg_key, ()):
                    if adv.matches(ver_key):
                        now_matching.add(adv.advisory_id)

            prev_open = self._dep_exposures[deployment_id]
            closed_any = False
            for adv_id in list(prev_open):
                if adv_id not in now_matching:
                    exp = prev_open.pop(adv_id)
                    del self._open_exposures[(deployment_id, adv_id)]
                    exp.closed_day = day
                    closed_any = True
            if closed_any:
                dep.min_fix_by = None
            for adv_id in now_matching:
                if adv_id not in prev_open:
                    adv = self._advisories[adv_id]
                    exp = _Exposure(
                        deployment_id=deployment_id,
                        advisory_id=adv_id,
                        opened_day=day,
                    )
                    self._open_exposures[(deployment_id, adv_id)] = exp
                    prev_open[adv_id] = exp
                    self._dep_exposure_history[deployment_id].append(exp)
                    fb = day + _sla_days(adv.severity)
                    if dep.min_fix_by is not None and fb < dep.min_fix_by:
                        dep.min_fix_by = fb
            if not prev_open:
                dep.min_fix_by = 10**18
        else:
            # Late scan: recompute exact moment-ordered intervals for packages affected by
            # this insertion (union of the late scan's packages and its predecessor scan's).
            self._late_scan_deps.add(deployment_id)
            affected_pkgs = set(parsed_pkgs)
            if prev_pkgs:
                affected_pkgs.update(prev_pkgs)
            affected_advs: list[_Advisory] = []
            affected_adv_ids: set[str] = set()
            for pk in affected_pkgs:
                for adv in self._advisories_by_pkg.get(pk, ()):
                    affected_advs.append(adv)
                    affected_adv_ids.add(adv.advisory_id)
            if affected_advs:
                dep_open = self._dep_exposures[deployment_id]
                for adv_id in affected_adv_ids:
                    if adv_id in dep_open:
                        del dep_open[adv_id]
                        del self._open_exposures[(deployment_id, adv_id)]
                old_hist = self._dep_exposure_history[deployment_id]
                new_hist = [e for e in old_hist if e.advisory_id not in affected_adv_ids]
                scans = dep.scans_by_moment
                for adv in affected_advs:
                    intervals = _compute_pair_exposures(deployment_id, adv, scans, adv.range_history)
                    if intervals:
                        new_hist.extend(intervals)
                        last_exp = intervals[-1]
                        if last_exp.closed_day is None:
                            dep_open[adv.advisory_id] = last_exp
                            self._open_exposures[(deployment_id, adv.advisory_id)] = last_exp
                self._dep_exposure_history[deployment_id] = new_hist
                dep.min_fix_by = None if dep_open else 10**18

        return {"deployment": dep.to_dict()}

    def change(self, deployment_id: str, body: dict) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        day = body["day"]
        seq = self._record_acceptance(day)
        if "criticality" in body:
            dep.set_criticality(day, seq, body["criticality"])
        if "windows" in body:
            dep.set_windows(day, seq, body["windows"])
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
        if advs and n:
            diff_m = [0] * (n + 1)
            has_diff_m = False
            for bit_idx, adv in enumerate(advs):
                adv_index[adv.advisory_id] = bit_idx
                if adv.withdrawn_day is not None:
                    continue
                bit = 1 << bit_idx
                pr = adv.parsed_ranges
                if len(pr) == 1:
                    intro, fixed = pr[0]
                    lo = 0 if intro is None else bisect_left(active_keys, intro)
                    hi = n if fixed is None else bisect_left(active_keys, fixed)
                    if lo < hi:
                        diff_m[lo] ^= bit
                        diff_m[hi] ^= bit
                        has_diff_m = True
                else:
                    for intro, fixed in pr:
                        lo = 0 if intro is None else bisect_left(active_keys, intro)
                        hi = n if fixed is None else bisect_left(active_keys, fixed)
                        for i in range(lo, hi):
                            masks[i] |= bit
            if has_diff_m:
                cur = 0
                for i in range(n):
                    cur ^= diff_m[i]
                    masks[i] |= cur
        else:
            for bit_idx, adv in enumerate(advs):
                adv_index[adv.advisory_id] = bit_idx

        pkg_req_map = self._release_reqs.get(pkg_key)
        if pkg_req_map:
            reqs_list = [pkg_req_map.get(vk, ()) for vk in active_keys]
        else:
            reqs_list = [()] * n

        in_range_masks = [0] * n
        req_ranges = self._pkg_req_ranges.get(pkg_key)
        if req_ranges and n:
            diff_rm = [0] * (n + 1)
            for bit_idx, (intro, fixed) in enumerate(req_ranges):
                lo = 0 if intro is None else bisect_left(active_keys, intro)
                hi = n if fixed is None else bisect_left(active_keys, fixed)
                if lo < hi:
                    bit = 1 << bit_idx
                    diff_rm[lo] ^= bit
                    diff_rm[hi] ^= bit
            cur = 0
            for i in range(n):
                cur ^= diff_rm[i]
                in_range_masks[i] = cur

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

        mask_bc = [m.bit_count() for m in masks]
        noreq_idxs: list[int] = []
        noreq_clean_idxs: list[int] = []
        for i in range(n):
            if not reqs_list[i]:
                noreq_idxs.append(i)
                if masks[i] == 0:
                    noreq_clean_idxs.append(i)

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
            mask_bc,
            noreq_idxs,
            noreq_clean_idxs,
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
            # (pkg_key, bit, sev * exp_mult, sev * eff_mult, sla)
            pkg_mask_cache = self._pkg_mask_cache
            adv_meta: dict[str, tuple[tuple[str, str], int, int, int, int]] = {}
            adv_base_by_pkg: dict[tuple[str, str], tuple[list[int], list[int]]] = {}
            for pkg_key, advs in self._advisories_by_pkg.items():
                if not advs:
                    continue
                pm = pkg_mask_cache.get(pkg_key)
                if pm is None:
                    pm = self._get_pkg_masks(pkg_key)
                adv_index = pm[5]
                n_advs = len(advs)
                effs = [0] * n_advs
                exps = [0] * n_advs
                for adv in advs:
                    if adv.withdrawn_day is not None:
                        continue
                    adv_id = adv.advisory_id
                    bi = adv_index[adv_id]
                    ex_day = adv.exploited_day
                    is_exp = ex_day is not None and ex_day <= day
                    sev = adv.severity
                    b_exp = sev * (10 if is_exp else 1)
                    b_eff = sev * (10_000 if is_exp else (1_000 + adv.likelihood))
                    effs[bi] = b_eff
                    exps[bi] = b_exp
                    adv_meta[adv_id] = (
                        pkg_key,
                        1 << bi,
                        b_exp,
                        b_eff,
                        _sla_days(sev),
                    )
                adv_base_by_pkg[pkg_key] = (effs, exps)
            pkg_max_key: dict[tuple[str, str], tuple | None] = {}
            for pkg_key in self._pkg_releases:
                pm = pkg_mask_cache.get(pkg_key)
                if pm is None:
                    pm = self._get_pkg_masks(pkg_key)
                ak = pm[1]
                pkg_max_key[pkg_key] = ak[-1] if ak else None
            unit_cost_cache: dict[tuple[tuple[str, str], int], dict[int, tuple[int, int]]] = {}
            pkg_ver_open: dict[tuple[tuple[str, str], tuple], tuple[int, int, int]] = {}
            pkg_mask_base: dict[tuple[str, str], dict[int, tuple[int, int]]] = {}
            ctxs: dict[str, _DepPlanCtx] = {}
            cur_seq = self._seq
            for dep_id, dep_exps in self._dep_exposures.items():
                if not dep_exps:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue
                dep_acc = self._dep_acceptances.get(dep_id)
                if dep_acc:
                    accepted_adv_ids = {
                        aid
                        for aid in dep_acc
                        if self._accepted_until(dep_id, aid, day, cur_seq) is not None
                    }
                    if accepted_adv_ids:
                        active_exps = {
                            aid: exp
                            for aid, exp in dep_exps.items()
                            if aid not in accepted_adv_ids
                        }
                        if not active_exps:
                            continue
                    else:
                        active_exps = dep_exps
                else:
                    accepted_adv_ids = ()
                    active_exps = dep_exps
                ctxs[dep_id] = _DepPlanCtx(
                    self,
                    dep,
                    day,
                    active_exps,
                    adv_meta,
                    unit_cost_cache,
                    pkg_max_key,
                    adv_base_by_pkg,
                    pkg_ver_open,
                    pkg_mask_base,
                    accepted_adv_ids=accepted_adv_ids,
                )

            used_slots = 0
            opened_shared: set[tuple[tuple[str, str], tuple]] = set()
            opened_shared_idxs: dict[tuple[str, str], list[int]] = {}
            shared_pkg_ver: dict[tuple[str, str], int] = {}
            eco_shared_ver: dict[str, int] = {}
            lazy_in_heap: set[tuple[str, tuple[str, str], int]] = set()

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
            #   ("shared", pkg_key, idx, ver_key, ver_str, member_bits, tot_h, tot_t)
            #   ("lazy_set", dep_id, p_target, min_size)
            #   ("set", dep_id, p_target, eco_gen, cost, assign)
            heap: list[tuple] = []

            dep_order = sorted(ctxs)
            n_deps = len(dep_order)
            dep_bit_list = [1 << i for i in range(n_deps)]
            dep_bit_by_id = {d: dep_bit_list[i] for i, d in enumerate(dep_order)}
            dep_ctx_by_idx = [ctxs[d] for d in dep_order]
            dep_crit = [c.crit for c in dep_ctx_by_idx]
            dep_gap = [c.gap for c in dep_ctx_by_idx]
            non_plain_deps_by_pkg: dict[tuple[str, str], list[int]] = {}
            unfixed_pkg_bits: dict[tuple[str, str], int] = {}
            for d_i, ctx in enumerate(dep_ctx_by_idx):
                bit = dep_bit_list[d_i]
                for pkg_key in ctx.exposed_pkgs:
                    if pkg_key[0] != "plain":
                        lst = non_plain_deps_by_pkg.get(pkg_key)
                        if lst is None:
                            non_plain_deps_by_pkg[pkg_key] = [d_i]
                            unfixed_pkg_bits[pkg_key] = bit
                        else:
                            lst.append(d_i)
                            unfixed_pkg_bits[pkg_key] |= bit
            eco_has_reqs_set = self._eco_has_reqs
            pkg_mask_cache = self._pkg_mask_cache
            fixed_pkg_bits: dict[tuple[str, str], int] = {}
            rev_fixed_pkg_bits: dict[tuple[str, str], int] = {}
            dep_ver_index: dict[tuple[str, str], tuple[list[tuple], list[int]]] = {}
            if self._any_requires and non_plain_deps_by_pkg:
                ver_by_pkg: dict[tuple[str, str], dict[tuple, int]] = {}
                for i in range(n_deps):
                    bit = dep_bit_list[i]
                    for pk, vk in dep_ctx_by_idx[i].curr.items():
                        if pk[0] != "plain":
                            vmap = ver_by_pkg.get(pk)
                            if vmap is None:
                                ver_by_pkg[pk] = {vk: bit}
                            else:
                                vmap[vk] = vmap.get(vk, 0) | bit
                for pk, vmap in ver_by_pkg.items():
                    items = sorted(vmap.items())
                    keys = [k for k, _ in items]
                    pref = [0] * (len(items) + 1)
                    acc = 0
                    for j, (_, b) in enumerate(items):
                        acc |= b
                        pref[j + 1] = acc
                    dep_ver_index[pk] = (keys, pref)

            any_fleet_deltas = any(c.delta_mask_by_pkg for c in dep_ctx_by_idx)
            fleet_single_gap = dep_gap[0] if n_deps else 0
            fleet_same_gap = all(g == fleet_single_gap for g in dep_gap)
            fleet_fast_same_gap = fleet_same_gap and not any_fleet_deltas
            req_mask_cache: dict[tuple, int] = {}

            def seed_non_plain_pkg(pkg_key: tuple[str, str]) -> None:
                dep_idxs = non_plain_deps_by_pkg.get(pkg_key)
                if not dep_idxs:
                    return
                active_releases, active_keys, _, _, distinct_newest, _, reqs_list, _, _, _, _, _, _ = (
                    pkg_mask_cache[pkg_key]
                )
                n_rel = len(active_keys)
                if not n_rel:
                    return
                eco, pkg = pkg_key
                eco_has_reqs = eco in self._eco_has_reqs
                advs_pkg = self._advisories_by_pkg.get(pkg_key, ())
                diff_bits = [0] * (n_rel + 1)
                open_th = [0] * n_deps
                open_tt = [0] * n_deps
                om_dep_bits: dict[int, int] = {}
                om_get = om_dep_bits.get
                all_adv_bits = 0
                active_d_idxs: list[int] = []
                active_append = active_d_idxs.append
                gt_cache: dict[tuple, int] = {}
                gt_get = gt_cache.get
                lt_cache: dict[tuple, int] = {}
                lt_get = lt_cache.get

                if fleet_fast_same_gap:
                    any_deltas = False
                    single_gap = fleet_single_gap
                    same_gap = True
                    delta_masks: list[int] = []
                    dep_deltas: list[list[tuple[int, int, int]] | None] = []
                    thresh_bits: dict[int, int] = {}
                    tb_get = thresh_bits.get
                    eq_by_q: dict[int, list[tuple[int, int, int]]] = {}
                    eq_get = eq_by_q.get
                    max_cr = 0
                    max_tt = 0
                    for d_i in dep_idxs:
                        ctx = dep_ctx_by_idx[d_i]
                        cvk = ctx.curr[pkg_key]
                        lo_idx = gt_get(cvk)
                        if lo_idx is None:
                            lo_idx = bisect_right(active_keys, cvk)
                            gt_cache[cvk] = lo_idx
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
                                    r_lo = lt_get(rev_lo)
                                    if r_lo is None:
                                        r_lo = bisect_left(active_keys, rev_lo)
                                        lt_cache[rev_lo] = r_lo
                                    if r_lo > lo_idx:
                                        lo_idx = r_lo
                                if rev_hi is not None:
                                    r_hi = lt_get(rev_hi)
                                    if r_hi is None:
                                        r_hi = bisect_left(active_keys, rev_hi)
                                        lt_cache[rev_hi] = r_hi
                                    if r_hi < hi_idx:
                                        hi_idx = r_hi
                        if lo_idx < hi_idx:
                            bit = dep_bit_list[d_i]
                            active_append(d_i)
                            om = ctx.open_mask_by_pkg[pkg_key]
                            all_adv_bits |= om
                            om_dep_bits[om] = om_get(om, 0) | bit
                            th_d, tt_d = ctx.open_totals_by_pkg[pkg_key]
                            open_th[d_i] = th_d
                            open_tt[d_i] = tt_d
                            cr = dep_crit[d_i]
                            max_cr += cr
                            max_tt += tt_d
                            t_key = (th_d - 1) // cr if th_d > 0 else -1
                            thresh_bits[t_key] = tb_get(t_key, 0) | bit
                            if th_d % cr == 0:
                                q = th_d // cr
                                lst = eq_get(q)
                                if lst is None:
                                    eq_by_q[q] = [(bit, tt_d, cr)]
                                else:
                                    lst.append((bit, tt_d, cr))
                            diff_bits[lo_idx] ^= bit
                            diff_bits[hi_idx] ^= bit
                else:
                    delta_masks = [0] * n_deps
                    dep_deltas = [None] * n_deps
                    any_deltas = False
                    single_gap = -1
                    same_gap = True
                    thresh_bits = {}
                    eq_by_q = {}
                    max_cr = 0
                    max_tt = 0
                    for d_i in dep_idxs:
                        ctx = dep_ctx_by_idx[d_i]
                        cvk = ctx.curr[pkg_key]
                        lo_idx = gt_get(cvk)
                        if lo_idx is None:
                            lo_idx = bisect_right(active_keys, cvk)
                            gt_cache[cvk] = lo_idx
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
                                    r_lo = lt_get(rev_lo)
                                    if r_lo is None:
                                        r_lo = bisect_left(active_keys, rev_lo)
                                        lt_cache[rev_lo] = r_lo
                                    if r_lo > lo_idx:
                                        lo_idx = r_lo
                                if rev_hi is not None:
                                    r_hi = lt_get(rev_hi)
                                    if r_hi is None:
                                        r_hi = bisect_left(active_keys, rev_hi)
                                        lt_cache[rev_hi] = r_hi
                                    if r_hi < hi_idx:
                                        hi_idx = r_hi
                        if lo_idx < hi_idx:
                            bit = dep_bit_list[d_i]
                            active_append(d_i)
                            om = ctx.open_mask_by_pkg[pkg_key]
                            all_adv_bits |= om
                            om_dep_bits[om] = om_get(om, 0) | bit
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
                if not active_d_idxs:
                    return
                adv_dep_bits: dict[int, int] = {}
                for om, dbits in om_dep_bits.items():
                    m_om = om
                    while m_om:
                        lsb = m_om & -m_om
                        adv_dep_bits[lsb] = adv_dep_bits.get(lsb, 0) | dbits
                        m_om ^= lsb
                range_mask = [0] * n_rel
                cur_bits = 0
                for i in range(n_rel):
                    cur_bits ^= diff_bits[i]
                    range_mask[i] = cur_bits

                uc_single = None
                fast_same_gap = same_gap and not any_deltas
                if same_gap:
                    uc_key = (pkg_key, single_gap)
                    uc_single = unit_cost_cache.get(uc_key)
                    if uc_single is None:
                        uc_single = {}
                        unit_cost_cache[uc_key] = uc_single

                strict_keys: list[int] = []
                strict_suf: list[int] = [0]
                pack: list[int] = []
                sh1 = 0
                sh2 = 0
                m1 = 0
                m2 = 0
                if fast_same_gap:
                    if not fleet_fast_same_gap:
                        tb_get = thresh_bits.get
                        eq_get = eq_by_q.get
                        for d_i in active_d_idxs:
                            bit = dep_bit_list[d_i]
                            th_d = open_th[d_i]
                            tt_d = open_tt[d_i]
                            cr = dep_crit[d_i]
                            max_cr += cr
                            max_tt += tt_d
                            t_key = (th_d - 1) // cr if th_d > 0 else -1
                            thresh_bits[t_key] = tb_get(t_key, 0) | bit
                            if th_d % cr == 0:
                                q = th_d // cr
                                lst = eq_get(q)
                                if lst is None:
                                    eq_by_q[q] = [(bit, tt_d, cr)]
                                else:
                                    lst.append((bit, tt_d, cr))
                    sh1 = max(1, max_cr.bit_length())
                    sh2 = sh1 + max(1, max_tt.bit_length())
                    m1 = (1 << sh1) - 1
                    m2 = (1 << (sh2 - sh1)) - 1
                    pack = [0] * n_deps
                    for d_i in active_d_idxs:
                        pack[d_i] = (open_th[d_i] << sh2) | (open_tt[d_i] << sh1) | dep_crit[d_i]
                    strict_keys = sorted(thresh_bits)
                    strict_suf = [0] * (len(strict_keys) + 1)
                    acc = 0
                    for j in range(len(strict_keys) - 1, -1, -1):
                        acc |= thresh_bits[strict_keys[j]]
                        strict_suf[j] = acc

                rm_get = req_mask_cache.get
                close_bits_cache: dict[int, int] = {}
                cb_get = close_bits_cache.get
                pos_mask_cache: dict[int, tuple[int, int, int]] = {}
                pm_get = pos_mask_cache.get
                sum_bits_cache: dict[int, tuple[int, int, int]] = {}
                sb_get = sum_bits_cache.get
                eval_bits_cache: dict[tuple[int, int], tuple[int, int, int]] = {}
                uc_get = uc_single.get if uc_single is not None else None
                heap_append = heap.append
                for idx, cand_mask in distinct_newest:
                    valid_bits = range_mask[idx]
                    if not valid_bits:
                        continue
                    reqs = reqs_list[idx]
                    if reqs:
                        for req in reqs:
                            rm = rm_get(req)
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
                    if cand_mask == 0:
                        m_bits = valid_bits
                    else:
                        cb = cb_get(cand_mask)
                        if cb is None:
                            closed = all_adv_bits & ~cand_mask
                            cb = 0
                            while closed:
                                lsb = closed & -closed
                                cb |= adv_dep_bits[lsb]
                                closed ^= lsb
                            close_bits_cache[cand_mask] = cb
                        m_bits = valid_bits & cb
                        if not m_bits:
                            continue
                    if fast_same_gap:
                        if cand_mask == 0:
                            good_bits = m_bits
                            uh = 0
                            ut = 0
                        else:
                            pm_entry = pm_get(cand_mask)
                            if pm_entry is None:
                                u = uc_get(cand_mask)
                                if u is None:
                                    u = _opened_mask_cost(cand_mask, advs_pkg, 1, single_gap, day)
                                    uc_single[cand_mask] = u
                                uh, ut = u
                                pmask = strict_suf[bisect_left(strict_keys, uh)]
                                eq_list = eq_by_q.get(uh)
                                if eq_list:
                                    for ebit, ett, ecr in eq_list:
                                        if ett >= ecr * ut:
                                            pmask |= ebit
                                pm_entry = (pmask, uh, ut)
                                pos_mask_cache[cand_mask] = pm_entry
                            pmask, uh, ut = pm_entry
                            good_bits = m_bits & pmask
                            if not good_bits:
                                continue
                        sb = sb_get(good_bits)
                        if sb is None:
                            acc = 0
                            gb = good_bits
                            while gb:
                                lsb = gb & -gb
                                acc += pack[lsb.bit_length() - 1]
                                gb ^= lsb
                            sb = (acc >> sh2, (acc >> sh1) & m2, acc & m1)
                            sum_bits_cache[good_bits] = sb
                        tot_h = sb[0] - uh * sb[2]
                        tot_t = sb[1] - ut * sb[2]
                    else:
                        ekey = (m_bits, cand_mask)
                        cached_ev = eval_bits_cache.get(ekey)
                        if cached_ev is not None:
                            tot_h, tot_t, good_bits = cached_ev
                        else:
                            tot_h = 0
                            tot_t = 0
                            good_bits = 0
                            if cand_mask == 0:
                                good_bits = m_bits
                                gb = m_bits
                                while gb:
                                    lsb = gb & -gb
                                    d_idx = lsb.bit_length() - 1
                                    gb ^= lsb
                                    tot_h += open_th[d_idx]
                                    tot_t += open_tt[d_idx]
                            elif same_gap:
                                u = uc_get(cand_mask)
                                if u is None:
                                    u = _opened_mask_cost(cand_mask, advs_pkg, 1, single_gap, day)
                                    uc_single[cand_mask] = u
                                uh, ut = u
                                gb = m_bits
                                while gb:
                                    lsb = gb & -gb
                                    d_idx = lsb.bit_length() - 1
                                    gb ^= lsb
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
                                        good_bits |= lsb
                            else:
                                unit_by_gap: dict[int, tuple[int, int]] = {}
                                gb = m_bits
                                while gb:
                                    lsb = gb & -gb
                                    d_idx = lsb.bit_length() - 1
                                    gb ^= lsb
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
                                        good_bits |= lsb
                            eval_bits_cache[ekey] = (tot_h, tot_t, good_bits)
                    if good_bits:
                        vk, vs = active_releases[idx]
                        first_dep = dep_order[(good_bits & -good_bits).bit_length() - 1]
                        pkey = (1, -tot_h, -tot_t, 1, (0, eco, pkg, vs, first_dep))
                        heap_append((pkey, ("shared", pkg_key, idx, vk, vs, good_bits, tot_h, tot_t)))

            def push_single_shared_release(pkg_key: tuple[str, str], idx: int) -> None:
                dep_idxs = non_plain_deps_by_pkg.get(pkg_key)
                if not dep_idxs:
                    return
                active_releases, _, masks, _, _, _, reqs_list, _, _, _, _, _, _ = pkg_mask_cache[pkg_key]
                vk, vs = active_releases[idx]
                reqs = reqs_list[idx]
                cand_mask = masks[idx]
                tot_h = 0
                tot_t = 0
                good_bits = 0
                for d_i in dep_idxs:
                    ctx = dep_ctx_by_idx[d_i]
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
                        good_bits |= dep_bit_list[d_i]
                if good_bits:
                    eco, pkg = pkg_key
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    first_dep = dep_order[(good_bits & -good_bits).bit_length() - 1]
                    pkey = _priority_key(tot_h, tot_t, cost, (0, eco, pkg, vs, first_dep))
                    heapq.heappush(
                        heap,
                        (pkey, ("shared", pkg_key, idx, vk, vs, good_bits, tot_h, tot_t)),
                    )

            def push_lazy_dep_pkg(dep_id: str, pkg_key: tuple[str, str], min_size: int) -> None:
                qkey = (dep_id, pkg_key, min_size)
                if qkey in lazy_in_heap:
                    return
                if min_size > 1 and (dep_id, pkg_key, 1) in lazy_in_heap:
                    return
                ctx = ctxs[dep_id]
                if pkg_key in ctx.fixed or pkg_key not in ctx.open_mask_by_pkg or pkg_key in ctx.infeasible_pkgs:
                    return
                eco = pkg_key[0]
                eco_gen = ctx.eco_fixed_gen.get(eco, 0)
                pf = ctx.p1_fail.get(pkg_key)
                if pf is not None and pf[0] == eco_gen and min_size >= pf[1]:
                    return
                lazy_in_heap.add(qkey)
                tot_h, tot_t = ctx.open_totals_by_pkg[pkg_key]
                pkg = pkg_key[1]
                # Admissible optimistic upper bound (cost = 1) for any upgrade set of cost >= 1.
                pkey = (1, -tot_h, -tot_t, 1, (1, dep_id, eco, pkg, min_size))
                heapq.heappush(heap, (pkey, ("lazy_set", dep_id, pkg_key, min_size)))

            # Seed Phase 1 heap: eager shared pools (once per exposed non-plain package)
            # and deferred sentinel for per-deployment lazy sets (seeded once heap top
            # reaches the maximum single-deployment open risk, skipping all packages
            # already closed by fleet-wide shared upgrades).
            for pkg_key in non_plain_deps_by_pkg:
                seed_non_plain_pkg(pkg_key)

            heap_append = heap.append
            lazy_add = lazy_in_heap.add
            unblocked_by_dep: list[set[tuple[str, str]] | None] = [None] * n_deps
            if not heap:
                lazy_sets_seeded = True
                for d_i, dep_id in enumerate(dep_order):
                    ctx = dep_ctx_by_idx[d_i]
                    ecos_r = ctx.ecos_with_reqs
                    open_tot = ctx.open_totals_by_pkg
                    for pkg_key in ctx.exposed_pkgs:
                        eco, pkg = pkg_key
                        if eco == "plain":
                            min_size = 1
                        elif eco in ecos_r:
                            min_size = 2
                        else:
                            continue
                        lazy_add((dep_id, pkg_key, min_size))
                        tot_h, tot_t = open_tot[pkg_key]
                        pkey = (1, -tot_h, -tot_t, 1, (1, dep_id, eco, pkg, min_size))
                        heap_append((pkey, ("lazy_set", dep_id, pkg_key, min_size)))
            else:
                max_lazy_h = -1
                max_lazy_t = -1
                has_lazy_sets = False
                for d_i in range(n_deps):
                    ctx = dep_ctx_by_idx[d_i]
                    ecos_r = ctx.ecos_with_reqs
                    open_tot = ctx.open_totals_by_pkg
                    for pkg_key in ctx.exposed_pkgs:
                        eco = pkg_key[0]
                        if eco != "plain" and eco not in ecos_r:
                            continue
                        th_d, tt_d = open_tot[pkg_key]
                        if not has_lazy_sets or th_d > max_lazy_h or (th_d == max_lazy_h and tt_d > max_lazy_t):
                            has_lazy_sets = True
                            max_lazy_h = th_d
                            max_lazy_t = tt_d
                if has_lazy_sets:
                    lazy_sets_seeded = False
                    heap_append(((1, -max_lazy_h, -max_lazy_t, 1, (1, "", "", "", 0)), ("seed_lazy_sets",)))
                else:
                    lazy_sets_seeded = True
            heapq.heapify(heap)

            rel_reqs_all = self._release_reqs

            def notify_unblocked(
                dep_id: str,
                ctx: _DepPlanCtx,
                committed_pk: tuple[str, str],
                pkg_rmap: dict | None = None,
            ) -> None:
                exposed = ctx.exposed_pkgs
                if not exposed or committed_pk[0] not in ctx.ecos_with_reqs:
                    return
                if pkg_rmap is None:
                    pkg_rmap = rel_reqs_all.get(committed_pk)
                    if not pkg_rmap:
                        return
                curr = ctx.curr
                reqs = pkg_rmap.get(curr[committed_pk])
                if not reqs:
                    return
                infeas = ctx.infeasible_pkgs
                for v, intro, fixed in reqs:
                    if v in exposed and v not in infeas:
                        if fixed is not None or (intro is not None and curr[v] < intro):
                            qkey = (dep_id, v, 1)
                            if qkey not in lazy_in_heap:
                                eco_v = v[0]
                                pf = ctx.p1_fail.get(v)
                                if pf is None or pf[0] != ctx.eco_fixed_gen.get(eco_v, 0) or 1 < pf[1]:
                                    lazy_in_heap.add(qkey)
                                    tot_h, tot_t = ctx.open_totals_by_pkg[v]
                                    pkey = (1, -tot_h, -tot_t, 1, (1, dep_id, eco_v, v[1], 1))
                                    heapq.heappush(heap, (pkey, ("lazy_set", dep_id, v, 1)))

            def commit_assign(
                dep_id: str,
                assign: dict[tuple[str, str], tuple[int, tuple, str]],
                requeue_unblocked: bool = False,
            ) -> list[tuple[tuple[str, str], int]]:
                nonlocal used_slots
                ctx = ctxs[dep_id]
                dep_bit = dep_bit_by_id[dep_id]
                not_dep_bit = ~dep_bit
                curr = ctx.curr
                newly_shared_rels: list[tuple[tuple[str, str], int]] = []
                for pk, (a_idx, vk, vs) in assign.items():
                    eco, pkg = pk
                    c_reqs = pkg_mask_cache[pk][6][a_idx]
                    ctx.commit(pk, vk, vs, c_reqs)
                    if pk in unfixed_pkg_bits:
                        unfixed_pkg_bits[pk] &= not_dep_bit
                    if eco in eco_has_reqs_set:
                        fixed_pkg_bits[pk] = fixed_pkg_bits.get(pk, 0) | dep_bit
                        if c_reqs:
                            for v, _, _ in c_reqs:
                                if v in curr:
                                    rev_fixed_pkg_bits[v] = rev_fixed_pkg_bits.get(v, 0) | dep_bit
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
                if requeue_unblocked:
                    for pk in assign:
                        notify_unblocked(dep_id, ctx, pk)
                return newly_shared_rels

            def piggyback_shared_assign(
                assign: dict[tuple[str, str], tuple[int, tuple, str]],
            ) -> None:
                if len(assign) < 2:
                    return
                anchor_deps: list[int] | None = None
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
                    pm = pkg_mask_cache[pk]
                    assign_items.append((pk, idx, vk, vs, pm[2][idx], pm[6][idx]))
                reqs_by_pk = {item[0]: item[5] for item in assign_items}
                for d_i in anchor_deps:
                    other_dep = dep_order[d_i]
                    octx = dep_ctx_by_idx[d_i]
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
                    _, pkg_key, idx, vk, vs, member_bits, cur_h, cur_t = payload
                    cost = 0 if (pkg_key, vk) in opened_shared else 1
                    if cost > rem_slots:
                        continue
                    cand_bits = member_bits & unfixed_pkg_bits[pkg_key]
                    if not cand_bits:
                        continue
                    eco, pkg = pkg_key
                    pm_s = pkg_mask_cache[pkg_key]
                    eco_has_reqs = eco in eco_has_reqs_set
                    reqs = pm_s[6][idx] if eco_has_reqs else ()
                    if not eco_has_reqs:
                        valid_bits = cand_bits
                    else:
                        dirty_mask = rev_fixed_pkg_bits.get(pkg_key, 0)
                        if reqs:
                            for v, _, _ in reqs:
                                fb = fixed_pkg_bits.get(v, 0)
                                if fb:
                                    dirty_mask |= fb
                        dirty_bits = cand_bits & dirty_mask
                        if not dirty_bits:
                            valid_bits = cand_bits
                        else:
                            valid_bits = cand_bits ^ dirty_bits
                            while dirty_bits:
                                lsb = dirty_bits & -dirty_bits
                                d_idx = lsb.bit_length() - 1
                                dirty_bits ^= lsb
                                if dep_ctx_by_idx[d_idx].is_single_valid(pkg_key, vk, reqs):
                                    valid_bits |= lsb
                    if not valid_bits:
                        continue
                    if valid_bits != member_bits:
                        cand_mask = pm_s[2][idx]
                        removed_bits = member_bits ^ valid_bits
                        if removed_bits.bit_count() < valid_bits.bit_count():
                            tot_h = cur_h
                            tot_t = cur_t
                            rb = removed_bits
                            if cand_mask == 0:
                                while rb:
                                    lsb = rb & -rb
                                    d_idx = lsb.bit_length() - 1
                                    rb ^= lsb
                                    th_d, tt_d = dep_ctx_by_idx[d_idx].open_totals_by_pkg[pkg_key]
                                    tot_h -= th_d
                                    tot_t -= tt_d
                            elif fleet_fast_same_gap:
                                uc_s = unit_cost_cache.get((pkg_key, fleet_single_gap))
                                if uc_s is None:
                                    uc_s = {}
                                    unit_cost_cache[(pkg_key, fleet_single_gap)] = uc_s
                                u = uc_s.get(cand_mask)
                                if u is None:
                                    u = _opened_mask_cost(cand_mask, self._advisories_by_pkg.get(pkg_key, ()), 1, fleet_single_gap, day)
                                    uc_s[cand_mask] = u
                                uh, ut = u
                                while rb:
                                    lsb = rb & -rb
                                    d_idx = lsb.bit_length() - 1
                                    rb ^= lsb
                                    th_d, tt_d = dep_ctx_by_idx[d_idx].open_totals_by_pkg[pkg_key]
                                    cr = dep_crit[d_idx]
                                    tot_h -= th_d - cr * uh
                                    tot_t -= tt_d - cr * ut
                            else:
                                while rb:
                                    lsb = rb & -rb
                                    d_idx = lsb.bit_length() - 1
                                    rb ^= lsb
                                    nh, nt, _ = dep_ctx_by_idx[d_idx].eval_mask(pkg_key, cand_mask)
                                    tot_h -= nh
                                    tot_t -= nt
                        else:
                            tot_h = 0
                            tot_t = 0
                            vb = valid_bits
                            if cand_mask == 0:
                                while vb:
                                    lsb = vb & -vb
                                    d_idx = lsb.bit_length() - 1
                                    vb ^= lsb
                                    th_d, tt_d = dep_ctx_by_idx[d_idx].open_totals_by_pkg[pkg_key]
                                    tot_h += th_d
                                    tot_t += tt_d
                            elif fleet_fast_same_gap:
                                uc_s = unit_cost_cache.get((pkg_key, fleet_single_gap))
                                if uc_s is None:
                                    uc_s = {}
                                    unit_cost_cache[(pkg_key, fleet_single_gap)] = uc_s
                                u = uc_s.get(cand_mask)
                                if u is None:
                                    u = _opened_mask_cost(cand_mask, self._advisories_by_pkg.get(pkg_key, ()), 1, fleet_single_gap, day)
                                    uc_s[cand_mask] = u
                                uh, ut = u
                                while vb:
                                    lsb = vb & -vb
                                    d_idx = lsb.bit_length() - 1
                                    vb ^= lsb
                                    th_d, tt_d = dep_ctx_by_idx[d_idx].open_totals_by_pkg[pkg_key]
                                    cr = dep_crit[d_idx]
                                    tot_h += th_d - cr * uh
                                    tot_t += tt_d - cr * ut
                            else:
                                while vb:
                                    lsb = vb & -vb
                                    d_idx = lsb.bit_length() - 1
                                    vb ^= lsb
                                    nh, nt, _ = dep_ctx_by_idx[d_idx].eval_mask(pkg_key, cand_mask)
                                    tot_h += nh
                                    tot_t += nt
                        first_dep = dep_order[(valid_bits & -valid_bits).bit_length() - 1]
                        new_pkey = _priority_key(tot_h, tot_t, cost, (0, eco, pkg, vs, first_dep))
                        if heap and new_pkey > heap[0][0]:
                            heapq.heappush(
                                heap,
                                (new_pkey, ("shared", pkg_key, idx, vk, vs, valid_bits, tot_h, tot_t)),
                            )
                            continue
                    unfixed_pkg_bits[pkg_key] &= ~valid_bits
                    if eco_has_reqs:
                        fixed_pkg_bits[pkg_key] = fixed_pkg_bits.get(pkg_key, 0) | valid_bits
                        if reqs:
                            for v, _, _ in reqs:
                                rev_fixed_pkg_bits[v] = rev_fixed_pkg_bits.get(v, 0) | valid_bits
                    pkg_rmap_s = rel_reqs_all.get(pkg_key) if eco_has_reqs else None
                    pkg_rmap_get = pkg_rmap_s.get if pkg_rmap_s else None
                    upg_append = upgrades.append
                    vb = valid_bits
                    while vb:
                        lsb = vb & -vb
                        d_idx = lsb.bit_length() - 1
                        vb ^= lsb
                        dep_id = dep_order[d_idx]
                        ctx_d = dep_ctx_by_idx[d_idx]
                        ctx_d.commit(pkg_key, vk, vs, reqs)
                        upg_append(
                            {
                                "deployment_id": dep_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": vs,
                            }
                        )
                        if pkg_rmap_get is not None:
                            exposed_d = ctx_d.exposed_pkgs
                            if exposed_d:
                                curr_d = ctx_d.curr
                                old_reqs = pkg_rmap_get(curr_d[pkg_key])
                                if old_reqs:
                                    if not lazy_sets_seeded:
                                        unb_d = unblocked_by_dep[d_idx]
                                        for v, intro, fixed in old_reqs:
                                            if v in exposed_d:
                                                if fixed is not None or (intro is not None and curr_d[v] < intro):
                                                    if unb_d is None:
                                                        unb_d = {v}
                                                        unblocked_by_dep[d_idx] = unb_d
                                                    else:
                                                        unb_d.add(v)
                                    else:
                                        infeas_d = ctx_d.infeasible_pkgs
                                        p1f_d = ctx_d.p1_fail
                                        efg_d = ctx_d.eco_fixed_gen
                                        ot_d = ctx_d.open_totals_by_pkg
                                        for v, intro, fixed in old_reqs:
                                            if v in exposed_d and v not in infeas_d:
                                                if fixed is not None or (intro is not None and curr_d[v] < intro):
                                                    qkey = (dep_id, v, 1)
                                                    if qkey not in lazy_in_heap:
                                                        eco_v = v[0]
                                                        pf = p1f_d.get(v)
                                                        if pf is None or pf[0] != efg_d.get(eco_v, 0) or 1 < pf[1]:
                                                            lazy_in_heap.add(qkey)
                                                            th_v, tt_v = ot_d[v]
                                                            heapq.heappush(
                                                                heap,
                                                                ((1, -th_v, -tt_v, 1, (1, dep_id, eco_v, v[1], 1)), ("lazy_set", dep_id, v, 1)),
                                                            )
                    if (pkg_key, vk) not in opened_shared:
                        record_opened_shared(pkg_key, idx, vk)
                        used_slots += 1
                elif kind == "seed_lazy_sets":
                    lazy_sets_seeded = True
                    for d_i, dep_id in enumerate(dep_order):
                        ctx_s = dep_ctx_by_idx[d_i]
                        exposed_s = ctx_s.exposed_pkgs
                        if not exposed_s:
                            continue
                        ecos_r = ctx_s.ecos_with_reqs
                        open_tot = ctx_s.open_totals_by_pkg
                        unb_s = unblocked_by_dep[d_i]
                        for pkg_key in exposed_s:
                            eco, pkg = pkg_key
                            if eco == "plain":
                                min_size = 1
                            elif unb_s is not None and pkg_key in unb_s:
                                min_size = 1
                            elif eco in ecos_r:
                                min_size = 2
                            else:
                                continue
                            lazy_add((dep_id, pkg_key, min_size))
                            tot_h, tot_t = open_tot[pkg_key]
                            heap_append(((1, -tot_h, -tot_t, 1, (1, dep_id, eco, pkg, min_size)), ("lazy_set", dep_id, pkg_key, min_size)))
                    heapq.heapify(heap)
                elif kind == "lazy_set":
                    _, dep_id, p_target, min_sz = payload
                    lazy_in_heap.discard((dep_id, p_target, min_sz))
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
                            (real_pkey, ("set", dep_id, p_target, ctx.eco_fixed_gen.get(eco, 0), cost, assign)),
                        )
                else:
                    _, dep_id, p_target, pushed_gen, _, assign = payload
                    ctx = ctxs[dep_id]
                    if p_target in ctx.fixed or p_target in ctx.infeasible_pkgs:
                        continue
                    eco = p_target[0]
                    if pushed_gen != ctx.eco_fixed_gen.get(eco, 0):
                        if not ctx.is_assign_still_valid(assign):
                            min_sz = 1 if eco == "plain" else 2
                            push_lazy_dep_pkg(dep_id, p_target, min_sz)
                            continue
                    actual_cost = 0
                    for pk, (_, vk, _) in assign.items():
                        if pk[0] == "plain" or (pk, vk) not in opened_shared:
                            actual_cost += 1
                    if actual_cost > rem_slots:
                        if rem_slots > 0:
                            min_sz = 1 if eco == "plain" else 2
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
                opened_keys = opened_shared_idxs.keys()
                for dep_id in dep_order:
                    ctx = ctxs[dep_id]
                    cand_pkgs = ctx.exposed_pkgs & opened_keys
                    if not cand_pkgs:
                        continue
                    dirty_ecos: set[str] | None = None
                    while cand_pkgs:
                        next_dirty: set[str] | None = None
                        for pkg_key in sorted(cand_pkgs):
                            if dirty_ecos is not None and pkg_key[0] not in dirty_ecos:
                                continue
                            if pkg_key in ctx.fixed or pkg_key in ctx.infeasible_pkgs:
                                continue
                            res = ctx._solve_shared_zero(
                                pkg_key,
                                opened_shared_idxs,
                                True,
                                1,
                                eco_shared_ver.get(pkg_key[0], 0),
                            )
                            if res is not None:
                                _, _, _, assign = res
                                commit_assign(dep_id, assign)
                                eco_c = pkg_key[0]
                                if next_dirty is None:
                                    next_dirty = {eco_c}
                                else:
                                    next_dirty.add(eco_c)
                        if next_dirty is None:
                            break
                        dirty_ecos = next_dirty
                        cand_pkgs = ctx.exposed_pkgs & opened_keys

            # Phase 2: Rule 4 completion when unused slots remain.
            # Build a heap of Rule-3-valid fallback upgrade sets (including negative
            # net delta) once and re-solve only deployments whose ecosystem state changed.
            p2_exact_fallback = False
            while used_slots < slots:
                rem_slots = slots - used_slots
                start_shared_n = len(opened_shared)
                fb_heap: list[tuple] = []
                any_p2_limit_hit = False
                for dep_id in sorted(ctxs):
                    ctx = ctxs[dep_id]
                    if not ctx.exposed_pkgs:
                        continue
                    for pkg_key in sorted(ctx.exposed_pkgs):
                        if pkg_key in ctx.infeasible_pkgs:
                            continue
                        eco = pkg_key[0]
                        ctx.last_hit_limit = False
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            opened_shared_idxs,
                            shared_pkg_ver,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                            eco_shared_ver=eco_shared_ver.get(eco, 0),
                            exact_unbounded=p2_exact_fallback,
                        )
                        if res is None:
                            if ctx.last_hit_limit:
                                any_p2_limit_hit = True
                            continue
                        cost, net_h, net_t, assign = res
                        pkey = _priority_key(
                            net_h,
                            net_t,
                            cost,
                            (len(assign), dep_id, eco, pkg_key[1]),
                        )
                        heapq.heappush(
                            fb_heap,
                            (pkey, dep_id, pkg_key, ctx.eco_fixed_gen.get(eco, 0), assign),
                        )
                if not fb_heap:
                    if any_p2_limit_hit and not p2_exact_fallback:
                        p2_exact_fallback = True
                        continue
                    break
                while fb_heap and used_slots < slots:
                    rem_slots = slots - used_slots
                    _, dep_id, pkg_key, pushed_gen, assign = heapq.heappop(fb_heap)
                    ctx = ctxs[dep_id]
                    if pkg_key in ctx.fixed or pkg_key in ctx.infeasible_pkgs:
                        continue
                    eco = pkg_key[0]
                    if pushed_gen != ctx.eco_fixed_gen.get(eco, 0) and not ctx.is_assign_still_valid(assign):
                        res = ctx.solve_upgrade_set(
                            pkg_key,
                            opened_shared,
                            opened_shared_idxs,
                            shared_pkg_ver,
                            max_cost=rem_slots,
                            require_positive=False,
                            min_size=1,
                            eco_shared_ver=eco_shared_ver.get(eco, 0),
                            exact_unbounded=p2_exact_fallback,
                        )
                        if res is not None:
                            cost, net_h, net_t, new_assign = res
                            pkey = _priority_key(
                                net_h,
                                net_t,
                                cost,
                                (len(new_assign), dep_id, eco, pkg_key[1]),
                            )
                            heapq.heappush(
                                fb_heap,
                                (pkey, dep_id, pkg_key, ctx.eco_fixed_gen.get(eco, 0), new_assign),
                            )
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
                            eco_shared_ver=eco_shared_ver.get(eco, 0),
                            exact_unbounded=p2_exact_fallback,
                        )
                        if res is not None:
                            cost, net_h, net_t, new_assign = res
                            pkey = _priority_key(
                                net_h,
                                net_t,
                                cost,
                                (len(new_assign), dep_id, eco, pkg_key[1]),
                            )
                            heapq.heappush(
                                fb_heap,
                                (pkey, dep_id, pkg_key, ctx.eco_fixed_gen.get(eco, 0), new_assign),
                            )
                        continue
                    commit_assign(dep_id, assign)
                if len(opened_shared) == start_shared_n:
                    if any_p2_limit_hit and not p2_exact_fallback and used_slots < slots:
                        p2_exact_fallback = True
                        continue
                    break

            upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))

        self._planned_days.add(day)
        self._record_acceptance(day)
        return {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    # -- read operations ---------------------------------------------------
    def get_deployment(self, deployment_id: str, as_of=None, known=None) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if as_of is None and known is None:
            return {"deployment": dep.to_dict()}
        target_day, known_val = self._parse_as_of_and_known(as_of, known)
        cutoff = None if known_val is None else self._known_cutoff(known_val)
        return {"deployment": dep.to_dict(target_day, cutoff)}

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
        known=None,
    ) -> dict:
        limit_val = _parse_limit(limit)
        after_key = _parse_after(after)
        eco_filter = _parse_ecosystem_filter(ecosystem)
        target_day, known_val = self._parse_as_of_and_known(as_of, known)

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

        cutoff = self._seq if known_val is None else self._known_cutoff(known_val)
        use_current = cutoff >= self._seq and target_day == self.day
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
                fix_by = exp.opened_day + _sla_days(adv.severity)
                is_exploited = adv.exploited_day is not None and adv.exploited_day <= target_day
                acc_until = self._accepted_until(dep_id, adv_id, target_day, cutoff)
                overdue = False if acc_until is not None else (target_day > fix_by)
                items.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": dep.packages[adv.pkg_key][0],
                        "via": list(dep.via_map.get(adv.pkg_key, ())),
                        "opened_day": exp.opened_day,
                        "fix_by": fix_by,
                        "exploited": is_exploited,
                        "overdue": overdue,
                        "accepted_until": acc_until,
                    }
                )
            return {"exposures": items, "has_more": has_more}

        # Historical `as_of` and/or bitemporal `known` query.
        dirty_deps = self._dirty_deps_for_known(target_day, cutoff)
        scan_cutoff = None if cutoff >= self._seq else cutoff
        search_deps = self._deployments.keys() if dep_ids is None else dep_ids
        records: list[tuple[str, str, _Exposure]] = []
        for d_id in search_deps:
            hist = (
                self._get_dep_history_at_cutoff(d_id, cutoff)
                if d_id in dirty_deps
                else self._dep_exposure_history[d_id]
            )
            for exp in hist:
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
                _, pkgs, via_map = self._deployments[dep_id].scan_on(target_day, scan_cutoff)
                cached_scan = (pkgs, via_map)
                scan_cache[dep_id] = cached_scan
            pkgs, via_map = cached_scan
            adv = self._advisories[adv_id]
            sev = adv.severity_at(target_day, scan_cutoff)
            fix_by = exp.opened_day + _sla_days(sev)
            is_exploited = (
                adv.exploited_day is not None
                and adv.exploited_seq < cutoff
                and adv.exploited_day <= target_day
            )
            acc_until = self._accepted_until(dep_id, adv_id, target_day, cutoff)
            overdue = False if acc_until is not None else (target_day > fix_by)
            items.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": adv.ecosystem,
                    "package": adv.package,
                    "version": pkgs[adv.pkg_key][0],
                    "via": list(via_map.get(adv.pkg_key, ())),
                    "opened_day": exp.opened_day,
                    "fix_by": fix_by,
                    "exploited": is_exploited,
                    "overdue": overdue,
                    "accepted_until": acc_until,
                }
            )
        return {"exposures": items, "has_more": has_more}

    def summary(self, as_of=None, known=None) -> dict:
        target_day, known_val = self._parse_as_of_and_known(as_of, known)
        cutoff = self._seq if known_val is None else self._known_cutoff(known_val)
        use_current = cutoff >= self._seq and target_day == self.day
        if use_current:
            open_count = len(self._open_exposures)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for (dep_id, adv_id), exp in self._open_exposures.items():
                dep = self._deployments[dep_id]
                adv = self._advisories[adv_id]
                sev = adv.severity
                fix_by = exp.opened_day + _sla_days(sev)
                is_exploited = adv.exploited_day is not None and adv.exploited_day <= target_day
                acc_until = self._accepted_until(dep_id, adv_id, target_day, cutoff)
                is_overdue = False if acc_until is not None else (target_day > fix_by)
                if is_overdue:
                    overdue_count += 1
                if is_exploited:
                    exploited_count += 1
                if acc_until is None:
                    w = dep.criticality * sev
                    if is_exploited:
                        w *= 10
                    if is_overdue:
                        w *= 5
                    risk += w
            return {
                "day": target_day,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }

        dirty_deps = self._dirty_deps_for_known(target_day, cutoff)
        hist_cutoff = None if cutoff >= self._seq else cutoff
        adv_info_cache: dict[str, tuple[int, int, bool]] = {}
        open_count = 0
        overdue_count = 0
        exploited_count = 0
        risk = 0
        for dep_id, dep in self._deployments.items():
            hist = (
                self._get_dep_history_at_cutoff(dep_id, cutoff)
                if dep_id in dirty_deps
                else self._dep_exposure_history[dep_id]
            )
            if not hist:
                continue
            crit: int | None = None
            for exp in hist:
                if not exp.is_open_on(target_day):
                    continue
                if crit is None:
                    crit = dep.criticality_on(target_day, hist_cutoff)
                adv_id = exp.advisory_id
                info = adv_info_cache.get(adv_id)
                if info is None:
                    adv = self._advisories[adv_id]
                    sev = adv.severity_at(target_day, hist_cutoff)
                    sla = _sla_days(sev)
                    is_exp = (
                        adv.exploited_day is not None
                        and adv.exploited_seq < cutoff
                        and adv.exploited_day <= target_day
                    )
                    info = (sev, sla, is_exp)
                    adv_info_cache[adv_id] = info
                sev, sla, is_exploited = info
                fix_by = exp.opened_day + sla
                acc_until = self._accepted_until(dep_id, adv_id, target_day, cutoff)
                is_overdue = False if acc_until is not None else (target_day > fix_by)
                open_count += 1
                if is_overdue:
                    overdue_count += 1
                if is_exploited:
                    exploited_count += 1
                if acc_until is None:
                    w = crit * sev
                    if is_exploited:
                        w *= 10
                    if is_overdue:
                        w *= 5
                    risk += w
        return {
            "day": target_day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": risk,
        }
