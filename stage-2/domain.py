"""Pure in-memory domain logic for the Exposure Stage-2 service.

No I/O, no HTTP, no clock or randomness. All operations are deterministic and
atomic (on ApiError no state is mutated), and all risk/weight arithmetic uses
exact Python integers.

Stage-2 additions over Stage-1:
- Every package is qualified by its ecosystem (`plain`, `wren`, `heron`, `crane`),
  keyed internally as `(ecosystem, package)` so version keys of different
  ecosystems are never compared.
- Version equality and ordering follow each ecosystem's rules via
  `validation.parse_version`, while records retain the original text written by
  the originating request (release text for releases/yanks/upgrades, scan text
  for deployments/exposures, published text for advisory ranges).
- Feed can yank releases (`yank(body)`); yanked releases remain valid in scans
  but are excluded from future plans.
- Teams (own deployments) and ops can freeze deployments over inclusive day
  ranges (`freeze(body, team_id=None)`); frozen deployments receive no upgrades
  in plans on frozen days.
- Plans share one slot across all deployments upgraded to the same `(ecosystem,
  package, version)` for non-`plain` ecosystems, while each `plain` upgrade
  consumes one slot of its own. Rules 3 and 4 count slots.
- Stage-1 replay compatibility: bodies without `"ecosystem"` default to `"plain"`.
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

_LIMIT_RE = re.compile(r"[0-9]+")
_HORIZON_CAP = 30


def _sla_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


class _Deployment:
    __slots__ = (
        "deployment_id",
        "team_id",
        "criticality",
        "crit_history",
        "windows",
        "window_set",
        "packages",
        "freezes",
        "last_scan_day",
    )

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        # Monotonic (day, criticality) history for exact day-indexed weight lookup.
        self.crit_history: list[tuple[int, int]] = [(0, criticality)]
        self.windows: list[int] = list(windows)
        self.window_set: frozenset[int] = frozenset(windows)
        # (ecosystem, package) -> (version_str, version_key)
        self.packages: dict[tuple[str, str], tuple[str, tuple]] = {}
        # Inclusive freeze intervals (from_day, until_day).
        self.freezes: list[tuple[int, int]] = []
        self.last_scan_day: int | None = None

    def criticality_on(self, day: int) -> int:
        hist = self.crit_history
        if day >= hist[-1][0]:
            return hist[-1][1]
        lo, hi = 0, len(hist) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if hist[mid][0] <= day:
                lo = mid
            else:
                hi = mid - 1
        return hist[lo][1]

    def set_criticality(self, day: int, criticality: int) -> None:
        self.criticality = criticality
        if self.crit_history[-1][0] == day:
            self.crit_history[-1] = (day, criticality)
        else:
            self.crit_history.append((day, criticality))

    def set_windows(self, windows: list[int]) -> None:
        self.windows = list(windows)
        self.window_set = frozenset(windows)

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

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": self.packages[(eco, pkg)][0],
                }
                for eco, pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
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
    __slots__ = ("deployment_id", "advisory_id", "opened_day", "fix_by")

    def __init__(self, deployment_id: str, advisory_id: str, opened_day: int, fix_by: int):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.opened_day = opened_day
        self.fix_by = fix_by


class _DepPkgWork:
    __slots__ = (
        "dep_id",
        "crit",
        "gap",
        "first_newer",
        "curr_open_mask",
        "open_scored",
        "total_open_today",
        "total_open_horizon",
    )

    def __init__(
        self,
        dep_id: str,
        crit: int,
        gap: int,
        first_newer: int,
        curr_open_mask: int,
        open_scored: list[tuple[int, int, int]],
        total_open_today: int,
        total_open_horizon: int,
    ):
        self.dep_id = dep_id
        self.crit = crit
        self.gap = gap
        self.first_newer = first_newer
        self.curr_open_mask = curr_open_mask
        self.open_scored = open_scored
        self.total_open_today = total_open_today
        self.total_open_horizon = total_open_horizon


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


def _eval_dep_target(
    work: _DepPkgWork,
    idx: int,
    cand_mask: int,
    advs: list[_Advisory],
    day: int,
) -> tuple[int, int] | None:
    """Return (net_horizon_score, today_delta) for upgrading `work` to `idx`, or None."""
    if idx < work.first_newer:
        return None
    closed_mask = work.curr_open_mask & ~cand_mask
    if closed_mask == 0:
        return None

    if cand_mask == 0:
        return (work.total_open_horizon, work.total_open_today)

    saved_horizon = 0
    saved_today = 0
    for bit, today_w, h_score in work.open_scored:
        if closed_mask & bit:
            saved_horizon += h_score
            saved_today += today_w

    opened_mask = cand_mask & ~work.curr_open_mask
    opened_horizon = 0
    opened_today = 0
    m = opened_mask
    crit = work.crit
    gap = work.gap
    while m:
        lsb = m & -m
        adv = advs[lsb.bit_length() - 1]
        exp_mult = 10 if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
        opened_today += crit * adv.severity * exp_mult
        opened_horizon += _horizon_score(crit, adv, day + _sla_days(adv.severity), day, gap)
        m ^= lsb

    return (saved_horizon - opened_horizon, saved_today - opened_today)


def _parse_limit(limit) -> int:
    if limit is None:
        return 100
    if isinstance(limit, int) and not isinstance(limit, bool):
        val = limit
    elif isinstance(limit, str) and _LIMIT_RE.fullmatch(limit) is not None:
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


class Domain:
    """Pure deterministic domain state for Exposure Stage 2."""

    def __init__(self):
        self.day: int = 0
        self._teams: set[str] = set()
        self._deployments: dict[str, _Deployment] = {}
        self._team_deps: dict[str, list[str]] = {}
        self._deps_by_pkg: dict[tuple[str, str], set[str]] = {}

        # Releases indexed by (ecosystem, package).
        # _releases_by_pkg[pkg_key][ver_key] = original_released_version_str
        self._releases_by_pkg: dict[tuple[str, str], dict[tuple, str]] = {}
        self._pkg_releases: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
        self._pkg_release_keys: dict[tuple[str, str], list[tuple]] = {}
        # Yanked version keys per (ecosystem, package).
        self._yanked_by_pkg: dict[tuple[str, str], set[tuple]] = {}

        # Advisories indexed by id and by (ecosystem, package).
        self._advisories: dict[str, _Advisory] = {}
        self._advisories_by_pkg: dict[tuple[str, str], list[_Advisory]] = {}

        # Open exposures keyed by (deployment_id, advisory_id) plus per-deployment index.
        self._open_exposures: dict[tuple[str, str], _Exposure] = {}
        self._dep_exposures: dict[str, set[str]] = {}

        # Days that already have a plan.
        self._planned_days: set[int] = set()

        # Per-(ecosystem, package) bitmask cache for non-yanked releases;
        # invalidated on release, advisory, or yank.
        self._pkg_mask_cache: dict[tuple[str, str], tuple] = {}

    def reset(self, cfg: dict) -> None:
        self.day = 0
        self._teams = {t["team_id"] for t in cfg["teams"]}
        self._deployments = {}
        self._team_deps = {tid: [] for tid in self._teams}
        self._deps_by_pkg = {}
        self._releases_by_pkg = {}
        self._pkg_releases = {}
        self._pkg_release_keys = {}
        self._yanked_by_pkg = {}
        self._advisories = {}
        self._advisories_by_pkg = {}
        self._open_exposures = {}
        self._dep_exposures = {}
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

    # -- state-changing operations -----------------------------------------
    def release(self, body: dict) -> dict:
        eco = body.get("ecosystem", "plain")
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        pkg_key = (eco, pkg)
        ver_key = validation.parse_version(eco, ver)

        pkg_map = self._releases_by_pkg.get(pkg_key)
        if pkg_map is not None and ver_key in pkg_map:
            raise ApiError(409, "already_released", f"release {eco} {pkg}@{ver} already exists")

        if pkg_map is None:
            pkg_map = {}
            self._releases_by_pkg[pkg_key] = pkg_map
        pkg_map[ver_key] = ver

        rel_list = self._pkg_releases.setdefault(pkg_key, [])
        key_list = self._pkg_release_keys.setdefault(pkg_key, [])
        idx = bisect_left(key_list, ver_key)
        key_list.insert(idx, ver_key)
        rel_list.insert(idx, (ver_key, ver))
        self._pkg_mask_cache.pop(pkg_key, None)
        self.day = max(self.day, day)
        return {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}}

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
                self._open_exposures[(dep_id, adv_id)] = _Exposure(
                    deployment_id=dep_id,
                    advisory_id=adv_id,
                    opened_day=day,
                    fix_by=day + sla,
                )
                self._dep_exposures[dep_id].add(adv_id)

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

        dep.packages = parsed_pkgs
        dep.last_scan_day = day

        # Reconcile exposures for this deployment: keep continuously exposed ones
        # with their original opened_day/fix_by, close non-matching, open new ones.
        now_matching: set[str] = set()
        for pkg_key, (_, ver_key) in parsed_pkgs.items():
            for adv in self._advisories_by_pkg.get(pkg_key, ()):
                if adv.matches(ver_key):
                    now_matching.add(adv.advisory_id)

        prev_open = self._dep_exposures[deployment_id]
        for adv_id in prev_open - now_matching:
            del self._open_exposures[(deployment_id, adv_id)]
        for adv_id in now_matching - prev_open:
            adv = self._advisories[adv_id]
            self._open_exposures[(deployment_id, adv_id)] = _Exposure(
                deployment_id=deployment_id,
                advisory_id=adv_id,
                opened_day=day,
                fix_by=day + _sla_days(adv.severity),
            )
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
            dep.set_windows(body["windows"])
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
        seen_masks: set[int] = set()
        distinct_newest: list[tuple[int, int]] = []
        for i in range(n - 1, -1, -1):
            m = masks[i]
            if m == 0 and max_clean_idx == -1:
                max_clean_idx = i
            if m not in seen_masks:
                seen_masks.add(m)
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

            # Per-package work lists for eligible (in-window, non-frozen) deployments.
            # plain packages consume 1 slot per upgrade; non-plain packages share 1 slot
            # across all deployments upgraded to the same (pkg_key, release_idx).
            plain_positive: list[tuple] = []
            plain_negative: list[tuple] = []
            non_plain_by_pkg: dict[tuple[str, str], list[_DepPkgWork]] = {}

            for dep_id, adv_ids in self._dep_exposures.items():
                if not adv_ids:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set or dep.is_frozen(day):
                    continue

                by_pkg: dict[tuple[str, str], list[tuple[_Advisory, _Exposure]]] = {}
                for adv_id in adv_ids:
                    adv = self._advisories[adv_id]
                    exp = self._open_exposures[(dep_id, adv_id)]
                    by_pkg.setdefault(adv.pkg_key, []).append((adv, exp))

                gap = dep.next_opportunity_gap(day)
                crit = dep.criticality_on(day)

                for pkg_key, open_items in by_pkg.items():
                    (
                        active_releases,
                        active_keys,
                        _,
                        max_clean_idx,
                        distinct_newest,
                        adv_index,
                    ) = self._get_pkg_masks(pkg_key)
                    if not active_keys:
                        continue
                    _, curr_ver_key = dep.packages[pkg_key]
                    first_newer = bisect_right(active_keys, curr_ver_key)
                    if first_newer >= len(active_keys):
                        continue

                    curr_open_mask = 0
                    open_scored: list[tuple[int, int, int]] = []
                    total_open_today = 0
                    total_open_horizon = 0
                    for adv, exp in open_items:
                        bit = 1 << adv_index[adv.advisory_id]
                        curr_open_mask |= bit
                        today_w = _exposure_weight(crit, adv, exp, day)
                        h_score = _horizon_score(crit, adv, exp.fix_by, day, gap)
                        open_scored.append((bit, today_w, h_score))
                        total_open_today += today_w
                        total_open_horizon += h_score

                    work = _DepPkgWork(
                        dep_id=dep_id,
                        crit=crit,
                        gap=gap,
                        first_newer=first_newer,
                        curr_open_mask=curr_open_mask,
                        open_scored=open_scored,
                        total_open_today=total_open_today,
                        total_open_horizon=total_open_horizon,
                    )

                    eco, pkg = pkg_key
                    if eco == "plain":
                        if max_clean_idx >= first_newer:
                            plain_positive.append(
                                (
                                    total_open_horizon,
                                    total_open_today,
                                    dep_id,
                                    pkg_key,
                                    max_clean_idx,
                                    active_releases[max_clean_idx][1],
                                )
                            )
                            continue
                        advs = self._advisories_by_pkg[pkg_key]
                        best_rank = None
                        best_choice = None
                        for idx, cand_mask in distinct_newest:
                            if idx < first_newer:
                                break
                            ev = _eval_dep_target(work, idx, cand_mask, advs, day)
                            if ev is None:
                                continue
                            net_score, today_delta = ev
                            rank = (net_score, today_delta, -cand_mask.bit_count(), idx)
                            if best_rank is None or rank > best_rank:
                                best_rank = rank
                                best_choice = (
                                    net_score,
                                    today_delta,
                                    dep_id,
                                    pkg_key,
                                    idx,
                                    active_releases[idx][1],
                                )
                        if best_choice is not None:
                            if best_choice[0] > 0 or (
                                best_choice[0] == 0 and best_choice[1] >= 0
                            ):
                                plain_positive.append(best_choice)
                            else:
                                plain_negative.append(best_choice)
                    else:
                        non_plain_by_pkg.setdefault(pkg_key, []).append(work)

            # Phase 1: Max-heap greedy over all non-negative-net-score slot actions.
            # Heap tuple:
            # (-total_net, -total_today, kind_ord, eco, pkg, ver_str, dep_key, payload)
            heap: list[tuple] = []
            for net_score, today_delta, dep_id, pkg_key, idx, ver_str in plain_positive:
                eco, pkg = pkg_key
                heapq.heappush(
                    heap,
                    (
                        -net_score,
                        -today_delta,
                        0,
                        eco,
                        pkg,
                        ver_str,
                        dep_id,
                        ("plain", dep_id, pkg_key, ver_str),
                    ),
                )

            pkg_gen: dict[tuple[str, str], int] = {}

            def push_non_plain(pkg_key: tuple[str, str], works: list[_DepPkgWork], gen: int):
                (
                    active_releases,
                    _,
                    _,
                    max_clean_idx,
                    distinct_newest,
                    _,
                ) = self._get_pkg_masks(pkg_key)
                advs = self._advisories_by_pkg[pkg_key]
                eco, pkg = pkg_key

                # Fast path: max_clean_idx is newer than every unassigned deployment on pkg_key,
                # so it dominates every other release on pkg_key in a single shared slot.
                if max_clean_idx >= 0 and all(w.first_newer <= max_clean_idx for w in works):
                    tot_net = sum(w.total_open_horizon for w in works)
                    tot_today = sum(w.total_open_today for w in works)
                    ver_str = active_releases[max_clean_idx][1]
                    members = sorted(w.dep_id for w in works)
                    heapq.heappush(
                        heap,
                        (
                            -tot_net,
                            -tot_today,
                            0,
                            eco,
                            pkg,
                            ver_str,
                            members[0],
                            ("shared", pkg_key, max_clean_idx, ver_str, gen, members),
                        ),
                    )
                    return

                for idx, cand_mask in distinct_newest:
                    tot_net = 0
                    tot_today = 0
                    members: list[str] = []
                    for w in works:
                        ev = _eval_dep_target(w, idx, cand_mask, advs, day)
                        if ev is None:
                            continue
                        net_s, today_d = ev
                        if net_s > 0 or (net_s == 0 and today_d >= 0):
                            tot_net += net_s
                            tot_today += today_d
                            members.append(w.dep_id)
                    if members:
                        members.sort()
                        ver_str = active_releases[idx][1]
                        heapq.heappush(
                            heap,
                            (
                                -tot_net,
                                -tot_today,
                                cand_mask.bit_count(),
                                eco,
                                pkg,
                                ver_str,
                                members[0],
                                ("shared", pkg_key, idx, ver_str, gen, members),
                            ),
                        )

            for pkg_key, works in non_plain_by_pkg.items():
                pkg_gen[pkg_key] = 0
                push_non_plain(pkg_key, works, 0)

            used_slots = 0
            assigned: set[tuple[str, tuple[str, str]]] = set()
            opened_shared: set[tuple[tuple[str, str], int]] = set()

            while used_slots < slots and heap:
                _, _, _, _, _, _, _, payload = heapq.heappop(heap)
                if payload[0] == "plain":
                    _, dep_id, pkg_key, ver_str = payload
                    eco, pkg = pkg_key
                    upgrades.append(
                        {
                            "deployment_id": dep_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver_str,
                        }
                    )
                    assigned.add((dep_id, pkg_key))
                    used_slots += 1
                else:
                    _, pkg_key, idx, ver_str, gen, members = payload
                    if gen != pkg_gen[pkg_key]:
                        continue
                    eco, pkg = pkg_key
                    for dep_id in members:
                        upgrades.append(
                            {
                                "deployment_id": dep_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver_str,
                            }
                        )
                        assigned.add((dep_id, pkg_key))
                    opened_shared.add((pkg_key, idx))
                    used_slots += 1
                    new_gen = gen + 1
                    pkg_gen[pkg_key] = new_gen
                    remaining = [
                        w for w in non_plain_by_pkg[pkg_key] if (w.dep_id, pkg_key) not in assigned
                    ]
                    non_plain_by_pkg[pkg_key] = remaining
                    if remaining:
                        push_non_plain(pkg_key, remaining, new_gen)

            # Phase 2: Rule 4 completion if unused slots remain.
            # Every unassigned (dep_id, pkg_key) that still has a legal upgrade closing
            # an open exposure (including negative net delta) must be considered until
            # either used_slots == slots or no further legal closing upgrade exists.
            if used_slots < slots:
                fallback: list[tuple] = list(plain_negative)
                for pkg_key, works in non_plain_by_pkg.items():
                    if not works:
                        continue
                    (
                        active_releases,
                        _,
                        _,
                        _,
                        distinct_newest,
                        _,
                    ) = self._get_pkg_masks(pkg_key)
                    advs = self._advisories_by_pkg[pkg_key]
                    for w in works:
                        if (w.dep_id, pkg_key) in assigned:
                            continue
                        best_rank = None
                        best_choice = None
                        for idx, cand_mask in distinct_newest:
                            if idx < w.first_newer:
                                break
                            ev = _eval_dep_target(w, idx, cand_mask, advs, day)
                            if ev is None:
                                continue
                            net_s, today_d = ev
                            rank = (net_s, today_d, -cand_mask.bit_count(), idx)
                            if best_rank is None or rank > best_rank:
                                best_rank = rank
                                best_choice = (
                                    net_s,
                                    today_d,
                                    w.dep_id,
                                    pkg_key,
                                    idx,
                                    active_releases[idx][1],
                                )
                        if best_choice is not None:
                            fallback.append(best_choice)

                # Highest (least-negative) net score first; deterministic tie-break.
                fallback.sort(key=lambda c: (-c[0], -c[1], c[2], c[3][0], c[3][1]))
                for _, _, dep_id, pkg_key, idx, ver_str in fallback:
                    if used_slots >= slots:
                        break
                    if (dep_id, pkg_key) in assigned:
                        continue
                    eco, pkg = pkg_key
                    upgrades.append(
                        {
                            "deployment_id": dep_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver_str,
                        }
                    )
                    assigned.add((dep_id, pkg_key))
                    if eco == "plain":
                        used_slots += 1
                    elif (pkg_key, idx) not in opened_shared:
                        opened_shared.add((pkg_key, idx))
                        used_slots += 1

        self._planned_days.add(day)
        self.day = max(self.day, day)
        return {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    # -- read operations ---------------------------------------------------
    def get_deployment(self, deployment_id: str) -> dict:
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        return {"deployment": dep.to_dict()}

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
    ) -> dict:
        limit_val = _parse_limit(limit)
        after_key = _parse_after(after)
        eco_filter = _parse_ecosystem_filter(ecosystem)

        if deployment_id is not None:
            if not isinstance(deployment_id, str) or deployment_id not in self._deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            dep = self._deployments[deployment_id]
            if team_id is not None and dep.team_id != team_id:
                raise ApiError(404, "not_found", "unknown deployment")
            pairs = [(deployment_id, adv_id) for adv_id in self._dep_exposures[deployment_id]]
        elif team_id is not None:
            pairs = []
            for dep_id in self._team_deps.get(team_id, ()):
                for adv_id in self._dep_exposures[dep_id]:
                    pairs.append((dep_id, adv_id))
        else:
            pairs = list(self._open_exposures.keys())

        if eco_filter is not None:
            pairs = [p for p in pairs if self._advisories[p[1]].ecosystem == eco_filter]
        if after_key is not None:
            pairs = [p for p in pairs if p > after_key]
        pairs.sort()

        has_more = len(pairs) > limit_val
        page = pairs[:limit_val]
        now = self.day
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
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                    "exploited": adv.exploited_day is not None,
                    "overdue": now > exp.fix_by,
                }
            )
        return {"exposures": items, "has_more": has_more}

    def summary(self) -> dict:
        now = self.day
        open_count = len(self._open_exposures)
        overdue_count = 0
        exploited_count = 0
        risk = 0
        for (dep_id, adv_id), exp in self._open_exposures.items():
            dep = self._deployments[dep_id]
            adv = self._advisories[adv_id]
            if now > exp.fix_by:
                overdue_count += 1
            if adv.exploited_day is not None:
                exploited_count += 1
            risk += _exposure_weight(dep.criticality_on(now), adv, exp, now)
        return {
            "day": now,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": risk,
        }
