"""Pure in-memory domain logic for the Exposure Stage-1 service.

No I/O, no HTTP, no clock or randomness. All operations are deterministic and
atomic (on ApiError no state is mutated), and all risk/weight arithmetic uses
exact Python integers.
"""

from bisect import bisect_left, bisect_right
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
        # pkg_name -> (version_str, version_tuple)
        self.packages: dict[str, tuple[str, tuple[int, int, int]]] = {}
        self.last_scan_day: int | None = None

    def criticality_on(self, day: int) -> int:
        hist = self.crit_history
        if day >= hist[-1][0]:
            return hist[-1][1]
        # Binary search for rightmost entry with entry_day <= day.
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

    def next_window_gap(self, day: int) -> int:
        """Days until the deployment's next maintenance window (1..7)."""
        ws = self.window_set
        for k in range(1, 8):
            if (day + k) % 7 in ws:
                return k
        return 7  # pragma: no cover (windows is always non-empty)

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"package": pkg, "version": self.packages[pkg][0]}
                for pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


class _Advisory:
    __slots__ = (
        "advisory_id",
        "package",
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
        package: str,
        ranges: list[dict],
        severity: int,
        likelihood: int,
        published_day: int,
    ):
        self.advisory_id = advisory_id
        self.package = package
        self.ranges = [dict(r) for r in ranges]
        self.parsed_ranges = [
            (
                None if r["introduced"] is None else validation.parse_version(r["introduced"]),
                None if r["fixed"] is None else validation.parse_version(r["fixed"]),
            )
            for r in ranges
        ]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day: int | None = None

    def matches(self, version_tuple: tuple[int, int, int]) -> bool:
        for intro, fixed in self.parsed_ranges:
            if (intro is None or version_tuple >= intro) and (
                fixed is None or version_tuple < fixed
            ):
                return True
        return False

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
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


def _exposure_weight(crit: int, adv: _Advisory, exp: _Exposure, day: int) -> int:
    exp_mult = 10 if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
    over_mult = 5 if day > exp.fix_by else 1
    return crit * adv.severity * exp_mult * over_mult


def _horizon_score_open(crit: int, adv: _Advisory, exp: _Exposure, day: int, gap: int) -> int:
    """Exact integer score of keeping an open exposure over [day, day + gap - 1].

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
    first_over = exp.fix_by + 1
    end = day + gap
    if first_over <= day:
        overdue_days = gap
    elif first_over >= end:
        overdue_days = 0
    else:
        overdue_days = end - first_over
    normal_days = gap - overdue_days
    return base * (normal_days + 5 * overdue_days)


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


class Domain:
    """Pure deterministic domain state for Exposure Stage 1."""

    def __init__(self):
        self.day: int = 0
        self._teams: set[str] = set()
        self._deployments: dict[str, _Deployment] = {}
        self._team_deps: dict[str, list[str]] = {}
        self._deps_by_pkg: dict[str, set[str]] = {}

        # Releases indexed by package (sorted ascending by version tuple).
        self._releases_set: set[tuple[str, str]] = set()
        self._pkg_releases: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self._pkg_release_tuples: dict[str, list[tuple[int, int, int]]] = {}

        # Advisories indexed by id and by package.
        self._advisories: dict[str, _Advisory] = {}
        self._advisories_by_pkg: dict[str, list[_Advisory]] = {}

        # Open exposures keyed by (deployment_id, advisory_id) plus per-deployment index.
        self._open_exposures: dict[tuple[str, str], _Exposure] = {}
        self._dep_exposures: dict[str, set[str]] = {}

        # Days that already have a plan.
        self._planned_days: set[int] = set()

        # Per-package bitmask cache for fast optimal planning; invalidated on release/advisory.
        self._pkg_mask_cache: dict[str, tuple] = {}

    def reset(self, cfg: dict) -> None:
        self.day = 0
        self._teams = {t["team_id"] for t in cfg["teams"]}
        self._deployments = {}
        self._team_deps = {tid: [] for tid in self._teams}
        self._deps_by_pkg = {}
        self._releases_set = set()
        self._pkg_releases = {}
        self._pkg_release_tuples = {}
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
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        key = (pkg, ver)
        if key in self._releases_set:
            raise ApiError(409, "already_released", f"release {pkg}@{ver} already exists")
        ver_tuple = validation.parse_version(ver)
        self._releases_set.add(key)
        rel_list = self._pkg_releases.setdefault(pkg, [])
        tup_list = self._pkg_release_tuples.setdefault(pkg, [])
        idx = bisect_left(tup_list, ver_tuple)
        tup_list.insert(idx, ver_tuple)
        rel_list.insert(idx, (ver_tuple, ver))
        self._pkg_mask_cache.pop(pkg, None)
        self.day = max(self.day, day)
        return {"release": {"package": pkg, "version": ver, "day": day}}

    def advisory(self, body: dict) -> dict:
        adv_id = body["advisory_id"]
        if adv_id in self._advisories:
            raise ApiError(409, "already_exists", f"advisory {adv_id} already exists")
        day = body["day"]
        adv = _Advisory(
            advisory_id=adv_id,
            package=body["package"],
            ranges=body["ranges"],
            severity=body["severity"],
            likelihood=body["likelihood"],
            published_day=day,
        )
        self._advisories[adv_id] = adv
        self._advisories_by_pkg.setdefault(adv.package, []).append(adv)
        self._pkg_mask_cache.pop(adv.package, None)

        # Open exposures for all deployments currently running this package in-range.
        sla = _sla_days(adv.severity)
        for dep_id in self._deps_by_pkg.get(adv.package, ()):
            dep = self._deployments[dep_id]
            ver_tuple = dep.packages[adv.package][1]
            if adv.matches(ver_tuple):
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
        # Atomicity: verify every package@version is released before mutating anything.
        parsed_pkgs: dict[str, tuple[str, tuple[int, int, int]]] = {}
        for item in body["packages"]:
            pkg = item["package"]
            ver = item["version"]
            if (pkg, ver) not in self._releases_set:
                raise ApiError(409, "unknown_release", f"unknown release {pkg}@{ver}")
            parsed_pkgs[pkg] = (ver, validation.parse_version(ver))

        day = body["day"]
        old_pkgs = dep.packages
        for pkg in old_pkgs:
            if pkg not in parsed_pkgs:
                s = self._deps_by_pkg.get(pkg)
                if s is not None:
                    s.discard(deployment_id)
        for pkg in parsed_pkgs:
            if pkg not in old_pkgs:
                self._deps_by_pkg.setdefault(pkg, set()).add(deployment_id)

        dep.packages = parsed_pkgs
        dep.last_scan_day = day

        # Reconcile exposures for this deployment: keep continuously exposed ones
        # with their original opened_day/fix_by, close non-matching, open new ones.
        now_matching: set[str] = set()
        for pkg, (_, ver_tuple) in parsed_pkgs.items():
            for adv in self._advisories_by_pkg.get(pkg, ()):
                if adv.matches(ver_tuple):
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

    def _get_pkg_masks(self, pkg: str) -> tuple:
        cached = self._pkg_mask_cache.get(pkg)
        if cached is not None:
            return cached
        ver_tuples = self._pkg_release_tuples.get(pkg, [])
        advs = self._advisories_by_pkg.get(pkg, [])
        n = len(ver_tuples)
        masks = [0] * n
        adv_index: dict[str, int] = {}
        for bit_idx, adv in enumerate(advs):
            adv_index[adv.advisory_id] = bit_idx
            bit = 1 << bit_idx
            for intro, fixed in adv.parsed_ranges:
                lo = 0 if intro is None else bisect_left(ver_tuples, intro)
                hi = n if fixed is None else bisect_left(ver_tuples, fixed)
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
        result = (masks, max_clean_idx, distinct_newest, adv_index)
        self._pkg_mask_cache[pkg] = result
        return result

    def plan(self, body: dict) -> dict:
        day = body["day"]
        slots = body["slots"]
        if day in self._planned_days:
            raise ApiError(409, "already_planned", f"plan already exists for day {day}")

        upgrades: list[dict] = []
        if slots > 0:
            dow = day % 7
            # Each entry: (net_horizon_score, today_delta, dep_id, pkg, version_str)
            candidates: list[tuple[int, int, str, str, str]] = []

            for dep_id, adv_ids in self._dep_exposures.items():
                if not adv_ids:
                    continue
                dep = self._deployments[dep_id]
                if dow not in dep.window_set:
                    continue

                by_pkg: dict[str, list[tuple[_Advisory, _Exposure]]] = {}
                for adv_id in adv_ids:
                    adv = self._advisories[adv_id]
                    exp = self._open_exposures[(dep_id, adv_id)]
                    by_pkg.setdefault(adv.package, []).append((adv, exp))

                gap = dep.next_window_gap(day)
                crit = dep.criticality_on(day)

                for pkg, open_items in by_pkg.items():
                    ver_tuples = self._pkg_release_tuples.get(pkg)
                    if not ver_tuples:
                        continue
                    _, curr_ver_tuple = dep.packages[pkg]
                    first_newer = bisect_right(ver_tuples, curr_ver_tuple)
                    if first_newer >= len(ver_tuples):
                        continue

                    releases = self._pkg_releases[pkg]
                    advs = self._advisories_by_pkg[pkg]
                    _, max_clean_idx, distinct_newest, adv_index = self._get_pkg_masks(pkg)

                    curr_open_mask = 0
                    open_scored: list[tuple[int, int, int]] = []
                    total_open_today = 0
                    total_open_horizon = 0
                    for adv, exp in open_items:
                        bit = 1 << adv_index[adv.advisory_id]
                        curr_open_mask |= bit
                        today_w = _exposure_weight(crit, adv, exp, day)
                        h_score = _horizon_score_open(crit, adv, exp, day, gap)
                        open_scored.append((bit, today_w, h_score))
                        total_open_today += today_w
                        total_open_horizon += h_score

                    if max_clean_idx >= first_newer:
                        # Clean release closes every open exposure and opens none.
                        candidates.append(
                            (
                                total_open_horizon,
                                total_open_today,
                                dep_id,
                                pkg,
                                releases[max_clean_idx][1],
                            )
                        )
                        continue

                    best_rank = None
                    best_choice = None
                    for idx, cand_mask in distinct_newest:
                        if idx < first_newer:
                            break
                        closed_mask = curr_open_mask & ~cand_mask
                        if closed_mask == 0:
                            continue

                        saved_horizon = 0
                        saved_today = 0
                        for bit, today_w, h_score in open_scored:
                            if closed_mask & bit:
                                saved_horizon += h_score
                                saved_today += today_w

                        opened_mask = cand_mask & ~curr_open_mask
                        opened_horizon = 0
                        opened_today = 0
                        m = opened_mask
                        while m:
                            lsb = m & -m
                            adv = advs[lsb.bit_length() - 1]
                            if adv.exploited_day is not None and adv.exploited_day <= day:
                                exp_mult = 10
                                eff_mult = 10_000
                            else:
                                exp_mult = 1
                                eff_mult = 1_000 + adv.likelihood
                            opened_today += crit * adv.severity * exp_mult
                            opened_horizon += gap * crit * adv.severity * eff_mult
                            m ^= lsb

                        net_score = saved_horizon - opened_horizon
                        today_delta = saved_today - opened_today
                        rank = (net_score, today_delta, -cand_mask.bit_count(), idx)
                        if best_rank is None or rank > best_rank:
                            best_rank = rank
                            best_choice = (net_score, today_delta, releases[idx][1])

                    if best_choice is not None:
                        net_score, today_delta, ver_str = best_choice
                        candidates.append((net_score, today_delta, dep_id, pkg, ver_str))

            candidates.sort(key=lambda c: (-c[0], -c[1], c[2], c[3]))
            upgrades = [
                {"deployment_id": dep_id, "package": pkg, "version": ver_str}
                for _, _, dep_id, pkg, ver_str in candidates[:slots]
            ]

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
    ) -> dict:
        limit_val = _parse_limit(limit)
        after_key = _parse_after(after)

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
                    "package": adv.package,
                    "version": dep.packages[adv.package][0],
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
