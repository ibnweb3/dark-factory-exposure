"""Pure input validation and normalization for the Exposure Stage-4 service.

No I/O, no HTTP, no global mutable state. Every invalid input raises
ApiError(422, "validation_failed", <message>). Validated payloads are returned
as fresh dicts/lists preserving whether optional fields (such as "ecosystem",
"requires", "since", "ranges", or "severity") were explicitly present in the
input so idempotency signatures remain exact across earlier-stage export replays.
"""

from functools import lru_cache
import re

import versions
from domain import ApiError

ECOSYSTEMS = versions.ECOSYSTEMS
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def _fail(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _freeze_key(key):
    """Ensure a version comparison key is deeply immutable and hashable."""
    if isinstance(key, list):
        return tuple(_freeze_key(x) for x in key)
    if isinstance(key, tuple):
        if any(isinstance(x, (list, tuple)) for x in key):
            return tuple(_freeze_key(x) for x in key)
        return key
    return key


@lru_cache(maxsize=8192)
def _parse_version_cached(ecosystem: str, value: str):
    return _freeze_key(versions.parse_version(ecosystem, value))


def _check_object(obj, required, optional=(), ctx="body"):
    if not isinstance(obj, dict):
        raise _fail(f"{ctx} must be an object")
    keys = set(obj.keys())
    allowed = set(required) | set(optional)
    extra = keys - allowed
    if extra:
        names = ", ".join(sorted(extra))
        raise _fail(f"{ctx} has unexpected field(s): {names}")
    missing = set(required) - keys
    if missing:
        names = ", ".join(sorted(missing))
        raise _fail(f"{ctx} is missing required field(s): {names}")


def validate_ecosystem(value, field="ecosystem") -> str:
    if not isinstance(value, str) or value not in ECOSYSTEM_SET:
        raise _fail(f"{field} must be one of {', '.join(ECOSYSTEMS)}")
    return value


def validate_id(value, field="id") -> str:
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        raise _fail(f"{field} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def validate_package(value, field="package") -> str:
    if not isinstance(value, str) or PACKAGE_RE.fullmatch(value) is None:
        raise _fail(f"{field} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def parse_version(ecosystem: str, value, field="version"):
    """Parse a version string in `ecosystem` into a hashable, comparable key."""
    if ecosystem not in ECOSYSTEM_SET:
        validate_ecosystem(ecosystem, "ecosystem")
    if not isinstance(value, str) or len(value) > versions.MAX_LEN:
        raise _fail(f"{field} must be a valid {ecosystem} version (max {versions.MAX_LEN} chars)")
    if "\n" in value or "\r" in value:
        raise _fail(f"{field} must not contain control characters")
    try:
        return _parse_version_cached(ecosystem, value)
    except ValueError as exc:
        raise _fail(f"{field}: {exc}") from None


def validate_day(value, field="day") -> int:
    if not _is_int(value) or value < 0:
        raise _fail(f"{field} must be an integer >= 0")
    return value


def validate_int_range(value, lo: int, hi: int, field: str) -> int:
    if not _is_int(value) or not (lo <= value <= hi):
        raise _fail(f"{field} must be an integer between {lo} and {hi}")
    return value


def validate_windows(value, field="windows") -> list[int]:
    if not isinstance(value, list) or len(value) == 0:
        raise _fail(f"{field} must be a non-empty list of distinct integers 0..6")
    seen = set()
    result = []
    for item in value:
        w = validate_int_range(item, 0, 6, f"{field} element")
        if w in seen:
            raise _fail(f"{field} must not contain duplicate day {w}")
        seen.add(w)
        result.append(w)
    return result


def validate_token(value, field="token") -> str:
    if not isinstance(value, str) or len(value) == 0:
        raise _fail(f"{field} must be a non-empty string")
    return value


def _validate_range(obj, ctx: str, ecosystem: str) -> dict:
    _check_object(obj, required=("introduced", "fixed"), ctx=ctx)
    intro = obj["introduced"]
    fixed = obj["fixed"]
    intro_v = None
    fixed_v = None
    if intro is not None:
        intro_v = parse_version(ecosystem, intro, field=f"{ctx}.introduced")
    if fixed is not None:
        fixed_v = parse_version(ecosystem, fixed, field=f"{ctx}.fixed")
    if intro_v is not None and fixed_v is not None and not (intro_v < fixed_v):
        raise _fail(f"{ctx}.introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def _validate_requires(raw_requires, pkg: str, ecosystem: str) -> list[dict]:
    if not isinstance(raw_requires, list) or len(raw_requires) > 10:
        raise _fail("requires must be a list of at most 10 requirement objects")
    seen_pkgs = set()
    requires = []
    for i, item in enumerate(raw_requires):
        ctx = f"requires[{i}]"
        _check_object(item, required=("package", "range"), ctx=ctx)
        req_pkg = validate_package(item["package"], f"{ctx}.package")
        if req_pkg == pkg:
            raise _fail(f"{ctx}.package must not name the release's own package")
        if req_pkg in seen_pkgs:
            raise _fail(f"duplicate requirement on package {req_pkg}")
        seen_pkgs.add(req_pkg)
        rng = _validate_range(item["range"], f"{ctx}.range", ecosystem)
        requires.append({"package": req_pkg, "range": rng})
    return requires


def validate_reset(body) -> dict:
    _check_object(
        body,
        required=("teams", "deployments", "feed_token", "scanner_token", "ops_token"),
        ctx="reset body",
    )
    feed_token = validate_token(body["feed_token"], "feed_token")
    scanner_token = validate_token(body["scanner_token"], "scanner_token")
    ops_token = validate_token(body["ops_token"], "ops_token")

    tokens_seen = set()
    for name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in tokens_seen:
            raise _fail(f"duplicate token for {name}")
        tokens_seen.add(tok)

    raw_teams = body["teams"]
    if not isinstance(raw_teams, list):
        raise _fail("teams must be a list")
    teams = []
    team_ids = set()
    for i, item in enumerate(raw_teams):
        ctx = f"teams[{i}]"
        _check_object(item, required=("team_id", "token"), ctx=ctx)
        tid = validate_id(item["team_id"], f"{ctx}.team_id")
        if tid in team_ids:
            raise _fail(f"duplicate team_id {tid}")
        team_ids.add(tid)
        tok = validate_token(item["token"], f"{ctx}.token")
        if tok in tokens_seen:
            raise _fail(f"duplicate token in {ctx}")
        tokens_seen.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = body["deployments"]
    if not isinstance(raw_deps, list):
        raise _fail("deployments must be a list")
    deployments = []
    dep_ids = set()
    for i, item in enumerate(raw_deps):
        ctx = f"deployments[{i}]"
        _check_object(
            item,
            required=("deployment_id", "team_id", "criticality", "windows"),
            ctx=ctx,
        )
        did = validate_id(item["deployment_id"], f"{ctx}.deployment_id")
        if did in dep_ids:
            raise _fail(f"duplicate deployment_id {did}")
        dep_ids.add(did)
        tid = validate_id(item["team_id"], f"{ctx}.team_id")
        if tid not in team_ids:
            raise _fail(f"{ctx}.team_id {tid} is not a listed team")
        crit = validate_int_range(item["criticality"], 1, 5, f"{ctx}.criticality")
        windows = validate_windows(item["windows"], f"{ctx}.windows")
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_release(body) -> dict:
    _check_object(
        body,
        required=("package", "version", "day"),
        optional=("ecosystem", "requires"),
        ctx="release body",
    )
    eco = validate_ecosystem(body["ecosystem"], "ecosystem") if "ecosystem" in body else "plain"
    pkg = validate_package(body["package"], "package")
    ver = body["version"]
    parse_version(eco, ver, "version")
    day = validate_day(body["day"], "day")
    out = {"package": pkg, "version": ver, "day": day}
    if "ecosystem" in body:
        out["ecosystem"] = eco
    if "requires" in body:
        out["requires"] = _validate_requires(body["requires"], pkg, eco)
    return out


def validate_yank(body) -> dict:
    _check_object(
        body,
        required=("package", "version", "day"),
        optional=("ecosystem",),
        ctx="yank body",
    )
    eco = validate_ecosystem(body["ecosystem"], "ecosystem") if "ecosystem" in body else "plain"
    pkg = validate_package(body["package"], "package")
    ver = body["version"]
    parse_version(eco, ver, "version")
    day = validate_day(body["day"], "day")
    out = {"package": pkg, "version": ver, "day": day}
    if "ecosystem" in body:
        out["ecosystem"] = eco
    return out


def validate_freeze(body) -> dict:
    _check_object(
        body,
        required=("deployment_id", "from", "until", "day"),
        ctx="freeze body",
    )
    dep_id = validate_id(body["deployment_id"], "deployment_id")
    day = validate_day(body["day"], "day")
    frm = validate_day(body["from"], "from")
    until = validate_day(body["until"], "until")
    if frm < day:
        raise _fail("from must be at least day")
    if until < frm:
        raise _fail("until must be at least from")
    return {"deployment_id": dep_id, "from": frm, "until": until, "day": day}


def validate_advisory(body) -> dict:
    _check_object(
        body,
        required=("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        optional=("ecosystem",),
        ctx="advisory body",
    )
    eco = validate_ecosystem(body["ecosystem"], "ecosystem") if "ecosystem" in body else "plain"
    adv_id = validate_id(body["advisory_id"], "advisory_id")
    pkg = validate_package(body["package"], "package")
    raw_ranges = body["ranges"]
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise _fail("ranges must be a list of 1 to 10 range objects")
    ranges = [_validate_range(r, f"ranges[{i}]", eco) for i, r in enumerate(raw_ranges)]
    severity = validate_int_range(body["severity"], 0, 100, "severity")
    likelihood = validate_int_range(body["likelihood"], 0, 1000, "likelihood")
    day = validate_day(body["day"], "day")
    out = {
        "advisory_id": adv_id,
        "package": pkg,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }
    if "ecosystem" in body:
        out["ecosystem"] = eco
    return out


def validate_ranges_for_ecosystem(raw_ranges, ecosystem: str) -> list[dict]:
    """Validate a list of 1..10 range objects in `ecosystem`'s version order."""
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise _fail("ranges must be a list of 1 to 10 range objects")
    return [_validate_range(r, f"ranges[{i}]", ecosystem) for i, r in enumerate(raw_ranges)]


def validate_exploited(body) -> dict:
    _check_object(body, required=("day",), optional=("since",), ctx="exploited body")
    day = validate_day(body["day"], "day")
    out = {"day": day}
    if "since" in body:
        out["since"] = validate_int_range(body["since"], 0, day, "since")
    return out


def validate_amendment(body, ecosystem: str | None = None) -> dict:
    _check_object(
        body,
        required=("day",),
        optional=("ranges", "severity"),
        ctx="amendment body",
    )
    day = validate_day(body["day"], "day")
    if "ranges" not in body and "severity" not in body:
        raise _fail("amendment must include at least one of ranges or severity")
    out = {"day": day}
    if "severity" in body:
        out["severity"] = validate_int_range(body["severity"], 0, 100, "severity")
    if "ranges" in body:
        raw_ranges = body["ranges"]
        if ecosystem is not None:
            out["ranges"] = validate_ranges_for_ecosystem(raw_ranges, ecosystem)
        else:
            if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
                raise _fail("ranges must be a list of 1 to 10 range objects")
            ranges = []
            for i, r in enumerate(raw_ranges):
                ctx = f"ranges[{i}]"
                _check_object(r, required=("introduced", "fixed"), ctx=ctx)
                intro = r["introduced"]
                fixed = r["fixed"]
                for bound_name, val in (("introduced", intro), ("fixed", fixed)):
                    if val is not None:
                        if (
                            not isinstance(val, str)
                            or not (1 <= len(val) <= versions.MAX_LEN)
                            or "\n" in val
                            or "\r" in val
                        ):
                            raise _fail(
                                f"{ctx}.{bound_name} must be a valid version string (1..{versions.MAX_LEN} chars)"
                            )
                if intro is not None and fixed is not None and intro == fixed:
                    raise _fail(f"{ctx}.introduced must be older than fixed")
                ranges.append({"introduced": intro, "fixed": fixed})
            out["ranges"] = ranges
    return out


def validate_withdrawal(body) -> dict:
    _check_object(body, required=("day",), ctx="withdrawal body")
    day = validate_day(body["day"], "day")
    return {"day": day}


def validate_acceptance(body) -> dict:
    _check_object(
        body,
        required=("deployment_id", "advisory_id", "until", "day"),
        ctx="acceptance body",
    )
    dep_id = validate_id(body["deployment_id"], "deployment_id")
    adv_id = validate_id(body["advisory_id"], "advisory_id")
    day = validate_day(body["day"], "day")
    until = validate_day(body["until"], "until")
    if until < day:
        raise _fail("until must be at least day")
    return {
        "deployment_id": dep_id,
        "advisory_id": adv_id,
        "until": until,
        "day": day,
    }


def validate_scan(body) -> dict:
    _check_object(body, required=("day", "packages"), ctx="scan body")
    day = validate_day(body["day"], "day")
    raw_pkgs = body["packages"]
    if not isinstance(raw_pkgs, list):
        raise _fail("packages must be a list")
    seen = set()
    packages = []
    for i, item in enumerate(raw_pkgs):
        ctx = f"packages[{i}]"
        _check_object(item, required=("package", "version"), optional=("ecosystem",), ctx=ctx)
        eco = (
            validate_ecosystem(item["ecosystem"], f"{ctx}.ecosystem")
            if "ecosystem" in item
            else "plain"
        )
        pkg = validate_package(item["package"], f"{ctx}.package")
        pkg_key = (eco, pkg)
        if pkg_key in seen:
            raise _fail(f"duplicate package {eco} {pkg} in scan")
        seen.add(pkg_key)
        ver = item["version"]
        parse_version(eco, ver, f"{ctx}.version")
        entry = {"package": pkg, "version": ver}
        if "ecosystem" in item:
            entry["ecosystem"] = eco
        packages.append(entry)
    return {"day": day, "packages": packages}


def validate_change(body) -> dict:
    _check_object(
        body,
        required=("day",),
        optional=("criticality", "windows"),
        ctx="change body",
    )
    day = validate_day(body["day"], "day")
    if "criticality" not in body and "windows" not in body:
        raise _fail("change must include at least one of criticality or windows")
    out = {"day": day}
    if "criticality" in body:
        out["criticality"] = validate_int_range(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        out["windows"] = validate_windows(body["windows"], "windows")
    return out


def validate_plan(body) -> dict:
    _check_object(body, required=("day", "slots"), ctx="plan body")
    day = validate_day(body["day"], "day")
    slots = validate_int_range(body["slots"], 0, 1000, "slots")
    return {"day": day, "slots": slots}
