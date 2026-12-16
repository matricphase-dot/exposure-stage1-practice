"""Strict validation helpers for the Exposure Stage 1 HTTP API."""
from __future__ import annotations

import json
import re
from typing import Any

ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
PKG_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
VER_RE = re.compile(r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
INT_STR_RE = re.compile(r"\A-?[0-9]+\Z")

EXPORT_FORMAT = "exposure-stage1-export"
EXPORT_VERSION = 1


class ApiError(Exception):
    """Structured HTTP error returned to callers."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    """Create a 422 validation_failed error."""
    return ApiError(422, "validation_failed", message)


def is_strict_int(value: Any) -> bool:
    """Return True only for plain integers (never booleans or floats)."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_non_neg_int(value: Any, name: str) -> int:
    """Validate a non-negative integer."""
    if not is_strict_int(value) or value < 0:
        raise validation_error(f"{name} must be an integer >= 0")
    return value


def require_int_range(value: Any, name: str, low: int, high: int) -> int:
    """Validate an integer inside [low, high]."""
    if not is_strict_int(value) or value < low or value > high:
        raise validation_error(f"{name} must be an integer between {low} and {high}")
    return value


def require_id(value: Any, name: str = "id") -> str:
    """Validate a Stage 1 identifier."""
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise validation_error(f"{name} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def require_package(value: Any, name: str = "package") -> str:
    """Validate a Stage 1 package name."""
    if not isinstance(value, str) or not PKG_RE.fullmatch(value):
        raise validation_error(f"{name} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def parse_version(value: Any, name: str = "version") -> tuple[str, tuple[int, int, int]]:
    """Validate and parse MAJOR.MINOR.PATCH into (text, numeric_tuple)."""
    if not isinstance(value, str):
        raise validation_error(f"{name} must be a version string")
    m = VER_RE.fullmatch(value)
    if not m:
        raise validation_error(f"{name} must be MAJOR.MINOR.PATCH")
    return value, (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def require_token_str(value: Any, name: str = "token") -> str:
    """Validate a non-empty token string."""
    if not isinstance(value, str) or len(value) == 0:
        raise validation_error(f"{name} must be a non-empty string")
    return value


def check_keys(obj: dict[str, Any], required: set[str], optional: set[str] | None = None,
               ctx: str = "body") -> None:
    """Ensure all required keys exist and no unknown keys are present."""
    allowed = required if optional is None else (required | optional)
    keys = set(obj.keys())
    missing = required - keys
    if missing:
        raise validation_error(f"{ctx} missing fields: {', '.join(sorted(missing))}")
    extra = keys - allowed
    if extra:
        raise validation_error(f"{ctx} has unexpected fields: {', '.join(sorted(extra))}")


def _reject_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def parse_json_body(raw: bytes) -> tuple[dict[str, Any], str]:
    """Parse raw request bytes into a JSON object and its canonical JSON string."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_error("request body must be valid UTF-8") from exc
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        raise validation_error("request body must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise validation_error("request body must be a JSON object")
    canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return parsed, canonical


def validate_idempotency_key(raw_headers: list[tuple[bytes, bytes]]) -> str:
    """Validate the Idempotency-Key header (1..200 characters, single header)."""
    found: list[str] = []
    for k, v in raw_headers:
        if k.lower() == b"idempotency-key":
            try:
                val = v.decode("latin-1")
            except UnicodeDecodeError as exc:
                raise validation_error("invalid Idempotency-Key header") from exc
            found.append(val)
    if len(found) != 1:
        raise validation_error("Idempotency-Key header is required")
    key = found[0]
    if not (1 <= len(key) <= 200) or "\x00" in key or "\r" in key or "\n" in key:
        raise validation_error("Idempotency-Key must be 1 to 200 characters")
    return key


def validate_windows(value: Any, ctx: str = "windows") -> list[int]:
    """Validate a non-empty list of distinct integers in 0..6."""
    if not isinstance(value, list) or len(value) == 0:
        raise validation_error(f"{ctx} must be a non-empty list")
    seen: set[int] = set()
    out: list[int] = []
    for item in value:
        w = require_int_range(item, f"{ctx}[]", 0, 6)
        if w in seen:
            raise validation_error(f"{ctx} must not contain duplicates")
        seen.add(w)
        out.append(w)
    return out


def validate_range_obj(obj: Any, ctx: str = "range") -> dict[str, Any]:
    """Validate one range object {"introduced": ..., "fixed": ...}."""
    if not isinstance(obj, dict):
        raise validation_error(f"{ctx} must be an object")
    check_keys(obj, {"introduced", "fixed"}, ctx=ctx)
    intro_raw = obj["introduced"]
    fixed_raw = obj["fixed"]
    intro_t: tuple[int, int, int] | None = None
    fixed_t: tuple[int, int, int] | None = None
    if intro_raw is not None:
        _, intro_t = parse_version(intro_raw, f"{ctx}.introduced")
    if fixed_raw is not None:
        _, fixed_t = parse_version(fixed_raw, f"{ctx}.fixed")
    if intro_t is not None and fixed_t is not None and intro_t >= fixed_t:
        raise validation_error(f"{ctx}.introduced must be older than {ctx}.fixed")
    return {
        "introduced": intro_raw,
        "fixed": fixed_raw,
        "introduced_t": intro_t,
        "fixed_t": fixed_t,
    }


def version_in_ranges(ver_tuple: tuple[int, int, int], ranges: list[dict[str, Any]]) -> bool:
    """Return True if ver_tuple lies inside any range in ranges."""
    for r in ranges:
        intro_t = r["introduced_t"]
        fixed_t = r["fixed_t"]
        if (intro_t is None or ver_tuple >= intro_t) and (fixed_t is None or ver_tuple < fixed_t):
            return True
    return False


def validate_reset_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /_test/reset payload."""
    check_keys(obj, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    feed_token = require_token_str(obj["feed_token"], "feed_token")
    scanner_token = require_token_str(obj["scanner_token"], "scanner_token")
    ops_token = require_token_str(obj["ops_token"], "ops_token")
    seen_tokens: set[str] = {feed_token, scanner_token, ops_token}
    if len(seen_tokens) != 3:
        raise validation_error("feed_token, scanner_token, and ops_token must be distinct")

    if not isinstance(obj["teams"], list):
        raise validation_error("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for i, item in enumerate(obj["teams"]):
        if not isinstance(item, dict):
            raise validation_error(f"teams[{i}] must be an object")
        check_keys(item, {"team_id", "token"}, ctx=f"teams[{i}]")
        tid = require_id(item["team_id"], f"teams[{i}].team_id")
        tok = require_token_str(item["token"], f"teams[{i}].token")
        if tid in team_ids:
            raise validation_error(f"duplicate team_id: {tid}")
        if tok in seen_tokens:
            raise validation_error("duplicate token in teams")
        team_ids.add(tid)
        seen_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    if not isinstance(obj["deployments"], list):
        raise validation_error("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for i, item in enumerate(obj["deployments"]):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{i}] must be an object")
        check_keys(item, {"deployment_id", "team_id", "criticality", "windows"},
                   ctx=f"deployments[{i}]")
        did = require_id(item["deployment_id"], f"deployments[{i}].deployment_id")
        tid = require_id(item["team_id"], f"deployments[{i}].team_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise validation_error(f"deployments[{i}].team_id references unknown team {tid}")
        crit = require_int_range(item["criticality"], f"deployments[{i}].criticality", 1, 5)
        wins = validate_windows(item["windows"], f"deployments[{i}].windows")
        dep_ids.add(did)
        deployments.append({
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": wins,
        })

    return {
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
        "teams": teams,
        "deployments": deployments,
    }


def validate_tokens_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /tokens payload."""
    keys = set(obj.keys())
    if keys == {"role", "token", "day"}:
        role = obj["role"]
        if role not in ("feed", "scanner"):
            raise validation_error("role must be 'feed' or 'scanner'")
        token = require_token_str(obj["token"], "token")
        day = require_non_neg_int(obj["day"], "day")
        return {"kind": "role", "role": role, "token": token, "day": day}
    if keys == {"team_id", "token", "day"}:
        team_id = require_id(obj["team_id"], "team_id")
        token = require_token_str(obj["token"], "token")
        day = require_non_neg_int(obj["day"], "day")
        return {"kind": "team", "team_id": team_id, "token": token, "day": day}
    raise validation_error("body must contain day, token, and exactly one of role or team_id")


def validate_release_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /releases payload."""
    check_keys(obj, {"package", "version", "day"})
    package = require_package(obj["package"])
    ver_str, ver_tuple = parse_version(obj["version"])
    day = require_non_neg_int(obj["day"], "day")
    return {"package": package, "version": ver_str, "version_tuple": ver_tuple, "day": day}


def validate_advisory_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /advisories payload."""
    check_keys(obj, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    advisory_id = require_id(obj["advisory_id"], "advisory_id")
    package = require_package(obj["package"])
    ranges_raw = obj["ranges"]
    if not isinstance(ranges_raw, list) or not (1 <= len(ranges_raw) <= 10):
        raise validation_error("ranges must be a list of 1 to 10 ranges")
    ranges = [validate_range_obj(r, f"ranges[{i}]") for i, r in enumerate(ranges_raw)]
    severity = require_int_range(obj["severity"], "severity", 0, 100)
    likelihood = require_int_range(obj["likelihood"], "likelihood", 0, 1000)
    day = require_non_neg_int(obj["day"], "day")
    return {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /advisories/{advisory_id}/exploited payload."""
    check_keys(obj, {"day"})
    return {"day": require_non_neg_int(obj["day"], "day")}


def validate_scan_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /deployments/{deployment_id}/scans payload."""
    check_keys(obj, {"day", "packages"})
    day = require_non_neg_int(obj["day"], "day")
    pkgs_raw = obj["packages"]
    if not isinstance(pkgs_raw, list):
        raise validation_error("packages must be a list")
    seen: set[str] = set()
    packages: list[tuple[str, str, tuple[int, int, int]]] = []
    for i, item in enumerate(pkgs_raw):
        if not isinstance(item, dict):
            raise validation_error(f"packages[{i}] must be an object")
        check_keys(item, {"package", "version"}, ctx=f"packages[{i}]")
        pkg = require_package(item["package"], f"packages[{i}].package")
        if pkg in seen:
            raise validation_error(f"duplicate package in scan: {pkg}")
        seen.add(pkg)
        ver_str, ver_tuple = parse_version(item["version"], f"packages[{i}].version")
        packages.append((pkg, ver_str, ver_tuple))
    return {"day": day, "packages": packages}


def validate_change_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /deployments/{deployment_id}/changes payload."""
    check_keys(obj, {"day"}, optional={"criticality", "windows"})
    if "criticality" not in obj and "windows" not in obj:
        raise validation_error("change must include criticality or windows")
    day = require_non_neg_int(obj["day"], "day")
    out: dict[str, Any] = {"day": day}
    if "criticality" in obj:
        out["criticality"] = require_int_range(obj["criticality"], "criticality", 1, 5)
    if "windows" in obj:
        out["windows"] = validate_windows(obj["windows"], "windows")
    return out


def validate_plan_body(obj: dict[str, Any]) -> dict[str, Any]:
    """Validate POST /plans payload."""
    check_keys(obj, {"day", "slots"})
    day = require_non_neg_int(obj["day"], "day")
    slots = require_int_range(obj["slots"], "slots", 0, 1000)
    return {"day": day, "slots": slots}


def parse_limit_param(raw: str | None) -> int:
    """Validate optional limit query parameter (1..500, default 100)."""
    if raw is None:
        return 100
    if not INT_STR_RE.fullmatch(raw):
        raise validation_error("limit must be an integer between 1 and 500")
    val = int(raw)
    if val < 1 or val > 500:
        raise validation_error("limit must be between 1 and 500")
    return val


def parse_after_param(raw: str | None) -> tuple[str, str] | None:
    """Validate optional after query parameter (<deployment_id>/<advisory_id>)."""
    if raw is None:
        return None
    parts = raw.split("/")
    if len(parts) != 2:
        raise validation_error("after must be <deployment_id>/<advisory_id>")
    dep_id = require_id(parts[0], "after.deployment_id")
    adv_id = require_id(parts[1], "after.advisory_id")
    return dep_id, adv_id
