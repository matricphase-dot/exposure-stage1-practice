"""Authoritative in-memory state backed by crash-safe SQLite WAL persistence."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Any

from app.planner import choose_plan, compute_fix_by, exposure_weight
from app.validation import (
    EXPORT_FORMAT,
    EXPORT_VERSION,
    ApiError,
    check_keys,
    is_strict_int,
    parse_version,
    require_id,
    require_int_range,
    require_non_neg_int,
    require_package,
    require_token_str,
    validate_range_obj,
    validate_reset_body,
    validate_windows,
    validation_error,
    version_in_ranges,
)


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    windows_set: frozenset[int]
    packages: dict[str, tuple[str, tuple[int, int, int]]] = field(default_factory=dict)
    sorted_packages: list[dict[str, str]] = field(default_factory=list)
    last_scan_day: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [dict(p) for p in self.sorted_packages],
            "last_scan_day": self.last_scan_day,
        }


@dataclass
class Release:
    package: str
    version: str
    version_tuple: tuple[int, int, int]
    day: int

    def to_dict(self) -> dict[str, Any]:
        return {"package": self.package, "version": self.version, "day": self.day}


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict[str, Any]]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in self.ranges
            ],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int


@dataclass
class IdempotencyRecord:
    caller_id: str
    key: str
    path: str
    body_canonical: str
    status_code: int
    response_body: dict[str, Any]


class ExposureStore:
    """Thread-safe, crash-durable store for Exposure Stage 1."""

    def __init__(self, db_path: str | None = None):
        if db_path is None:
            data_dir = os.environ.get("DATA_DIR", "data")
            db_path = os.path.join(data_dir, "exposure.db")
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA wal_autocheckpoint=0")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()
        self._clear_memory()
        self._load_from_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY,
                token TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                idem_key TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, idem_key)
            );
            """
        )

    def _clear_memory(self) -> None:
        self.highest_day: int = 0
        self.feed_token: str = ""
        self.scanner_token: str = ""
        self.ops_token: str = ""
        self.teams: dict[str, str] = {}
        self.active_tokens: dict[str, tuple[str, str | None]] = {}
        self.used_tokens: set[str] = set()
        self.deployments: dict[str, Deployment] = {}
        self.releases: dict[str, dict[str, Release]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[str, list[Advisory]] = {}
        self.open_exposures: dict[tuple[str, str], Exposure] = {}
        self.exposures_by_dep: dict[str, dict[str, Exposure]] = {}
        self._sorted_exposures_cache: list[Exposure] | None = None
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}

    def _load_from_db(self) -> None:
        cur = self._conn.cursor()
        meta = dict(cur.execute("SELECT k, v FROM meta").fetchall())
        if not meta:
            return
        self.highest_day = int(meta["highest_day"])
        self.feed_token = meta["feed_token"]
        self.scanner_token = meta["scanner_token"]
        self.ops_token = meta["ops_token"]
        if self.feed_token:
            self.active_tokens[self.feed_token] = ("feed", None)
        if self.scanner_token:
            self.active_tokens[self.scanner_token] = ("scanner", None)
        if self.ops_token:
            self.active_tokens[self.ops_token] = ("ops", None)

        for (tok,) in cur.execute("SELECT token FROM used_tokens"):
            self.used_tokens.add(tok)

        for tid, tok in cur.execute("SELECT team_id, token FROM teams"):
            self.teams[tid] = tok
            self.active_tokens[tok] = ("team", tid)

        for did, tid, crit, wins_j, pkgs_j, scan_day in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            wins = json.loads(wins_j)
            pkgs_list = json.loads(pkgs_j)
            pkgs_map: dict[str, tuple[str, tuple[int, int, int]]] = {}
            sorted_pkgs: list[dict[str, str]] = []
            for p_name, v_str in pkgs_list:
                _, vt = parse_version(v_str)
                pkgs_map[p_name] = (v_str, vt)
                sorted_pkgs.append({"package": p_name, "version": v_str})
            sorted_pkgs.sort(key=lambda item: item["package"])
            self.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                windows_set=frozenset(wins),
                packages=pkgs_map,
                sorted_packages=sorted_pkgs,
                last_scan_day=scan_day,
            )
            self.exposures_by_dep[did] = {}

        for pkg, ver, day in cur.execute("SELECT package, version, day FROM releases"):
            _, vt = parse_version(ver)
            self.releases.setdefault(pkg, {})[ver] = Release(pkg, ver, vt, day)

        for aid, pkg, ranges_j, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ):
            raw_ranges = json.loads(ranges_j)
            ranges = [validate_range_obj(r) for r in raw_ranges]
            adv = Advisory(aid, pkg, ranges, sev, lik, pub_day, exp_day)
            self.advisories[aid] = adv
            self.advisories_by_pkg.setdefault(pkg, []).append(adv)

        for did, aid, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
        ):
            exp = Exposure(did, aid, pkg, ver, opened_day, fix_by)
            self.open_exposures[(did, aid)] = exp
            self.exposures_by_dep.setdefault(did, {})[aid] = exp

        for day, slots, upgrades_j in cur.execute("SELECT day, slots, upgrades_json FROM plans"):
            self.plans[day] = {"day": day, "slots": slots, "upgrades": json.loads(upgrades_j)}

        for cid, key, path, body_can, status_code, resp_j in cur.execute(
            "SELECT caller_id, idem_key, path, body_canonical, status_code, response_json FROM idempotency"
        ):
            self.idempotency[(cid, key)] = IdempotencyRecord(
                cid, key, path, body_can, status_code, json.loads(resp_j)
            )

    def _begin(self) -> sqlite3.Cursor:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        return cur

    def _record_idempotency_db(
        self, cur: sqlite3.Cursor, caller_id: str, key: str, path: str,
        body_canonical: str, status_code: int, response_body: dict[str, Any]
    ) -> IdempotencyRecord:
        rec = IdempotencyRecord(caller_id, key, path, body_canonical, status_code, response_body)
        cur.execute(
            "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (caller_id, key, path, body_canonical, status_code, json.dumps(response_body)),
        )
        return rec

    def _save_refusal(
        self, caller_id: str, key: str, path: str, body_canonical: str,
        status_code: int, error_body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        cur = self._begin()
        try:
            rec = self._record_idempotency_db(
                cur, caller_id, key, path, body_canonical, status_code, error_body
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        self.idempotency[(caller_id, key)] = rec
        return status_code, error_body

    @staticmethod
    def caller_identity(role: str, team_id: str | None) -> str:
        return f"team:{team_id}" if role == "team" else role

    def authenticate(self, token: str) -> tuple[str, str | None] | None:
        with self._lock:
            return self.active_tokens.get(token)

    def _check_idempotency(
        self, caller_id: str, key: str, path: str, body_canonical: str
    ) -> tuple[int, dict[str, Any]] | None:
        existing = self.idempotency.get((caller_id, key))
        if existing is None:
            return None
        if existing.path != path or existing.body_canonical != body_canonical:
            raise ApiError(409, "idempotency_key_reuse",
                           "Idempotency-Key already used with a different path or body")
        return existing.status_code, existing.response_body

    # --- Test reset / export / import ---

    def reset(self, payload: dict[str, Any]) -> None:
        data = validate_reset_body(payload)
        with self._lock:
            cur = self._begin()
            try:
                for tbl in (
                    "meta", "used_tokens", "teams", "deployments",
                    "releases", "advisories", "exposures", "plans", "idempotency"
                ):
                    cur.execute(f"DELETE FROM {tbl}")
                cur.executemany(
                    "INSERT INTO meta (k, v) VALUES (?, ?)",
                    [
                        ("highest_day", "0"),
                        ("feed_token", data["feed_token"]),
                        ("scanner_token", data["scanner_token"]),
                        ("ops_token", data["ops_token"]),
                    ],
                )
                all_tokens = [data["feed_token"], data["scanner_token"], data["ops_token"]]
                all_tokens.extend(t["token"] for t in data["teams"])
                cur.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(tok,) for tok in all_tokens],
                )
                cur.executemany(
                    "INSERT INTO teams (team_id, token) VALUES (?, ?)",
                    [(t["team_id"], t["token"]) for t in data["teams"]],
                )
                cur.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, '[]', NULL)",
                    [
                        (d["deployment_id"], d["team_id"], d["criticality"], json.dumps(d["windows"]))
                        for d in data["deployments"]
                    ],
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            self._clear_memory()
            self.feed_token = data["feed_token"]
            self.scanner_token = data["scanner_token"]
            self.ops_token = data["ops_token"]
            self.active_tokens[self.feed_token] = ("feed", None)
            self.active_tokens[self.scanner_token] = ("scanner", None)
            self.active_tokens[self.ops_token] = ("ops", None)
            self.used_tokens.update(all_tokens)
            for t in data["teams"]:
                self.teams[t["team_id"]] = t["token"]
                self.active_tokens[t["token"]] = ("team", t["team_id"])
            for d in data["deployments"]:
                wins = list(d["windows"])
                self.deployments[d["deployment_id"]] = Deployment(
                    deployment_id=d["deployment_id"],
                    team_id=d["team_id"],
                    criticality=d["criticality"],
                    windows=wins,
                    windows_set=frozenset(wins),
                )
                self.exposures_by_dep[d["deployment_id"]] = {}

    def export_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "format": EXPORT_FORMAT,
                "version": EXPORT_VERSION,
                "highest_day": self.highest_day,
                "feed_token": self.feed_token,
                "scanner_token": self.scanner_token,
                "ops_token": self.ops_token,
                "used_tokens": sorted(self.used_tokens),
                "teams": [
                    {"team_id": tid, "token": tok}
                    for tid, tok in sorted(self.teams.items())
                ],
                "deployments": [
                    dep.to_dict()
                    for _, dep in sorted(self.deployments.items())
                ],
                "releases": [
                    rel.to_dict()
                    for pkg in sorted(self.releases)
                    for _, rel in sorted(self.releases[pkg].items())
                ],
                "advisories": [
                    adv.to_dict()
                    for _, adv in sorted(self.advisories.items())
                ],
                "exposures": [
                    {
                        "deployment_id": exp.deployment_id,
                        "advisory_id": exp.advisory_id,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                    }
                    for _, exp in sorted(self.open_exposures.items())
                ],
                "plans": [
                    dict(self.plans[d])
                    for d in sorted(self.plans)
                ],
                "idempotency": [
                    {
                        "caller_id": rec.caller_id,
                        "key": rec.key,
                        "path": rec.path,
                        "body_canonical": rec.body_canonical,
                        "status_code": rec.status_code,
                        "response_body": rec.response_body,
                    }
                    for _, rec in sorted(self.idempotency.items())
                ],
            }

    def import_state(self, raw_obj: dict[str, Any]) -> None:
        check_keys(
            raw_obj,
            {
                "format", "version", "highest_day",
                "feed_token", "scanner_token", "ops_token", "used_tokens",
                "teams", "deployments", "releases", "advisories",
                "exposures", "plans", "idempotency",
            },
            ctx="export",
        )
        if raw_obj["format"] != EXPORT_FORMAT or raw_obj["version"] != EXPORT_VERSION:
            raise validation_error("unrecognized export format or version")

        highest_day = require_non_neg_int(raw_obj["highest_day"], "highest_day")
        feed_token = raw_obj["feed_token"]
        scanner_token = raw_obj["scanner_token"]
        ops_token = raw_obj["ops_token"]
        if not isinstance(feed_token, str) or not isinstance(scanner_token, str) or not isinstance(ops_token, str):
            raise validation_error("role tokens must be strings")

        if not isinstance(raw_obj["used_tokens"], list):
            raise validation_error("used_tokens must be a list")
        used_tokens: set[str] = set()
        for tok in raw_obj["used_tokens"]:
            t = require_token_str(tok, "used_tokens[]")
            if t in used_tokens:
                raise validation_error("duplicate token in used_tokens")
            used_tokens.add(t)

        if not isinstance(raw_obj["teams"], list):
            raise validation_error("teams must be a list")
        teams: dict[str, str] = {}
        active_tokens: dict[str, tuple[str, str | None]] = {}
        if feed_token or scanner_token or ops_token:
            for r_name, r_tok in (("feed", feed_token), ("scanner", scanner_token), ("ops", ops_token)):
                require_token_str(r_tok, f"{r_name}_token")
                if r_tok in active_tokens:
                    raise validation_error("duplicate active role token")
                if r_tok not in used_tokens:
                    raise validation_error("active token missing from used_tokens")
                active_tokens[r_tok] = (r_name, None)
        elif raw_obj["teams"] or used_tokens:
            raise validation_error("empty role tokens with non-empty teams or used_tokens")

        for i, item in enumerate(raw_obj["teams"]):
            if not isinstance(item, dict):
                raise validation_error(f"teams[{i}] must be an object")
            check_keys(item, {"team_id", "token"}, ctx=f"teams[{i}]")
            tid = require_id(item["team_id"], f"teams[{i}].team_id")
            tok = require_token_str(item["token"], f"teams[{i}].token")
            if tid in teams or tok in active_tokens or tok not in used_tokens:
                raise validation_error("invalid team token state in export")
            teams[tid] = tok
            active_tokens[tok] = ("team", tid)

        if not isinstance(raw_obj["releases"], list):
            raise validation_error("releases must be a list")
        releases: dict[str, dict[str, Release]] = {}
        for i, item in enumerate(raw_obj["releases"]):
            if not isinstance(item, dict):
                raise validation_error(f"releases[{i}] must be an object")
            check_keys(item, {"package", "version", "day"}, ctx=f"releases[{i}]")
            pkg = require_package(item["package"], f"releases[{i}].package")
            ver_s, ver_t = parse_version(item["version"], f"releases[{i}].version")
            day = require_non_neg_int(item["day"], f"releases[{i}].day")
            if day > highest_day:
                raise validation_error("release day exceeds highest_day")
            pkg_rels = releases.setdefault(pkg, {})
            if ver_s in pkg_rels:
                raise validation_error("duplicate release in export")
            pkg_rels[ver_s] = Release(pkg, ver_s, ver_t, day)

        if not isinstance(raw_obj["deployments"], list):
            raise validation_error("deployments must be a list")
        deployments: dict[str, Deployment] = {}
        exposures_by_dep: dict[str, dict[str, Exposure]] = {}
        for i, item in enumerate(raw_obj["deployments"]):
            if not isinstance(item, dict):
                raise validation_error(f"deployments[{i}] must be an object")
            check_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
                ctx=f"deployments[{i}]",
            )
            did = require_id(item["deployment_id"], f"deployments[{i}].deployment_id")
            tid = require_id(item["team_id"], f"deployments[{i}].team_id")
            if did in deployments or tid not in teams:
                raise validation_error("invalid deployment reference in export")
            crit = require_int_range(item["criticality"], f"deployments[{i}].criticality", 1, 5)
            wins = validate_windows(item["windows"], f"deployments[{i}].windows")
            lsd = item["last_scan_day"]
            if lsd is not None:
                lsd = require_non_neg_int(lsd, f"deployments[{i}].last_scan_day")
                if lsd > highest_day:
                    raise validation_error("last_scan_day exceeds highest_day")
            if not isinstance(item["packages"], list):
                raise validation_error("deployment.packages must be a list")
            pkgs_map: dict[str, tuple[str, tuple[int, int, int]]] = {}
            sorted_pkgs: list[dict[str, str]] = []
            for j, p_item in enumerate(item["packages"]):
                if not isinstance(p_item, dict):
                    raise validation_error("package entry must be an object")
                check_keys(p_item, {"package", "version"}, ctx=f"deployments[{i}].packages[{j}]")
                p_name = require_package(p_item["package"])
                v_s, v_t = parse_version(p_item["version"])
                if p_name in pkgs_map or v_s not in releases.get(p_name, {}):
                    raise validation_error("invalid or unreleased deployment package in export")
                pkgs_map[p_name] = (v_s, v_t)
                sorted_pkgs.append({"package": p_name, "version": v_s})
            sorted_pkgs.sort(key=lambda r: r["package"])
            deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                windows_set=frozenset(wins),
                packages=pkgs_map,
                sorted_packages=sorted_pkgs,
                last_scan_day=lsd,
            )
            exposures_by_dep[did] = {}

        if not isinstance(raw_obj["advisories"], list):
            raise validation_error("advisories must be a list")
        advisories: dict[str, Advisory] = {}
        advisories_by_pkg: dict[str, list[Advisory]] = {}
        for i, item in enumerate(raw_obj["advisories"]):
            if not isinstance(item, dict):
                raise validation_error(f"advisories[{i}] must be an object")
            check_keys(
                item,
                {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
                ctx=f"advisories[{i}]",
            )
            aid = require_id(item["advisory_id"], f"advisories[{i}].advisory_id")
            if aid in advisories:
                raise validation_error("duplicate advisory_id in export")
            pkg = require_package(item["package"])
            if not isinstance(item["ranges"], list) or not (1 <= len(item["ranges"]) <= 10):
                raise validation_error("advisory ranges invalid")
            ranges = [validate_range_obj(r) for r in item["ranges"]]
            sev = require_int_range(item["severity"], "severity", 0, 100)
            lik = require_int_range(item["likelihood"], "likelihood", 0, 1000)
            pub = require_non_neg_int(item["published_day"], "published_day")
            if pub > highest_day:
                raise validation_error("published_day exceeds highest_day")
            exp_day = item["exploited_day"]
            if exp_day is not None:
                exp_day = require_non_neg_int(exp_day, "exploited_day")
                if exp_day > highest_day:
                    raise validation_error("exploited_day exceeds highest_day")
            adv = Advisory(aid, pkg, ranges, sev, lik, pub, exp_day)
            advisories[aid] = adv
            advisories_by_pkg.setdefault(pkg, []).append(adv)

        if not isinstance(raw_obj["exposures"], list):
            raise validation_error("exposures must be a list")
        open_exposures: dict[tuple[str, str], Exposure] = {}
        for i, item in enumerate(raw_obj["exposures"]):
            if not isinstance(item, dict):
                raise validation_error(f"exposures[{i}] must be an object")
            check_keys(
                item,
                {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
                ctx=f"exposures[{i}]",
            )
            did = require_id(item["deployment_id"], f"exposures[{i}].deployment_id")
            aid = require_id(item["advisory_id"], f"exposures[{i}].advisory_id")
            pkg = require_package(item["package"])
            ver_s, ver_t = parse_version(item["version"])
            opened_day = require_non_neg_int(item["opened_day"], "opened_day")
            fix_by = require_non_neg_int(item["fix_by"], "fix_by")
            if did not in deployments or aid not in advisories or (did, aid) in open_exposures:
                raise validation_error("invalid exposure reference in export")
            adv = advisories[aid]
            dep = deployments[did]
            if adv.package != pkg or dep.packages.get(pkg, (None, None))[0] != ver_s:
                raise validation_error("exposure does not match deployment package")
            if not version_in_ranges(ver_t, adv.ranges):
                raise validation_error("exposure version not in advisory ranges")
            if opened_day > highest_day or fix_by != compute_fix_by(opened_day, adv.severity):
                raise validation_error("invalid exposure dates in export")
            exp = Exposure(did, aid, pkg, ver_s, opened_day, fix_by)
            open_exposures[(did, aid)] = exp
            exposures_by_dep[did][aid] = exp

        expected_pairs = {
            (did, adv.advisory_id)
            for did, dep in deployments.items()
            for pkg, (_, vt) in dep.packages.items()
            for adv in advisories_by_pkg.get(pkg, ())
            if version_in_ranges(vt, adv.ranges)
        }
        if set(open_exposures.keys()) != expected_pairs:
            raise validation_error("exposures do not match deployment packages and advisory ranges")

        if not isinstance(raw_obj["plans"], list):
            raise validation_error("plans must be a list")
        plans: dict[int, dict[str, Any]] = {}
        for i, item in enumerate(raw_obj["plans"]):
            if not isinstance(item, dict):
                raise validation_error(f"plans[{i}] must be an object")
            check_keys(item, {"day", "slots", "upgrades"}, ctx=f"plans[{i}]")
            p_day = require_non_neg_int(item["day"], "plan.day")
            p_slots = require_int_range(item["slots"], "plan.slots", 0, 1000)
            if p_day > highest_day or p_day in plans:
                raise validation_error("invalid plan day in export")
            if not isinstance(item["upgrades"], list):
                raise validation_error("plan.upgrades must be a list")
            for u in item["upgrades"]:
                if not isinstance(u, dict):
                    raise validation_error("plan upgrade must be an object")
                check_keys(u, {"deployment_id", "package", "version"}, ctx="plan.upgrade")
                require_id(u["deployment_id"], "plan.upgrade.deployment_id")
                require_package(u["package"])
                parse_version(u["version"])
            plans[p_day] = {"day": p_day, "slots": p_slots, "upgrades": list(item["upgrades"])}

        if not isinstance(raw_obj["idempotency"], list):
            raise validation_error("idempotency must be a list")
        idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        for i, item in enumerate(raw_obj["idempotency"]):
            if not isinstance(item, dict):
                raise validation_error(f"idempotency[{i}] must be an object")
            check_keys(
                item,
                {"caller_id", "key", "path", "body_canonical", "status_code", "response_body"},
                ctx=f"idempotency[{i}]",
            )
            cid = item["caller_id"]
            if not isinstance(cid, str):
                raise validation_error("caller_id must be a string")
            if cid not in ("feed", "scanner", "ops"):
                if not cid.startswith("team:") or cid[5:] not in teams:
                    raise validation_error("unknown caller_id in export")
            ikey = item["key"]
            if not isinstance(ikey, str) or not (1 <= len(ikey) <= 200):
                raise validation_error("invalid idempotency key in export")
            ipath = item["path"]
            body_can = item["body_canonical"]
            status_code = item["status_code"]
            resp_body = item["response_body"]
            if (
                not isinstance(ipath, str)
                or not isinstance(body_can, str)
                or not is_strict_int(status_code)
                or not isinstance(resp_body, dict)
                or (cid, ikey) in idempotency
            ):
                raise validation_error("invalid idempotency record in export")
            idempotency[(cid, ikey)] = IdempotencyRecord(
                cid, ikey, ipath, body_can, status_code, resp_body
            )

        # Persist atomically into SQLite, then swap memory.
        with self._lock:
            cur = self._begin()
            try:
                for tbl in (
                    "meta", "used_tokens", "teams", "deployments",
                    "releases", "advisories", "exposures", "plans", "idempotency"
                ):
                    cur.execute(f"DELETE FROM {tbl}")
                cur.executemany(
                    "INSERT INTO meta (k, v) VALUES (?, ?)",
                    [
                        ("highest_day", str(highest_day)),
                        ("feed_token", feed_token),
                        ("scanner_token", scanner_token),
                        ("ops_token", ops_token),
                    ],
                )
                cur.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(tok,) for tok in used_tokens],
                )
                cur.executemany(
                    "INSERT INTO teams (team_id, token) VALUES (?, ?)",
                    list(teams.items()),
                )
                cur.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            dep.deployment_id,
                            dep.team_id,
                            dep.criticality,
                            json.dumps(dep.windows),
                            json.dumps([[p["package"], p["version"]] for p in dep.sorted_packages]),
                            dep.last_scan_day,
                        )
                        for dep in deployments.values()
                    ],
                )
                cur.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    [
                        (rel.package, rel.version, rel.day)
                        for pkg_rels in releases.values()
                        for rel in pkg_rels.values()
                    ],
                )
                cur.executemany(
                    "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            adv.advisory_id,
                            adv.package,
                            json.dumps([{"introduced": r["introduced"], "fixed": r["fixed"]} for r in adv.ranges]),
                            adv.severity,
                            adv.likelihood,
                            adv.published_day,
                            adv.exploited_day,
                        )
                        for adv in advisories.values()
                    ],
                )
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (exp.deployment_id, exp.advisory_id, exp.package, exp.version, exp.opened_day, exp.fix_by)
                        for exp in open_exposures.values()
                    ],
                )
                cur.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [
                        (p_day, p["slots"], json.dumps(p["upgrades"]))
                        for p_day, p in plans.items()
                    ],
                )
                cur.executemany(
                    "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            rec.caller_id, rec.key, rec.path, rec.body_canonical,
                            rec.status_code, json.dumps(rec.response_body),
                        )
                        for rec in idempotency.values()
                    ],
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            self.highest_day = highest_day
            self.feed_token = feed_token
            self.scanner_token = scanner_token
            self.ops_token = ops_token
            self.teams = teams
            self.active_tokens = active_tokens
            self.used_tokens = used_tokens
            self.deployments = deployments
            self.releases = releases
            self.advisories = advisories
            self.advisories_by_pkg = advisories_by_pkg
            self.open_exposures = open_exposures
            self.exposures_by_dep = exposures_by_dep
            self._sorted_exposures_cache = None
            self.plans = plans
            self.idempotency = idempotency

    # --- Mutating API operations ---

    def rotate_token(
        self, caller_id: str, idem_key: str, path: str, body_canonical: str,
        parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_token = parsed["token"]
            if parsed["kind"] == "team":
                team_id = parsed["team_id"]
                if team_id not in self.teams:
                    err = ApiError(404, "not_found", f"unknown team {team_id}")
                    return self._save_refusal(caller_id, idem_key, path, body_canonical, 404, err.to_dict())
            if new_token in self.used_tokens:
                err = ApiError(409, "token_taken", "token is already in use or was previously used")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_highest = max(self.highest_day, day)
            if parsed["kind"] == "team":
                team_id = parsed["team_id"]
                old_token = self.teams[team_id]
                resp = {"token": {"team_id": team_id, "day": day}}
            else:
                role = parsed["role"]
                old_token = self.feed_token if role == "feed" else self.scanner_token
                resp = {"token": {"role": role, "day": day}}

            cur = self._begin()
            try:
                if parsed["kind"] == "team":
                    cur.execute("UPDATE teams SET token = ? WHERE team_id = ?", (new_token, parsed["team_id"]))
                else:
                    meta_key = "feed_token" if parsed["role"] == "feed" else "scanner_token"
                    cur.execute("UPDATE meta SET v = ? WHERE k = ?", (new_token, meta_key))
                cur.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 200, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            del self.active_tokens[old_token]
            self.used_tokens.add(new_token)
            if parsed["kind"] == "team":
                team_id = parsed["team_id"]
                self.teams[team_id] = new_token
                self.active_tokens[new_token] = ("team", team_id)
            else:
                role = parsed["role"]
                if role == "feed":
                    self.feed_token = new_token
                else:
                    self.scanner_token = new_token
                self.active_tokens[new_token] = (role, None)
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 200, resp

    def create_release(
        self, caller_id: str, idem_key: str, path: str, body_canonical: str,
        parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            pkg = parsed["package"]
            ver = parsed["version"]
            if ver in self.releases.get(pkg, {}):
                err = ApiError(409, "already_released", f"{pkg} {ver} is already released")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_highest = max(self.highest_day, day)
            rel = Release(pkg, ver, parsed["version_tuple"], day)
            resp = {"release": rel.to_dict()}

            cur = self._begin()
            try:
                cur.execute(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    (pkg, ver, day),
                )
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 201, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            self.releases.setdefault(pkg, {})[ver] = rel
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 201, resp

    def create_advisory(
        self, caller_id: str, idem_key: str, path: str, body_canonical: str,
        parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            aid = parsed["advisory_id"]
            if aid in self.advisories:
                err = ApiError(409, "already_exists", f"advisory {aid} already exists")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            pkg = parsed["package"]
            ranges = parsed["ranges"]
            sev = parsed["severity"]
            lik = parsed["likelihood"]
            adv = Advisory(aid, pkg, ranges, sev, lik, day, None)
            fix_by = compute_fix_by(day, sev)

            new_exposures: list[Exposure] = []
            for dep in self.deployments.values():
                running = dep.packages.get(pkg)
                if running is not None and version_in_ranges(running[1], ranges):
                    new_exposures.append(Exposure(dep.deployment_id, aid, pkg, running[0], day, fix_by))

            new_highest = max(self.highest_day, day)
            resp = {"advisory": adv.to_dict()}
            ranges_json = json.dumps([{"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges])

            cur = self._begin()
            try:
                cur.execute(
                    "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (aid, pkg, ranges_json, sev, lik, day),
                )
                if new_exposures:
                    cur.executemany(
                        "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (e.deployment_id, e.advisory_id, e.package, e.version, e.opened_day, e.fix_by)
                            for e in new_exposures
                        ],
                    )
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 201, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            self.advisories[aid] = adv
            self.advisories_by_pkg.setdefault(pkg, []).append(adv)
            if new_exposures:
                for exp in new_exposures:
                    self.open_exposures[(exp.deployment_id, aid)] = exp
                    self.exposures_by_dep.setdefault(exp.deployment_id, {})[aid] = exp
                self._sorted_exposures_cache = None
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 201, resp

    def flag_exploited(
        self, advisory_id: str, caller_id: str, idem_key: str, path: str,
        body_canonical: str, parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise ApiError(404, "not_found", f"unknown advisory {advisory_id}")

            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            if adv.exploited_day is not None:
                err = ApiError(409, "already_exploited", f"advisory {advisory_id} is already exploited")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_highest = max(self.highest_day, day)
            adv_dict = adv.to_dict()
            adv_dict["exploited_day"] = day
            resp = {"advisory": adv_dict}

            cur = self._begin()
            try:
                cur.execute("UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?", (day, advisory_id))
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 200, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            adv.exploited_day = day
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 200, resp

    def record_scan(
        self, deployment_id: str, caller_id: str, idem_key: str, path: str,
        body_canonical: str, parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"unknown deployment {deployment_id}")

            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            pkgs_in = parsed["packages"]
            for pkg, ver_s, _ in pkgs_in:
                if ver_s not in self.releases.get(pkg, {}):
                    err = ApiError(409, "unknown_release", f"unreleased package {pkg} {ver_s}")
                    return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_pkgs_map: dict[str, tuple[str, tuple[int, int, int]]] = {}
            new_sorted_pkgs: list[dict[str, str]] = []
            for pkg, ver_s, ver_t in sorted(pkgs_in, key=lambda x: x[0]):
                new_pkgs_map[pkg] = (ver_s, ver_t)
                new_sorted_pkgs.append({"package": pkg, "version": ver_s})

            # Compute exposures that should hold after this scan.
            holding: dict[str, tuple[str, str]] = {}
            for pkg, (ver_s, ver_t) in new_pkgs_map.items():
                for adv in self.advisories_by_pkg.get(pkg, ()):
                    if version_in_ranges(ver_t, adv.ranges):
                        holding[adv.advisory_id] = (pkg, ver_s)

            current_dep_exps = self.exposures_by_dep.get(deployment_id, {})
            to_close = [aid for aid in current_dep_exps if aid not in holding]
            to_update: list[tuple[str, str]] = []
            to_open: list[Exposure] = []
            for aid, (pkg, ver_s) in holding.items():
                if aid in current_dep_exps:
                    if current_dep_exps[aid].version != ver_s:
                        to_update.append((aid, ver_s))
                else:
                    fix_by = compute_fix_by(day, self.advisories[aid].severity)
                    to_open.append(Exposure(deployment_id, aid, pkg, ver_s, day, fix_by))

            new_highest = max(self.highest_day, day)
            dep_resp = {
                "deployment_id": dep.deployment_id,
                "team_id": dep.team_id,
                "criticality": dep.criticality,
                "windows": list(dep.windows),
                "packages": new_sorted_pkgs,
                "last_scan_day": day,
            }
            resp = {"deployment": dep_resp}
            pkgs_json = json.dumps([[p["package"], p["version"]] for p in new_sorted_pkgs])

            cur = self._begin()
            try:
                cur.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                    (pkgs_json, day, deployment_id),
                )
                if to_close:
                    cur.executemany(
                        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        [(deployment_id, aid) for aid in to_close],
                    )
                if to_update:
                    cur.executemany(
                        "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                        [(ver_s, deployment_id, aid) for aid, ver_s in to_update],
                    )
                if to_open:
                    cur.executemany(
                        "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (e.deployment_id, e.advisory_id, e.package, e.version, e.opened_day, e.fix_by)
                            for e in to_open
                        ],
                    )
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 200, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            dep.packages = new_pkgs_map
            dep.sorted_packages = new_sorted_pkgs
            dep.last_scan_day = day
            for aid in to_close:
                del current_dep_exps[aid]
                del self.open_exposures[(deployment_id, aid)]
            for aid, ver_s in to_update:
                current_dep_exps[aid].version = ver_s
            for exp in to_open:
                current_dep_exps[exp.advisory_id] = exp
                self.open_exposures[(deployment_id, exp.advisory_id)] = exp
            if to_close or to_open:
                self._sorted_exposures_cache = None
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 200, resp

    def change_deployment(
        self, deployment_id: str, caller_id: str, idem_key: str, path: str,
        body_canonical: str, parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"unknown deployment {deployment_id}")

            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            new_crit = parsed.get("criticality", dep.criticality)
            new_wins = list(parsed["windows"]) if "windows" in parsed else list(dep.windows)
            new_highest = max(self.highest_day, day)

            dep_resp = {
                "deployment_id": dep.deployment_id,
                "team_id": dep.team_id,
                "criticality": new_crit,
                "windows": list(new_wins),
                "packages": [dict(p) for p in dep.sorted_packages],
                "last_scan_day": dep.last_scan_day,
            }
            resp = {"deployment": dep_resp}

            cur = self._begin()
            try:
                cur.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                    (new_crit, json.dumps(new_wins), deployment_id),
                )
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 200, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            dep.criticality = new_crit
            dep.windows = new_wins
            dep.windows_set = frozenset(new_wins)
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 200, resp

    def create_plan(
        self, caller_id: str, idem_key: str, path: str, body_canonical: str,
        parsed: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            day = parsed["day"]
            if day < self.highest_day:
                err = ApiError(409, "stale_time", "day is older than highest accepted day")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            if day in self.plans:
                err = ApiError(409, "already_planned", f"plan already exists for day {day}")
                return self._save_refusal(caller_id, idem_key, path, body_canonical, 409, err.to_dict())

            slots = parsed["slots"]
            upgrades = choose_plan(
                day=day,
                slots=slots,
                deployments=self.deployments,
                exposures_by_dep=self.exposures_by_dep,
                advisories=self.advisories,
                advisories_by_pkg=self.advisories_by_pkg,
                releases=self.releases,
            )
            plan = {"day": day, "slots": slots, "upgrades": upgrades}
            resp = {"plan": plan}
            new_highest = max(self.highest_day, day)

            cur = self._begin()
            try:
                cur.execute(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    (day, slots, json.dumps(upgrades)),
                )
                cur.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)", (str(new_highest),))
                rec = self._record_idempotency_db(cur, caller_id, idem_key, path, body_canonical, 201, resp)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            self.plans[day] = plan
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = rec
            return 201, resp

    # --- Read operations ---

    def get_advisory(self, advisory_id: str) -> dict[str, Any]:
        with self._lock:
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise ApiError(404, "not_found", f"unknown advisory {advisory_id}")
            return {"advisory": adv.to_dict()}

    def get_deployment(self, deployment_id: str, role: str, team_id: str | None) -> dict[str, Any]:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None or (role == "team" and dep.team_id != team_id):
                raise ApiError(404, "not_found", f"unknown deployment {deployment_id}")
            return {"deployment": dep.to_dict()}

    def check_deployment_visible(self, deployment_id: str, role: str, team_id: str | None) -> None:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None or (role == "team" and dep.team_id != team_id):
                raise ApiError(404, "not_found", f"unknown deployment {deployment_id}")

    def list_exposures(
        self, role: str, team_id: str | None, deployment_filter: str | None,
        limit: int, after: tuple[str, str] | None
    ) -> dict[str, Any]:
        with self._lock:
            if deployment_filter is not None:
                dep = self.deployments.get(deployment_filter)
                if dep is None or (role == "team" and dep.team_id != team_id):
                    raise ApiError(404, "not_found", f"unknown deployment {deployment_filter}")
                items = [
                    self.exposures_by_dep[deployment_filter][aid]
                    for aid in sorted(self.exposures_by_dep.get(deployment_filter, ()))
                ]
            else:
                if self._sorted_exposures_cache is None:
                    self._sorted_exposures_cache = [
                        self.open_exposures[k] for k in sorted(self.open_exposures)
                    ]
                if role == "team":
                    items = [
                        exp for exp in self._sorted_exposures_cache
                        if self.deployments[exp.deployment_id].team_id == team_id
                    ]
                else:
                    items = self._sorted_exposures_cache

            if after is not None:
                items = [
                    exp for exp in items
                    if (exp.deployment_id, exp.advisory_id) > after
                ]

            has_more = len(items) > limit
            page = items[:limit]
            d = self.highest_day
            rows = []
            for exp in page:
                adv = self.advisories[exp.advisory_id]
                rows.append({
                    "deployment_id": exp.deployment_id,
                    "advisory_id": exp.advisory_id,
                    "package": exp.package,
                    "version": exp.version,
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                    "exploited": adv.exploited_day is not None,
                    "overdue": d > exp.fix_by,
                })
            return {"exposures": rows, "has_more": has_more}

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            d = self.highest_day
            open_count = len(self.open_exposures)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for exp in self.open_exposures.values():
                adv = self.advisories[exp.advisory_id]
                dep = self.deployments[exp.deployment_id]
                if d > exp.fix_by:
                    overdue_count += 1
                if adv.exploited_day is not None:
                    exploited_count += 1
                risk += exposure_weight(dep.criticality, adv.severity, adv.exploited_day, d, exp.fix_by)
            return {
                "day": d,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }
