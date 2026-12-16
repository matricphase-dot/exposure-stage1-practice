"""Comprehensive Stage 1 contract, concurrency, persistence, and planner tests."""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import socket
import subprocess
import sys
import time
import uuid

import httpx
import pytest

STAGE_DIR = pathlib.Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_health(base_url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200 and r.json() == {"status": "ok"}:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"service did not become healthy at {base_url}")


class ServiceRunner:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = data_dir
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = str(self.data_dir)
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--workers",
                "1",
                "--log-level",
                "warning",
            ],
            cwd=str(STAGE_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _wait_health(self.base_url)

    def _kill_tree(self) -> None:
        if self.proc is None:
            return
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)], capture_output=True)
        else:
            self.proc.kill()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def kill_and_restart(self) -> None:
        assert self.proc is not None
        self._kill_tree()
        self.start()

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self._kill_tree()


@pytest.fixture
def svc(tmp_path):
    runner = ServiceRunner(tmp_path / "data")
    runner.start()
    yield runner
    runner.stop()


def default_fleet() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def hdrs(token: str | None = None, key: str | None = None) -> dict[str, str]:
    h: dict[str, str] = {}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def assert_err(resp: httpx.Response, status: int, code: str) -> None:
    assert resp.status_code == status, f"expected {status}, got {resp.status_code}: {resp.text}"
    body = resp.json()
    assert body["error"]["code"] == code, f"expected {code}, got {body}"
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]


def test_reset_validation_and_atomicity(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204

    bad_bodies = [
        {},
        {**default_fleet(), "extra": 1},
        {**default_fleet(), "feed_token": ""},
        {**default_fleet(), "scanner_token": "tok-feed"},
        {**default_fleet(), "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]},
        {**default_fleet(), "teams": [{"team_id": "t1", "token": "tok-ops"}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "unknown", "criticality": 3, "windows": [0]}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}]},
        {**default_fleet(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}]},
        {**default_fleet(), "deployments": [{"deployment_id": "bad/id", "team_id": "t1", "criticality": 3, "windows": [0]}]},
    ]
    for bad in bad_bodies:
        assert_err(c.post("/_test/reset", json=bad), 422, "validation_failed")

    # Original state must be preserved after rejected resets.
    assert c.get("/deployments/d1", headers=hdrs("tok-t1")).status_code == 200
    c.close()


def test_request_checking_order(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204

    # 1. Token checked first (even with unknown path id & bad body)
    assert_err(c.post("/deployments/missing/scans", content=b"not-json"), 401, "unauthenticated")
    assert_err(c.post("/deployments/missing/scans", headers=hdrs("bad-tok"), content=b"not-json"), 401, "unauthenticated")

    # 2. Caller permission checked second (even with unknown path id & bad body)
    assert_err(c.post("/deployments/missing/scans", headers=hdrs("tok-t1"), content=b"not-json"), 403, "forbidden")
    assert_err(c.get("/summary", headers=hdrs("tok-feed")), 403, "forbidden")
    assert_err(c.get("/advisories/missing", headers=hdrs("tok-feed")), 403, "forbidden")

    # 3. Path id checked third (even with missing Idempotency-Key & bad body)
    assert_err(c.post("/deployments/missing/scans", headers=hdrs("tok-scanner"), content=b"not-json"), 404, "not_found")
    assert_err(c.post("/advisories/missing/exploited", headers=hdrs("tok-feed"), content=b"not-json"), 404, "not_found")
    assert_err(c.post("/deployments/missing/changes", headers=hdrs("tok-ops"), content=b"not-json"), 404, "not_found")
    # Team seeing another team's deployment is 404, not 403
    assert_err(c.get("/deployments/d2", headers=hdrs("tok-t1")), 404, "not_found")

    # 4. Body and Idempotency-Key checked fourth
    assert_err(c.post("/releases", headers=hdrs("tok-feed"), json={"package": "libz", "version": "1.0.0", "day": 0}), 422, "validation_failed")
    assert_err(c.post("/releases", headers=hdrs("tok-feed", "x" * 201), json={"package": "libz", "version": "1.0.0", "day": 0}), 422, "validation_failed")
    assert_err(c.post("/releases", headers=hdrs("tok-feed", "k1"), json={"package": "libz", "version": "01.0.0", "day": 0}), 422, "validation_failed")
    assert_err(c.post("/releases", headers=hdrs("tok-feed", "k1"), json={"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}), 422, "validation_failed")

    # Advance day to 5
    r = c.post("/releases", headers=hdrs("tok-feed", "rel-5"), json={"package": "libz", "version": "1.0.0", "day": 5})
    assert r.status_code == 201

    # 5. Repeated key checked before stale_time (so replay of day 5 succeeds even after day moves to 10)
    assert c.post("/releases", headers=hdrs("tok-feed", "rel-10"), json={"package": "libz", "version": "1.1.0", "day": 10}).status_code == 201
    replay = c.post("/releases", headers=hdrs("tok-feed", "rel-5"), json={"day": 5, "version": "1.0.0", "package": "libz"})
    assert replay.status_code == 201
    assert replay.json() == r.json()

    # Reuse key on different body or different path -> 409 idempotency_key_reuse
    assert_err(c.post("/releases", headers=hdrs("tok-feed", "rel-5"), json={"package": "libz", "version": "1.2.0", "day": 10}), 409, "idempotency_key_reuse")
    assert_err(c.post("/advisories", headers=hdrs("tok-feed", "rel-5"), json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 10}), 409, "idempotency_key_reuse")

    # 6. stale_time checked before state (POST /tokens unknown team with day < 10 -> 409 stale_time, NOT 404)
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "tok-stale"), json={"team_id": "unknown", "token": "t-new", "day": 9}), 409, "stale_time")
    # Replaying that refused stale_time request with a different body is idempotency_key_reuse, with same body is 409 stale_time
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "tok-stale"), json={"team_id": "unknown", "token": "t-new", "day": 9}), 409, "stale_time")

    # 7. Refusal at step 7 (unknown_release) is recorded and stays 409 even after release is later published!
    assert_err(c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "scan-fail"), json={"day": 10, "packages": [{"package": "libz", "version": "2.0.0"}]}), 409, "unknown_release")
    assert c.post("/releases", headers=hdrs("tok-feed", "rel-200"), json={"package": "libz", "version": "2.0.0", "day": 10}).status_code == 201
    assert_err(c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "scan-fail"), json={"day": 10, "packages": [{"package": "libz", "version": "2.0.0"}]}), 409, "unknown_release")
    c.close()


def test_validation_edges_versions_ranges_tokens(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204

    # Invalid versions
    for bad_ver in ("01.0.0", "1.02.0", "1.0.03", "1.0", "1.0.0.0", "1000000000.0.0", "v1.0.0", "1.0.0\n", 100):
        assert_err(c.post("/releases", headers=hdrs("tok-feed", str(uuid.uuid4())), json={"package": "libz", "version": bad_ver, "day": 0}), 422, "validation_failed")

    # Valid boundary versions (9 digits, 0.0.0)
    assert c.post("/releases", headers=hdrs("tok-feed", "r0"), json={"package": "libz", "version": "0.0.0", "day": 0}).status_code == 201
    assert c.post("/releases", headers=hdrs("tok-feed", "r9"), json={"package": "libz", "version": "999999999.0.10", "day": 0}).status_code == 201

    # Ranges validation
    for bad_ranges in (
        [],
        [{"introduced": "1.0.0", "fixed": "1.0.0"}],
        [{"introduced": "1.10.0", "fixed": "1.9.0"}],
        [{"introduced": "1.0.0"}],
        [{"introduced": "1.0.0", "fixed": None, "extra": 1}],
        [{"introduced": None, "fixed": "1.0.0"}] * 11,
    ):
        assert_err(
            c.post("/advisories", headers=hdrs("tok-feed", str(uuid.uuid4())), json={
                "advisory_id": "A-bad", "package": "libz", "ranges": bad_ranges,
                "severity": 50, "likelihood": 100, "day": 0,
            }),
            422, "validation_failed",
        )

    # Advisory with null/null range and 10 ranges works
    assert c.post("/advisories", headers=hdrs("tok-feed", "adv-ok"), json={
        "advisory_id": "A-all", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}],
        "severity": 0, "likelihood": 0, "day": 0,
    }).status_code == 201

    # Tokens validation & scoping across rotation
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "t-bad1"), json={"role": "ops", "token": "x", "day": 0}), 422, "validation_failed")
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "t-bad2"), json={"role": "feed", "team_id": "t1", "token": "x", "day": 0}), 422, "validation_failed")
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "t-taken"), json={"role": "feed", "token": "tok-t1", "day": 0}), 409, "token_taken")

    # Rotate feed token, confirm old fails, old cannot be reused, and old idempotency key is kept by caller!
    assert c.post("/tokens", headers=hdrs("tok-ops", "t-rot1"), json={"role": "feed", "token": "tok-feed-2", "day": 0}).status_code == 200
    assert_err(c.post("/releases", headers=hdrs("tok-feed", "r-old"), json={"package": "libz", "version": "1.0.0", "day": 0}), 401, "unauthenticated")
    assert_err(c.post("/tokens", headers=hdrs("tok-ops", "t-reuse-old"), json={"role": "scanner", "token": "tok-feed", "day": 0}), 409, "token_taken")
    # Replay r0 with NEW feed token -> must return cached 201!
    r0_again = c.post("/releases", headers=hdrs("tok-feed-2", "r0"), json={"package": "libz", "version": "0.0.0", "day": 0})
    assert r0_again.status_code == 201
    c.close()


def test_exposures_lifecycle_pagination_and_rule4_zero_severity(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204

    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert c.post("/releases", headers=hdrs("tok-feed", f"rel-{v}"), json={"package": "libz", "version": v, "day": 0}).status_code == 201

    # Scan d1 and d3 on day 1
    assert c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "s1"), json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
    assert c.post("/deployments/d3/scans", headers=hdrs("tok-scanner", "s2"), json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200

    # Publish severity=0 advisory (closes at 1.2.0) and severity=95 advisory (closes at 1.2.0) on day 2
    assert c.post("/advisories", headers=hdrs("tok-feed", "a1"), json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 0, "likelihood": 0, "day": 2,
    }).status_code == 201
    assert c.post("/advisories", headers=hdrs("tok-feed", "a2"), json={
        "advisory_id": "A2", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 95, "likelihood": 0, "day": 2,
    }).status_code == 201

    # Re-scan d1 with 1.1.0 on day 4: opened_day MUST stay 2 and fix_by MUST stay 2+180=182 and 2+7=9!
    assert c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "s3"), json={"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}]}).status_code == 200

    # Change d1 criticality on day 5: fix_by MUST NOT move!
    assert c.post("/deployments/d1/changes", headers=hdrs("tok-ops", "ch1"), json={"day": 5, "criticality": 5}).status_code == 200

    # Pagination & filtering on GET /exposures
    p1 = c.get("/exposures", headers=hdrs("tok-t1"), params={"limit": 2}).json()
    assert len(p1["exposures"]) == 2 and p1["has_more"] is True
    assert [(e["deployment_id"], e["advisory_id"]) for e in p1["exposures"]] == [("d1", "A1"), ("d1", "A2")]
    assert p1["exposures"][0]["version"] == "1.1.0"
    assert p1["exposures"][0]["opened_day"] == 2
    assert p1["exposures"][0]["fix_by"] == 182
    assert p1["exposures"][1]["fix_by"] == 9

    last = p1["exposures"][-1]
    p2 = c.get("/exposures", headers=hdrs("tok-t1"), params={"limit": 2, "after": f"{last['deployment_id']}/{last['advisory_id']}"}).json()
    assert len(p2["exposures"]) == 2 and p2["has_more"] is False
    assert [(e["deployment_id"], e["advisory_id"]) for e in p2["exposures"]] == [("d3", "A1"), ("d3", "A2")]

    # Team t2 sees nothing, cannot filter by d1
    assert c.get("/exposures", headers=hdrs("tok-t2")).json() == {"exposures": [], "has_more": False}
    assert_err(c.get("/exposures", headers=hdrs("tok-t2"), params={"deployment_id": "d1"}), 404, "not_found")
    assert_err(c.get("/exposures", headers=hdrs("tok-ops"), params={"limit": 0}), 422, "validation_failed")
    assert_err(c.get("/exposures", headers=hdrs("tok-ops"), params={"limit": 501}), 422, "validation_failed")
    assert_err(c.get("/exposures", headers=hdrs("tok-ops"), params={"after": "bad"}), 422, "validation_failed")

    # Close d1 via scan 1.2.0 on day 6, then reopen by scanning 1.0.0 on day 7 -> new opened_day=7!
    assert c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "s4"), json={"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}]}).status_code == 200
    assert c.get("/exposures", headers=hdrs("tok-ops"), params={"deployment_id": "d1"}).json()["exposures"] == []
    assert c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "s5"), json={"day": 7, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
    d1_exps = c.get("/exposures", headers=hdrs("tok-ops"), params={"deployment_id": "d1"}).json()["exposures"]
    assert all(e["opened_day"] == 7 for e in d1_exps)

    # Close d3's A2 by removing A2's fix? No, let's test severity=0 alone on d3 on a day where d3 is in window (day 8, d1 window is [0] -> day 8 mod 7 = 1 not in [0])
    # First upgrade d3 to 1.2.0? No, publish A3 (severity 0) on libq and scan d3 with libq 1.0.0, d1 with nothing
    assert c.post("/releases", headers=hdrs("tok-feed", "rq1"), json={"package": "libq", "version": "1.0.0", "day": 8}).status_code == 201
    assert c.post("/releases", headers=hdrs("tok-feed", "rq2"), json={"package": "libq", "version": "1.1.0", "day": 8}).status_code == 201
    assert c.post("/advisories", headers=hdrs("tok-feed", "aq"), json={
        "advisory_id": "A3", "package": "libq",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
        "severity": 0, "likelihood": 0, "day": 8,
    }).status_code == 201
    assert c.post("/deployments/d3/scans", headers=hdrs("tok-scanner", "s6"), json={"day": 8, "packages": [{"package": "libq", "version": "1.0.0"}]}).status_code == 200

    # Day 8: only d3 is in window (8 % 7 == 1), d3 only has A3 (severity 0). With slots=2, plan MUST include d3/libq -> 1.1.0 (Rule 4)!
    plan = c.post("/plans", headers=hdrs("tok-ops", "p8"), json={"day": 8, "slots": 2}).json()["plan"]
    assert plan["upgrades"] == [{"deployment_id": "d3", "package": "libq", "version": "1.1.0"}]
    # Asking for day 8 plan again with different key -> 409 already_planned
    assert_err(c.post("/plans", headers=hdrs("tok-ops", "p8-dup"), json={"day": 8, "slots": 2}), 409, "already_planned")
    c.close()


def test_persistence_across_hard_kill_and_export_import(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204
    assert c.post("/releases", headers=hdrs("tok-feed", "r1"), json={"package": "libz", "version": "1.0.0", "day": 0}).status_code == 201
    assert c.post("/releases", headers=hdrs("tok-feed", "r2"), json={"package": "libz", "version": "1.2.0", "day": 0}).status_code == 201
    assert c.post("/advisories", headers=hdrs("tok-feed", "a1"), json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 80, "likelihood": 50, "day": 1,
    }).status_code == 201
    assert c.post("/deployments/d1/scans", headers=hdrs("tok-scanner", "s1"), json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
    assert c.post("/tokens", headers=hdrs("tok-ops", "t1"), json={"role": "feed", "token": "tok-feed-new", "day": 3}).status_code == 200
    # Refused call saved in idempotency
    assert_err(c.post("/releases", headers=hdrs("tok-feed-new", "r-stale"), json={"package": "libz", "version": "1.3.0", "day": 2}), 409, "stale_time")

    exported = c.get("/_test/export").json()
    c.close()

    # Hard kill (SIGKILL equivalent) and restart on same DATA_DIR
    svc.kill_and_restart()
    c2 = httpx.Client(base_url=svc.base_url, timeout=2.0)

    # Verify rotated token, old token rejected, open exposure, highest_day, and refused idempotency replay!
    assert_err(c2.get("/deployments/d1", headers=hdrs("tok-feed")), 401, "unauthenticated")
    assert c2.get("/summary", headers=hdrs("tok-ops")).json()["day"] == 3
    exps = c2.get("/exposures", headers=hdrs("tok-ops")).json()["exposures"]
    assert len(exps) == 1 and exps[0]["opened_day"] == 2
    assert_err(c2.post("/releases", headers=hdrs("tok-feed-new", "r-stale"), json={"package": "libz", "version": "1.3.0", "day": 2}), 409, "stale_time")
    assert_err(c2.post("/tokens", headers=hdrs("tok-ops", "t-old"), json={"role": "feed", "token": "tok-feed", "day": 3}), 409, "token_taken")

    # Reject arbitrary import and leave state intact
    assert_err(c2.post("/_test/import", json={"hello": "world"}), 422, "validation_failed")
    assert c2.get("/summary", headers=hdrs("tok-ops")).json()["day"] == 3

    # Wipe with reset then import
    assert c2.post("/_test/reset", json=default_fleet()).status_code == 204
    assert c2.get("/summary", headers=hdrs("tok-ops")).json()["open_exposures"] == 0
    assert c2.post("/_test/import", json=exported).status_code == 204
    assert c2.get("/summary", headers=hdrs("tok-ops")).json()["day"] == 3
    assert len(c2.get("/exposures", headers=hdrs("tok-ops")).json()["exposures"]) == 1
    assert_err(c2.post("/releases", headers=hdrs("tok-feed-new", "r-stale"), json={"package": "libz", "version": "1.3.0", "day": 2}), 409, "stale_time")
    c2.close()


def test_50_concurrent_requests(svc):
    c = httpx.Client(base_url=svc.base_url, timeout=2.0)
    assert c.post("/_test/reset", json=default_fleet()).status_code == 204
    for i in range(10):
        assert c.post("/releases", headers=hdrs("tok-feed", f"init-{i}"), json={"package": "libz", "version": f"1.{i}.0", "day": 0}).status_code == 201
    c.close()

    clients = [httpx.Client(base_url=svc.base_url, timeout=1.0, verify=False) for _ in range(50)]
    import threading
    barrier = threading.Barrier(50)

    def worker(idx: int) -> tuple[int, float]:
        client = clients[idx]
        barrier.wait(timeout=10.0)
        t0 = time.monotonic()
        if idx % 3 == 0:
            r = client.post("/releases", headers=hdrs("tok-feed", f"c-rel-{idx}"), json={"package": "libq", "version": f"1.{idx}.0", "day": 1})
        elif idx % 3 == 1:
            # Duplicate idempotency key storm on 2 keys
            k = f"shared-{idx % 2}"
            r = client.post("/deployments/d1/scans", headers=hdrs("tok-scanner", k), json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        else:
            r = client.get("/exposures", headers=hdrs("tok-ops"))
        return r.status_code, time.monotonic() - t0

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(worker, range(50)))
    finally:
        for cl in clients:
            cl.close()

    assert all(code in (200, 201) for code, _ in results), results
    assert max(dt for _, dt in results) < 1.0, results
