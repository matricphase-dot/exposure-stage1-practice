"""Starlette HTTP entrypoint for the Exposure Stage 1 service."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qsl

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from app.store import ExposureStore
from app.validation import (
    ApiError,
    parse_after_param,
    parse_json_body,
    parse_limit_param,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_idempotency_key,
    validate_plan_body,
    validate_release_body,
    validate_scan_body,
    validate_tokens_body,
    validation_error,
)

_STORE: ExposureStore | None = None


def get_store() -> ExposureStore:
    global _STORE
    if _STORE is None:
        _STORE = ExposureStore()
    return _STORE


@asynccontextmanager
async def lifespan(_app: Starlette):
    get_store()
    yield
    if _STORE is not None:
        _STORE.close()


def _authenticate(request: Request) -> tuple[str, str | None, str]:
    """Step 1: validate Bearer token and return (role, team_id, caller_id)."""
    auth = request.headers.get("authorization")
    if not auth:
        raise ApiError(401, "unauthenticated", "Authorization header is required")
    parts = auth.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise ApiError(401, "unauthenticated", "Authorization must be Bearer <token>")
    token = parts[1]
    caller = get_store().authenticate(token)
    if caller is None:
        raise ApiError(401, "unauthenticated", "unknown or expired token")
    role, team_id = caller
    return role, team_id, ExposureStore.caller_identity(role, team_id)


def _require_role(role: str, allowed: tuple[str, ...]) -> None:
    """Step 2: enforce caller role permission."""
    if role not in allowed:
        raise ApiError(403, "forbidden", f"role {role!r} is not permitted for this endpoint")


async def health(_request: Request) -> JSONResponse:
    get_store()
    return JSONResponse({"status": "ok"}, status_code=200)


async def test_reset(request: Request) -> Response:
    raw = await request.body()
    obj, _ = parse_json_body(raw)
    get_store().reset(obj)
    return Response(status_code=204)


async def test_export(_request: Request) -> JSONResponse:
    return JSONResponse(get_store().export_state(), status_code=200)


async def test_import(request: Request) -> Response:
    raw = await request.body()
    obj, _ = parse_json_body(raw)
    get_store().import_state(obj)
    return Response(status_code=204)


async def post_tokens(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("ops",))
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_tokens_body(obj)
    status, body = get_store().rotate_token(caller_id, idem_key, request.url.path, canonical, parsed)
    return JSONResponse(body, status_code=status)


async def post_releases(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("feed",))
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_release_body(obj)
    status, body = get_store().create_release(caller_id, idem_key, request.url.path, canonical, parsed)
    return JSONResponse(body, status_code=status)


async def post_advisories(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("feed",))
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_advisory_body(obj)
    status, body = get_store().create_advisory(caller_id, idem_key, request.url.path, canonical, parsed)
    return JSONResponse(body, status_code=status)


async def post_advisory_exploited(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("feed",))
    advisory_id = request.path_params["advisory_id"]
    store = get_store()
    # Step 3: path id check before body/idempotency validation.
    store.get_advisory(advisory_id)
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_exploited_body(obj)
    status, body = store.flag_exploited(
        advisory_id, caller_id, idem_key, request.url.path, canonical, parsed
    )
    return JSONResponse(body, status_code=status)


async def get_advisory(request: Request) -> JSONResponse:
    role, _, _ = _authenticate(request)
    _require_role(role, ("ops",))
    advisory_id = request.path_params["advisory_id"]
    return JSONResponse(get_store().get_advisory(advisory_id), status_code=200)


async def post_deployment_scan(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("scanner",))
    deployment_id = request.path_params["deployment_id"]
    store = get_store()
    # Step 3: path id check before body/idempotency validation.
    store.check_deployment_visible(deployment_id, role, None)
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_scan_body(obj)
    status, body = store.record_scan(
        deployment_id, caller_id, idem_key, request.url.path, canonical, parsed
    )
    return JSONResponse(body, status_code=status)


async def post_deployment_change(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("ops",))
    deployment_id = request.path_params["deployment_id"]
    store = get_store()
    # Step 3: path id check before body/idempotency validation.
    store.check_deployment_visible(deployment_id, role, None)
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_change_body(obj)
    status, body = store.change_deployment(
        deployment_id, caller_id, idem_key, request.url.path, canonical, parsed
    )
    return JSONResponse(body, status_code=status)


async def get_deployment(request: Request) -> JSONResponse:
    role, team_id, _ = _authenticate(request)
    _require_role(role, ("team", "ops"))
    deployment_id = request.path_params["deployment_id"]
    return JSONResponse(get_store().get_deployment(deployment_id, role, team_id), status_code=200)


async def get_exposures(request: Request) -> JSONResponse:
    role, team_id, _ = _authenticate(request)
    _require_role(role, ("team", "ops"))

    query_raw = request.scope.get("query_string", b"").decode("latin-1")
    pairs = parse_qsl(query_raw, keep_blank_values=True)
    params: dict[str, str] = {}
    for k, v in pairs:
        if k in params:
            raise validation_error(f"duplicate query parameter: {k}")
        params[k] = v

    store = get_store()
    dep_filter = params.get("deployment_id")
    if dep_filter is not None:
        store.check_deployment_visible(dep_filter, role, team_id)

    limit = parse_limit_param(params.get("limit"))
    after = parse_after_param(params.get("after"))
    body = store.list_exposures(role, team_id, dep_filter, limit, after)
    return JSONResponse(body, status_code=200)


async def post_plans(request: Request) -> JSONResponse:
    role, _, caller_id = _authenticate(request)
    _require_role(role, ("ops",))
    idem_key = validate_idempotency_key(request.headers.raw)
    obj, canonical = parse_json_body(await request.body())
    parsed = validate_plan_body(obj)
    status, body = get_store().create_plan(caller_id, idem_key, request.url.path, canonical, parsed)
    return JSONResponse(body, status_code=status)


async def get_summary(request: Request) -> JSONResponse:
    role, _, _ = _authenticate(request)
    _require_role(role, ("ops",))
    return JSONResponse(get_store().get_summary(), status_code=200)


async def handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(exc.to_dict(), status_code=exc.status_code)


async def handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
    code = "not_found" if exc.status_code == 404 else "method_not_allowed" if exc.status_code == 405 else "error"
    return JSONResponse({"error": {"code": code, "message": str(exc.detail)}}, status_code=exc.status_code)


routes = [
    Route("/health", health, methods=["GET"]),
    Route("/_test/reset", test_reset, methods=["POST"]),
    Route("/_test/export", test_export, methods=["GET"]),
    Route("/_test/import", test_import, methods=["POST"]),
    Route("/tokens", post_tokens, methods=["POST"]),
    Route("/releases", post_releases, methods=["POST"]),
    Route("/advisories", post_advisories, methods=["POST"]),
    Route("/advisories/{advisory_id}/exploited", post_advisory_exploited, methods=["POST"]),
    Route("/advisories/{advisory_id}", get_advisory, methods=["GET"]),
    Route("/deployments/{deployment_id}/scans", post_deployment_scan, methods=["POST"]),
    Route("/deployments/{deployment_id}/changes", post_deployment_change, methods=["POST"]),
    Route("/deployments/{deployment_id}", get_deployment, methods=["GET"]),
    Route("/exposures", get_exposures, methods=["GET"]),
    Route("/plans", post_plans, methods=["POST"]),
    Route("/summary", get_summary, methods=["GET"]),
]

app = Starlette(
    routes=routes,
    lifespan=lifespan,
    exception_handlers={
        ApiError: handle_api_error,
        HTTPException: handle_http_exception,
    },
)


def main() -> None:
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(app, host="0.0.0.0", port=port, workers=1, log_level="warning")


if __name__ == "__main__":
    main()
