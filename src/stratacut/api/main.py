"""FastAPI application factory and static UI mounting for StrataCut."""

from __future__ import annotations

import hmac
import logging
import os
import threading
import time
from collections import defaultdict, deque
from collections.abc import Generator
from pathlib import Path

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from stratacut.api.routes import health, scans
from stratacut.db.base import Base
from stratacut.db.session import create_db_engine, get_db

def _resolve_repo_subdir(rel_parts: tuple[str, ...]) -> Path:
    candidates: list[Path] = []
    app_root = os.environ.get("STRATACUT_APP_ROOT", "").strip()
    if app_root:
        candidates.append(Path(app_root).joinpath(*rel_parts))
    candidates.append(Path(__file__).resolve().parents[3].joinpath(*rel_parts))
    candidates.append(Path.cwd().joinpath(*rel_parts))
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[-1]


UI_DIR = _resolve_repo_subdir(("ui",))

MAX_REQUEST_BODY_BYTES = 2_621_440  # 2.5 MiB
_RATE_WINDOW_SECONDS = 60.0

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    ),
}


def _configure_logging() -> None:
    level_name = os.environ.get("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.getLogger("stratacut").setLevel(level)


def _extract_api_token(request: Request) -> str:
    api_key_header = request.headers.get("x-api-key")
    if api_key_header:
        return api_key_header.strip()
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


def _parse_rate_limit_rpm() -> int:
    raw = os.environ.get("STRATACUT_RATE_LIMIT_RPM", "120")
    try:
        value = int(raw)
    except ValueError:
        return 120
    return max(value, 0)


_PG_SCHEMA_LOCK_ID = 734_201_941


def _init_schema_safely(engine: Engine) -> None:
    """Create ORM tables idempotently, serialized across multi-replica Postgres boots."""
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _PG_SCHEMA_LOCK_ID})
            Base.metadata.create_all(bind=conn)
    else:
        Base.metadata.create_all(bind=engine)


def create_app(database_url: str | None = None, *, init_schema: bool = True) -> FastAPI:
    """Create and configure a FastAPI app instance.

    Args:
        database_url: Optional SQLAlchemy URL override (useful for isolated tests).
        init_schema: When True, creates ORM tables idempotently via
            Base.metadata.create_all (compatible with Alembic migrations).
    """
    _configure_logging()
    app_env = os.environ.get("APP_ENV", "development").strip().lower()
    is_production = app_env == "production"

    app = FastAPI(
        title="StrataCut API",
        description="Cross-Layer Cloud & Kubernetes Least-Privilege Policy Verifier",
        version="0.1.0",
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    api_key = os.environ.get("STRATACUT_API_KEY", "").strip()
    rate_limit_rpm = _parse_rate_limit_rpm()
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)
    rate_lock = threading.Lock()

    @app.middleware("http")
    async def security_and_limits_middleware(request: Request, call_next):
        path = request.url.path

        # Body size guard (Content-Length check + streamed byte count).
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_REQUEST_BODY_BYTES:
                    resp = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Payload Too Large"},
                    )
                    for k, v in _SECURITY_HEADERS.items():
                        resp.headers[k] = v
                    return resp
            except ValueError:
                pass

        if request.method in {"POST", "PUT", "PATCH"}:
            body_bytes = await request.body()
            if len(body_bytes) > MAX_REQUEST_BODY_BYTES:
                resp = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Payload Too Large"},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        # Optional API key enforcement on /api/* routes.
        if api_key and path.startswith("/api/"):
            supplied = _extract_api_token(request)
            if not supplied or not hmac.compare_digest(supplied, api_key):
                resp = JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Unauthorized"},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        # Sliding-window per-IP rate limit on POST /api/scans*.
        if rate_limit_rpm > 0 and request.method == "POST" and path.startswith("/api/scans"):
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            cutoff = now - _RATE_WINDOW_SECONDS
            with rate_lock:
                bucket = rate_buckets[client_ip]
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if len(bucket) >= rate_limit_rpm:
                    resp = JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={"detail": "Rate limit exceeded"},
                        headers={"Retry-After": "60"},
                    )
                    for k, v in _SECURITY_HEADERS.items():
                        resp.headers[k] = v
                    return resp
                bucket.append(now)

        response = await call_next(request)
        for header_name, header_val in _SECURITY_HEADERS.items():
            response.headers[header_name] = header_val
        return response

    if database_url is not None:
        engine = create_db_engine(database_url)
        if init_schema:
            _init_schema_safely(engine)
        session_factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
            class_=Session,
        )

        def _override_get_db() -> Generator[Session, None, None]:
            db = session_factory()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_get_db
        app.state.db_engine = engine
    elif init_schema:
        engine = create_db_engine()
        _init_schema_safely(engine)
        app.state.db_engine = engine

    app.include_router(health.router)
    app.include_router(scans.router)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    if UI_DIR.is_dir():
        app.mount("/ui", StaticFiles(directory=str(UI_DIR), html=True), name="ui")
        index_file = UI_DIR / "index.html"
        if index_file.is_file():
            @app.get("/", include_in_schema=False)
            def serve_ui_root() -> FileResponse:
                return FileResponse(index_file)

    return app


app = create_app()
