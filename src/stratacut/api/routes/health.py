"""Health and readiness endpoints for Kubernetes probes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from stratacut.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}


@router.get("/readyz")
def readyz(response: Response, db: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness probe verifying database connectivity and required schema."""
    try:
        db.execute(text("SELECT 1"))
        if not inspect(db.get_bind()).has_table("scans"):
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "not_ready", "database": "unavailable"}
    except Exception:  # pragma: no cover - defensive 503 handler
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "database": "unavailable"}
    return {"status": "ready", "database": "ok"}
