"""Database engine, session factory, and FastAPI dependency helpers."""

from __future__ import annotations

import os
from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./stratacut.db"


def normalize_database_url(url: str) -> str:
    """Normalize plain PostgreSQL URLs to use the installed psycopg v3 driver."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def get_database_url() -> str:
    """Return DATABASE_URL from environment, defaulting to local SQLite."""
    return normalize_database_url(os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL))


def _configure_sqlite_connection(dbapi_connection: Any, *, enable_wal: bool) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=5000")
    if enable_wal:
        cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def _is_memory_sqlite(url: str) -> bool:
    return url in {"sqlite://", "sqlite:///:memory:"} or ":memory:" in url


def create_db_engine(url: str | None = None) -> Engine:
    """Create a SQLAlchemy 2.0 engine configured for PostgreSQL or SQLite."""
    resolved_url = normalize_database_url(url) if url else get_database_url()
    connect_args: dict[str, Any] = {}
    if resolved_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(
        resolved_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=not resolved_url.startswith("sqlite"),
    )

    if resolved_url.startswith("sqlite"):
        enable_wal = not _is_memory_sqlite(resolved_url)

        def _on_connect(dbapi_connection: Any, _connection_record: Any) -> None:
            _configure_sqlite_connection(dbapi_connection, enable_wal=enable_wal)

        event.listen(engine, "connect", _on_connect)

    return engine


_default_engine: Engine = create_db_engine()
SessionLocal: sessionmaker[Session] = sessionmaker(
    bind=_default_engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy Session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
