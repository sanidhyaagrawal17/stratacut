"""Regression tests for StrataCut P0/P1 QA and security hardening fixes."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from stratacut.api.main import create_app
from stratacut.db.models import Scan, SynthesizedPatch
from stratacut.db.session import create_db_engine
from stratacut.parsers.aws_tf import _unwrap_hcl_obj
from stratacut.parsers.safety import MAX_FILE_BYTES, check_input_size, safe_yaml_load
from stratacut.verifier.attack_paths import find_attack_paths
from stratacut.parsers import load_bundle_from_files
from stratacut.graph import build_graph


SIMPLE_K8S = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25
          securityContext:
            privileged: true
"""


def _make_client(tmp_path: Path, **env_overrides: str) -> tuple[TestClient, str]:
    db_file = tmp_path / "sec_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    app = create_app(database_url=db_url, init_schema=True)
    return TestClient(app), db_url


def test_readyz_returns_503_when_schema_missing(tmp_path: Path) -> None:
    db_file = tmp_path / "empty.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    app = create_app(database_url=db_url, init_schema=False)
    client = TestClient(app)

    r = client.get("/readyz")
    assert r.status_code == 503
    assert r.json() == {"status": "not_ready", "database": "unavailable"}


def test_favicon_returns_204(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    r = client.get("/favicon.ico")
    assert r.status_code == 204


def test_security_headers_attached(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    r = client.get("/healthz")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert r.headers["Cross-Origin-Resource-Policy"] == "same-origin"


def test_sqlite_pragmas_enabled(tmp_path: Path) -> None:
    db_file = tmp_path / "wal.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        with engine.connect() as conn:
            fk = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
            mode = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
            timeout = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
            assert fk == 1
            assert str(mode).lower() == "wal"
            assert timeout == 5000
    finally:
        engine.dispose()

    mem_engine = create_db_engine("sqlite:///:memory:")
    try:
        with mem_engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
            assert str(conn.exec_driver_sql("PRAGMA journal_mode").scalar()).lower() == "memory"
    finally:
        mem_engine.dispose()


def test_invalid_iac_returns_422_and_no_db_row(tmp_path: Path) -> None:
    client, db_url = _make_client(tmp_path)
    r = client.post(
        "/api/scans",
        json={"name": "bad-yaml", "files": {"bad.yaml": "key: [unclosed"}},
    )
    assert r.status_code == 422
    assert "Invalid IaC input:" in r.json()["detail"]

    engine = create_db_engine(db_url)
    try:
        with sessionmaker(bind=engine)() as s:
            assert s.scalars(select(Scan)).all() == []
    finally:
        engine.dispose()


def test_schema_validation_rejects_traversal_and_extras(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Extra unknown field
    r = client.post("/api/scans", json={"name": "x", "files": {"a.yaml": SIMPLE_K8S}, "extra": 1})
    assert r.status_code == 422

    # Path traversal
    for bad_path in ("../etc/passwd", "/abs/path.yaml", "a\\b.yaml", "bad\x00.yaml"):
        r = client.post("/api/scans", json={"name": "x", "files": {bad_path: SIMPLE_K8S}})
        assert r.status_code == 422, f"Expected 422 for path {bad_path!r}"

    # Too many files
    many = {f"f{i}.yaml": SIMPLE_K8S for i in range(51)}
    assert client.post("/api/scans", json={"name": "x", "files": many}).status_code == 422


def test_scenario_traversal_rejected_generically(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.post("/api/scans/scenario/..%2F..%2Fetc").status_code == 404
    for bad_id in ("invalid!name", "a" * 65):
        r = client.post(f"/api/scans/scenario/{bad_id}")
        assert r.status_code == 404
        assert r.json()["detail"] == "Scenario not found"


def test_list_scans_pagination_bounds(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get("/api/scans?limit=0").status_code == 422
    assert client.get("/api/scans?limit=201").status_code == 422
    assert client.get("/api/scans?offset=-1").status_code == 422
    assert client.get("/api/scans?limit=10&offset=0").status_code == 200


def test_resynthesize_is_idempotent(tmp_path: Path) -> None:
    client, db_url = _make_client(tmp_path)
    r_create = client.post(
        "/api/scans",
        json={"name": "idem-test", "files": {"k8s.yaml": SIMPLE_K8S}},
    )
    assert r_create.status_code == 201
    scan_id = r_create.json()["scan_id"]

    r1 = client.post(f"/api/scans/{scan_id}/synthesize")
    r2 = client.post(f"/api/scans/{scan_id}/synthesize")
    assert r1.status_code == 200 and r2.status_code == 200
    expected_count = len(r2.json()["accepted_patches"])

    engine = create_db_engine(db_url)
    try:
        with sessionmaker(bind=engine)() as s:
            patches = s.scalars(
                select(SynthesizedPatch).where(SynthesizedPatch.scan_id == scan_id)
            ).all()
            assert len(patches) == expected_count
    finally:
        engine.dispose()


def test_api_key_auth_and_production_docs_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("STRATACUT_API_KEY", "test-secret-token")
    db_file = tmp_path / "prod.db"
    app = create_app(database_url=f"sqlite:///{db_file.as_posix()}", init_schema=True)
    client = TestClient(app)

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "test-secret-token"}).status_code == 200
    assert client.get("/api/scans", headers={"Authorization": "Bearer test-secret-token"}).status_code == 200


def test_rate_limiting_and_body_size_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRATACUT_RATE_LIMIT_RPM", "2")
    client, _ = _make_client(tmp_path)

    r_big = client.post(
        "/api/scans",
        content=b"a" * (2_621_440 + 1),
        headers={"Content-Type": "application/json"},
    )
    assert r_big.status_code == 413

    payload = {"name": "rl", "files": {"k8s.yaml": SIMPLE_K8S}}
    assert client.post("/api/scans", json=payload).status_code == 201
    assert client.post("/api/scans", json=payload).status_code == 201
    r_limited = client.post("/api/scans", json=payload)
    assert r_limited.status_code == 429
    assert r_limited.headers["Retry-After"] == "60"


def test_yaml_alias_bomb_and_size_and_hcl_depth() -> None:
    anchors = "a: &a [1, 2, 3]\n"
    aliases = "\n".join(f"k{i}: *a" for i in range(70))
    with pytest.raises(ValueError, match="alias limit"):
        safe_yaml_load(anchors + aliases)

    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        check_input_size("x" * (MAX_FILE_BYTES + 1))

    nested: object = "leaf"
    for _ in range(70):
        nested = {"k": nested}
    with pytest.raises(ValueError, match="depth limit"):
        _unwrap_hcl_obj(nested)


def test_attack_paths_respects_max_attack_paths_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_ATTACK_PATHS", "1")
    bundle = load_bundle_from_files({"k8s.yaml": SIMPLE_K8S})
    g = build_graph(bundle)
    paths = find_attack_paths(g, bundle)
    assert len(paths) <= 1
