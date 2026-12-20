"""End-to-end smoke tests spanning FastAPI, UI serving, CLI, and synthesis."""

import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from stratacut.api.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_end_to_end_api_ui_and_synthesis(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'e2e.db').as_posix()}"
    app = create_app(database_url=db_url, init_schema=True)

    with TestClient(app) as client:
        # Root serves ui/index.html and static JS returns 200.
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert "StrataCut" in root_resp.text

        js_resp = client.get("/ui/app.js")
        assert js_resp.status_code == 200
        assert "/api/scenarios" in js_resp.text

        # All 48 benchmark scenarios are discoverable.
        scenarios_resp = client.get("/api/scenarios")
        assert scenarios_resp.status_code == 200
        scenarios = scenarios_resp.json()
        assert len(scenarios) == 48

        # Full scan -> graph -> synthesize round-trip on hybrid_01.
        scan_resp = client.post("/api/scans/scenario/hybrid_01")
        assert scan_resp.status_code in (200, 201)
        scan = scan_resp.json()
        scan_id = scan["scan_id"]
        assert scan["attack_path_count"] > 0

        graph_resp = client.get(f"/api/scans/{scan_id}/graph")
        assert graph_resp.status_code == 200
        graph = graph_resp.json()
        assert len(graph["nodes"]) > 0
        assert len(graph["edges"]) > 0
        assert len(graph["attack_paths"]) > 0

        synth_resp = client.post(f"/api/scans/{scan_id}/synthesize")
        assert synth_resp.status_code == 200
        synth = synth_resp.json()
        assert synth["zero_regression_verified"] is True
        assert synth["attack_paths_eliminated"] > 0
        assert len(synth["accepted_patches"]) > 0


def test_cli_scan_json_hybrid_01() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "stratacut.cli",
            "scan",
            str(REPO_ROOT / "benchmarks" / "scenarios" / "hybrid_01"),
            "--json",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert "metrics" in payload
    assert "attack_paths" in payload
    assert len(payload["attack_paths"]) > 0
