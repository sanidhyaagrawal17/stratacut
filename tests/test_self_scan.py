"""Self-scan dogfood test: StrataCut verifies its own production deploy/k8s manifests."""

from __future__ import annotations

from pathlib import Path

from stratacut.graph import HOST_NODE, INTERNET_NODE, k8s_deploy_node
from stratacut.verifier import verify_files

REPO_ROOT = Path(__file__).resolve().parents[1]
K8S_DEPLOY_DIR = REPO_ROOT / "deploy" / "k8s"


def test_self_scan_deploy_k8s_clean() -> None:
    files: dict[str, str] = {}
    for yaml_file in sorted(K8S_DEPLOY_DIR.glob("*.yaml")):
        files[f"deploy/k8s/{yaml_file.name}"] = yaml_file.read_text(encoding="utf-8")

    assert files, "Expected production Kubernetes manifests under deploy/k8s/"

    files["expected_flows.yaml"] = f"""
entrypoints:
  - id: ep-internet
    node_id: {INTERNET_NODE}
    label: Public Internet
crown_jewels:
  - id: cj-host
    node_id: {HOST_NODE}
    label: Kubernetes Host Node
  - id: cj-api
    node_id: {k8s_deploy_node("stratacut", "stratacut-api")}
    label: StrataCut API Deployment
expected_flows: []
"""

    report = verify_files(files)
    assert len(report.findings) == 0, f"Unexpected findings: {report.findings}"
    assert len(report.attack_paths) == 0, f"Unexpected attack paths: {report.attack_paths}"
    assert report.metrics.blast_radius_score == 0.0
