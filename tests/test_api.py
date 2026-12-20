"""Integration tests for StrataCut FastAPI REST API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from stratacut.api.main import create_app
from stratacut.db.models import SynthesizedPatch, VerificationRun
from stratacut.db.session import create_db_engine

VULNERABLE_HYBRID_FILES: dict[str, str] = {
    "main.tf": """
provider "aws" {
  region = "us-east-1"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "app" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_security_group" "web_sg" {
  name   = "web-sg"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "web_role" {
  name = "web-role"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:default:web-sa"
        }
      }
    }
  ]
}
EOF
}

resource "aws_iam_policy" "web_policy" {
  name = "web-policy"

  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "iam:PassRole", "*"],
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "web_attach" {
  role       = aws_iam_role.web_role.name
  policy_arn = aws_iam_policy.web_policy.arn
}

resource "aws_s3_bucket" "data" {
  bucket = "prod-crown-jewel-data"
}
""",
    "k8s.yaml": """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-sa
  namespace: default
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/web-role
---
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
      serviceAccountName: web-sa
      containers:
        - name: web
          image: nginx:1.25
          securityContext:
            privileged: true
          ports:
            - containerPort: 443
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: default
spec:
  type: LoadBalancer
  selector:
    app: web
  ports:
    - port: 443
      targetPort: 443
""",
    "expected_flows.yaml": """
entrypoints:
  - id: ep_internet
    node_id: external:internet
    label: Public Internet
crown_jewels:
  - id: cj_wildcard
    node_id: aws:resource:*
    label: Wildcard AWS Resource
    category: admin
expected_flows:
  - id: web-reads-s3
    flow_type: iam
    source: aws:iam_role:web_role
    target: aws:resource:arn:aws:s3:::prod-crown-jewel-data
    action: s3:GetObject
""",
}


def _make_client(tmp_path: Path) -> tuple[TestClient, str]:
    db_file = tmp_path / "api_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    app = create_app(database_url=db_url, init_schema=True)
    return TestClient(app), db_url


def test_health_ready_scenarios_and_404(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    r_health = client.get("/healthz")
    assert r_health.status_code == 200
    assert r_health.json() == {"status": "ok"}

    r_ready = client.get("/readyz")
    assert r_ready.status_code == 200
    assert r_ready.json()["status"] == "ready"
    assert r_ready.json()["database"] == "ok"

    r_scenarios = client.get("/api/scenarios")
    assert r_scenarios.status_code == 200
    assert isinstance(r_scenarios.json(), list)

    assert client.get("/api/scans/nonexistent-id/graph").status_code == 404
    assert client.get("/api/scans/nonexistent-id/findings").status_code == 404
    assert client.post("/api/scans/nonexistent-id/synthesize").status_code == 404
    assert client.post("/api/scans/scenario/does-not-exist-xyz").status_code == 404


def test_scan_graph_findings_and_synthesize_roundtrip(tmp_path: Path) -> None:
    client, db_url = _make_client(tmp_path)

    r_create = client.post(
        "/api/scans",
        json={"name": "hybrid-api-test", "files": VULNERABLE_HYBRID_FILES},
    )
    assert r_create.status_code == 201
    created = r_create.json()
    scan_id = created["scan_id"]
    assert created["status"] == "completed"
    assert created["attack_path_count"] >= 1
    assert created["metrics"]["blast_radius_score"] > 0

    r_list = client.get("/api/scans")
    assert r_list.status_code == 200
    assert any(item["scan_id"] == scan_id for item in r_list.json())

    r_graph = client.get(f"/api/scans/{scan_id}/graph")
    assert r_graph.status_code == 200
    graph_data = r_graph.json()
    assert graph_data["scan_id"] == scan_id
    assert len(graph_data["nodes"]) > 0
    assert len(graph_data["edges"]) > 0
    assert len(graph_data["attack_paths"]) >= 1

    r_findings = client.get(f"/api/scans/{scan_id}/findings")
    assert r_findings.status_code == 200
    findings_data = r_findings.json()
    assert findings_data["scan_id"] == scan_id
    assert len(findings_data["findings"]) >= 1
    assert len(findings_data["flow_results"]) >= 1

    r_synth = client.post(f"/api/scans/{scan_id}/synthesize")
    assert r_synth.status_code == 200
    synth = r_synth.json()
    assert synth["scan_id"] == scan_id
    assert synth["attack_paths_eliminated"] > 0
    assert synth["zero_regression_verified"] is True
    assert len(synth["accepted_patches"]) >= 1
    assert "after_graph" in synth
    assert isinstance(synth["after_graph"]["nodes"], list)

    # Confirm DB persistence of synthesized_patches and verification_runs
    engine = create_db_engine(db_url)
    try:
        SessionFactory = sessionmaker(bind=engine)
        with SessionFactory() as session:
            patches = session.scalars(
                select(SynthesizedPatch).where(SynthesizedPatch.scan_id == scan_id)
            ).all()
            runs = session.scalars(
                select(VerificationRun).where(VerificationRun.scan_id == scan_id)
            ).all()
            assert len(patches) >= 1
            assert len(runs) == 1
            assert runs[0].expected_flows_preserved is True
    finally:
        engine.dispose()
