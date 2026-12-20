"""End-to-end tests for StrataCut deterministic patch synthesizer."""

from __future__ import annotations

from stratacut.synthesizer import synthesize_patches

AWS_ESCALATION_TF = """
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sts:AssumeRole",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "app_pol" {
  name = "app-pol"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "iam:PassRole", "*"],
      "Resource": ["arn:aws:s3:::app-bucket/*", "*"]
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "attach" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app_pol.arn
}
"""

AWS_FLOWS_YAML = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: aws:resource:*
    label: Wildcard Admin
expected_flows:
  - id: f_s3
    flow_type: iam
    source: aws:iam_role:app-role
    target: aws:resource:arn:aws:s3:::app-bucket/*
    action: s3:GetObject
"""

GCP_VULN_TF = """
resource "google_compute_network" "vpc" {
  name = "prod-vpc"
}

resource "google_service_account" "app" {
  account_id = "app-sa"
  project    = "prod-proj"
}

resource "google_project_iam_binding" "public_owner" {
  project = "prod-proj"
  role    = "roles/owner"
  members = [
    "allUsers",
    "serviceAccount:${google_service_account.app.email}"
  ]
}

resource "google_compute_firewall" "allow_db" {
  name          = "allow-db"
  network       = google_compute_network.vpc.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["db"]

  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}
"""

GCP_FLOWS_YAML = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: gcp:project:prod-proj
    label: Prod Project
expected_flows:
  - id: f_gcp_view
    flow_type: iam
    source: gcp:sa:app-sa@prod-proj.iam.gserviceaccount.com
    target: gcp:project:prod-proj
    action: roles/viewer
"""

HYBRID_K8S_YAML = """
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: worker-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/worker-role
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: frontend
    spec:
      serviceAccountName: default
      containers:
        - name: web
          image: nginx:1.27
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: backend
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: backend
    spec:
      serviceAccountName: worker-sa
      containers:
        - name: api
          image: python:3.12
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: frontend-svc
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: frontend
  ports:
    - port: 443
      targetPort: 8080
      protocol: TCP
"""

HYBRID_AWS_TF = """
resource "aws_iam_role" "worker" {
  name = "worker-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/eks"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "worker_pol" {
  name = "worker-pol"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "*"],
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "worker_attach" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.worker_pol.arn
}
"""

HYBRID_FLOWS_YAML = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: aws:resource:*
    label: AWS Prod Admin
expected_flows:
  - id: f_fe_be
    flow_type: network
    source: k8s:deploy:prod/frontend
    target: k8s:deploy:prod/backend
    protocol: tcp
    port: 8080
"""


def test_synthesize_aws_iam_narrowing_preserves_expected_flow() -> None:
    result = synthesize_patches(
        {"main.tf": AWS_ESCALATION_TF, "expected_flows.yaml": AWS_FLOWS_YAML}
    )
    assert result.before_report.metrics.total_attack_paths > 0
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.blast_radius_delta > 0
    assert result.zero_regression_verified is True
    assert result.after_report.all_expected_flows_passed is True
    assert any(p.patch_kind == "aws_iam_narrow" for p in result.accepted_patches)


def test_synthesize_gcp_owner_and_public_firewall() -> None:
    result = synthesize_patches(
        {"gcp.tf": GCP_VULN_TF, "expected_flows.yaml": GCP_FLOWS_YAML}
    )
    assert result.before_report.metrics.blast_radius_score > 0
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.blast_radius_delta > 0
    assert result.zero_regression_verified is True
    assert "allUsers" not in result.patched_files["gcp.tf"]


def test_synthesize_hybrid_k8s_to_aws_netpol_and_iam() -> None:
    result = synthesize_patches(
        {
            "k8s.yaml": HYBRID_K8S_YAML,
            "aws.tf": HYBRID_AWS_TF,
            "expected_flows.yaml": HYBRID_FLOWS_YAML,
        }
    )
    assert result.before_report.metrics.total_attack_paths > 0
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.zero_regression_verified is True
    assert result.after_report.all_expected_flows_passed is True
    assert result.attack_paths_eliminated > 0
    assert result.blast_radius_delta > 0
    assert len(result.accepted_patches) >= 1


def test_backtracking_rejects_candidate_breaking_expected_flow() -> None:
    # Internet is explicitly expected to reach port 5432 on public_sg -> SG tighten MUST be rejected.
    sg_tf = """
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_security_group" "pub_sg" {
  name   = "pub-sg"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    flows = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: aws:sg:pub-sg
    label: Public DB SG
expected_flows:
  - id: f_pub_db
    flow_type: network
    source: external:internet
    target: aws:sg:pub-sg
    protocol: tcp
    port: 5432
"""
    result = synthesize_patches({"net.tf": sg_tf, "expected_flows.yaml": flows})
    assert result.zero_regression_verified is True
    assert result.after_report.all_expected_flows_passed is True
    assert "0.0.0.0/0" in result.patched_files["net.tf"]


def test_tighten_overbroad_existing_k8s_netpol() -> None:
    k8s_yaml = """
---
apiVersion: v1
kind: Service
metadata:
  name: web-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: web
  ports:
    - port: 443
      targetPort: 8443
      protocol: TCP
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.27
          ports:
            - containerPort: 8443
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vault
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: vault
    spec:
      containers:
        - name: vault
          image: vault:1.15
          ports:
            - containerPort: 8200
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: vault-wide-open
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: vault
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector: {}
"""
    flows = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: k8s:deploy:prod/vault
    label: Vault
expected_flows: []
"""
    result = synthesize_patches({"k8s.yaml": k8s_yaml, "expected_flows.yaml": flows})
    assert result.before_report.metrics.total_attack_paths > 0
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.zero_regression_verified is True
    assert any(p.patch_kind == "k8s_tighten_netpol" for p in result.accepted_patches)


def test_narrow_k8s_rbac_escalate_bind_verbs() -> None:
    k8s_yaml = """
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: auto-sa
  namespace: ci
---
apiVersion: v1
kind: Service
metadata:
  name: auto-lb
  namespace: ci
spec:
  type: LoadBalancer
  selector:
    app: auto
  ports:
    - port: 80
      targetPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: auto
  namespace: ci
spec:
  template:
    metadata:
      labels:
        app: auto
    spec:
      serviceAccountName: auto-sa
      containers:
        - name: app
          image: python:3.12
          ports:
            - containerPort: 8080
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: role-escalator
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "clusterroles"]
    verbs: ["bind", "escalate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: auto-esc-crb
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: role-escalator
subjects:
  - kind: ServiceAccount
    name: auto-sa
    namespace: ci
"""
    flows = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: k8s:resource:cluster/roles
    label: Roles
expected_flows:
  - id: f_cfg
    flow_type: k8s_rbac
    source: k8s:deploy:ci/auto
    target: k8s:resource:cluster/configmaps
    action: get
"""
    result = synthesize_patches({"k8s.yaml": k8s_yaml, "expected_flows.yaml": flows})
    assert result.before_report.metrics.total_attack_paths > 0
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.zero_regression_verified is True
    assert any(p.patch_kind == "k8s_rbac_narrow" for p in result.accepted_patches)


def test_narrow_aws_trust_policy_and_detach_private_subnet_igw() -> None:
    tf = """
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "pub" {
  vpc_id     = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_subnet" "priv_db" {
  vpc_id     = aws_vpc.v.id
  cidr_block = "10.0.2.0/24"
}
resource "aws_route_table" "pub_rt" {
  vpc_id = aws_vpc.v.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = "igw-1"
  }
}
resource "aws_route_table_association" "pub_a" {
  subnet_id      = aws_subnet.pub.id
  route_table_id = aws_route_table.pub_rt.id
}
resource "aws_route_table_association" "db_a" {
  subnet_id      = aws_subnet.priv_db.id
  route_table_id = aws_route_table.pub_rt.id
}
"""
    flows = """
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Internet
crown_jewels:
  - id: cj1
    node_id: aws:subnet:priv_db
    label: Private DB Subnet
expected_flows:
  - id: f_pub
    flow_type: network
    source: external:internet
    target: aws:subnet:pub
"""
    result = synthesize_patches({"net.tf": tf, "expected_flows.yaml": flows})
    assert result.before_report.metrics.total_attack_paths == 1
    assert result.after_report.metrics.total_attack_paths == 0
    assert result.zero_regression_verified is True
    assert result.after_report.all_expected_flows_passed is True
    assert any(p.patch_kind == "aws_detach_public_subnet_rt" for p in result.accepted_patches)

