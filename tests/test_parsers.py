"""Unit tests for StrataCut AWS TF, GCP TF, K8s YAML, PolicySpec, and loader parsers."""

from __future__ import annotations

from pathlib import Path

from stratacut.parsers import (
    load_bundle_from_directory,
    load_bundle_from_files,
    parse_aws_tf,
    parse_gcp_tf,
    parse_k8s_yaml,
    parse_policy_spec,
)

AWS_SAMPLE_TF = """
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_route_table" "pub_rt" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = "igw-12345"
  }
}

resource "aws_route_table_association" "pub_assoc" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.pub_rt.id
}

resource "aws_security_group" "web_sg" {
  name   = "web-sg"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = ["${aws_security_group.db_sg.id}"]
  }
}

resource "aws_iam_policy" "read_s3" {
  name = "read-s3"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadData",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::prod-data/*"
    }
  ]
}
EOF
}

resource "aws_iam_role" "web" {
  name = "web-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["sts:AssumeRoleWithWebIdentity"]
        Resource  = "*"
        Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/eks" }
      }
    ]
  })

  inline_policy {
    name   = "inline-deny"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Effect   = "Deny"
          Action   = "s3:DeleteObject"
          Resource = "*"
        }
      ]
    })
  }
}

resource "aws_iam_role_policy_attachment" "web_custom" {
  role       = aws_iam_role.web.name
  policy_arn = aws_iam_policy.read_s3.arn
}

resource "aws_iam_role_policy_attachment" "web_managed" {
  role       = "${aws_iam_role.web.name}"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
"""

GCP_SAMPLE_TF = """
resource "google_compute_network" "vpc" {
  name                    = "prod-vpc"
  auto_create_subnetworks = false
}

resource "google_service_account" "app" {
  account_id = "app-worker"
  project    = "my-gcp-proj"
}

resource "google_project_iam_binding" "app_viewer" {
  project = "my-gcp-proj"
  role    = "roles/viewer"
  members = [
    "serviceAccount:${google_service_account.app.email}",
    "allUsers"
  ]
}

resource "google_project_iam_member" "app_owner" {
  project = "my-gcp-proj"
  role    = "roles/owner"
  member  = "serviceAccount:${google_service_account.app.email}"
}

resource "google_compute_firewall" "allow_https" {
  name          = "allow-https"
  network       = google_compute_network.vpc.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["web"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "deny_ssh" {
  name          = "deny-ssh"
  network       = "prod-vpc"
  direction     = "INGRESS"
  priority      = 500
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["web"]

  deny {
    protocol = "tcp"
    ports    = ["22"]
  }
}
"""

K8S_MULTI_DOC_YAML = """
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/web-role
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
      serviceAccountName: web-sa
      hostNetwork: true
      automountServiceAccountToken: true
      containers:
        - name: app
          image: nginx:1.27
          ports:
            - containerPort: 8080
          securityContext:
            privileged: true
            runAsNonRoot: false
            readOnlyRootFilesystem: true
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: web
  ports:
    - port: 443
      targetPort: 8080
      protocol: TCP
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-types-netpol
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: web
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.0.0/8
            except:
              - 10.1.0.0/16
        - podSelector:
            matchLabels:
              role: proxy
      ports:
        - protocol: TCP
          port: 8080
          endPort: 8090
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              env: data
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
    resourceNames: ["db-pass"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: admin-all
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: web-read-secrets
  namespace: prod
roleRef:
  kind: Role
  name: secret-reader
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: web-admin
roleRef:
  kind: ClusterRole
  name: admin-all
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: prod
"""

POLICY_SPEC_YAML = """
expected_flows:
  - id: f1
    flow_type: network
    source: external:internet
    target: k8s:svc:prod/web-svc
    protocol: tcp
    port: 443
crown_jewels:
  - id: cj1
    node_id: aws:resource:arn:aws:s3:::prod-data/*
    label: Prod Data Bucket
entrypoints:
  - id: ep1
    node_id: external:internet
    label: Public Internet
"""


def test_parse_aws_tf_all_resource_types() -> None:
    bundle = parse_aws_tf(AWS_SAMPLE_TF, file_path="main.tf")

    assert len(bundle.aws_vpcs) == 1
    assert bundle.aws_vpcs[0].cidr_block == "10.0.0.0/16"

    assert len(bundle.aws_subnets) == 1
    assert bundle.aws_subnets[0].vpc_ref == "main"
    assert bundle.aws_subnets[0].map_public_ip_on_launch is True

    assert len(bundle.aws_route_tables) == 1
    rt = bundle.aws_route_tables[0]
    assert rt.routes[0].destination_cidr == "0.0.0.0/0"
    assert rt.routes[0].target == "igw-12345"
    assert rt.associated_subnets == ["public"]

    assert len(bundle.aws_security_groups) == 1
    sg = bundle.aws_security_groups[0]
    assert sg.vpc_ref == "main"
    assert len(sg.rules) == 2
    assert sg.rules[0].direction == "ingress"
    assert sg.rules[0].cidr_blocks == ["0.0.0.0/0"]
    assert sg.rules[1].direction == "egress"
    assert sg.rules[1].security_groups == ["db_sg"]

    # Heredoc JSON IAM policy
    assert len(bundle.aws_iam_policies) == 1
    pol = bundle.aws_iam_policies[0]
    assert pol.name == "read-s3"
    assert pol.source is not None and pol.source.file_path == "main.tf"
    assert pol.statements[0].actions == ["s3:GetObject"]
    assert pol.statements[0].resources == ["arn:aws:s3:::prod-data/*"]

    # Role with jsonencode trust policy and inline policy
    assert len(bundle.aws_iam_roles) == 1
    role = bundle.aws_iam_roles[0]
    assert role.name == "web-role"
    assert role.assume_role_statements[0].actions == ["sts:AssumeRoleWithWebIdentity"]
    assert role.assume_role_statements[0].principals == [
        "arn:aws:iam::123456789012:oidc-provider/eks"
    ]
    assert len(role.inline_policies) == 1
    assert role.inline_policies[0].statements[0].effect == "Deny"

    # Attachments keep full ARN and normalize TF ref
    assert len(bundle.aws_iam_role_policy_attachments) == 2
    by_name = {a.name: a for a in bundle.aws_iam_role_policy_attachments}
    assert by_name["web_custom"].role_name == "web"
    assert by_name["web_custom"].policy_name_or_arn == "read_s3"
    assert (
        by_name["web_managed"].policy_name_or_arn
        == "arn:aws:iam::aws:policy/ReadOnlyAccess"
    )


def test_parse_gcp_tf_all_resource_types() -> None:
    bundle = parse_gcp_tf(GCP_SAMPLE_TF, file_path="gcp.tf")

    assert len(bundle.gcp_compute_networks) == 1
    assert bundle.gcp_compute_networks[0].name == "prod-vpc"
    assert bundle.gcp_compute_networks[0].auto_create_subnetworks is False

    assert len(bundle.gcp_service_accounts) == 1
    assert (
        bundle.gcp_service_accounts[0].email
        == "app-worker@my-gcp-proj.iam.gserviceaccount.com"
    )

    assert len(bundle.gcp_iam_bindings) == 2
    binding_types = {b.name: b.binding_type for b in bundle.gcp_iam_bindings}
    assert binding_types == {"app_viewer": "binding", "app_owner": "member"}

    assert len(bundle.gcp_compute_firewalls) == 2
    fw_by_name = {fw.name: fw for fw in bundle.gcp_compute_firewalls}
    assert fw_by_name["allow-https"].action == "ALLOW"
    assert fw_by_name["allow-https"].network == "vpc"
    assert fw_by_name["allow-https"].rules[0].ports == ["443"]
    assert fw_by_name["deny-ssh"].action == "DENY"
    assert fw_by_name["deny-ssh"].priority == 500
    assert fw_by_name["deny-ssh"].rules[0].ports == ["22"]


def test_parse_k8s_yaml_multi_doc_and_netpol_defaults() -> None:
    bundle = parse_k8s_yaml(K8S_MULTI_DOC_YAML, file_path="k8s.yaml")

    assert len(bundle.k8s_service_accounts) == 1
    assert (
        bundle.k8s_service_accounts[0].annotations["eks.amazonaws.com/role-arn"]
        == "arn:aws:iam::123456789012:role/web-role"
    )

    assert len(bundle.k8s_deployments) == 1
    dep = bundle.k8s_deployments[0]
    assert dep.host_network is True
    assert dep.automount_service_account_token is True
    assert dep.containers[0].privileged is True
    assert dep.containers[0].run_as_non_root is False
    assert dep.containers[0].read_only_root_fs is True
    assert dep.containers[0].ports == [8080]

    assert len(bundle.k8s_services) == 1
    assert bundle.k8s_services[0].service_type == "LoadBalancer"
    assert bundle.k8s_services[0].ports[0].target_port == 8080

    assert len(bundle.k8s_network_policies) == 1
    np = bundle.k8s_network_policies[0]
    assert np.policy_types == ["Ingress", "Egress"]
    assert np.ingress[0].peers[0].ip_block_cidr == "10.0.0.0/8"
    assert np.ingress[0].peers[0].ip_block_except == ["10.1.0.0/16"]
    assert np.ingress[0].peers[1].pod_selector == {"role": "proxy"}
    assert np.ingress[0].ports[0].end_port == 8090
    assert np.egress[0].peers[0].namespace_selector == {"env": "data"}

    assert len(bundle.k8s_roles) == 2
    assert {r.name: r.is_cluster_role for r in bundle.k8s_roles} == {
        "secret-reader": False,
        "admin-all": True,
    }

    assert len(bundle.k8s_role_bindings) == 2
    assert {rb.name: rb.is_cluster_role_binding for rb in bundle.k8s_role_bindings} == {
        "web-read-secrets": False,
        "web-admin": True,
    }


def test_parse_policy_spec() -> None:
    spec = parse_policy_spec(POLICY_SPEC_YAML)
    assert len(spec.expected_flows) == 1
    assert spec.expected_flows[0].port == 443
    assert len(spec.crown_jewels) == 1
    assert len(spec.entrypoints) == 1


def test_load_bundle_from_files_resolves_gcp_sa_email() -> None:
    bundle = load_bundle_from_files(
        {
            "aws.tf": AWS_SAMPLE_TF,
            "gcp.tf": GCP_SAMPLE_TF,
            "manifests.yaml": K8S_MULTI_DOC_YAML,
            "expected_flows.yaml": POLICY_SPEC_YAML,
        }
    )
    assert bundle.resource_count > 10
    assert len(bundle.policy_spec.expected_flows) == 1

    owner_binding = next(b for b in bundle.gcp_iam_bindings if b.name == "app_owner")
    assert owner_binding.members == [
        "serviceAccount:app-worker@my-gcp-proj.iam.gserviceaccount.com"
    ]
    viewer_binding = next(b for b in bundle.gcp_iam_bindings if b.name == "app_viewer")
    assert "serviceAccount:app-worker@my-gcp-proj.iam.gserviceaccount.com" in viewer_binding.members
    assert "allUsers" in viewer_binding.members


def test_load_bundle_from_directory(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(GCP_SAMPLE_TF, encoding="utf-8")
    (tmp_path / "k8s.yml").write_text(K8S_MULTI_DOC_YAML, encoding="utf-8")
    (tmp_path / "policy_spec.yaml").write_text(POLICY_SPEC_YAML, encoding="utf-8")

    bundle = load_bundle_from_directory(tmp_path)
    assert len(bundle.gcp_service_accounts) == 1
    assert len(bundle.k8s_deployments) == 1
    assert len(bundle.policy_spec.crown_jewels) == 1
    owner_binding = next(b for b in bundle.gcp_iam_bindings if b.name == "app_owner")
    assert owner_binding.members == [
        "serviceAccount:app-worker@my-gcp-proj.iam.gserviceaccount.com"
    ]
