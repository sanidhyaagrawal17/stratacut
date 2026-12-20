"""Unit and integration tests for the StrataCut verifier and linter baseline."""

from __future__ import annotations

from stratacut.baselines import lint_bundle
from stratacut.graph import (
    INTERNET_NODE,
    aws_resource_node,
    aws_role_node,
    build_graph,
    gcp_project_node,
    gcp_sa_node,
    k8s_deploy_node,
    k8s_resource_node,
)
from stratacut.ir.aws import (
    AwsIamPolicy,
    AwsIamRole,
    AwsIamRolePolicyAttachment,
    AwsIamStatement,
    AwsSecurityGroup,
    AwsSecurityGroupRule,
)
from stratacut.ir.bundle import IacBundle
from stratacut.ir.flows import CrownJewel, ExpectedFlow, PolicySpec, UntrustedEntrypoint
from stratacut.ir.gcp import (
    GcpComputeFirewall,
    GcpFirewallRule,
    GcpIamBinding,
    GcpServiceAccount,
)
from stratacut.ir.k8s import (
    K8sContainerSpec,
    K8sDeployment,
    K8sNetworkPolicy,
    K8sNetworkPolicyPeer,
    K8sNetworkPolicyRule,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sRoleSubject,
    K8sServiceAccount,
)
from stratacut.verifier import check_expected_flows, verify_bundle, verify_files


# ---------------------------------------------------------------------------
# 1. Hybrid K8s -> AWS IRSA -> AWS IAM escalation via verify_files
# ---------------------------------------------------------------------------


def test_verify_files_hybrid_k8s_irsa_aws_attack_path() -> None:
    files = {
        "main.tf": """
resource "aws_iam_role" "eks_worker" {
  name = "eks-worker"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/eks"},
      "Action": "sts:AssumeRoleWithWebIdentity"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "worker_esc" {
  name = "worker-esc"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["*"],
      "Resource": ["*"]
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "att" {
  role       = "eks-worker"
  policy_arn = "worker-esc"
}
""",
        "k8s.yaml": """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: worker-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111111111111:role/eks-worker
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  labels:
    app: web
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: prod
  labels:
    app: worker
spec:
  template:
    metadata:
      labels:
        app: worker
    spec:
      serviceAccountName: worker-sa
      containers:
        - name: worker
          image: python:3.12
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
    - port: 80
""",
        "expected_flows.yaml": """
entrypoints:
  - id: ep-internet
    node_id: external:internet
    label: Public Internet
crown_jewels:
  - id: cj-admin
    node_id: aws:resource:*
    label: AWS Wildcard Admin
expected_flows:
  - id: f-web-to-worker
    flow_type: network
    source: k8s:deploy:prod/web
    target: k8s:deploy:prod/worker
""",
    }

    report = verify_files(files)
    assert report.metrics.total_attack_paths >= 1
    assert report.metrics.reachable_crown_jewels == 1
    assert report.metrics.blast_radius_score > 0.0
    assert report.all_expected_flows_passed is True
    assert any(
        "cross_cloud" in p.layers_crossed and "aws_iam" in p.layers_crossed
        for p in report.attack_paths
    )


# ---------------------------------------------------------------------------
# 2. Multi-hop GCP serviceAccountTokenCreator -> prod project
# ---------------------------------------------------------------------------


def test_verify_bundle_gcp_impersonation_chain() -> None:
    sa_front = GcpServiceAccount(name="sa-front", account_id="front", project="prod")
    sa_admin = GcpServiceAccount(name="sa-admin", account_id="admin", project="prod")
    bundle = IacBundle(
        gcp_service_accounts=[sa_front, sa_admin],
        gcp_iam_bindings=[
            GcpIamBinding(
                name="front-imp",
                project="prod",
                role="roles/iam.serviceAccountTokenCreator",
                members=[f"serviceAccount:{sa_front.email}"],
            ),
            GcpIamBinding(
                name="admin-owner",
                project="prod",
                role="roles/owner",
                members=[f"serviceAccount:{sa_admin.email}"],
            ),
        ],
        policy_spec=PolicySpec(
            entrypoints=[
                UntrustedEntrypoint(
                    id="ep-front",
                    node_id=gcp_sa_node(sa_front.email),
                    label="Frontend SA",
                )
            ],
            crown_jewels=[
                CrownJewel(
                    id="cj-prod",
                    node_id=gcp_project_node("prod"),
                    label="Prod Project",
                )
            ],
        ),
    )

    report = verify_bundle(bundle)
    assert report.metrics.total_attack_paths >= 1
    assert report.metrics.reachable_crown_jewels == 1
    assert any(
        gcp_sa_node(sa_admin.email) in p.nodes for p in report.attack_paths
    )


# ---------------------------------------------------------------------------
# 3. Hardened topology -> zero blast radius, zero paths, all flows pass
# ---------------------------------------------------------------------------


def test_hardened_topology_zero_blast_radius() -> None:
    bundle = IacBundle(
        k8s_deployments=[
            K8sDeployment(
                name="frontend",
                namespace="prod",
                labels={"app": "frontend"},
                automount_service_account_token=False,
            ),
            K8sDeployment(
                name="backend",
                namespace="prod",
                labels={"app": "backend"},
                automount_service_account_token=False,
            ),
        ],
        k8s_network_policies=[
            K8sNetworkPolicy(
                name="backend-only-frontend",
                namespace="prod",
                pod_selector={"app": "backend"},
                policy_types=["Ingress"],
                ingress=[
                    K8sNetworkPolicyRule(
                        peers=[K8sNetworkPolicyPeer(pod_selector={"app": "frontend"})]
                    )
                ],
            )
        ],
        policy_spec=PolicySpec(
            entrypoints=[
                UntrustedEntrypoint(id="ep", node_id=INTERNET_NODE, label="Internet")
            ],
            crown_jewels=[
                CrownJewel(
                    id="cj",
                    node_id=k8s_deploy_node("prod", "backend"),
                    label="Backend",
                )
            ],
            expected_flows=[
                ExpectedFlow(
                    id="f1",
                    flow_type="network",
                    source=k8s_deploy_node("prod", "frontend"),
                    target=k8s_deploy_node("prod", "backend"),
                )
            ],
        ),
    )

    report = verify_bundle(bundle)
    assert report.metrics.total_attack_paths == 0
    assert report.metrics.reachable_crown_jewels == 0
    assert report.metrics.reachable_privileged_identities == 0
    assert report.metrics.blast_radius_score == 0.0
    assert report.all_expected_flows_passed is True


# ---------------------------------------------------------------------------
# 4. check_expected_flows: network, iam (incl. Explicit Deny), k8s_rbac
# ---------------------------------------------------------------------------


def test_check_expected_flows_all_types_and_explicit_deny() -> None:
    role = AwsIamRole(
        name="reader",
        arn="arn:aws:iam::111111111111:role/reader",
        inline_policies=[
            AwsIamPolicy(
                name="reader-pol",
                statements=[
                    AwsIamStatement(
                        effect="Allow",
                        actions=["s3:GetObject", "s3:DeleteObject"],
                        resources=["arn:aws:s3:::app/*"],
                    ),
                    AwsIamStatement(
                        effect="Deny",
                        actions=["s3:DeleteObject"],
                        resources=["arn:aws:s3:::app/*"],
                    ),
                ],
            )
        ],
    )
    bundle = IacBundle(
        aws_iam_roles=[role],
        k8s_service_accounts=[K8sServiceAccount(name="cfg-sa", namespace="app")],
        k8s_deployments=[
            K8sDeployment(
                name="api",
                namespace="app",
                labels={"app": "api"},
                service_account_name="cfg-sa",
            ),
            K8sDeployment(
                name="db",
                namespace="app",
                labels={"app": "db"},
                automount_service_account_token=False,
            ),
        ],
        k8s_roles=[
            K8sRole(
                name="cfg-reader",
                namespace="app",
                rules=[K8sPolicyRule(resources=["configmaps"], verbs=["get"])],
            )
        ],
        k8s_role_bindings=[
            K8sRoleBinding(
                name="bind-cfg",
                namespace="app",
                role_ref_kind="Role",
                role_ref_name="cfg-reader",
                subjects=[
                    K8sRoleSubject(kind="ServiceAccount", name="cfg-sa", namespace="app")
                ],
            )
        ],
        policy_spec=PolicySpec(
            expected_flows=[
                ExpectedFlow(
                    id="net-ok",
                    flow_type="network",
                    source=k8s_deploy_node("app", "api"),
                    target=k8s_deploy_node("app", "db"),
                ),
                ExpectedFlow(
                    id="iam-allow",
                    flow_type="iam",
                    source=aws_role_node("reader"),
                    target=aws_resource_node("arn:aws:s3:::app/file.json"),
                    action="s3:GetObject",
                ),
                ExpectedFlow(
                    id="iam-denied",
                    flow_type="iam",
                    source=aws_role_node("reader"),
                    target=aws_resource_node("arn:aws:s3:::app/file.json"),
                    action="s3:DeleteObject",
                ),
                ExpectedFlow(
                    id="rbac-ok",
                    flow_type="k8s_rbac",
                    source=k8s_deploy_node("app", "api"),
                    target=k8s_resource_node("app", "configmaps"),
                    action="get",
                ),
                ExpectedFlow(
                    id="rbac-fail",
                    flow_type="k8s_rbac",
                    source=k8s_deploy_node("app", "api"),
                    target=k8s_resource_node("app", "secrets"),
                    action="get",
                ),
            ]
        ),
    )

    g = build_graph(bundle)
    by_id = {r.flow_id: r for r in check_expected_flows(g, bundle)}
    assert by_id["net-ok"].passed is True
    assert by_id["iam-allow"].passed is True
    assert by_id["iam-denied"].passed is False
    assert "Explicit Deny" in by_id["iam-denied"].reason
    assert by_id["rbac-ok"].passed is True
    assert by_id["rbac-fail"].passed is False


# ---------------------------------------------------------------------------
# 5. Single-file linter baseline
# ---------------------------------------------------------------------------


def test_single_file_linter_baseline() -> None:
    bundle = IacBundle(
        aws_iam_policies=[
            AwsIamPolicy(
                name="bad-pol",
                statements=[
                    AwsIamStatement(
                        effect="Allow",
                        actions=["*", "iam:PassRole"],
                        resources=["*"],
                    )
                ],
            )
        ],
        aws_security_groups=[
            AwsSecurityGroup(
                name="open-sg",
                rules=[
                    AwsSecurityGroupRule(
                        direction="ingress",
                        protocol="tcp",
                        from_port=22,
                        to_port=22,
                        cidr_blocks=["0.0.0.0/0"],
                    )
                ],
            )
        ],
        gcp_iam_bindings=[
            GcpIamBinding(
                name="bad-gcp",
                project="demo",
                role="roles/owner",
                members=["allUsers"],
            ),
            GcpIamBinding(
                name="imp-gcp",
                project="demo",
                role="roles/iam.serviceAccountTokenCreator",
                members=["user:dev@example.com"],
            ),
        ],
        gcp_compute_firewalls=[
            GcpComputeFirewall(
                name="open-fw",
                network="default",
                direction="INGRESS",
                action="ALLOW",
                source_ranges=["0.0.0.0/0"],
                rules=[GcpFirewallRule(protocol="tcp", ports=["5432"])],
            )
        ],
        k8s_deployments=[
            K8sDeployment(
                name="priv-app",
                namespace="default",
                host_network=True,
                containers=[K8sContainerSpec(name="c", privileged=True)],
            )
        ],
        k8s_roles=[
            K8sRole(
                name="god-role",
                namespace="default",
                rules=[K8sPolicyRule(resources=["*"], verbs=["*"])],
            )
        ],
    )

    rule_ids = {f.rule_id for f in lint_bundle(bundle)}
    assert {
        "LINT_AWS_WILDCARD_IAM",
        "LINT_AWS_ESCALATION_ACTION",
        "LINT_AWS_PUBLIC_SG",
        "LINT_GCP_PRIMITIVE_ROLE",
        "LINT_GCP_PUBLIC_IAM",
        "LINT_GCP_SA_IMPERSONATION",
        "LINT_GCP_PUBLIC_FIREWALL",
        "LINT_K8S_PRIVILEGED",
        "LINT_K8S_HOST_NETWORK",
        "LINT_K8S_AUTOMOUNT_TOKEN",
        "LINT_K8S_WILDCARD_RBAC",
    }.issubset(rule_ids)


def test_k8s_rbac_flow_accepts_service_account_mount() -> None:
    bundle = IacBundle(
        k8s_service_accounts=[
            K8sServiceAccount(
                name="worker-sa",
                namespace="app",
                annotations={
                    "eks.amazonaws.com/role-arn": "arn:aws:iam::111111111111:role/safe-worker"
                },
            )
        ],
        k8s_deployments=[
            K8sDeployment(
                name="worker",
                namespace="app",
                service_account_name="worker-sa",
            )
        ],
        policy_spec=PolicySpec(
            expected_flows=[
                ExpectedFlow(
                    id="sa-mount",
                    flow_type="k8s_rbac",
                    source=k8s_deploy_node("app", "worker"),
                    target="k8s:sa:app/worker-sa",
                )
            ]
        ),
    )

    report = verify_bundle(bundle)
    assert report.all_expected_flows_passed is True
    # Hardened cloud bridge alone should not emit a high/critical finding
    assert not any(
        f.severity in {"critical", "high"}
        and "K8S_CLOUD_BRIDGE" in f.rule_id
        for f in report.findings
    )

