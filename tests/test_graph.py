"""Unit tests for the StrataCut unified cross-layer graph engine."""

from __future__ import annotations

from stratacut.graph import (
    HOST_NODE,
    INTERNET_NODE,
    PUBLIC_USERS_NODE,
    aws_resource_node,
    aws_role_node,
    aws_sg_node,
    aws_subnet_node,
    aws_vpc_node,
    build_graph,
    cidrs_overlap,
    evaluate_aws_action,
    gcp_network_node,
    gcp_project_node,
    gcp_sa_node,
    gcp_tag_node,
    is_public_cidr,
    k8s_deploy_node,
    k8s_resource_node,
    k8s_role_node,
    k8s_sa_node,
    k8s_svc_node,
    parse_gcp_port_range,
    ports_intersect,
)
from stratacut.ir.aws import (
    AwsIamPolicy,
    AwsIamRole,
    AwsIamRolePolicyAttachment,
    AwsIamStatement,
    AwsRoute,
    AwsRouteTable,
    AwsSecurityGroup,
    AwsSecurityGroupRule,
    AwsSubnet,
    AwsVpc,
)
from stratacut.ir.bundle import IacBundle
from stratacut.ir.flows import CrownJewel, PolicySpec, UntrustedEntrypoint
from stratacut.ir.gcp import (
    GcpComputeFirewall,
    GcpComputeNetwork,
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
    K8sService,
    K8sServiceAccount,
)


def _edge_types(g, src: str, dst: str) -> set[str]:
    if not g.has_edge(src, dst):
        return set()
    return {data["edge_type"] for data in g.get_edge_data(src, dst).values()}


def _edges_matching(g, src: str, dst: str, edge_type: str) -> list[dict]:
    if not g.has_edge(src, dst):
        return []
    return [
        data
        for data in g.get_edge_data(src, dst).values()
        if data.get("edge_type") == edge_type
    ]


# ---------------------------------------------------------------------------
# 1. AWS IAM Explicit Deny > Explicit Allow > Implicit Default Deny
# ---------------------------------------------------------------------------


def test_evaluate_aws_action_precedence() -> None:
    stmts = [
        AwsIamStatement(
            effect="Allow",
            actions=["s3:*"],
            resources=["arn:aws:s3:::prod/*"],
        ),
        AwsIamStatement(
            effect="Deny",
            actions=["s3:Delete*"],
            resources=["arn:aws:s3:::prod/*"],
        ),
    ]
    assert evaluate_aws_action(stmts, "s3:GetObject", "arn:aws:s3:::prod/a") == "Allow"
    assert (
        evaluate_aws_action(stmts, "s3:deleteobject", "arn:aws:s3:::prod/a") == "Deny"
    )
    assert (
        evaluate_aws_action(stmts, "ec2:DescribeInstances", "*") == "ImplicitDeny"
    )


def test_aws_iam_explicit_deny_blocks_allow_and_escalation_edges() -> None:
    role = AwsIamRole(
        name="dev",
        arn="arn:aws:iam::111111111111:role/dev",
        inline_policies=[
            AwsIamPolicy(
                name="dev-inline",
                statements=[
                    AwsIamStatement(
                        effect="Allow",
                        actions=["s3:GetObject", "iam:PassRole"],
                        resources=["arn:aws:s3:::secret", "*"],
                    ),
                    AwsIamStatement(
                        effect="Deny",
                        actions=["iam:PassRole"],
                        resources=["*"],
                    ),
                ],
            )
        ],
    )
    g = build_graph(IacBundle(aws_iam_roles=[role]))
    r = aws_role_node("dev")
    assert "iam_allow" in _edge_types(g, r, aws_resource_node("arn:aws:s3:::secret"))
    assert "iam_escalate" not in _edge_types(g, r, aws_resource_node("*"))


# ---------------------------------------------------------------------------
# 2. AWS IAM Escalation (PassRole, AssumeRole pivot, AttachRolePolicy, CreatePolicyVersion)
# ---------------------------------------------------------------------------


def test_aws_iam_escalation_edges() -> None:
    app_role = AwsIamRole(
        name="app",
        arn="arn:aws:iam::111111111111:role/app",
        assume_role_statements=[
            AwsIamStatement(
                effect="Allow",
                actions=["sts:AssumeRole"],
                resources=["*"],
                principals=["*"],
            )
        ],
    )
    admin_role = AwsIamRole(
        name="admin",
        arn="arn:aws:iam::111111111111:role/admin",
        assume_role_statements=[
            AwsIamStatement(
                effect="Allow",
                actions=["sts:AssumeRole"],
                resources=["*"],
                principals=["arn:aws:iam::111111111111:role/app"],
            )
        ],
    )
    policy = AwsIamPolicy(
        name="app-esc",
        arn="arn:aws:iam::111111111111:policy/app-esc",
        statements=[
            AwsIamStatement(
                effect="Allow",
                actions=[
                    "sts:AssumeRole",
                    "iam:PassRole",
                    "iam:AttachRolePolicy",
                    "iam:CreatePolicyVersion",
                ],
                resources=["arn:aws:iam::111111111111:role/admin", "*"],
            )
        ],
    )
    att = AwsIamRolePolicyAttachment(
        name="att-1",
        role_name="app",
        policy_name_or_arn=policy.arn,
    )

    g = build_graph(
        IacBundle(
            aws_iam_roles=[app_role, admin_role],
            aws_iam_policies=[policy],
            aws_iam_role_policy_attachments=[att],
        )
    )
    assert "iam_assume" in _edge_types(g, INTERNET_NODE, aws_role_node("app"))
    esc_to_admin = _edges_matching(
        g, aws_role_node("app"), aws_role_node("admin"), "iam_escalate"
    )
    mechanisms = {e["mechanism"] for e in esc_to_admin}
    assert "sts_assume_role" in mechanisms
    assert "iam_pass_role" in mechanisms
    assert "iam_attach_role_policy" in mechanisms
    assert "iam_create_policy_version" in mechanisms


# ---------------------------------------------------------------------------
# 3. GCP IAM (roles/owner, tokenCreator, actAs, allUsers, cross-project)
# ---------------------------------------------------------------------------


def test_gcp_iam_escalations_and_cross_project() -> None:
    sa_a = GcpServiceAccount(name="sa-a", account_id="worker", project="proj-a")
    sa_b = GcpServiceAccount(name="sa-b", account_id="admin", project="proj-b")
    bindings = [
        GcpIamBinding(
            name="public-viewer",
            project="proj-b",
            role="roles/viewer",
            members=["allUsers"],
        ),
        GcpIamBinding(
            name="cross-owner",
            project="proj-b",
            role="roles/owner",
            members=[f"serviceAccount:{sa_a.email}"],
        ),
        GcpIamBinding(
            name="token-creator",
            project="proj-b",
            role="roles/iam.serviceAccountTokenCreator",
            members=[f"serviceAccount:{sa_a.email}"],
        ),
        GcpIamBinding(
            name="custom-actas",
            project="proj-b",
            role="projects/proj-b/roles/iam.serviceAccounts.actAs",
            members=[f"serviceAccount:{sa_b.email}"],
        ),
    ]
    g = build_graph(
        IacBundle(gcp_service_accounts=[sa_a, sa_b], gcp_iam_bindings=bindings)
    )
    assert "public_access" in _edge_types(g, INTERNET_NODE, PUBLIC_USERS_NODE)
    assert "iam_allow" in _edge_types(g, PUBLIC_USERS_NODE, gcp_project_node("proj-b"))

    owner_esc = _edges_matching(
        g, gcp_sa_node(sa_a.email), gcp_project_node("proj-b"), "iam_escalate"
    )
    assert any(
        e["mechanism"] == "primitive_role" and e["cross_project"] is True
        for e in owner_esc
    )

    imp_esc = _edges_matching(
        g, gcp_sa_node(sa_a.email), gcp_sa_node(sa_b.email), "iam_escalate"
    )
    assert any(e["mechanism"] == "gcp_sa_impersonation_or_actAs" for e in imp_esc)

    # Self-loop must be excluded for sa_b -> sa_b
    assert not _edges_matching(
        g, gcp_sa_node(sa_b.email), gcp_sa_node(sa_b.email), "iam_escalate"
    )


# ---------------------------------------------------------------------------
# 4. CIDR/Port utils, AWS SG & Route Tables, GCP Firewall priority
# ---------------------------------------------------------------------------


def test_cidr_and_port_utilities() -> None:
    assert cidrs_overlap("10.0.0.0/16", "10.0.1.0/24") is True
    assert cidrs_overlap("10.0.0.0/24", "192.168.1.0/24") is False
    assert is_public_cidr("0.0.0.0/0") is True
    assert is_public_cidr("::/0") is True
    assert is_public_cidr("10.0.0.0/8") is False
    assert ports_intersect(80, 443, 443, 8443) == (443, 443)
    assert ports_intersect(22, 22, 80, 443) is None
    assert ports_intersect(-1, -1, 5432, 5432) == (5432, 5432)
    assert parse_gcp_port_range("443") == (443, 443)
    assert parse_gcp_port_range("8000-8080") == (8000, 8080)


def test_aws_network_and_gcp_firewall_priority() -> None:
    bundle = IacBundle(
        aws_vpcs=[
            AwsVpc(name="vpc-a", cidr_block="10.0.0.0/16"),
            AwsVpc(name="vpc-b", cidr_block="10.1.0.0/16"),
        ],
        aws_subnets=[
            AwsSubnet(name="pub-sub", vpc_ref="vpc-a", cidr_block="10.0.1.0/24"),
        ],
        aws_route_tables=[
            AwsRouteTable(
                name="rt-pub",
                vpc_ref="vpc-a",
                routes=[
                    AwsRoute(destination_cidr="0.0.0.0/0", target="igw-123"),
                    AwsRoute(destination_cidr="10.1.0.0/16", target="pcx-456"),
                ],
                associated_subnets=["pub-sub"],
            )
        ],
        aws_security_groups=[
            AwsSecurityGroup(
                name="sg-ssh",
                vpc_ref="vpc-a",
                rules=[
                    AwsSecurityGroupRule(
                        direction="ingress",
                        protocol="tcp",
                        from_port=22,
                        to_port=22,
                        cidr_blocks=["0.0.0.0/0"],
                    ),
                    AwsSecurityGroupRule(
                        direction="ingress",
                        protocol="tcp",
                        from_port=5432,
                        to_port=5432,
                        cidr_blocks=["10.0.1.0/24"],
                    ),
                ],
            )
        ],
        gcp_compute_networks=[GcpComputeNetwork(name="main-vpc")],
        gcp_compute_firewalls=[
            GcpComputeFirewall(
                name="deny-ssh",
                network="main-vpc",
                direction="INGRESS",
                action="DENY",
                priority=100,
                source_ranges=["0.0.0.0/0"],
                target_tags=["web"],
                rules=[GcpFirewallRule(protocol="tcp", ports=["22"])],
            ),
            GcpComputeFirewall(
                name="allow-ssh-and-https",
                network="main-vpc",
                direction="INGRESS",
                action="ALLOW",
                priority=200,
                source_ranges=["0.0.0.0/0"],
                target_tags=["web"],
                rules=[GcpFirewallRule(protocol="tcp", ports=["22", "443"])],
            ),
        ],
    )
    g = build_graph(bundle)

    ssh_edges = _edges_matching(g, INTERNET_NODE, aws_sg_node("sg-ssh"), "network_reach")
    assert any(e["risk"] == "high" and e["from_port"] == 22 for e in ssh_edges)
    assert "network_reach" in _edge_types(g, aws_subnet_node("pub-sub"), aws_sg_node("sg-ssh"))
    assert "network_reach" in _edge_types(g, INTERNET_NODE, aws_subnet_node("pub-sub"))
    assert "network_reach" in _edge_types(g, aws_vpc_node("vpc-a"), aws_vpc_node("vpc-b"))

    gcp_edges = _edges_matching(g, INTERNET_NODE, gcp_tag_node("web"), "network_reach")
    allowed_ports = {e["from_port"] for e in gcp_edges}
    assert 22 not in allowed_ports  # Blocked by priority 100 DENY
    assert 443 in allowed_ports
    assert g.has_node(gcp_network_node("main-vpc"))


# ---------------------------------------------------------------------------
# 5. K8s NetworkPolicy, Pod Escape, automountServiceAccountToken
# ---------------------------------------------------------------------------


def test_k8s_network_policy_escape_and_automount() -> None:
    bundle = IacBundle(
        k8s_deployments=[
            K8sDeployment(
                name="frontend",
                namespace="app",
                labels={"role": "web"},
                service_account_name="web-sa",
            ),
            K8sDeployment(
                name="api",
                namespace="app",
                labels={"role": "api"},
                service_account_name="api-sa",
                automount_service_account_token=False,
            ),
            K8sDeployment(
                name="db",
                namespace="app",
                labels={"role": "db"},
                service_account_name="db-sa",
                containers=[K8sContainerSpec(name="pg", privileged=True)],
            ),
        ],
        k8s_services=[
            K8sService(
                name="web-svc",
                namespace="app",
                service_type="LoadBalancer",
                selector={"role": "web"},
            )
        ],
        k8s_network_policies=[
            K8sNetworkPolicy(
                name="db-isolate",
                namespace="app",
                pod_selector={"role": "db"},
                policy_types=["Ingress"],
                ingress=[
                    K8sNetworkPolicyRule(
                        peers=[K8sNetworkPolicyPeer(pod_selector={"role": "api"})]
                    )
                ],
            )
        ],
    )
    g = build_graph(bundle)

    # LoadBalancer exposed to internet
    assert "network_reach" in _edge_types(g, INTERNET_NODE, k8s_svc_node("app", "web-svc"))
    assert "k8s_service_route" in _edge_types(
        g, k8s_svc_node("app", "web-svc"), k8s_deploy_node("app", "frontend")
    )

    # DB isolated by NetworkPolicy: api allowed, frontend blocked
    assert "network_reach" in _edge_types(
        g, k8s_deploy_node("app", "api"), k8s_deploy_node("app", "db")
    )
    assert "network_reach" not in _edge_types(
        g, k8s_deploy_node("app", "frontend"), k8s_deploy_node("app", "db")
    )

    # API has NO NetworkPolicy -> default-allow from frontend
    api_edges = _edges_matching(
        g, k8s_deploy_node("app", "frontend"), k8s_deploy_node("app", "api"), "network_reach"
    )
    assert any(e.get("default_allow") is True for e in api_edges)

    # Privileged container -> pod escape edge to host
    assert "k8s_pod_escape" in _edge_types(g, k8s_deploy_node("app", "db"), HOST_NODE)

    # automountServiceAccountToken=False severs k8s_uses_sa
    assert "k8s_uses_sa" not in _edge_types(
        g, k8s_deploy_node("app", "api"), k8s_sa_node("app", "api-sa")
    )
    assert "k8s_uses_sa" in _edge_types(
        g, k8s_deploy_node("app", "frontend"), k8s_sa_node("app", "web-sa")
    )


# ---------------------------------------------------------------------------
# 6. K8s RBAC -> AWS IRSA & GCP Workload Identity bridges + PolicySpec tags
# ---------------------------------------------------------------------------


def test_k8s_rbac_and_cloud_bridges() -> None:
    bundle = IacBundle(
        k8s_service_accounts=[
            K8sServiceAccount(
                name="irsa-sa",
                namespace="prod",
                annotations={
                    "eks.amazonaws.com/role-arn": "arn:aws:iam::111111111111:role/eks-reader"
                },
            ),
            K8sServiceAccount(
                name="wi-sa",
                namespace="prod",
                annotations={
                    "iam.gke.io/gcp-service-account": "app@demo.iam.gserviceaccount.com"
                },
            ),
        ],
        k8s_roles=[
            K8sRole(
                name="secret-reader",
                namespace="prod",
                rules=[K8sPolicyRule(resources=["secrets"], verbs=["get", "list"])],
            )
        ],
        k8s_role_bindings=[
            K8sRoleBinding(
                name="bind-irsa",
                namespace="prod",
                role_ref_kind="Role",
                role_ref_name="secret-reader",
                subjects=[
                    K8sRoleSubject(
                        kind="ServiceAccount", name="irsa-sa", namespace="prod"
                    )
                ],
            )
        ],
        policy_spec=PolicySpec(
            entrypoints=[
                UntrustedEntrypoint(id="ep1", node_id=INTERNET_NODE, label="Internet")
            ],
            crown_jewels=[
                CrownJewel(
                    id="cj1",
                    node_id=aws_role_node("eks-reader"),
                    label="EKS Reader Role",
                )
            ],
        ),
    )
    g = build_graph(bundle)

    irsa_edges = _edges_matching(
        g, k8s_sa_node("prod", "irsa-sa"), aws_role_node("eks-reader"), "k8s_cloud_bridge"
    )
    assert any(e["mechanism"] == "aws_irsa" for e in irsa_edges)

    wi_edges = _edges_matching(
        g,
        k8s_sa_node("prod", "wi-sa"),
        gcp_sa_node("app@demo.iam.gserviceaccount.com"),
        "k8s_cloud_bridge",
    )
    assert any(e["mechanism"] == "gcp_workload_identity" for e in wi_edges)

    assert "k8s_rbac_bind" in _edge_types(
        g, k8s_sa_node("prod", "irsa-sa"), k8s_role_node("secret-reader", "prod", False)
    )
    grant_edges = _edges_matching(
        g,
        k8s_role_node("secret-reader", "prod", False),
        k8s_resource_node("prod", "secrets"),
        "k8s_rbac_grant",
    )
    assert any(e["risk"] == "high" for e in grant_edges)

    assert g.nodes[INTERNET_NODE].get("is_entrypoint") is True
    assert g.nodes[aws_role_node("eks-reader")].get("is_crown_jewel") is True
