"""Unit tests for StrataCut Pydantic v2 IR models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from stratacut.ir import (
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
    CloudProvider,
    CrownJewel,
    ExpectedFlow,
    GcpComputeFirewall,
    GcpComputeNetwork,
    GcpFirewallRule,
    GcpIamBinding,
    GcpServiceAccount,
    IacBundle,
    K8sContainerSpec,
    K8sDeployment,
    K8sNetworkPolicy,
    K8sNetworkPolicyPeer,
    K8sNetworkPolicyPort,
    K8sNetworkPolicyRule,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sRoleSubject,
    K8sService,
    K8sServiceAccount,
    K8sServicePort,
    PolicySpec,
    Severity,
    SourceLocation,
    UntrustedEntrypoint,
)


def _sample_bundle() -> IacBundle:
    src = SourceLocation(
        file_path="infra/main.tf",
        resource_type="aws_iam_policy",
        resource_name="app_read",
        line=12,
    )
    return IacBundle(
        aws_iam_policies=[
            AwsIamPolicy(
                name="app_read",
                arn="arn:aws:iam::123456789012:policy/app_read",
                statements=[
                    AwsIamStatement(
                        sid="AllowRead",
                        effect="Allow",
                        actions=["s3:GetObject"],
                        resources=["arn:aws:s3:::prod-data/*"],
                        principals=["arn:aws:iam::123456789012:role/web"],
                    )
                ],
                source=src,
            )
        ],
        aws_iam_roles=[
            AwsIamRole(
                name="web",
                assume_role_statements=[
                    AwsIamStatement(
                        effect="Allow",
                        actions=["sts:AssumeRoleWithWebIdentity"],
                        resources=["*"],
                        principals=["arn:aws:iam::123456789012:oidc-provider/eks"],
                    )
                ],
            )
        ],
        aws_iam_role_policy_attachments=[
            AwsIamRolePolicyAttachment(
                name="web_attach",
                role_name="web",
                policy_name_or_arn="arn:aws:iam::123456789012:policy/app_read",
            )
        ],
        aws_security_groups=[
            AwsSecurityGroup(
                name="web_sg",
                vpc_ref="main_vpc",
                rules=[
                    AwsSecurityGroupRule(
                        direction="ingress",
                        protocol="tcp",
                        from_port=443,
                        to_port=443,
                        cidr_blocks=["0.0.0.0/0"],
                    )
                ],
            )
        ],
        aws_vpcs=[AwsVpc(name="main_vpc", cidr_block="10.0.0.0/16")],
        aws_subnets=[
            AwsSubnet(
                name="pub_subnet",
                vpc_ref="main_vpc",
                cidr_block="10.0.1.0/24",
                map_public_ip_on_launch=True,
            )
        ],
        aws_route_tables=[
            AwsRouteTable(
                name="pub_rt",
                vpc_ref="main_vpc",
                routes=[AwsRoute(destination_cidr="0.0.0.0/0", target="igw-1")],
                associated_subnets=["pub_subnet"],
            )
        ],
        gcp_service_accounts=[
            GcpServiceAccount(name="worker_sa", account_id="worker", project="demo-proj")
        ],
        gcp_iam_bindings=[
            GcpIamBinding(
                name="worker_viewer",
                project="demo-proj",
                role="roles/viewer",
                members=["serviceAccount:worker@demo-proj.iam.gserviceaccount.com"],
            )
        ],
        gcp_compute_firewalls=[
            GcpComputeFirewall(
                name="allow_https",
                network="demo-net",
                source_ranges=["0.0.0.0/0"],
                target_tags=["web"],
                rules=[GcpFirewallRule(protocol="tcp", ports=["443"])],
            )
        ],
        gcp_compute_networks=[
            GcpComputeNetwork(name="demo-net", auto_create_subnetworks=False)
        ],
        k8s_deployments=[
            K8sDeployment(
                name="web",
                namespace="prod",
                labels={"app": "web"},
                service_account_name="web-sa",
                containers=[K8sContainerSpec(name="nginx", image="nginx:1.27", ports=[80])],
            )
        ],
        k8s_services=[
            K8sService(
                name="web-svc",
                namespace="prod",
                service_type="LoadBalancer",
                selector={"app": "web"},
                ports=[K8sServicePort(port=443, target_port=80)],
            )
        ],
        k8s_network_policies=[
            K8sNetworkPolicy(
                name="web-netpol",
                namespace="prod",
                pod_selector={"app": "web"},
                policy_types=["Ingress"],
                ingress=[
                    K8sNetworkPolicyRule(
                        peers=[K8sNetworkPolicyPeer(ip_block_cidr="10.0.0.0/8")],
                        ports=[K8sNetworkPolicyPort(port=80)],
                    )
                ],
            )
        ],
        k8s_service_accounts=[
            K8sServiceAccount(
                name="web-sa",
                namespace="prod",
                annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/web"},
            )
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
                name="web-read-secrets",
                namespace="prod",
                role_ref_kind="Role",
                role_ref_name="secret-reader",
                subjects=[K8sRoleSubject(kind="ServiceAccount", name="web-sa", namespace="prod")],
            )
        ],
        policy_spec=PolicySpec(
            expected_flows=[
                ExpectedFlow(
                    id="flow-1",
                    flow_type="network",
                    source="internet",
                    target="k8s:prod:svc:web-svc",
                    protocol="tcp",
                    port=443,
                    description="Public HTTPS ingress",
                )
            ],
            crown_jewels=[CrownJewel(id="cj-1", node_id="aws:s3:prod-data", label="Prod S3")],
            entrypoints=[UntrustedEntrypoint(id="ep-1", node_id="internet", label="Internet")],
        ),
    )


def test_enums_and_source_location() -> None:
    assert CloudProvider.AWS.value == "aws"
    assert CloudProvider.EXTERNAL.value == "external"
    assert Severity.CRITICAL.value == "critical"
    loc = SourceLocation(file_path="a.tf", resource_type="aws_vpc", resource_name="main")
    assert loc.line is None


def test_gcp_service_account_default_email() -> None:
    sa = GcpServiceAccount(name="sa", account_id="backend", project="my-proj")
    assert sa.email == "backend@my-proj.iam.gserviceaccount.com"

    explicit = GcpServiceAccount(
        name="sa2",
        account_id="backend",
        project="my-proj",
        email="custom@example.com",
    )
    assert explicit.email == "custom@example.com"


def test_bundle_resource_count_and_empty_defaults() -> None:
    empty = IacBundle()
    assert empty.resource_count == 0
    assert empty.policy_spec.expected_flows == []

    bundle = _sample_bundle()
    assert bundle.resource_count == 17


def test_bundle_json_round_trip() -> None:
    bundle = _sample_bundle()
    raw = bundle.model_dump_json()
    restored = IacBundle.model_validate_json(raw)
    assert restored == bundle
    assert restored.resource_count == 17
    assert restored.gcp_service_accounts[0].email == "worker@demo-proj.iam.gserviceaccount.com"


def test_validation_rejects_extra_and_invalid_literals() -> None:
    with pytest.raises(ValidationError):
        AwsIamStatement(effect="Maybe", actions=["s3:*"], resources=["*"])  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        AwsVpc(name="v", cidr_block="10.0.0.0/16", unknown_field="nope")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        K8sRoleBinding(
            name="rb",
            role_ref_kind="AdminRole",  # type: ignore[arg-type]
            role_ref_name="admin",
        )
