"""Aggregate bundle uniting AWS, GCP, Kubernetes IR and policy intent."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from stratacut.ir.aws import (
    AwsIamPolicy,
    AwsIamRole,
    AwsIamRolePolicyAttachment,
    AwsRouteTable,
    AwsSecurityGroup,
    AwsSubnet,
    AwsVpc,
)
from stratacut.ir.flows import PolicySpec
from stratacut.ir.gcp import (
    GcpComputeFirewall,
    GcpComputeNetwork,
    GcpIamBinding,
    GcpServiceAccount,
)
from stratacut.ir.k8s import (
    K8sDeployment,
    K8sNetworkPolicy,
    K8sRole,
    K8sRoleBinding,
    K8sService,
    K8sServiceAccount,
)


class IacBundle(BaseModel):
    """Unified intermediate representation of a parsed IaC snapshot."""

    model_config = ConfigDict(extra="forbid")

    # AWS
    aws_iam_policies: list[AwsIamPolicy] = Field(default_factory=list)
    aws_iam_roles: list[AwsIamRole] = Field(default_factory=list)
    aws_iam_role_policy_attachments: list[AwsIamRolePolicyAttachment] = Field(
        default_factory=list
    )
    aws_security_groups: list[AwsSecurityGroup] = Field(default_factory=list)
    aws_vpcs: list[AwsVpc] = Field(default_factory=list)
    aws_subnets: list[AwsSubnet] = Field(default_factory=list)
    aws_route_tables: list[AwsRouteTable] = Field(default_factory=list)

    # GCP
    gcp_service_accounts: list[GcpServiceAccount] = Field(default_factory=list)
    gcp_iam_bindings: list[GcpIamBinding] = Field(default_factory=list)
    gcp_compute_firewalls: list[GcpComputeFirewall] = Field(default_factory=list)
    gcp_compute_networks: list[GcpComputeNetwork] = Field(default_factory=list)

    # Kubernetes
    k8s_deployments: list[K8sDeployment] = Field(default_factory=list)
    k8s_services: list[K8sService] = Field(default_factory=list)
    k8s_network_policies: list[K8sNetworkPolicy] = Field(default_factory=list)
    k8s_service_accounts: list[K8sServiceAccount] = Field(default_factory=list)
    k8s_roles: list[K8sRole] = Field(default_factory=list)
    k8s_role_bindings: list[K8sRoleBinding] = Field(default_factory=list)

    # Policy intent
    policy_spec: PolicySpec = Field(default_factory=PolicySpec)

    @property
    def resource_count(self) -> int:
        """Total count of AWS, GCP, and Kubernetes resources in the bundle."""
        return (
            len(self.aws_iam_policies)
            + len(self.aws_iam_roles)
            + len(self.aws_iam_role_policy_attachments)
            + len(self.aws_security_groups)
            + len(self.aws_vpcs)
            + len(self.aws_subnets)
            + len(self.aws_route_tables)
            + len(self.gcp_service_accounts)
            + len(self.gcp_iam_bindings)
            + len(self.gcp_compute_firewalls)
            + len(self.gcp_compute_networks)
            + len(self.k8s_deployments)
            + len(self.k8s_services)
            + len(self.k8s_network_policies)
            + len(self.k8s_service_accounts)
            + len(self.k8s_roles)
            + len(self.k8s_role_bindings)
        )
