"""Kubernetes workload, networking, and RBAC IR models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from stratacut.ir.common import SourceLocation


class K8sContainerSpec(BaseModel):
    """Security-relevant container specification inside a workload."""

    model_config = ConfigDict(extra="forbid")

    name: str
    image: str = ""
    ports: list[int] = Field(default_factory=list)
    privileged: bool = False
    run_as_non_root: bool | None = None
    read_only_root_fs: bool | None = None


class K8sDeployment(BaseModel):
    """Kubernetes Deployment workload."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str = "default"
    labels: dict[str, str] = Field(default_factory=dict)
    service_account_name: str = "default"
    automount_service_account_token: bool | None = None
    host_network: bool = False
    containers: list[K8sContainerSpec] = Field(default_factory=list)
    source: SourceLocation | None = None


class K8sServicePort(BaseModel):
    """Port mapping inside a Kubernetes Service."""

    model_config = ConfigDict(extra="forbid")

    port: int
    target_port: int | None = None
    protocol: str = "TCP"


class K8sService(BaseModel):
    """Kubernetes Service exposing matching pods."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str = "default"
    service_type: str = "ClusterIP"
    selector: dict[str, str] = Field(default_factory=dict)
    ports: list[K8sServicePort] = Field(default_factory=list)
    source: SourceLocation | None = None


class K8sNetworkPolicyPeer(BaseModel):
    """Source or destination peer selector for a NetworkPolicy rule."""

    model_config = ConfigDict(extra="forbid")

    pod_selector: dict[str, str] | None = None
    namespace_selector: dict[str, str] | None = None
    ip_block_cidr: str | None = None
    ip_block_except: list[str] = Field(default_factory=list)


class K8sNetworkPolicyPort(BaseModel):
    """Port restriction for a NetworkPolicy rule."""

    model_config = ConfigDict(extra="forbid")

    protocol: str = "TCP"
    port: int | None = None
    end_port: int | None = None


class K8sNetworkPolicyRule(BaseModel):
    """Single ingress or egress rule in a Kubernetes NetworkPolicy."""

    model_config = ConfigDict(extra="forbid")

    peers: list[K8sNetworkPolicyPeer] = Field(default_factory=list)
    ports: list[K8sNetworkPolicyPort] = Field(default_factory=list)


class K8sNetworkPolicy(BaseModel):
    """Kubernetes NetworkPolicy governing pod ingress and egress."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str = "default"
    pod_selector: dict[str, str] = Field(default_factory=dict)
    policy_types: list[Literal["Ingress", "Egress"]] = Field(default_factory=list)
    ingress: list[K8sNetworkPolicyRule] = Field(default_factory=list)
    egress: list[K8sNetworkPolicyRule] = Field(default_factory=list)
    source: SourceLocation | None = None


class K8sServiceAccount(BaseModel):
    """Kubernetes ServiceAccount with optional cloud identity annotations."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str = "default"
    annotations: dict[str, str] = Field(default_factory=dict)
    automount_service_account_token: bool | None = None
    source: SourceLocation | None = None


class K8sPolicyRule(BaseModel):
    """RBAC permission rule inside a Role or ClusterRole."""

    model_config = ConfigDict(extra="forbid")

    api_groups: list[str] = Field(default_factory=lambda: [""])
    resources: list[str] = Field(default_factory=list)
    verbs: list[str] = Field(default_factory=list)
    resource_names: list[str] = Field(default_factory=list)


class K8sRole(BaseModel):
    """Kubernetes Role or ClusterRole."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str | None = None
    is_cluster_role: bool = False
    rules: list[K8sPolicyRule] = Field(default_factory=list)
    source: SourceLocation | None = None


class K8sRoleSubject(BaseModel):
    """Subject bound by a Kubernetes RoleBinding or ClusterRoleBinding."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["ServiceAccount", "User", "Group"]
    name: str
    namespace: str | None = None


class K8sRoleBinding(BaseModel):
    """Kubernetes RoleBinding or ClusterRoleBinding."""

    model_config = ConfigDict(extra="forbid")

    name: str
    namespace: str | None = None
    is_cluster_role_binding: bool = False
    role_ref_kind: Literal["Role", "ClusterRole"]
    role_ref_name: str
    subjects: list[K8sRoleSubject] = Field(default_factory=list)
    source: SourceLocation | None = None
