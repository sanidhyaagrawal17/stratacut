"""Kubernetes workload, NetworkPolicy, RBAC, and cloud identity bridge builder."""

from __future__ import annotations

import networkx as nx

from stratacut.graph.network import is_public_cidr
from stratacut.graph.schema import (
    HOST_NODE,
    INTERNET_NODE,
    add_typed_edge,
    add_typed_node,
    aws_role_node,
    gcp_sa_node,
    k8s_deploy_node,
    k8s_resource_node,
    k8s_role_node,
    k8s_sa_node,
    k8s_svc_node,
)
from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation
from stratacut.ir.k8s import K8sDeployment, K8sNetworkPolicy, K8sRole

_HIGH_RISK_RBAC_RESOURCES = {
    "secrets",
    "pods/exec",
    "roles",
    "clusterroles",
    "rolebindings",
    "clusterrolebindings",
}
_CRITICAL_RBAC_VERBS = {"*", "escalate", "bind"}


def _source_ref(source: SourceLocation | None) -> str:
    if source is None:
        return ""
    return f"{source.file_path}:{source.resource_type}.{source.resource_name}"


def labels_match(selector: dict[str, str], labels: dict[str, str]) -> bool:
    """Return True if selector matches labels (empty selector matches all)."""
    return all(labels.get(k) == v for k, v in selector.items())


def _np_applies_to_ingress(np: K8sNetworkPolicy) -> bool:
    if not np.policy_types:
        return True
    return "Ingress" in np.policy_types


def _extract_irsa_role_name(role_arn: str) -> str:
    if ":role/" in role_arn:
        return role_arn.split(":role/", 1)[1]
    if "/" in role_arn:
        return role_arn.rsplit("/", 1)[-1]
    return role_arn


def _rbac_risk(verbs: list[str], resource: str) -> str:
    if resource == "*" or any(v in _CRITICAL_RBAC_VERBS for v in verbs):
        return "critical"
    if resource.lower() in _HIGH_RISK_RBAC_RESOURCES:
        return "high"
    return "low"


def _add_network_policies(
    g: nx.MultiDiGraph,
    bundle: IacBundle,
) -> None:
    for deploy in bundle.k8s_deployments:
        dst_node = k8s_deploy_node(deploy.namespace, deploy.name)
        matching_nps = [
            np
            for np in bundle.k8s_network_policies
            if np.namespace == deploy.namespace
            and _np_applies_to_ingress(np)
            and labels_match(np.pod_selector, deploy.labels)
        ]

        if not matching_nps:
            # K8s Default-Allow: all other deployments can reach this deployment
            for src_deploy in bundle.k8s_deployments:
                if (
                    src_deploy.namespace == deploy.namespace
                    and src_deploy.name == deploy.name
                ):
                    continue
                src_node = k8s_deploy_node(src_deploy.namespace, src_deploy.name)
                add_typed_edge(
                    g,
                    src_node,
                    dst_node,
                    edge_type="network_reach",
                    layer="k8s_net",
                    risk="medium",
                    source_ref=_source_ref(deploy.source),
                    default_allow=True,
                )
            continue

        # Isolated: allow only union of explicit ingress rules
        for np in matching_nps:
            np_ref = _source_ref(np.source)
            for rule in np.ingress:
                if not rule.peers:
                    # Empty `from` list allows all sources in K8s NetworkPolicy
                    for src_deploy in bundle.k8s_deployments:
                        if (
                            src_deploy.namespace == deploy.namespace
                            and src_deploy.name == deploy.name
                        ):
                            continue
                        src_node = k8s_deploy_node(src_deploy.namespace, src_deploy.name)
                        add_typed_edge(
                            g,
                            src_node,
                            dst_node,
                            edge_type="network_reach",
                            layer="k8s_net",
                            risk="medium",
                            source_ref=np_ref,
                            default_allow=False,
                            policy=np.name,
                        )
                    continue

                for peer in rule.peers:
                    if peer.ip_block_cidr is not None:
                        if is_public_cidr(peer.ip_block_cidr):
                            src_node = add_typed_node(
                                g, INTERNET_NODE, "external", "external", name="internet"
                            )
                            risk = "medium"
                        else:
                            src_node = add_typed_node(
                                g,
                                f"external:cidr:{peer.ip_block_cidr}",
                                "external_cidr",
                                "external",
                                cidr=peer.ip_block_cidr,
                            )
                            risk = "low"
                        add_typed_edge(
                            g,
                            src_node,
                            dst_node,
                            edge_type="network_reach",
                            layer="k8s_net",
                            risk=risk,
                            source_ref=np_ref,
                            default_allow=False,
                            policy=np.name,
                            cidr=peer.ip_block_cidr,
                        )
                        continue

                    for cand in bundle.k8s_deployments:
                        if (
                            cand.namespace == deploy.namespace
                            and cand.name == deploy.name
                        ):
                            continue
                        if peer.namespace_selector is None:
                            if cand.namespace != np.namespace:
                                continue
                        elif peer.namespace_selector:
                            ns_labels = {"kubernetes.io/metadata.name": cand.namespace}
                            if not labels_match(peer.namespace_selector, ns_labels):
                                continue
                        if peer.pod_selector is not None and not labels_match(
                            peer.pod_selector, cand.labels
                        ):
                            continue
                        src_node = k8s_deploy_node(cand.namespace, cand.name)
                        add_typed_edge(
                            g,
                            src_node,
                            dst_node,
                            edge_type="network_reach",
                            layer="k8s_net",
                            risk="low",
                            source_ref=np_ref,
                            default_allow=False,
                            policy=np.name,
                        )


def add_k8s_to_graph(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    """Populate K8s workloads, Services, NetworkPolicies, RBAC, and cloud bridges."""
    sa_lookup = {(sa.namespace, sa.name): sa for sa in bundle.k8s_service_accounts}

    # ServiceAccounts + Cloud IAM Bridges
    for sa in bundle.k8s_service_accounts:
        sa_ref = _source_ref(sa.source)
        sa_node = add_typed_node(
            g,
            k8s_sa_node(sa.namespace, sa.name),
            "k8s_sa",
            "k8s",
            name=sa.name,
            namespace=sa.namespace,
            source_ref=sa_ref,
        )

        irsa_arn = sa.annotations.get("eks.amazonaws.com/role-arn")
        if irsa_arn:
            role_name = _extract_irsa_role_name(irsa_arn)
            r_node = add_typed_node(
                g,
                aws_role_node(role_name),
                "iam_role",
                "aws",
                name=role_name,
                arn=irsa_arn,
            )
            add_typed_edge(
                g,
                sa_node,
                r_node,
                edge_type="k8s_cloud_bridge",
                layer="cross_cloud",
                risk="low",
                source_ref=sa_ref,
                mechanism="aws_irsa",
                role_arn=irsa_arn,
            )

        gcp_sa_email = sa.annotations.get("iam.gke.io/gcp-service-account")
        if gcp_sa_email:
            g_node = add_typed_node(
                g,
                gcp_sa_node(gcp_sa_email),
                "gcp_sa",
                "gcp",
                email=gcp_sa_email,
            )
            add_typed_edge(
                g,
                sa_node,
                g_node,
                edge_type="k8s_cloud_bridge",
                layer="cross_cloud",
                risk="low",
                source_ref=sa_ref,
                mechanism="gcp_workload_identity",
                gcp_sa=gcp_sa_email,
            )

    # Deployments -> SA + Pod Escape
    for deploy in bundle.k8s_deployments:
        d_ref = _source_ref(deploy.source)
        d_node = add_typed_node(
            g,
            k8s_deploy_node(deploy.namespace, deploy.name),
            "k8s_deployment",
            "k8s",
            name=deploy.name,
            namespace=deploy.namespace,
            labels=dict(deploy.labels),
            source_ref=d_ref,
        )

        sa = sa_lookup.get((deploy.namespace, deploy.service_account_name))
        if deploy.automount_service_account_token is not None:
            automount = deploy.automount_service_account_token
        elif sa is not None and sa.automount_service_account_token is not None:
            automount = sa.automount_service_account_token
        else:
            automount = True

        if automount:
            sa_node = add_typed_node(
                g,
                k8s_sa_node(deploy.namespace, deploy.service_account_name),
                "k8s_sa",
                "k8s",
                name=deploy.service_account_name,
                namespace=deploy.namespace,
            )
            add_typed_edge(
                g,
                d_node,
                sa_node,
                edge_type="k8s_uses_sa",
                layer="k8s_rbac",
                risk="low",
                source_ref=d_ref,
            )

        has_privileged = any(c.privileged for c in deploy.containers)
        if has_privileged or deploy.host_network:
            host_node = add_typed_node(g, HOST_NODE, "k8s_host", "k8s", name="host")
            add_typed_edge(
                g,
                d_node,
                host_node,
                edge_type="k8s_pod_escape",
                layer="k8s_runtime",
                risk="critical",
                source_ref=d_ref,
                privileged=has_privileged,
                host_network=deploy.host_network,
            )

    # Services -> matching Deployments
    for svc in bundle.k8s_services:
        s_ref = _source_ref(svc.source)
        svc_node = add_typed_node(
            g,
            k8s_svc_node(svc.namespace, svc.name),
            "k8s_service",
            "k8s",
            name=svc.name,
            namespace=svc.namespace,
            service_type=svc.service_type,
            source_ref=s_ref,
        )
        if svc.service_type in {"LoadBalancer", "NodePort"}:
            add_typed_node(g, INTERNET_NODE, "external", "external", name="internet")
            add_typed_edge(
                g,
                INTERNET_NODE,
                svc_node,
                edge_type="network_reach",
                layer="k8s_net",
                risk="medium",
                source_ref=s_ref,
                service_type=svc.service_type,
            )
        for deploy in bundle.k8s_deployments:
            if deploy.namespace == svc.namespace and labels_match(
                svc.selector, deploy.labels
            ):
                add_typed_edge(
                    g,
                    svc_node,
                    k8s_deploy_node(deploy.namespace, deploy.name),
                    edge_type="k8s_service_route",
                    layer="k8s_net",
                    risk="none",
                    source_ref=s_ref,
                )

    # NetworkPolicies
    _add_network_policies(g, bundle)

    # RBAC Roles & RoleBindings
    role_lookup: dict[tuple[bool, str | None, str], K8sRole] = {}
    for role in bundle.k8s_roles:
        ns_key = None if role.is_cluster_role else (role.namespace or "default")
        role_lookup[(role.is_cluster_role, ns_key, role.name)] = role
        add_typed_node(
            g,
            k8s_role_node(role.name, role.namespace, role.is_cluster_role),
            "k8s_clusterrole" if role.is_cluster_role else "k8s_role",
            "k8s",
            name=role.name,
            namespace=role.namespace or "",
            source_ref=_source_ref(role.source),
        )

    for binding in bundle.k8s_role_bindings:
        b_ref = _source_ref(binding.source)
        is_cluster_ref = binding.role_ref_kind == "ClusterRole"
        role_ns = None if is_cluster_ref else (binding.namespace or "default")
        role_node = add_typed_node(
            g,
            k8s_role_node(binding.role_ref_name, role_ns, is_cluster_ref),
            "k8s_clusterrole" if is_cluster_ref else "k8s_role",
            "k8s",
            name=binding.role_ref_name,
            namespace=role_ns or "",
        )
        role_obj = role_lookup.get((is_cluster_ref, role_ns, binding.role_ref_name))
        ns_or_cluster = (
            "cluster"
            if binding.is_cluster_role_binding
            else (binding.namespace or "default")
        )

        for subj in binding.subjects:
            if subj.kind == "ServiceAccount":
                s_ns = subj.namespace or binding.namespace or "default"
                subj_node = add_typed_node(
                    g,
                    k8s_sa_node(s_ns, subj.name),
                    "k8s_sa",
                    "k8s",
                    name=subj.name,
                    namespace=s_ns,
                )
            elif subj.kind == "User":
                subj_node = add_typed_node(
                    g, f"k8s:user:{subj.name}", "k8s_user", "k8s", name=subj.name
                )
            else:
                subj_node = add_typed_node(
                    g, f"k8s:group:{subj.name}", "k8s_group", "k8s", name=subj.name
                )
            add_typed_edge(
                g,
                subj_node,
                role_node,
                edge_type="k8s_rbac_bind",
                layer="k8s_rbac",
                risk="low",
                source_ref=b_ref,
                binding=binding.name,
            )

        if role_obj is None:
            continue
        for rule in role_obj.rules:
            for res in rule.resources:
                res_node = add_typed_node(
                    g,
                    k8s_resource_node(ns_or_cluster, res),
                    "k8s_resource",
                    "k8s",
                    resource=res,
                    scope=ns_or_cluster,
                )
                add_typed_edge(
                    g,
                    role_node,
                    res_node,
                    edge_type="k8s_rbac_grant",
                    layer="k8s_rbac",
                    risk=_rbac_risk(rule.verbs, res),
                    source_ref=_source_ref(role_obj.source) or b_ref,
                    verbs=list(rule.verbs),
                    api_groups=list(rule.api_groups),
                )
