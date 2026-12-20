"""Offline Kubernetes YAML manifest parser."""

from __future__ import annotations

from typing import Any

from stratacut.parsers.safety import safe_yaml_load_all

from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation
from stratacut.ir.k8s import (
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
)


def _str_dict(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def _parse_int_port(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _parse_netpol_peers(raw_peers: Any) -> list[K8sNetworkPolicyPeer]:
    peers: list[K8sNetworkPolicyPeer] = []
    if not isinstance(raw_peers, list):
        return peers
    for peer in raw_peers:
        if not isinstance(peer, dict):
            continue
        pod_sel = None
        if "podSelector" in peer and isinstance(peer["podSelector"], dict):
            pod_sel = _str_dict(peer["podSelector"].get("matchLabels", {}))
        ns_sel = None
        if "namespaceSelector" in peer and isinstance(peer["namespaceSelector"], dict):
            ns_sel = _str_dict(peer["namespaceSelector"].get("matchLabels", {}))
        ip_cidr = None
        ip_except: list[str] = []
        if "ipBlock" in peer and isinstance(peer["ipBlock"], dict):
            raw_cidr = peer["ipBlock"].get("cidr")
            ip_cidr = str(raw_cidr) if raw_cidr is not None else None
            ip_except = [str(x) for x in peer["ipBlock"].get("except", []) or []]
        peers.append(
            K8sNetworkPolicyPeer(
                pod_selector=pod_sel,
                namespace_selector=ns_sel,
                ip_block_cidr=ip_cidr,
                ip_block_except=ip_except,
            )
        )
    return peers


def _parse_netpol_ports(raw_ports: Any) -> list[K8sNetworkPolicyPort]:
    ports: list[K8sNetworkPolicyPort] = []
    if not isinstance(raw_ports, list):
        return ports
    for p in raw_ports:
        if not isinstance(p, dict):
            continue
        protocol = str(p.get("protocol", "TCP"))
        port = _parse_int_port(p.get("port"))
        end_port = _parse_int_port(p.get("endPort"))
        ports.append(
            K8sNetworkPolicyPort(protocol=protocol, port=port, end_port=end_port)
        )
    return ports


def _parse_netpol_rules(raw_rules: Any, peer_key: str) -> list[K8sNetworkPolicyRule]:
    rules: list[K8sNetworkPolicyRule] = []
    if not isinstance(raw_rules, list):
        return rules
    for rule in raw_rules:
        if not isinstance(rule, dict):
            continue
        peers = _parse_netpol_peers(rule.get(peer_key))
        ports = _parse_netpol_ports(rule.get("ports"))
        rules.append(K8sNetworkPolicyRule(peers=peers, ports=ports))
    return rules


def parse_k8s_yaml_into_bundle(
    yaml_text: str,
    bundle: IacBundle,
    file_path: str = "<memory>",
) -> None:
    """Parse single- or multi-document Kubernetes YAML into `bundle`."""
    for doc in safe_yaml_load_all(yaml_text, label=file_path):
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        if not isinstance(kind, str):
            continue
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(meta.get("name", ""))
        namespace = str(meta.get("namespace", "default"))
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        src = SourceLocation(
            file_path=file_path,
            resource_type=kind,
            resource_name=name,
        )

        if kind == "Deployment":
            template = (
                spec.get("template") if isinstance(spec.get("template"), dict) else {}
            )
            tpl_meta = (
                template.get("metadata")
                if isinstance(template.get("metadata"), dict)
                else {}
            )
            tpl_spec = (
                template.get("spec") if isinstance(template.get("spec"), dict) else {}
            )
            labels = _str_dict(tpl_meta.get("labels")) or _str_dict(meta.get("labels"))
            sa_name = str(
                tpl_spec.get("serviceAccountName")
                or tpl_spec.get("serviceAccount")
                or "default"
            )
            automount = tpl_spec.get("automountServiceAccountToken")
            host_network = bool(tpl_spec.get("hostNetwork", False))

            containers: list[K8sContainerSpec] = []
            for c in tpl_spec.get("containers", []) or []:
                if not isinstance(c, dict):
                    continue
                sec = (
                    c.get("securityContext")
                    if isinstance(c.get("securityContext"), dict)
                    else {}
                )
                c_ports: list[int] = []
                for cp in c.get("ports", []) or []:
                    if isinstance(cp, dict) and cp.get("containerPort") is not None:
                        parsed_port = _parse_int_port(cp.get("containerPort"))
                        if parsed_port is not None:
                            c_ports.append(parsed_port)
                containers.append(
                    K8sContainerSpec(
                        name=str(c.get("name", "")),
                        image=str(c.get("image", "")),
                        ports=c_ports,
                        privileged=bool(sec.get("privileged", False)),
                        run_as_non_root=sec.get("runAsNonRoot"),
                        read_only_root_fs=sec.get("readOnlyRootFilesystem"),
                    )
                )
            bundle.k8s_deployments.append(
                K8sDeployment(
                    name=name,
                    namespace=namespace,
                    labels=labels,
                    service_account_name=sa_name,
                    automount_service_account_token=automount,
                    host_network=host_network,
                    containers=containers,
                    source=src,
                )
            )

        elif kind == "Service":
            svc_type = str(spec.get("type", "ClusterIP"))
            selector = _str_dict(spec.get("selector"))
            svc_ports: list[K8sServicePort] = []
            for sp in spec.get("ports", []) or []:
                if not isinstance(sp, dict) or sp.get("port") is None:
                    continue
                svc_ports.append(
                    K8sServicePort(
                        port=int(sp["port"]),
                        target_port=_parse_int_port(sp.get("targetPort")),
                        protocol=str(sp.get("protocol", "TCP")),
                    )
                )
            bundle.k8s_services.append(
                K8sService(
                    name=name,
                    namespace=namespace,
                    service_type=svc_type,
                    selector=selector,
                    ports=svc_ports,
                    source=src,
                )
            )

        elif kind == "NetworkPolicy":
            pod_sel_obj = (
                spec.get("podSelector")
                if isinstance(spec.get("podSelector"), dict)
                else {}
            )
            pod_selector = _str_dict(pod_sel_obj.get("matchLabels"))
            raw_types = spec.get("policyTypes")
            if isinstance(raw_types, list) and raw_types:
                policy_types = [
                    str(t) for t in raw_types if str(t) in {"Ingress", "Egress"}
                ]
            else:
                # Kubernetes default: Ingress always; Egress if egress section exists.
                policy_types = ["Ingress"]
                if "egress" in spec and spec.get("egress") is not None:
                    policy_types.append("Egress")

            ingress_rules = _parse_netpol_rules(spec.get("ingress"), "from")
            egress_rules = _parse_netpol_rules(spec.get("egress"), "to")
            bundle.k8s_network_policies.append(
                K8sNetworkPolicy(
                    name=name,
                    namespace=namespace,
                    pod_selector=pod_selector,
                    policy_types=policy_types,  # type: ignore[arg-type]
                    ingress=ingress_rules,
                    egress=egress_rules,
                    source=src,
                )
            )

        elif kind == "ServiceAccount":
            annotations = _str_dict(meta.get("annotations"))
            automount = doc.get("automountServiceAccountToken")
            bundle.k8s_service_accounts.append(
                K8sServiceAccount(
                    name=name,
                    namespace=namespace,
                    annotations=annotations,
                    automount_service_account_token=automount,
                    source=src,
                )
            )

        elif kind in {"Role", "ClusterRole"}:
            is_cluster = kind == "ClusterRole"
            rules: list[K8sPolicyRule] = []
            for r in doc.get("rules", []) or []:
                if not isinstance(r, dict):
                    continue
                rules.append(
                    K8sPolicyRule(
                        api_groups=[str(g) for g in r.get("apiGroups", [""]) or [""]],
                        resources=[str(x) for x in r.get("resources", []) or []],
                        verbs=[str(v) for v in r.get("verbs", []) or []],
                        resource_names=[
                            str(n) for n in r.get("resourceNames", []) or []
                        ],
                    )
                )
            bundle.k8s_roles.append(
                K8sRole(
                    name=name,
                    namespace=None if is_cluster else namespace,
                    is_cluster_role=is_cluster,
                    rules=rules,
                    source=src,
                )
            )

        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            is_cluster = kind == "ClusterRoleBinding"
            role_ref = (
                doc.get("roleRef") if isinstance(doc.get("roleRef"), dict) else {}
            )
            role_ref_kind = str(role_ref.get("kind", "Role"))
            if role_ref_kind not in {"Role", "ClusterRole"}:
                role_ref_kind = "ClusterRole" if is_cluster else "Role"
            role_ref_name = str(role_ref.get("name", ""))
            subjects: list[K8sRoleSubject] = []
            for subj in doc.get("subjects", []) or []:
                if not isinstance(subj, dict):
                    continue
                s_kind = str(subj.get("kind", "ServiceAccount"))
                if s_kind not in {"ServiceAccount", "User", "Group"}:
                    continue
                subjects.append(
                    K8sRoleSubject(
                        kind=s_kind,  # type: ignore[arg-type]
                        name=str(subj.get("name", "")),
                        namespace=str(subj["namespace"])
                        if subj.get("namespace") is not None
                        else None,
                    )
                )
            bundle.k8s_role_bindings.append(
                K8sRoleBinding(
                    name=name,
                    namespace=None if is_cluster else namespace,
                    is_cluster_role_binding=is_cluster,
                    role_ref_kind=role_ref_kind,  # type: ignore[arg-type]
                    role_ref_name=role_ref_name,
                    subjects=subjects,
                    source=src,
                )
            )


def parse_k8s_yaml(yaml_text: str, file_path: str = "<memory>") -> IacBundle:
    """Convenience helper returning a new `IacBundle` with parsed K8s resources."""
    bundle = IacBundle()
    parse_k8s_yaml_into_bundle(yaml_text, bundle, file_path=file_path)
    return bundle
