"""Deterministic Kubernetes pod hardening, RBAC narrowing, and NetworkPolicy synthesis."""

from __future__ import annotations

from typing import Any

import yaml

from stratacut.ir.bundle import IacBundle
from stratacut.parsers.safety import safe_yaml_load_all
from stratacut.verifier.models import VerificationReport


def _dump_multi_doc_yaml(docs: list[dict[str, Any]]) -> str:
    return "\n---\n".join(
        yaml.safe_dump(doc, sort_keys=False).rstrip() for doc in docs
    ) + "\n"


def _required_sa_nodes(bundle: IacBundle) -> set[str]:
    """Return K8s Deployment/SA node IDs required for IAM or RBAC expected flows."""
    required: set[str] = set()
    deploy_to_sa = {
        f"k8s:deploy:{d.namespace}/{d.name}": f"k8s:sa:{d.namespace}/{d.service_account_name}"
        for d in bundle.k8s_deployments
    }
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type not in {"iam", "k8s_rbac"}:
            continue
        required.add(flow.source)
        if flow.source in deploy_to_sa:
            required.add(deploy_to_sa[flow.source])
    return required


def _labels_match(selector: dict[str, str], labels: dict[str, str]) -> bool:
    if not selector:
        return True
    return all(labels.get(k) == v for k, v in selector.items())


_RISKY_RBAC_VERBS = {"*", "bind", "escalate", "impersonate"}
_RISKY_RBAC_RESOURCES = {
    "*",
    "secrets",
    "pods/exec",
    "roles",
    "clusterroles",
    "rolebindings",
    "clusterrolebindings",
}


def _is_overbroad_ingress_rule(rule: dict[str, Any]) -> bool:
    """Return True if a K8s NetworkPolicy ingress rule allows all pods or 0.0.0.0/0."""
    from_list = rule.get("from")
    if not from_list:
        return True
    for peer in from_list:
        if not isinstance(peer, dict):
            continue
        if peer.get("podSelector") == {}:
            return True
        if peer.get("namespaceSelector") == {}:
            return True
        ip_block = peer.get("ipBlock")
        if isinstance(ip_block, dict) and ip_block.get("cidr") == "0.0.0.0/0":
            return True
    return False


def _pod_and_rbac_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    req_sa = _required_sa_nodes(bundle)

    # Required RBAC verbs/resources from expected flows.
    req_rbac_verbs: set[str] = set()
    req_rbac_resources: set[str] = set()
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type == "k8s_rbac":
            if flow.action:
                req_rbac_verbs.add(flow.action)
            if flow.target.startswith("k8s:resource:"):
                res_part = flow.target.rsplit("/", 1)[-1]
                req_rbac_resources.add(res_part)

    for file_path, content in files.items():
        if not file_path.lower().endswith((".yaml", ".yml")):
            continue
        docs = [d for d in safe_yaml_load_all(content, label=file_path) if isinstance(d, dict)]
        if not docs:
            continue
        # Skip pure PolicySpec files.
        if all("kind" not in d for d in docs):
            continue

        for idx, doc in enumerate(docs):
            kind = doc.get("kind")
            meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
            name = str(meta.get("name", ""))
            ns = str(meta.get("namespace", "default"))

            if kind == "Deployment":
                tpl_spec = (
                    doc.get("spec", {}).get("template", {}).get("spec", {})
                )
                if not isinstance(tpl_spec, dict):
                    continue

                # 1. Disable privileged containers.
                for c_idx, container in enumerate(tpl_spec.get("containers", []) or []):
                    sec = container.get("securityContext") or {}
                    if isinstance(sec, dict) and sec.get("privileged") is True:
                        new_docs = safe_yaml_load_all(content, label=file_path)
                        new_list = [d for d in new_docs if isinstance(d, dict)]
                        new_list[idx]["spec"]["template"]["spec"]["containers"][c_idx][
                            "securityContext"
                        ]["privileged"] = False
                        candidates.append(
                            (
                                file_path,
                                "k8s_disable_privileged",
                                f"Disabled privileged mode on container '{container.get('name')}' in Deployment {ns}/{name}.",
                                _dump_multi_doc_yaml(new_list),
                            )
                        )

                # 2. Disable hostNetwork.
                if tpl_spec.get("hostNetwork") is True:
                    new_list = [d for d in safe_yaml_load_all(content, label=file_path) if isinstance(d, dict)]
                    new_list[idx]["spec"]["template"]["spec"]["hostNetwork"] = False
                    candidates.append(
                        (
                            file_path,
                            "k8s_disable_host_network",
                            f"Disabled hostNetwork on Deployment {ns}/{name}.",
                            _dump_multi_doc_yaml(new_list),
                        )
                    )

                # 3. Disable automountServiceAccountToken when not required by expected flows.
                dep_node = f"k8s:deploy:{ns}/{name}"
                sa_name = str(tpl_spec.get("serviceAccountName", "default"))
                sa_node = f"k8s:sa:{ns}/{sa_name}"
                if (
                    tpl_spec.get("automountServiceAccountToken") is not False
                    and dep_node not in req_sa
                    and sa_node not in req_sa
                ):
                    new_list = [d for d in safe_yaml_load_all(content, label=file_path) if isinstance(d, dict)]
                    new_list[idx]["spec"]["template"]["spec"][
                        "automountServiceAccountToken"
                    ] = False
                    candidates.append(
                        (
                            file_path,
                            "k8s_disable_automount_sa",
                            f"Set automountServiceAccountToken: false on Deployment {ns}/{name}.",
                            _dump_multi_doc_yaml(new_list),
                        )
                    )

            elif kind in {"Role", "ClusterRole"}:
                rules = doc.get("rules") or []
                has_wild = any(
                    isinstance(r, dict)
                    and (
                        any(v in _RISKY_RBAC_VERBS for v in (r.get("verbs") or []))
                        or any(
                            res in _RISKY_RBAC_RESOURCES
                            for res in (r.get("resources") or [])
                        )
                    )
                    for r in rules
                )
                if has_wild:
                    new_list = [d for d in safe_yaml_load_all(content, label=file_path) if isinstance(d, dict)]
                    safe_verbs = sorted(req_rbac_verbs) if req_rbac_verbs else ["get"]
                    safe_resources = (
                        sorted(req_rbac_resources) if req_rbac_resources else ["configmaps"]
                    )
                    new_list[idx]["rules"] = [
                        {
                            "apiGroups": [""],
                            "resources": safe_resources,
                            "verbs": safe_verbs,
                        }
                    ]
                    candidates.append(
                        (
                            file_path,
                            "k8s_rbac_narrow",
                            f"Narrowed wildcard/high-risk RBAC rules on {kind} '{name}' to {safe_verbs} on {safe_resources}.",
                            _dump_multi_doc_yaml(new_list),
                        )
                    )

            elif kind == "NetworkPolicy":
                np_spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                raw_ing = np_spec.get("ingress")
                if not isinstance(raw_ing, list) or not any(
                    isinstance(r, dict) and _is_overbroad_ingress_rule(r)
                    for r in raw_ing
                ):
                    continue
                np_sel = (
                    (np_spec.get("podSelector") or {}).get("matchLabels")
                    if isinstance(np_spec.get("podSelector"), dict)
                    else {}
                ) or {}
                # Compute legitimate ingress rules from expected_flows targeting matched deployments.
                dep_by_node = {
                    f"k8s:deploy:{d.namespace}/{d.name}": d
                    for d in bundle.k8s_deployments
                }
                matched_dep_nodes = {
                    f"k8s:deploy:{d.namespace}/{d.name}"
                    for d in bundle.k8s_deployments
                    if d.namespace == ns and _labels_match(np_sel, d.labels)
                }
                tight_ingress: list[dict[str, Any]] = []
                for flow in bundle.policy_spec.expected_flows:
                    if flow.flow_type != "network" or flow.target not in matched_dep_nodes:
                        continue
                    peers: list[dict[str, Any]] = []
                    if flow.source in dep_by_node and dep_by_node[flow.source].labels:
                        peers.append(
                            {
                                "podSelector": {
                                    "matchLabels": dict(dep_by_node[flow.source].labels)
                                }
                            }
                        )
                    elif flow.source == "external:internet":
                        peers.append({"ipBlock": {"cidr": "0.0.0.0/0"}})
                    ports: list[dict[str, Any]] = []
                    if flow.port is not None:
                        ports.append(
                            {
                                "protocol": (flow.protocol or "TCP").upper(),
                                "port": flow.port,
                            }
                        )
                    r_obj: dict[str, Any] = {}
                    if peers:
                        r_obj["from"] = peers
                    if ports:
                        r_obj["ports"] = ports
                    if r_obj:
                        tight_ingress.append(r_obj)

                new_list = [d for d in safe_yaml_load_all(content, label=file_path) if isinstance(d, dict)]
                new_list[idx]["spec"]["policyTypes"] = ["Ingress"]
                new_list[idx]["spec"]["ingress"] = tight_ingress
                candidates.append(
                    (
                        file_path,
                        "k8s_tighten_netpol",
                        f"Tightened overbroad Ingress NetworkPolicy '{name}' in namespace '{ns}' to declared expected flows.",
                        _dump_multi_doc_yaml(new_list),
                    )
                )

    return candidates


def _netpol_candidates(
    files: dict[str, str], bundle: IacBundle, report: VerificationReport
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    if not bundle.k8s_deployments:
        return candidates

    # Map deployment node IDs -> Deployment object and Service -> matching Deployments.
    dep_by_node = {
        f"k8s:deploy:{d.namespace}/{d.name}": d for d in bundle.k8s_deployments
    }
    svc_to_deps: dict[str, list[str]] = {}
    for svc in bundle.k8s_services:
        svc_node = f"k8s:svc:{svc.namespace}/{svc.name}"
        for dep in bundle.k8s_deployments:
            if dep.namespace == svc.namespace and _labels_match(svc.selector, dep.labels):
                svc_to_deps.setdefault(svc_node, []).append(
                    f"k8s:deploy:{dep.namespace}/{dep.name}"
                )

    # Nodes appearing on attack paths or marked as crown jewels.
    attack_nodes: set[str] = set()
    for path in report.attack_paths:
        attack_nodes.update(path.nodes)
    cj_nodes = {cj.node_id for cj in bundle.policy_spec.crown_jewels}
    priority_nodes = attack_nodes | cj_nodes

    target_file = "stratacut_generated_netpol.yaml"
    existing_docs: list[dict[str, Any]] = []
    if target_file in files:
        existing_docs = [
            d for d in safe_yaml_load_all(files[target_file], label=target_file) if isinstance(d, dict)
        ]

    for dep in bundle.k8s_deployments:
        dep_node = f"k8s:deploy:{dep.namespace}/{dep.name}"
        if not dep.labels:
            continue
        # Check if already covered by an Ingress NetworkPolicy.
        covered = any(
            np.namespace == dep.namespace
            and "Ingress" in np.policy_types
            and _labels_match(np.pod_selector, dep.labels)
            for np in bundle.k8s_network_policies
        )
        if covered:
            continue
        if priority_nodes and dep_node not in priority_nodes:
            # Also check if a service fronting this deployment is on an attack path.
            fronted_on_path = any(
                dep_node in deps and svc_n in priority_nodes
                for svc_n, deps in svc_to_deps.items()
            )
            if not fronted_on_path:
                continue

        # Gather legitimate ingress peers and ports from expected_flows.
        ingress_rules: list[dict[str, Any]] = []
        for flow in bundle.policy_spec.expected_flows:
            if flow.flow_type != "network":
                continue
            target_deps = (
                [flow.target]
                if flow.target == dep_node
                else svc_to_deps.get(flow.target, [])
            )
            if dep_node not in target_deps:
                continue

            peers: list[dict[str, Any]] = []
            if flow.source in dep_by_node:
                src_dep = dep_by_node[flow.source]
                if src_dep.labels:
                    peers.append({"podSelector": {"matchLabels": dict(src_dep.labels)}})
            elif flow.source == "external:internet":
                peers.append({"ipBlock": {"cidr": "0.0.0.0/0"}})

            ports: list[dict[str, Any]] = []
            if flow.port is not None:
                proto = (flow.protocol or "TCP").upper()
                ports.append({"protocol": proto, "port": flow.port})
                # Also allow container ports if reached via a Service targetPort mismatch.
                for c in dep.containers:
                    for cp in c.ports:
                        if cp != flow.port:
                            ports.append({"protocol": proto, "port": cp})

            rule: dict[str, Any] = {}
            if peers:
                rule["from"] = peers
            if ports:
                rule["ports"] = ports
            if rule:
                ingress_rules.append(rule)

        netpol_doc: dict[str, Any] = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": f"stratacut-netpol-{dep.name}",
                "namespace": dep.namespace,
            },
            "spec": {
                "podSelector": {"matchLabels": dict(dep.labels)},
                "policyTypes": ["Ingress"],
                "ingress": ingress_rules,
            },
        }
        new_docs = existing_docs + [netpol_doc]
        candidates.append(
            (
                target_file,
                "k8s_synthesize_netpol",
                f"Synthesized scoped Ingress NetworkPolicy 'stratacut-netpol-{dep.name}' in namespace '{dep.namespace}'.",
                _dump_multi_doc_yaml(new_docs),
            )
        )

    return candidates


def generate_k8s_candidates(
    files: dict[str, str], bundle: IacBundle, report: VerificationReport
) -> list[tuple[str, str, str, str]]:
    """Generate Kubernetes pod hardening, RBAC narrowing, and NetworkPolicy candidates."""
    return _pod_and_rbac_candidates(files, bundle) + _netpol_candidates(
        files, bundle, report
    )
