"""Expected-flow preservation checker for zero-regression verification."""

from __future__ import annotations

from collections import deque

import networkx as nx

from stratacut.graph.aws_iam import evaluate_aws_action
from stratacut.graph.schema import aws_role_node
from stratacut.ir.aws import AwsIamPolicy, AwsIamRole, AwsIamStatement
from stratacut.ir.bundle import IacBundle
from stratacut.ir.flows import ExpectedFlow
from stratacut.verifier.models import FlowCheckResult

_NETWORK_EDGE_TYPES = {"network_reach", "k8s_service_route"}
_IDENTITY_BRIDGE_TYPES = {"k8s_uses_sa", "k8s_cloud_bridge", "iam_assume"}
_RBAC_TRAVERSAL_TYPES = {"k8s_uses_sa", "k8s_rbac_bind", "k8s_rbac_grant"}


def _edge_matches_protocol_and_port(data: dict, flow: ExpectedFlow) -> bool:
    if data.get("edge_type") == "k8s_service_route":
        return True
    if flow.protocol is not None:
        edge_proto = data.get("protocol")
        if edge_proto is not None:
            ep = str(edge_proto).lower()
            fp = flow.protocol.lower()
            if ep not in {"all", "-1"} and fp not in {"all", "-1"} and ep != fp:
                return False
    if flow.port is not None:
        fp_from = data.get("from_port")
        fp_to = data.get("to_port")
        if fp_from is not None and fp_to is not None:
            if int(fp_from) >= 0 and int(fp_to) >= 0:
                if not (int(fp_from) <= flow.port <= int(fp_to)):
                    return False
    return True


def _check_network_flow(g: nx.MultiDiGraph, flow: ExpectedFlow) -> FlowCheckResult:
    if not g.has_node(flow.source):
        return FlowCheckResult(
            flow_id=flow.id,
            flow_type=flow.flow_type,
            source=flow.source,
            target=flow.target,
            passed=False,
            reason=f"Source node '{flow.source}' not found in graph",
        )
    if not g.has_node(flow.target):
        return FlowCheckResult(
            flow_id=flow.id,
            flow_type=flow.flow_type,
            source=flow.source,
            target=flow.target,
            passed=False,
            reason=f"Target node '{flow.target}' not found in graph",
        )

    queue: deque[list[str]] = deque([[flow.source]])
    visited = {flow.source}
    while queue:
        path = queue.popleft()
        curr = path[-1]
        if curr == flow.target:
            return FlowCheckResult(
                flow_id=flow.id,
                flow_type=flow.flow_type,
                source=flow.source,
                target=flow.target,
                passed=True,
                reason="Valid network path preserved",
                matched_path=path,
            )
        for nxt in g.successors(curr):
            if nxt in visited:
                continue
            edge_dict = g.get_edge_data(curr, nxt) or {}
            if any(
                d.get("edge_type") in _NETWORK_EDGE_TYPES
                and _edge_matches_protocol_and_port(d, flow)
                for d in edge_dict.values()
            ):
                visited.add(nxt)
                queue.append([*path, nxt])

    return FlowCheckResult(
        flow_id=flow.id,
        flow_type=flow.flow_type,
        source=flow.source,
        target=flow.target,
        passed=False,
        reason="No valid network path matching protocol/port constraints",
    )


def _aws_role_statements(role: AwsIamRole, bundle: IacBundle) -> list[AwsIamStatement]:
    policy_by_name: dict[str, AwsIamPolicy] = {p.name: p for p in bundle.aws_iam_policies}
    policy_by_arn: dict[str, AwsIamPolicy] = {
        p.arn: p for p in bundle.aws_iam_policies if p.arn
    }
    stmts: list[AwsIamStatement] = []
    for att in bundle.aws_iam_role_policy_attachments:
        if att.role_name != role.name:
            continue
        ref = att.policy_name_or_arn
        pol = policy_by_arn.get(ref) or policy_by_name.get(ref)
        if pol is None and "/" in ref:
            pol = policy_by_name.get(ref.rsplit("/", 1)[-1])
        if pol is not None:
            stmts.extend(pol.statements)
    for inline in role.inline_policies:
        stmts.extend(inline.statements)
    return stmts


def _strip_resource_prefix(target: str) -> str:
    prefix = "aws:resource:"
    if target.startswith(prefix):
        return target[len(prefix) :]
    return target


def _gcp_role_matches_action(edge_role: str, action: str | None) -> bool:
    if not action:
        return True
    if edge_role in {"roles/owner", "roles/editor"}:
        return True
    r_low = edge_role.lower()
    a_low = action.lower()
    return r_low == a_low or a_low in r_low or r_low in a_low


def _check_iam_flow(
    g: nx.MultiDiGraph, bundle: IacBundle, flow: ExpectedFlow
) -> FlowCheckResult:
    if not g.has_node(flow.source):
        return FlowCheckResult(
            flow_id=flow.id,
            flow_type=flow.flow_type,
            source=flow.source,
            target=flow.target,
            passed=False,
            reason=f"Source identity '{flow.source}' not found in graph",
        )

    role_by_node = {aws_role_node(r.name): r for r in bundle.aws_iam_roles}
    # BFS over identity bridge edges
    queue: deque[list[str]] = deque([[flow.source]])
    visited = {flow.source}
    identity_paths: list[list[str]] = []

    while queue:
        path = queue.popleft()
        curr = path[-1]
        identity_paths.append(path)
        for nxt in g.successors(curr):
            if nxt in visited:
                continue
            edge_dict = g.get_edge_data(curr, nxt) or {}
            if any(
                d.get("edge_type") in _IDENTITY_BRIDGE_TYPES for d in edge_dict.values()
            ):
                visited.add(nxt)
                queue.append([*path, nxt])

    # Evaluate AWS IAM roles (strictly honoring Explicit Deny via evaluate_aws_action)
    target_resource = _strip_resource_prefix(flow.target)
    saw_explicit_deny = False
    for path in identity_paths:
        ident = path[-1]
        if ident in role_by_node and flow.action:
            stmts = _aws_role_statements(role_by_node[ident], bundle)
            decision = evaluate_aws_action(stmts, flow.action, target_resource)
            if decision == "Allow":
                matched = [*path, flow.target] if flow.target != ident else path
                return FlowCheckResult(
                    flow_id=flow.id,
                    flow_type=flow.flow_type,
                    source=flow.source,
                    target=flow.target,
                    passed=True,
                    reason=f"AWS IAM action '{flow.action}' allowed for {ident}",
                    matched_path=matched,
                )
            if decision == "Deny":
                saw_explicit_deny = True

        # Check direct graph iam_allow / iam_escalate edge (e.g., GCP project bindings)
        if g.has_edge(ident, flow.target):
            edge_dict = g.get_edge_data(ident, flow.target) or {}
            for data in edge_dict.values():
                if data.get("edge_type") not in {"iam_allow", "iam_escalate"}:
                    continue
                if ident in role_by_node and flow.action:
                    # Handled via evaluate_aws_action above so Explicit Deny wins
                    continue
                if _gcp_role_matches_action(str(data.get("role", "")), flow.action):
                    return FlowCheckResult(
                        flow_id=flow.id,
                        flow_type=flow.flow_type,
                        source=flow.source,
                        target=flow.target,
                        passed=True,
                        reason=f"IAM binding '{data.get('role', '')}' satisfies flow",
                        matched_path=[*path, flow.target],
                    )

    if saw_explicit_deny:
        reason = f"AWS IAM Explicit Deny blocks action '{flow.action}' on '{target_resource}'"
    else:
        reason = f"No IAM permission grants '{flow.action or '*'}' from '{flow.source}' to '{flow.target}'"
    return FlowCheckResult(
        flow_id=flow.id,
        flow_type=flow.flow_type,
        source=flow.source,
        target=flow.target,
        passed=False,
        reason=reason,
    )


def _check_k8s_rbac_flow(g: nx.MultiDiGraph, flow: ExpectedFlow) -> FlowCheckResult:
    if not g.has_node(flow.source):
        return FlowCheckResult(
            flow_id=flow.id,
            flow_type=flow.flow_type,
            source=flow.source,
            target=flow.target,
            passed=False,
            reason=f"Source '{flow.source}' not found in graph",
        )
    if not g.has_node(flow.target):
        return FlowCheckResult(
            flow_id=flow.id,
            flow_type=flow.flow_type,
            source=flow.source,
            target=flow.target,
            passed=False,
            reason=f"Target resource '{flow.target}' not found in graph",
        )

    queue: deque[list[str]] = deque([[flow.source]])
    visited = {flow.source}
    while queue:
        path = queue.popleft()
        curr = path[-1]
        for nxt in g.successors(curr):
            edge_dict = g.get_edge_data(curr, nxt) or {}
            if nxt == flow.target:
                for data in edge_dict.values():
                    if (
                        flow.target.startswith("k8s:sa:")
                        and not flow.action
                        and data.get("edge_type") == "k8s_uses_sa"
                    ):
                        return FlowCheckResult(
                            flow_id=flow.id,
                            flow_type=flow.flow_type,
                            source=flow.source,
                            target=flow.target,
                            passed=True,
                            reason="Workload uses required Kubernetes ServiceAccount",
                            matched_path=[*path, nxt],
                        )
                    if data.get("edge_type") != "k8s_rbac_grant":
                        continue
                    verbs = [str(v).lower() for v in data.get("verbs", [])]
                    if not flow.action or "*" in verbs or flow.action.lower() in verbs:
                        return FlowCheckResult(
                            flow_id=flow.id,
                            flow_type=flow.flow_type,
                            source=flow.source,
                            target=flow.target,
                            passed=True,
                            reason=f"K8s RBAC grants '{flow.action or '*'}' on target",
                            matched_path=[*path, nxt],
                        )
            if nxt in visited:
                continue
            if any(
                d.get("edge_type") in _RBAC_TRAVERSAL_TYPES for d in edge_dict.values()
            ):
                visited.add(nxt)
                queue.append([*path, nxt])

    return FlowCheckResult(
        flow_id=flow.id,
        flow_type=flow.flow_type,
        source=flow.source,
        target=flow.target,
        passed=False,
        reason=f"No K8s RBAC grant allows '{flow.action or '*'}' from '{flow.source}' to '{flow.target}'",
    )


def check_expected_flows(
    g: nx.MultiDiGraph, bundle: IacBundle
) -> list[FlowCheckResult]:
    """Verify every declared ExpectedFlow against the constructed graph and IR."""
    results: list[FlowCheckResult] = []
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type == "network":
            results.append(_check_network_flow(g, flow))
        elif flow.flow_type == "iam":
            results.append(_check_iam_flow(g, bundle, flow))
        elif flow.flow_type == "k8s_rbac":
            results.append(_check_k8s_rbac_flow(g, flow))
    return results
