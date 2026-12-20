"""AWS IAM policy evaluator and lateral-movement graph builder."""

from __future__ import annotations

import fnmatch
from typing import Literal

import networkx as nx

from stratacut.graph.schema import (
    INTERNET_NODE,
    add_typed_edge,
    add_typed_node,
    aws_policy_node,
    aws_resource_node,
    aws_role_node,
)
from stratacut.ir.aws import AwsIamPolicy, AwsIamRole, AwsIamStatement
from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation

_ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity")
_ESCALATION_ACTIONS = {
    "iam:passrole": ("high", "iam_pass_role"),
    "iam:attachrolepolicy": ("critical", "iam_attach_role_policy"),
    "iam:putrolepolicy": ("critical", "iam_put_role_policy"),
    "iam:createpolicyversion": ("critical", "iam_create_policy_version"),
}


def _source_ref(source: SourceLocation | None) -> str:
    if source is None:
        return ""
    return f"{source.file_path}:{source.resource_type}.{source.resource_name}"


def _glob_match(pattern: str, value: str) -> bool:
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def _statement_matches(stmt: AwsIamStatement, action: str, resource: str) -> bool:
    action_match = any(_glob_match(pat, action) for pat in stmt.actions)
    if not action_match:
        return False
    return any(_glob_match(pat, resource) for pat in stmt.resources)


def evaluate_aws_action(
    statements: list[AwsIamStatement],
    action: str,
    resource: str,
) -> Literal["Allow", "Deny", "ImplicitDeny"]:
    """Evaluate AWS IAM statements with Explicit Deny > Explicit Allow > ImplicitDeny."""
    allowed = False
    for stmt in statements:
        if not _statement_matches(stmt, action, resource):
            continue
        if stmt.effect == "Deny":
            return "Deny"
        if stmt.effect == "Allow":
            allowed = True
    return "Allow" if allowed else "ImplicitDeny"


def _extract_role_name(principal_or_arn: str) -> str | None:
    if ":role/" in principal_or_arn:
        return principal_or_arn.split(":role/", 1)[1]
    return None


def _principal_to_node(principal: str, known_roles: set[str]) -> tuple[str, str, str, str]:
    """Return (node_id, node_type, cloud, default_risk) for a trust principal."""
    if principal == "*":
        return (INTERNET_NODE, "external", "external", "critical")
    role_name = _extract_role_name(principal)
    if role_name is not None:
        return (aws_role_node(role_name), "iam_role", "aws", "medium")
    if principal in known_roles:
        return (aws_role_node(principal), "iam_role", "aws", "medium")
    return (f"aws:principal:{principal}", "iam_principal", "aws", "low")


def _trust_allows_principal(role: AwsIamRole, src_role: AwsIamRole) -> bool:
    """Return True if role's trust policy permits src_role to assume it."""
    candidates = {src_role.name, aws_role_node(src_role.name)}
    if src_role.arn:
        candidates.add(src_role.arn)

    allowed = False
    for stmt in role.assume_role_statements:
        if not any(_glob_match(pat, "sts:AssumeRole") for pat in stmt.actions):
            continue
        matched_principal = False
        for pat in stmt.principals:
            if pat == "*":
                matched_principal = True
                break
            role_name = _extract_role_name(pat)
            if role_name == src_role.name or pat in candidates:
                matched_principal = True
                break
            if any(_glob_match(pat, cand) for cand in candidates):
                matched_principal = True
                break
        if not matched_principal:
            continue
        if stmt.effect == "Deny":
            return False
        if stmt.effect == "Allow":
            allowed = True
    return allowed


def _resolve_attached_policies(
    role: AwsIamRole,
    bundle: IacBundle,
    policy_by_name: dict[str, AwsIamPolicy],
    policy_by_arn: dict[str, AwsIamPolicy],
) -> list[AwsIamPolicy]:
    resolved: list[AwsIamPolicy] = []
    for att in bundle.aws_iam_role_policy_attachments:
        if att.role_name != role.name:
            continue
        ref = att.policy_name_or_arn
        policy = policy_by_arn.get(ref) or policy_by_name.get(ref)
        if policy is None and "/" in ref:
            suffix = ref.rsplit("/", 1)[-1]
            policy = policy_by_name.get(suffix)
        if policy is not None:
            resolved.append(policy)
    return resolved


def add_aws_iam_to_graph(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    """Populate AWS IAM roles, trust assumptions, permissions, and escalations."""
    policy_by_name = {p.name: p for p in bundle.aws_iam_policies}
    policy_by_arn = {p.arn: p for p in bundle.aws_iam_policies if p.arn}
    known_roles = {r.name for r in bundle.aws_iam_roles}

    for policy in bundle.aws_iam_policies:
        add_typed_node(
            g,
            aws_policy_node(policy.name),
            "iam_policy",
            "aws",
            name=policy.name,
            arn=policy.arn or "",
            source_ref=_source_ref(policy.source),
        )

    for role in bundle.aws_iam_roles:
        r_node = add_typed_node(
            g,
            aws_role_node(role.name),
            "iam_role",
            "aws",
            name=role.name,
            arn=role.arn or "",
            source_ref=_source_ref(role.source),
        )
        r_ref = _source_ref(role.source)

        # Trust policy edges
        denied_principals: set[str] = set()
        for stmt in role.assume_role_statements:
            if stmt.effect != "Deny":
                continue
            if any(
                _glob_match(pat, act) for pat in stmt.actions for act in _ASSUME_ACTIONS
            ):
                denied_principals.update(stmt.principals)

        for stmt in role.assume_role_statements:
            if stmt.effect != "Allow":
                continue
            if not any(
                _glob_match(pat, act) for pat in stmt.actions for act in _ASSUME_ACTIONS
            ):
                continue
            for principal in stmt.principals:
                if principal in denied_principals:
                    continue
                p_node, p_type, p_cloud, p_risk = _principal_to_node(
                    principal, known_roles
                )
                add_typed_node(g, p_node, p_type, p_cloud, name=principal)
                add_typed_edge(
                    g,
                    p_node,
                    r_node,
                    edge_type="iam_assume",
                    layer="aws_iam",
                    risk=p_risk,
                    source_ref=r_ref,
                    principal=principal,
                )

        # Collect attached + inline policies
        attached = _resolve_attached_policies(role, bundle, policy_by_name, policy_by_arn)
        all_policies = [*attached, *role.inline_policies]
        all_statements: list[AwsIamStatement] = []
        for pol in all_policies:
            p_node = add_typed_node(
                g,
                aws_policy_node(pol.name),
                "iam_policy",
                "aws",
                name=pol.name,
                arn=pol.arn or "",
                source_ref=_source_ref(pol.source),
            )
            add_typed_edge(
                g,
                r_node,
                p_node,
                edge_type="iam_attached",
                layer="aws_iam",
                risk="none",
                source_ref=_source_ref(pol.source) or r_ref,
            )
            all_statements.extend(pol.statements)

        # Effective iam_allow edges (respecting Explicit Deny overrides)
        for pol in all_policies:
            pol_ref = _source_ref(pol.source) or r_ref
            for stmt in pol.statements:
                if stmt.effect != "Allow":
                    continue
                for action in stmt.actions:
                    for resource in stmt.resources:
                        if (
                            evaluate_aws_action(all_statements, action, resource)
                            != "Allow"
                        ):
                            continue
                        res_node = add_typed_node(
                            g,
                            aws_resource_node(resource),
                            "aws_resource",
                            "aws",
                            arn=resource,
                        )
                        is_admin = action == "*" and resource == "*"
                        add_typed_edge(
                            g,
                            r_node,
                            res_node,
                            edge_type="iam_allow",
                            layer="aws_iam",
                            risk="critical" if is_admin else "low",
                            source_ref=pol_ref,
                            action=action,
                            resource=resource,
                        )

        # Wildcard admin escalation
        if evaluate_aws_action(all_statements, "*", "*") == "Allow":
            admin_res = add_typed_node(
                g, aws_resource_node("*"), "aws_resource", "aws", arn="*"
            )
            add_typed_edge(
                g,
                r_node,
                admin_res,
                edge_type="iam_escalate",
                layer="aws_iam",
                risk="critical",
                source_ref=r_ref,
                mechanism="wildcard_admin",
                action="*",
            )

        # Role-to-role sts:AssumeRole privilege escalation
        for target_role in bundle.aws_iam_roles:
            if target_role.name == role.name:
                continue
            target_candidates = [
                c
                for c in (
                    target_role.arn,
                    f"arn:aws:iam::*:role/{target_role.name}",
                    target_role.name,
                )
                if c
            ]
            can_assume = any(
                evaluate_aws_action(all_statements, "sts:AssumeRole", cand) == "Allow"
                for cand in target_candidates
            )
            if not can_assume:
                continue
            if not _trust_allows_principal(target_role, role):
                continue
            t_node = add_typed_node(
                g,
                aws_role_node(target_role.name),
                "iam_role",
                "aws",
                name=target_role.name,
                arn=target_role.arn or "",
            )
            add_typed_edge(
                g,
                r_node,
                t_node,
                edge_type="iam_escalate",
                layer="aws_iam",
                risk="high",
                source_ref=r_ref,
                mechanism="sts_assume_role",
                action="sts:AssumeRole",
            )

        # IAM write/passrole escalation edges
        seen_esc: set[tuple[str, str]] = set()
        for pol in all_policies:
            pol_ref = _source_ref(pol.source) or r_ref
            for stmt in pol.statements:
                if stmt.effect != "Allow":
                    continue
                for resource in stmt.resources:
                    for esc_action, (esc_risk, mechanism) in _ESCALATION_ACTIONS.items():
                        if not any(_glob_match(pat, esc_action) for pat in stmt.actions):
                            continue
                        if (
                            evaluate_aws_action(all_statements, esc_action, resource)
                            != "Allow"
                        ):
                            continue
                        extracted = _extract_role_name(resource)
                        if extracted and extracted in known_roles:
                            dst_node = add_typed_node(
                                g,
                                aws_role_node(extracted),
                                "iam_role",
                                "aws",
                                name=extracted,
                            )
                        else:
                            dst_node = add_typed_node(
                                g,
                                aws_resource_node(resource),
                                "aws_resource",
                                "aws",
                                arn=resource,
                            )
                        key = (esc_action, dst_node)
                        if key in seen_esc:
                            continue
                        seen_esc.add(key)
                        add_typed_edge(
                            g,
                            r_node,
                            dst_node,
                            edge_type="iam_escalate",
                            layer="aws_iam",
                            risk=esc_risk,
                            source_ref=pol_ref,
                            mechanism=mechanism,
                            action=esc_action,
                        )
