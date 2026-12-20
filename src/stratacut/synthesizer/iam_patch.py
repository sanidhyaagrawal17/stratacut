"""Deterministic AWS and GCP IAM least-privilege patch generators."""

from __future__ import annotations

import json
import re
from typing import Any

from stratacut.ir.bundle import IacBundle

_AWS_ESCALATION_ACTIONS = {
    "iam:passrole",
    "iam:attachrolepolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:*",
    "*",
}

_GCP_PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
_GCP_ESCALATION_ROLES = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
    "roles/iam.securityAdmin",
}
_GCP_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}

_HEREDOC_POLICY_RE = re.compile(
    r'((?:assume_role_policy|policy)\s*=\s*<<-?([A-Za-z0-9_]+)\r?\n)(.*?)(\r?\n\s*\2)',
    re.DOTALL,
)


def _extract_block_span(text: str, start_idx: int) -> tuple[int, int] | None:
    """Return (open_brace_idx, close_brace_idx_inclusive) for block starting after start_idx."""
    open_idx = text.find("{", start_idx)
    if open_idx == -1:
        return None
    depth = 0
    in_str = False
    str_char = ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < len(text):
                i += 2
                continue
            if ch == str_char:
                in_str = False
        else:
            if ch in {'"', "'"}:
                in_str = True
                str_char = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return open_idx, i
        i += 1
    return None


def _find_resource_block(text: str, res_type: str, res_name: str) -> tuple[int, int] | None:
    """Locate a Terraform `resource "<res_type>" "<res_name>" { ... }` span."""
    pattern = re.compile(
        rf'resource\s+"{re.escape(res_type)}"\s+"{re.escape(res_name)}"\s*\{{'
    )
    m = pattern.search(text)
    if not m:
        return None
    span = _extract_block_span(text, m.start())
    if span is None:
        return None
    return m.start(), span[1] + 1


def _required_aws_actions_by_role(bundle: IacBundle) -> dict[str, list[tuple[str, str]]]:
    """Map AWS role name -> required (action, resource) pairs from expected_flows."""
    required: dict[str, list[tuple[str, str]]] = {}
    sa_to_role: dict[str, str] = {}
    for sa in bundle.k8s_service_accounts:
        arn = sa.annotations.get("eks.amazonaws.com/role-arn", "")
        if ":role/" in arn:
            role_name = arn.split(":role/")[-1]
            sa_to_role[f"k8s:sa:{sa.namespace}/{sa.name}"] = role_name

    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type != "iam" or not flow.action:
            continue
        role_name = None
        if flow.source.startswith("aws:iam_role:"):
            role_name = flow.source.split("aws:iam_role:", 1)[1]
        elif flow.source in sa_to_role:
            role_name = sa_to_role[flow.source]
        elif flow.source.startswith("k8s:deploy:"):
            ns_name = flow.source.split("k8s:deploy:", 1)[1]
            for dep in bundle.k8s_deployments:
                if f"{dep.namespace}/{dep.name}" == ns_name:
                    role_name = sa_to_role.get(f"k8s:sa:{dep.namespace}/{dep.service_account_name}")
                    break
        if role_name:
            target = flow.target
            if target.startswith("aws:resource:"):
                target = target.split("aws:resource:", 1)[1]
            required.setdefault(role_name, []).append((flow.action, target))
    return required


def _format_aws_policy_json(statements: list[dict[str, Any]]) -> str:
    doc = {"Version": "2012-10-17", "Statement": statements}
    return json.dumps(doc, indent=2)


def _aws_iam_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    req_by_role = _required_aws_actions_by_role(bundle)

    # Map policy name/arn -> attached role names.
    roles_for_policy: dict[str, list[str]] = {}
    role_tf_to_name = {
        r.source.resource_name: r.name for r in bundle.aws_iam_roles if r.source
    }
    policy_tf_to_name = {
        p.source.resource_name: p.name for p in bundle.aws_iam_policies if p.source
    }
    for att in bundle.aws_iam_role_policy_attachments:
        resolved_role = role_tf_to_name.get(att.role_name, att.role_name)
        resolved_pol = policy_tf_to_name.get(att.policy_name_or_arn, att.policy_name_or_arn)
        roles_for_policy.setdefault(resolved_pol, []).append(resolved_role)
        roles_for_policy.setdefault(att.policy_name_or_arn, []).append(resolved_role)

    for pol in bundle.aws_iam_policies:
        if not pol.source or pol.source.file_path not in files:
            continue
        file_path = pol.source.file_path
        content = files[file_path]
        has_risky = False
        for stmt in pol.statements:
            if stmt.effect != "Allow":
                continue
            for act in stmt.actions:
                act_l = act.lower()
                if act_l in _AWS_ESCALATION_ACTIONS or act_l.endswith(":*") or act_l == "sts:assumerole":
                    has_risky = True
            if "*" in stmt.resources:
                has_risky = True
        if not has_risky:
            continue

        span = _find_resource_block(content, "aws_iam_policy", pol.source.resource_name)
        if span is None:
            continue
        block_text = content[span[0] : span[1]]

        # Collect required (action, resource) pairs for roles attached to this policy.
        attached_roles = set(roles_for_policy.get(pol.name, []))
        if pol.arn:
            attached_roles.update(roles_for_policy.get(pol.arn, []))
        attached_roles.update(roles_for_policy.get(pol.source.resource_name, []))
        needed_pairs: list[tuple[str, str]] = []
        for rname in attached_roles:
            needed_pairs.extend(req_by_role.get(rname, []))

        # Keep existing safe Allow statements + explicit Deny statements, or narrow to needed_pairs.
        new_statements: list[dict[str, Any]] = []
        if needed_pairs:
            for act, res in dict.fromkeys(needed_pairs):
                new_statements.append(
                    {
                        "Effect": "Allow",
                        "Action": [act],
                        "Resource": [res],
                    }
                )
        else:
            # Preserve any non-escalation, non-wildcard statements; otherwise narrow to safe Deny.
            for stmt in pol.statements:
                if stmt.effect == "Deny":
                    new_statements.append(
                        {
                            "Effect": "Deny",
                            "Action": stmt.actions,
                            "Resource": stmt.resources,
                        }
                    )
                    continue
                safe_actions = [
                    a
                    for a in stmt.actions
                    if a.lower() not in _AWS_ESCALATION_ACTIONS
                    and not a.endswith(":*")
                    and a.lower() != "sts:assumerole"
                ]
                safe_resources = [r for r in stmt.resources if r != "*"]
                if safe_actions and safe_resources:
                    new_statements.append(
                        {
                            "Effect": "Allow",
                            "Action": safe_actions,
                            "Resource": safe_resources,
                        }
                    )
            if not new_statements:
                new_statements.append(
                    {
                        "Effect": "Deny",
                        "Action": ["iam:*"],
                        "Resource": ["*"],
                    }
                )

        new_json = _format_aws_policy_json(new_statements)
        # Replace heredoc or jsonencode policy expression cleanly.
        if _HEREDOC_POLICY_RE.search(block_text):
            new_block = _HEREDOC_POLICY_RE.sub(
                lambda m: f"{m.group(1)}{new_json}{m.group(4)}",
                block_text,
                count=1,
            )
        else:
            je_match = re.search(r"policy\s*=\s*jsonencode\(", block_text)
            if je_match:
                paren_start = je_match.end() - 1
                depth = 0
                i = paren_start
                end_idx = -1
                while i < len(block_text):
                    if block_text[i] == "(":
                        depth += 1
                    elif block_text[i] == ")":
                        depth -= 1
                        if depth == 0:
                            end_idx = i + 1
                            break
                    i += 1
                if end_idx == -1:
                    continue
                replacement = f"policy = <<EOF\n{new_json}\nEOF"
                new_block = block_text[: je_match.start()] + replacement + block_text[end_idx:]
            else:
                continue

        if new_block == block_text:
            continue
        new_content = content[: span[0]] + new_block + content[span[1] :]
        candidates.append(
            (
                file_path,
                "aws_iam_narrow",
                f"Narrowed AWS IAM policy '{pol.name}' to remove wildcard/escalation actions and preserve required flows.",
                new_content,
            )
        )

    return candidates


def _required_gcp_roles_by_member(bundle: IacBundle) -> dict[str, set[str]]:
    req: dict[str, set[str]] = {}
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type != "iam" or not flow.action:
            continue
        member_key = flow.source
        if member_key.startswith("gcp:sa:"):
            email = member_key.split("gcp:sa:", 1)[1]
            req.setdefault(f"serviceAccount:{email}", set()).add(flow.action)
            req.setdefault(email, set()).add(flow.action)
    return req


def _gcp_iam_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    req_by_member = _required_gcp_roles_by_member(bundle)

    for binding in bundle.gcp_iam_bindings:
        if not binding.source or binding.source.file_path not in files:
            continue
        file_path = binding.source.file_path
        content = files[file_path]
        res_type = binding.source.resource_type
        res_name = binding.source.resource_name
        span = _find_resource_block(content, res_type, res_name)
        if span is None:
            continue
        block_text = content[span[0] : span[1]]

        # 1. Remove public members (allUsers / allAuthenticatedUsers).
        if any(m in _GCP_PUBLIC_MEMBERS for m in binding.members):
            non_public = [m for m in binding.members if m not in _GCP_PUBLIC_MEMBERS]
            if binding.binding_type == "binding":
                new_members_str = json.dumps(non_public)
                new_block = re.sub(
                    r"members\s*=\s*\[.*?\]",
                    f"members = {new_members_str}",
                    block_text,
                    count=1,
                    flags=re.DOTALL,
                )
            else:
                new_block = ""
            if new_block != block_text:
                new_content = content[: span[0]] + new_block + content[span[1] :]
                candidates.append(
                    (
                        file_path,
                        "gcp_iam_remove_public",
                        f"Removed public member(s) (allUsers/allAuthenticatedUsers) from {res_type}.{res_name}.",
                        new_content,
                    )
                )

        # 2. Replace primitive or escalation roles.
        if binding.role in _GCP_PRIMITIVE_ROLES or binding.role in _GCP_ESCALATION_ROLES:
            needed_roles: list[str] = []
            for mem in binding.members:
                for role in req_by_member.get(mem, set()):
                    if role.startswith("roles/") and role not in _GCP_PRIMITIVE_ROLES:
                        needed_roles.append(role)
            target_role = needed_roles[0] if needed_roles else "roles/viewer"
            if binding.role in _GCP_ESCALATION_ROLES and not needed_roles:
                target_role = "roles/viewer"
            if target_role != binding.role:
                new_block = re.sub(
                    r'role\s*=\s*"[^"]+"',
                    f'role = "{target_role}"',
                    block_text,
                    count=1,
                )
                if new_block != block_text:
                    new_content = content[: span[0]] + new_block + content[span[1] :]
                    candidates.append(
                        (
                            file_path,
                            "gcp_iam_narrow_role",
                            f"Replaced overbroad GCP role '{binding.role}' with '{target_role}' on {res_type}.{res_name}.",
                            new_content,
                        )
                    )

    return candidates


def _aws_trust_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    """Narrow overly broad AWS IAM role trust policies allowing wildcard/lateral AssumeRole."""
    candidates: list[tuple[str, str, str, str]] = []
    # Keep track of any roles that explicitly require assumption via expected_flows.
    req_assumed_roles: set[str] = set()
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type == "iam" and (flow.action or "").lower() in {
            "sts:assumerole",
            "sts:assumerolewithwebidentity",
        }:
            req_assumed_roles.add(flow.target)
            if flow.target.startswith("aws:iam_role:"):
                req_assumed_roles.add(flow.target.split("aws:iam_role:", 1)[1])

    for role in bundle.aws_iam_roles:
        if not role.source or role.source.file_path not in files:
            continue
        if role.name in req_assumed_roles or f"aws:iam_role:{role.name}" in req_assumed_roles:
            continue
        file_path = role.source.file_path
        content = files[file_path]
        has_risky_trust = False
        for stmt in role.assume_role_statements:
            if stmt.effect != "Allow":
                continue
            acts = {a.lower() for a in stmt.actions}
            if "sts:assumerole" in acts or "*" in acts:
                if any(p == "*" or ":role/" in p for p in stmt.principals):
                    has_risky_trust = True
                    break
        if not has_risky_trust:
            continue

        span = _find_resource_block(content, "aws_iam_role", role.source.resource_name)
        if span is None:
            continue
        block_text = content[span[0] : span[1]]

        # Keep only non-wildcard, non-lateral statements (e.g. OIDC/service principals),
        # or fall back to an explicit Deny on sts:AssumeRole.
        kept_stmts: list[dict[str, Any]] = []
        for stmt in role.assume_role_statements:
            if stmt.effect == "Deny":
                kept_stmts.append(
                    {
                        "Effect": "Deny",
                        "Principal": stmt.principals[0] if len(stmt.principals) == 1 else stmt.principals,
                        "Action": stmt.actions,
                    }
                )
                continue
            safe_principals = [
                p for p in stmt.principals if p != "*" and ":role/" not in p
            ]
            if safe_principals:
                kept_stmts.append(
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": safe_principals},
                        "Action": stmt.actions,
                    }
                )
        if not kept_stmts:
            kept_stmts.append(
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": ["sts:AssumeRole"],
                }
            )

        new_json = _format_aws_policy_json(kept_stmts)
        if _HEREDOC_POLICY_RE.search(block_text):
            new_block = _HEREDOC_POLICY_RE.sub(
                lambda m: f"{m.group(1)}{new_json}{m.group(4)}",
                block_text,
                count=1,
            )
        else:
            je_match = re.search(r"assume_role_policy\s*=\s*jsonencode\(", block_text)
            if not je_match:
                continue
            paren_start = je_match.end() - 1
            depth = 0
            end_idx = -1
            for i in range(paren_start, len(block_text)):
                if block_text[i] == "(":
                    depth += 1
                elif block_text[i] == ")":
                    depth -= 1
                    if depth == 0:
                        end_idx = i + 1
                        break
            if end_idx == -1:
                continue
            new_block = (
                block_text[: je_match.start()]
                + f"assume_role_policy = <<EOF\n{new_json}\nEOF"
                + block_text[end_idx:]
            )
        if new_block == block_text:
            continue
        new_content = content[: span[0]] + new_block + content[span[1] :]
        candidates.append(
            (
                file_path,
                "aws_iam_trust_narrow",
                f"Restricted overly broad assume_role_policy on AWS IAM role '{role.name}' to remove wildcard/lateral sts:AssumeRole trust.",
                new_content,
            )
        )
    return candidates


def generate_iam_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    """Generate AWS and GCP IAM least-privilege patch candidates."""
    return (
        _aws_iam_candidates(files, bundle)
        + _aws_trust_candidates(files, bundle)
        + _gcp_iam_candidates(files, bundle)
    )
