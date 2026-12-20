"""Offline Terraform (HCL2) parser for AWS IAM and VPC resources."""

from __future__ import annotations

import ast
import json
import re
from typing import Any

import hcl2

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
from stratacut.ir.common import SourceLocation
from stratacut.parsers.safety import check_input_size

_TF_REF_RE = re.compile(
    r"^(?:\$\{)?([a-z0-9_]+)\.([a-zA-Z0-9_-]+)\.([a-zA-Z0-9_]+)(?:\})?$"
)
_HEREDOC_RE = re.compile(r"^<<-?([A-Za-z0-9_]+)\r?\n(.*?)\r?\n\s*\1$", re.DOTALL)


def _strip_hcl_str(value: Any) -> str:
    """Strip literal surrounding quotes and heredoc wrappers emitted by python-hcl2 v8+."""
    if value is None:
        return ""
    s = str(value).strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    elif len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        s = s[1:-1]
    s = s.strip()
    m = _HEREDOC_RE.match(s)
    if m:
        s = m.group(2).strip()
    return s


def _unwrap_hcl_obj(obj: Any, *, max_depth: int = 64) -> Any:
    """Recursively drop __is_block__ and unquote keys/scalar strings from python-hcl2."""
    if max_depth <= 0:
        raise ValueError("HCL nesting depth limit exceeded")
    if isinstance(obj, dict):
        return {
            _strip_hcl_str(k): _unwrap_hcl_obj(v, max_depth=max_depth - 1)
            for k, v in obj.items()
            if k != "__is_block__"
        }
    if isinstance(obj, list):
        return [_unwrap_hcl_obj(item, max_depth=max_depth - 1) for item in obj]
    if isinstance(obj, str):
        return _strip_hcl_str(obj)
    return obj


def _normalize_tf_ref(value: Any, expected_type: str | None = None) -> str:
    """Normalize Terraform interpolation references while preserving real ARNs/IDs."""
    if value is None:
        return ""
    s = _strip_hcl_str(value)
    if s.startswith("arn:"):
        return s
    m = _TF_REF_RE.match(s)
    if m:
        res_type, res_name, _attr = m.groups()
        if expected_type is None or res_type == expected_type:
            return res_name
    return s


def _ensure_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _ensure_str_list(value: Any) -> list[str]:
    return [_strip_hcl_str(v) for v in _ensure_list(value) if v is not None]


def _extract_principals(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [_strip_hcl_str(raw)]
    if isinstance(raw, list):
        return [_strip_hcl_str(item) for item in raw]
    if isinstance(raw, dict):
        out: list[str] = []
        for val in raw.values():
            out.extend(_ensure_str_list(val))
        return out
    return [_strip_hcl_str(raw)]


def _extract_json_from_jsonencode(text: str) -> dict[str, Any] | None:
    """Attempt to parse a `jsonencode(...)` HCL expression string into a dict."""
    s = _strip_hcl_str(text)
    if s.startswith("${") and s.endswith("}"):
        s = s[2:-1].strip()
    if not s.startswith("jsonencode(") or not s.endswith(")"):
        return None
    inner = s[len("jsonencode(") : -1].strip()
    # Try strict JSON first.
    try:
        loaded = json.loads(inner)
        if isinstance(loaded, dict):
            return loaded
    except json.JSONDecodeError:
        pass
    # Fallback: parse via HCL2 by wrapping in a dummy attribute, or Python literal.
    try:
        parsed_hcl = hcl2.loads(f"__doc = {inner}\n")
        doc = _unwrap_hcl_obj(parsed_hcl.get("__doc"))
        if isinstance(doc, dict):
            return doc
    except Exception:
        pass
    try:
        loaded = ast.literal_eval(inner)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass
    return None


def _parse_policy_document(raw_policy: Any) -> dict[str, Any]:
    """Decode an IAM policy document from dict, JSON string, or jsonencode(...)."""
    if isinstance(raw_policy, dict):
        return _unwrap_hcl_obj(raw_policy)
    if isinstance(raw_policy, list) and raw_policy:
        return _parse_policy_document(raw_policy[0])
    if not isinstance(raw_policy, str):
        return {}
    text = _strip_hcl_str(raw_policy)
    if not text:
        return {}
    encoded = _extract_json_from_jsonencode(text)
    if encoded is not None:
        return encoded
    try:
        loaded = json.loads(text)
        if isinstance(loaded, dict):
            return loaded
    except json.JSONDecodeError:
        pass
    return {}


def _parse_policy_statements(raw_policy: Any) -> list[AwsIamStatement]:
    doc = _parse_policy_document(raw_policy)
    raw_stmts = doc.get("Statement") or doc.get("statement") or []
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]

    statements: list[AwsIamStatement] = []
    for stmt in raw_stmts:
        if not isinstance(stmt, dict):
            continue
        effect_raw = str(stmt.get("Effect", stmt.get("effect", "Allow")))
        effect = "Deny" if effect_raw.lower() == "deny" else "Allow"
        actions = _ensure_str_list(stmt.get("Action", stmt.get("action", [])))
        resources = _ensure_str_list(stmt.get("Resource", stmt.get("resource", [])))
        principals = _extract_principals(
            stmt.get("Principal", stmt.get("principal"))
        )
        conditions = stmt.get("Condition", stmt.get("condition", {}))
        if not isinstance(conditions, dict):
            conditions = {}
        sid = stmt.get("Sid", stmt.get("sid"))
        statements.append(
            AwsIamStatement(
                sid=str(sid) if sid is not None else None,
                effect=effect,  # type: ignore[arg-type]
                actions=actions,
                resources=resources,
                principals=principals,
                conditions=conditions,
            )
        )
    return statements


def _iter_resources(hcl_doc: dict[str, Any]):
    """Yield (resource_type, resource_name, body_dict) from python-hcl2 output."""
    for res_entry in _ensure_list(hcl_doc.get("resource")):
        if not isinstance(res_entry, dict):
            continue
        for res_type, instances in res_entry.items():
            if not isinstance(instances, dict):
                continue
            clean_type = _strip_hcl_str(res_type)
            for res_name, body in instances.items():
                if isinstance(body, dict):
                    clean_name = _strip_hcl_str(res_name)
                    clean_body = {
                        _strip_hcl_str(k): v
                        for k, v in body.items()
                        if k != "__is_block__"
                    }
                    yield clean_type, clean_name, clean_body


def _parse_sg_rules(body: dict[str, Any], direction: str) -> list[AwsSecurityGroupRule]:
    rules: list[AwsSecurityGroupRule] = []
    for block in _ensure_list(body.get(direction)):
        if not isinstance(block, dict):
            continue
        from_port = int(block.get("from_port", 0))
        to_port = int(block.get("to_port", from_port))
        protocol = _strip_hcl_str(block.get("protocol", "-1"))
        cidr_blocks = _ensure_str_list(block.get("cidr_blocks", []))
        sec_groups = [
            _normalize_tf_ref(sg, "aws_security_group")
            for sg in _ensure_str_list(block.get("security_groups", []))
        ]
        rules.append(
            AwsSecurityGroupRule(
                direction=direction,  # type: ignore[arg-type]
                protocol=protocol,
                from_port=from_port,
                to_port=to_port,
                cidr_blocks=cidr_blocks,
                security_groups=sec_groups,
            )
        )
    return rules


def parse_aws_tf_into_bundle(
    hcl_text: str,
    bundle: IacBundle,
    file_path: str = "<memory>",
) -> None:
    """Parse AWS Terraform HCL2 text and append IR models into `bundle`."""
    check_input_size(hcl_text, label=file_path)
    hcl_doc = hcl2.loads(hcl_text)
    pending_associations: list[tuple[str, str]] = []

    for res_type, res_name, body in _iter_resources(hcl_doc):
        src = SourceLocation(
            file_path=file_path,
            resource_type=res_type,
            resource_name=res_name,
        )

        if res_type == "aws_iam_policy":
            statements = _parse_policy_statements(body.get("policy"))
            name = _strip_hcl_str(body.get("name", res_name))
            arn = body.get("arn")
            bundle.aws_iam_policies.append(
                AwsIamPolicy(
                    name=name,
                    arn=_strip_hcl_str(arn) if arn is not None else None,
                    statements=statements,
                    source=src,
                )
            )

        elif res_type == "aws_iam_role":
            name = _strip_hcl_str(body.get("name", res_name))
            arn = body.get("arn")
            trust_stmts = _parse_policy_statements(body.get("assume_role_policy"))
            inline_policies: list[AwsIamPolicy] = []
            for idx, inline in enumerate(_ensure_list(body.get("inline_policy"))):
                if not isinstance(inline, dict):
                    continue
                inline_name = _strip_hcl_str(inline.get("name", f"{name}_inline_{idx}"))
                inline_stmts = _parse_policy_statements(inline.get("policy"))
                inline_policies.append(
                    AwsIamPolicy(
                        name=inline_name,
                        statements=inline_stmts,
                        source=src,
                    )
                )
            bundle.aws_iam_roles.append(
                AwsIamRole(
                    name=name,
                    arn=_strip_hcl_str(arn) if arn is not None else None,
                    assume_role_statements=trust_stmts,
                    inline_policies=inline_policies,
                    source=src,
                )
            )

        elif res_type == "aws_iam_role_policy_attachment":
            role_name = _normalize_tf_ref(body.get("role"), "aws_iam_role")
            policy_ref = _normalize_tf_ref(body.get("policy_arn"), "aws_iam_policy")
            bundle.aws_iam_role_policy_attachments.append(
                AwsIamRolePolicyAttachment(
                    name=res_name,
                    role_name=role_name,
                    policy_name_or_arn=policy_ref,
                    source=src,
                )
            )

        elif res_type == "aws_security_group":
            name = _strip_hcl_str(body.get("name", res_name))
            vpc_raw = body.get("vpc_id")
            vpc_ref = _normalize_tf_ref(vpc_raw, "aws_vpc") if vpc_raw else None
            rules = _parse_sg_rules(body, "ingress") + _parse_sg_rules(body, "egress")
            bundle.aws_security_groups.append(
                AwsSecurityGroup(
                    name=name,
                    vpc_ref=vpc_ref,
                    rules=rules,
                    source=src,
                )
            )

        elif res_type == "aws_vpc":
            cidr = _strip_hcl_str(body.get("cidr_block", ""))
            bundle.aws_vpcs.append(
                AwsVpc(name=res_name, cidr_block=cidr, source=src)
            )

        elif res_type == "aws_subnet":
            vpc_ref = _normalize_tf_ref(body.get("vpc_id"), "aws_vpc")
            cidr = _strip_hcl_str(body.get("cidr_block", ""))
            public_ip = bool(body.get("map_public_ip_on_launch", False))
            bundle.aws_subnets.append(
                AwsSubnet(
                    name=res_name,
                    vpc_ref=vpc_ref,
                    cidr_block=cidr,
                    map_public_ip_on_launch=public_ip,
                    source=src,
                )
            )

        elif res_type == "aws_route_table":
            vpc_ref = _normalize_tf_ref(body.get("vpc_id"), "aws_vpc")
            routes: list[AwsRoute] = []
            for route in _ensure_list(body.get("route")):
                if not isinstance(route, dict):
                    continue
                dest = _strip_hcl_str(route.get("cidr_block", ""))
                target_raw = (
                    route.get("gateway_id")
                    or route.get("nat_gateway_id")
                    or route.get("vpc_peering_connection_id")
                    or route.get("transit_gateway_id")
                    or ""
                )
                target = _normalize_tf_ref(target_raw)
                if dest and target:
                    routes.append(AwsRoute(destination_cidr=dest, target=target))
            bundle.aws_route_tables.append(
                AwsRouteTable(
                    name=res_name,
                    vpc_ref=vpc_ref,
                    routes=routes,
                    source=src,
                )
            )

        elif res_type == "aws_route_table_association":
            subnet_ref = _normalize_tf_ref(body.get("subnet_id"), "aws_subnet")
            rt_ref = _normalize_tf_ref(body.get("route_table_id"), "aws_route_table")
            if subnet_ref and rt_ref:
                pending_associations.append((rt_ref, subnet_ref))

    # Wire route table associations after all route tables have been collected.
    rt_by_name = {rt.name: rt for rt in bundle.aws_route_tables}
    for rt_name, subnet_name in pending_associations:
        rt = rt_by_name.get(rt_name)
        if rt is not None and subnet_name not in rt.associated_subnets:
            rt.associated_subnets.append(subnet_name)


def parse_aws_tf(hcl_text: str, file_path: str = "<memory>") -> IacBundle:
    """Convenience helper returning a new `IacBundle` with parsed AWS resources."""
    bundle = IacBundle()
    parse_aws_tf_into_bundle(hcl_text, bundle, file_path=file_path)
    return bundle
