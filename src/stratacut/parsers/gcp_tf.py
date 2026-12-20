"""Offline Terraform (HCL2) parser for GCP IAM and VPC firewall resources."""

from __future__ import annotations

import re
from typing import Any

import hcl2

from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation
from stratacut.ir.gcp import (
    GcpComputeFirewall,
    GcpComputeNetwork,
    GcpFirewallRule,
    GcpIamBinding,
    GcpServiceAccount,
)
from stratacut.parsers.safety import check_input_size

_GCP_NET_REF_RE = re.compile(
    r"^(?:\$\{)?google_compute_network\.([a-zA-Z0-9_-]+)\.[a-zA-Z0-9_]+(?:\})?$"
)


def _strip_hcl_str(value: Any) -> str:
    """Strip literal surrounding quotes emitted by python-hcl2 v8+."""
    if value is None:
        return ""
    s = str(value).strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    elif len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        s = s[1:-1]
    return s.strip()


def _ensure_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _ensure_str_list(value: Any) -> list[str]:
    return [_strip_hcl_str(v) for v in _ensure_list(value) if v is not None]


def _normalize_network_ref(value: Any) -> str:
    if value is None:
        return "default"
    s = _strip_hcl_str(value)
    m = _GCP_NET_REF_RE.match(s)
    if m:
        return m.group(1)
    return s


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


def _parse_fw_rules(blocks: Any) -> list[GcpFirewallRule]:
    rules: list[GcpFirewallRule] = []
    for block in _ensure_list(blocks):
        if not isinstance(block, dict):
            continue
        protocol = _strip_hcl_str(block.get("protocol", "all"))
        ports = _ensure_str_list(block.get("ports", []))
        rules.append(GcpFirewallRule(protocol=protocol, ports=ports))
    return rules


def parse_gcp_tf_into_bundle(
    hcl_text: str,
    bundle: IacBundle,
    file_path: str = "<memory>",
) -> None:
    """Parse GCP Terraform HCL2 text and append IR models into `bundle`."""
    check_input_size(hcl_text, label=file_path)
    hcl_doc = hcl2.loads(hcl_text)

    for res_type, res_name, body in _iter_resources(hcl_doc):
        src = SourceLocation(
            file_path=file_path,
            resource_type=res_type,
            resource_name=res_name,
        )

        if res_type == "google_service_account":
            account_id = _strip_hcl_str(body.get("account_id", res_name))
            project = _strip_hcl_str(body.get("project", "default"))
            email = body.get("email")
            bundle.gcp_service_accounts.append(
                GcpServiceAccount(
                    name=res_name,
                    account_id=account_id,
                    project=project,
                    email=_strip_hcl_str(email) if email is not None else None,
                    source=src,
                )
            )

        elif res_type == "google_project_iam_binding":
            project = _strip_hcl_str(body.get("project", "default"))
            role = _strip_hcl_str(body.get("role", ""))
            members = _ensure_str_list(body.get("members", []))
            bundle.gcp_iam_bindings.append(
                GcpIamBinding(
                    name=res_name,
                    project=project,
                    role=role,
                    members=members,
                    binding_type="binding",
                    source=src,
                )
            )

        elif res_type == "google_project_iam_member":
            project = _strip_hcl_str(body.get("project", "default"))
            role = _strip_hcl_str(body.get("role", ""))
            member = body.get("member")
            members = [_strip_hcl_str(member)] if member is not None else []
            bundle.gcp_iam_bindings.append(
                GcpIamBinding(
                    name=res_name,
                    project=project,
                    role=role,
                    members=members,
                    binding_type="member",
                    source=src,
                )
            )

        elif res_type == "google_compute_firewall":
            name = _strip_hcl_str(body.get("name", res_name))
            network = _normalize_network_ref(body.get("network"))
            direction = _strip_hcl_str(body.get("direction", "INGRESS")).upper()
            if direction not in {"INGRESS", "EGRESS"}:
                direction = "INGRESS"
            priority = int(body.get("priority", 1000))
            if body.get("deny"):
                action = "DENY"
                rules = _parse_fw_rules(body.get("deny"))
            else:
                action = "ALLOW"
                rules = _parse_fw_rules(body.get("allow"))
            bundle.gcp_compute_firewalls.append(
                GcpComputeFirewall(
                    name=name,
                    network=network,
                    direction=direction,  # type: ignore[arg-type]
                    action=action,  # type: ignore[arg-type]
                    priority=priority,
                    source_ranges=_ensure_str_list(body.get("source_ranges", [])),
                    destination_ranges=_ensure_str_list(
                        body.get("destination_ranges", [])
                    ),
                    source_tags=_ensure_str_list(body.get("source_tags", [])),
                    target_tags=_ensure_str_list(body.get("target_tags", [])),
                    rules=rules,
                    source=src,
                )
            )

        elif res_type == "google_compute_network":
            name = _strip_hcl_str(body.get("name", res_name))
            auto_sub = bool(body.get("auto_create_subnetworks", True))
            bundle.gcp_compute_networks.append(
                GcpComputeNetwork(
                    name=name,
                    auto_create_subnetworks=auto_sub,
                    source=src,
                )
            )


def parse_gcp_tf(hcl_text: str, file_path: str = "<memory>") -> IacBundle:
    """Convenience helper returning a new `IacBundle` with parsed GCP resources."""
    bundle = IacBundle()
    parse_gcp_tf_into_bundle(hcl_text, bundle, file_path=file_path)
    return bundle
