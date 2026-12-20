"""Deterministic AWS Security Group and GCP Firewall tightening patch generators."""

from __future__ import annotations

import re

from stratacut.ir.bundle import IacBundle
from stratacut.synthesizer.iam_patch import _find_resource_block


def _required_public_ports(bundle: IacBundle) -> set[int]:
    """Return ports that external:internet is explicitly expected to reach."""
    ports: set[int] = set()
    for flow in bundle.policy_spec.expected_flows:
        if flow.flow_type == "network" and flow.source == "external:internet":
            if flow.port is not None:
                ports.add(flow.port)
    return ports


def _aws_sg_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    public_ports = _required_public_ports(bundle)
    vpc_cidrs = {vpc.name: vpc.cidr_block for vpc in bundle.aws_vpcs}

    for sg in bundle.aws_security_groups:
        if not sg.source or sg.source.file_path not in files:
            continue
        file_path = sg.source.file_path
        content = files[file_path]
        span = _find_resource_block(content, "aws_security_group", sg.source.resource_name)
        if span is None:
            continue
        block_text = content[span[0] : span[1]]
        internal_cidr = vpc_cidrs.get(sg.vpc_ref or "", "10.0.0.0/8")

        def _tighten_ingress(match: re.Match[str]) -> str:
            ing = match.group(0)
            if "0.0.0.0/0" not in ing:
                return ing
            fp_m = re.search(r"from_port\s*=\s*(\d+)", ing)
            tp_m = re.search(r"to_port\s*=\s*(\d+)", ing)
            if fp_m and tp_m:
                fp, tp = int(fp_m.group(1)), int(tp_m.group(1))
                # If a single public port is explicitly required on this rule, keep it.
                if fp == tp and fp in public_ports:
                    return ing
                # If range spans a required public port, narrow port range to that port.
                covered = sorted(p for p in public_ports if fp <= p <= tp)
                if covered and (tp - fp) > 0:
                    target = covered[0]
                    narrowed = re.sub(
                        r"from_port\s*=\s*\d+", f"from_port   = {target}", ing, count=1
                    )
                    narrowed = re.sub(
                        r"to_port\s*=\s*\d+", f"to_port     = {target}", narrowed, count=1
                    )
                    return narrowed
            return ing.replace('"0.0.0.0/0"', f'"{internal_cidr}"')

        new_block = re.sub(
            r"ingress\s*\{[^{}]*\}",
            _tighten_ingress,
            block_text,
            flags=re.DOTALL,
        )
        if new_block != block_text:
            new_content = content[: span[0]] + new_block + content[span[1] :]
            candidates.append(
                (
                    file_path,
                    "aws_sg_tighten",
                    f"Tightened public 0.0.0.0/0 ingress on AWS security group '{sg.name}' to '{internal_cidr}' / required ports.",
                    new_content,
                )
            )
    return candidates


def _gcp_fw_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    candidates: list[tuple[str, str, str, str]] = []
    public_ports = _required_public_ports(bundle)

    for fw in bundle.gcp_compute_firewalls:
        if (
            fw.action != "ALLOW"
            or fw.direction != "INGRESS"
            or "0.0.0.0/0" not in fw.source_ranges
        ):
            continue
        if not fw.source or fw.source.file_path not in files:
            continue
        file_path = fw.source.file_path
        content = files[file_path]
        span = _find_resource_block(
            content, "google_compute_firewall", fw.source.resource_name
        )
        if span is None:
            continue
        block_text = content[span[0] : span[1]]

        # Skip if all ports on this rule are explicitly required from external:internet.
        rule_ports: set[int] = set()
        for rule in fw.rules:
            for p in rule.ports:
                if p.isdigit():
                    rule_ports.add(int(p))
        if rule_ports and rule_ports.issubset(public_ports):
            continue

        new_block = block_text.replace('"0.0.0.0/0"', '"10.0.0.0/8"')
        if new_block != block_text:
            new_content = content[: span[0]] + new_block + content[span[1] :]
            candidates.append(
                (
                    file_path,
                    "gcp_firewall_tighten",
                    f"Tightened public 0.0.0.0/0 source_ranges on GCP firewall '{fw.name}' to '10.0.0.0/8'.",
                    new_content,
                )
            )
    return candidates


def _aws_route_assoc_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    """Detach private/crown-jewel subnets from public IGW route tables when not expected public."""
    candidates: list[tuple[str, str, str, str]] = []
    public_rts = {
        rt.name
        for rt in bundle.aws_route_tables
        if any(
            r.destination_cidr == "0.0.0.0/0" and r.target.startswith("igw-")
            for r in rt.routes
        )
    }
    if not public_rts:
        return candidates

    cj_subnets = {
        cj.node_id.split("aws:subnet:", 1)[1]
        for cj in bundle.policy_spec.crown_jewels
        if cj.node_id.startswith("aws:subnet:")
    }
    expected_public_subnets = {
        f.target.split("aws:subnet:", 1)[1]
        for f in bundle.policy_spec.expected_flows
        if f.flow_type == "network"
        and f.source == "external:internet"
        and f.target.startswith("aws:subnet:")
    }
    target_subnets = cj_subnets - expected_public_subnets
    if not target_subnets:
        return candidates

    assoc_re = re.compile(
        r'resource\s+"aws_route_table_association"\s+"([^"]+)"\s*\{[^{}]*\}\s*',
        re.DOTALL,
    )
    for file_path, content in files.items():
        if not file_path.lower().endswith(".tf"):
            continue
        for m in assoc_re.finditer(content):
            block = m.group(0)
            assoc_name = m.group(1)
            sub_match = next(
                (s for s in target_subnets if re.search(rf"aws_subnet\.{re.escape(s)}\.id", block)),
                None,
            )
            rt_match = next(
                (r for r in public_rts if re.search(rf"aws_route_table\.{re.escape(r)}\.id", block)),
                None,
            )
            if sub_match and rt_match:
                new_content = content[: m.start()] + content[m.end() :]
                candidates.append(
                    (
                        file_path,
                        "aws_detach_public_subnet_rt",
                        f"Removed aws_route_table_association '{assoc_name}' attaching subnet '{sub_match}' to public IGW route table '{rt_match}'.",
                        new_content,
                    )
                )
    return candidates


def generate_network_candidates(
    files: dict[str, str], bundle: IacBundle
) -> list[tuple[str, str, str, str]]:
    """Generate AWS Security Group, route table, and GCP Firewall tightening candidates."""
    return (
        _aws_sg_candidates(files, bundle)
        + _aws_route_assoc_candidates(files, bundle)
        + _gcp_fw_candidates(files, bundle)
    )
