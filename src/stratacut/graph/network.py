"""AWS VPC/SG and GCP firewall network reachability graph builder."""

from __future__ import annotations

import ipaddress

import networkx as nx

from stratacut.graph.schema import (
    INTERNET_NODE,
    add_typed_edge,
    add_typed_node,
    aws_sg_node,
    aws_subnet_node,
    aws_vpc_node,
    gcp_network_node,
    gcp_tag_node,
)
from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation
from stratacut.ir.gcp import GcpComputeFirewall

_SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017}


def _source_ref(source: SourceLocation | None) -> str:
    if source is None:
        return ""
    return f"{source.file_path}:{source.resource_type}.{source.resource_name}"


def cidrs_overlap(cidr_a: str, cidr_b: str) -> bool:
    """Return True if two IPv4/IPv6 CIDRs overlap."""
    net_a = ipaddress.ip_network(cidr_a, strict=False)
    net_b = ipaddress.ip_network(cidr_b, strict=False)
    if net_a.version != net_b.version:
        return False
    return net_a.overlaps(net_b)


def is_public_cidr(cidr: str) -> bool:
    """Return True for universal wildcard CIDRs 0.0.0.0/0 or ::/0."""
    return cidr.strip() in {"0.0.0.0/0", "::/0"}


def ports_intersect(
    a_from: int,
    a_to: int,
    b_from: int,
    b_to: int,
) -> tuple[int, int] | None:
    """Return the intersecting port range, treating -1 as all ports (0..65535)."""
    lo_a, hi_a = (0, 65535) if a_from < 0 or a_to < 0 else (a_from, a_to)
    lo_b, hi_b = (0, 65535) if b_from < 0 or b_to < 0 else (b_from, b_to)
    lo = max(lo_a, lo_b)
    hi = min(hi_a, hi_b)
    if lo > hi:
        return None
    return (lo, hi)


def parse_gcp_port_range(port_spec: str) -> tuple[int, int]:
    """Parse a GCP port string like '443' or '8000-8080' into (from_port, to_port)."""
    spec = port_spec.strip().lower()
    if not spec or spec in {"all", "-1"}:
        return (0, 65535)
    if "-" in spec:
        start_s, end_s = spec.split("-", 1)
        return (int(start_s.strip()), int(end_s.strip()))
    port = int(spec)
    return (port, port)


def _is_sensitive_range(from_port: int, to_port: int, protocol: str) -> bool:
    if protocol.lower() in {"-1", "all"} or from_port < 0 or to_port < 0:
        return True
    if from_port == 0 and to_port == 65535:
        return True
    return any(from_port <= p <= to_port for p in _SENSITIVE_PORTS)


def _protocols_match(proto_a: str, proto_b: str) -> bool:
    a = proto_a.lower()
    b = proto_b.lower()
    return a in {"all", "-1"} or b in {"all", "-1"} or a == b


def _expand_gcp_ports(ports: list[str]) -> list[tuple[int, int]]:
    if not ports:
        return [(0, 65535)]
    return [parse_gcp_port_range(p) for p in ports]


def _is_denied_by_higher_priority(
    allow_fw: GcpComputeFirewall,
    src_cidr: str | None,
    src_tag: str | None,
    target_tag: str | None,
    protocol: str,
    port_from: int,
    port_to: int,
    deny_rules: list[GcpComputeFirewall],
) -> bool:
    """Return True if a higher-or-equal-precedence DENY rule blocks this flow."""
    for deny in deny_rules:
        if deny.network != allow_fw.network:
            continue
        if deny.priority > allow_fw.priority:
            continue

        # Target matching: empty deny target_tags applies to entire network
        if deny.target_tags:
            if target_tag is None or target_tag not in deny.target_tags:
                continue

        # Source matching
        source_matched = False
        if src_cidr is not None:
            for d_cidr in deny.source_ranges:
                try:
                    if cidrs_overlap(src_cidr, d_cidr):
                        source_matched = True
                        break
                except ValueError:
                    continue
        if not source_matched and src_tag is not None:
            if src_tag in deny.source_tags:
                source_matched = True
        if not deny.source_ranges and not deny.source_tags:
            source_matched = True
        if not source_matched:
            continue

        # Protocol and port matching
        for d_rule in deny.rules:
            if not _protocols_match(d_rule.protocol, protocol):
                continue
            for df, dt in _expand_gcp_ports(d_rule.ports):
                if ports_intersect(df, dt, port_from, port_to) is not None:
                    return True
    return False


def _add_aws_network(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    vpc_by_name = {v.name: v for v in bundle.aws_vpcs}
    for vpc in bundle.aws_vpcs:
        add_typed_node(
            g,
            aws_vpc_node(vpc.name),
            "aws_vpc",
            "aws",
            name=vpc.name,
            cidr_block=vpc.cidr_block,
            source_ref=_source_ref(vpc.source),
        )

    for sub in bundle.aws_subnets:
        sub_node = add_typed_node(
            g,
            aws_subnet_node(sub.name),
            "aws_subnet",
            "aws",
            name=sub.name,
            vpc_ref=sub.vpc_ref,
            cidr_block=sub.cidr_block,
            is_public=sub.map_public_ip_on_launch,
            source_ref=_source_ref(sub.source),
        )
        vpc_node = add_typed_node(g, aws_vpc_node(sub.vpc_ref), "aws_vpc", "aws", name=sub.vpc_ref)
        add_typed_edge(
            g,
            vpc_node,
            sub_node,
            edge_type="vpc_contains_subnet",
            layer="aws_net",
            risk="none",
            source_ref=_source_ref(sub.source),
        )

    for rt in bundle.aws_route_tables:
        rt_ref = _source_ref(rt.source)
        for route in rt.routes:
            if is_public_cidr(route.destination_cidr) and route.target.startswith("igw-"):
                add_typed_node(g, INTERNET_NODE, "external", "external", name="internet")
                for sub_name in rt.associated_subnets:
                    sub_node = add_typed_node(
                        g,
                        aws_subnet_node(sub_name),
                        "aws_subnet",
                        "aws",
                        name=sub_name,
                        is_public=True,
                    )
                    add_typed_edge(
                        g,
                        INTERNET_NODE,
                        sub_node,
                        edge_type="network_reach",
                        layer="aws_net",
                        risk="medium",
                        source_ref=rt_ref,
                        route_target=route.target,
                    )
            elif route.target.startswith("pcx-"):
                src_vpc = add_typed_node(
                    g, aws_vpc_node(rt.vpc_ref), "aws_vpc", "aws", name=rt.vpc_ref
                )
                matched_peer = None
                for vpc_name, vpc in vpc_by_name.items():
                    if vpc_name == rt.vpc_ref:
                        continue
                    try:
                        if cidrs_overlap(route.destination_cidr, vpc.cidr_block):
                            matched_peer = vpc_name
                            break
                    except ValueError:
                        continue
                dst_node = (
                    add_typed_node(g, aws_vpc_node(matched_peer), "aws_vpc", "aws", name=matched_peer)
                    if matched_peer
                    else add_typed_node(
                        g,
                        f"aws:vpc_peering:{route.target}",
                        "aws_vpc_peering",
                        "aws",
                        name=route.target,
                    )
                )
                add_typed_edge(
                    g,
                    src_vpc,
                    dst_node,
                    edge_type="network_reach",
                    layer="aws_net",
                    risk="low",
                    source_ref=rt_ref,
                    route_target=route.target,
                    destination_cidr=route.destination_cidr,
                )

    for sg in bundle.aws_security_groups:
        sg_node = add_typed_node(
            g,
            aws_sg_node(sg.name),
            "aws_sg",
            "aws",
            name=sg.name,
            vpc_ref=sg.vpc_ref or "",
            source_ref=_source_ref(sg.source),
        )
        sg_ref = _source_ref(sg.source)

        for rule in sg.rules:
            if rule.direction != "ingress":
                continue
            sensitive = _is_sensitive_range(rule.from_port, rule.to_port, rule.protocol)
            risk_public = "high" if sensitive else "medium"

            for cidr in rule.cidr_blocks:
                if is_public_cidr(cidr):
                    add_typed_node(g, INTERNET_NODE, "external", "external", name="internet")
                    add_typed_edge(
                        g,
                        INTERNET_NODE,
                        sg_node,
                        edge_type="network_reach",
                        layer="aws_net",
                        risk=risk_public,
                        source_ref=sg_ref,
                        protocol=rule.protocol,
                        from_port=rule.from_port,
                        to_port=rule.to_port,
                        cidr=cidr,
                    )
                else:
                    matched_subnet = False
                    for sub in bundle.aws_subnets:
                        try:
                            if cidrs_overlap(cidr, sub.cidr_block):
                                matched_subnet = True
                                sub_node = add_typed_node(
                                    g,
                                    aws_subnet_node(sub.name),
                                    "aws_subnet",
                                    "aws",
                                    name=sub.name,
                                )
                                add_typed_edge(
                                    g,
                                    sub_node,
                                    sg_node,
                                    edge_type="network_reach",
                                    layer="aws_net",
                                    risk="medium" if sensitive else "low",
                                    source_ref=sg_ref,
                                    protocol=rule.protocol,
                                    from_port=rule.from_port,
                                    to_port=rule.to_port,
                                    cidr=cidr,
                                )
                        except ValueError:
                            continue
                    if not matched_subnet:
                        cidr_node = add_typed_node(
                            g,
                            f"external:cidr:{cidr}",
                            "external_cidr",
                            "external",
                            cidr=cidr,
                        )
                        add_typed_edge(
                            g,
                            cidr_node,
                            sg_node,
                            edge_type="network_reach",
                            layer="aws_net",
                            risk="medium" if sensitive else "low",
                            source_ref=sg_ref,
                            protocol=rule.protocol,
                            from_port=rule.from_port,
                            to_port=rule.to_port,
                            cidr=cidr,
                        )

            for src_sg in rule.security_groups:
                src_node = add_typed_node(
                    g, aws_sg_node(src_sg), "aws_sg", "aws", name=src_sg
                )
                add_typed_edge(
                    g,
                    src_node,
                    sg_node,
                    edge_type="network_reach",
                    layer="aws_net",
                    risk="medium" if sensitive else "low",
                    source_ref=sg_ref,
                    protocol=rule.protocol,
                    from_port=rule.from_port,
                    to_port=rule.to_port,
                )


def _add_gcp_network(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    for net in bundle.gcp_compute_networks:
        add_typed_node(
            g,
            gcp_network_node(net.name),
            "gcp_network",
            "gcp",
            name=net.name,
            auto_create_subnetworks=net.auto_create_subnetworks,
            source_ref=_source_ref(net.source),
        )

    ingress_fws = sorted(
        [fw for fw in bundle.gcp_compute_firewalls if fw.direction == "INGRESS"],
        key=lambda fw: (fw.priority, 0 if fw.action == "DENY" else 1),
    )
    deny_rules = [fw for fw in ingress_fws if fw.action == "DENY"]

    for fw in ingress_fws:
        if fw.action != "ALLOW":
            continue
        fw_ref = _source_ref(fw.source)
        net_node = add_typed_node(
            g, gcp_network_node(fw.network), "gcp_network", "gcp", name=fw.network
        )

        targets: list[tuple[str | None, str]]
        if fw.target_tags:
            targets = [
                (
                    tag,
                    add_typed_node(g, gcp_tag_node(tag), "gcp_tag", "gcp", tag=tag),
                )
                for tag in fw.target_tags
            ]
        else:
            targets = [(None, net_node)]

        for rule in fw.rules:
            for pf, pt in _expand_gcp_ports(rule.ports):
                sensitive = _is_sensitive_range(pf, pt, rule.protocol)
                for target_tag, dst_node in targets:
                    for cidr in fw.source_ranges:
                        if _is_denied_by_higher_priority(
                            fw, cidr, None, target_tag, rule.protocol, pf, pt, deny_rules
                        ):
                            continue
                        if is_public_cidr(cidr):
                            src_node = add_typed_node(
                                g, INTERNET_NODE, "external", "external", name="internet"
                            )
                            risk = "high" if sensitive else "medium"
                        else:
                            src_node = add_typed_node(
                                g,
                                f"external:cidr:{cidr}",
                                "external_cidr",
                                "external",
                                cidr=cidr,
                            )
                            risk = "medium" if sensitive else "low"
                        add_typed_edge(
                            g,
                            src_node,
                            dst_node,
                            edge_type="network_reach",
                            layer="gcp_net",
                            risk=risk,
                            source_ref=fw_ref,
                            priority=fw.priority,
                            protocol=rule.protocol,
                            from_port=pf,
                            to_port=pt,
                            cidr=cidr,
                            firewall=fw.name,
                        )

                    for s_tag in fw.source_tags:
                        if _is_denied_by_higher_priority(
                            fw, None, s_tag, target_tag, rule.protocol, pf, pt, deny_rules
                        ):
                            continue
                        src_node = add_typed_node(
                            g, gcp_tag_node(s_tag), "gcp_tag", "gcp", tag=s_tag
                        )
                        add_typed_edge(
                            g,
                            src_node,
                            dst_node,
                            edge_type="network_reach",
                            layer="gcp_net",
                            risk="medium" if sensitive else "low",
                            source_ref=fw_ref,
                            priority=fw.priority,
                            protocol=rule.protocol,
                            from_port=pf,
                            to_port=pt,
                            firewall=fw.name,
                        )


def add_network_to_graph(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    """Populate AWS VPC/SG and GCP firewall network reachability edges."""
    _add_aws_network(g, bundle)
    _add_gcp_network(g, bundle)
