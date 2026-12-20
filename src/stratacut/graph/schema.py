"""Canonical node ID builders and typed graph mutation helpers."""

from __future__ import annotations

from typing import Any

import networkx as nx

INTERNET_NODE = "external:internet"
PUBLIC_USERS_NODE = "external:public_users"
HOST_NODE = "k8s:node:host"


def aws_role_node(name: str) -> str:
    return f"aws:iam_role:{name}"


def aws_policy_node(name: str) -> str:
    return f"aws:iam_policy:{name}"


def aws_resource_node(arn: str) -> str:
    return f"aws:resource:{arn}"


def aws_vpc_node(name: str) -> str:
    return f"aws:vpc:{name}"


def aws_subnet_node(name: str) -> str:
    return f"aws:subnet:{name}"


def aws_sg_node(name: str) -> str:
    return f"aws:sg:{name}"


def gcp_sa_node(email: str) -> str:
    return f"gcp:sa:{email}"


def gcp_project_node(project: str) -> str:
    return f"gcp:project:{project}"


def gcp_network_node(name: str) -> str:
    return f"gcp:network:{name}"


def gcp_tag_node(tag: str) -> str:
    return f"gcp:tag:{tag}"


def k8s_deploy_node(ns: str, name: str) -> str:
    return f"k8s:deploy:{ns}/{name}"


def k8s_svc_node(ns: str, name: str) -> str:
    return f"k8s:svc:{ns}/{name}"


def k8s_sa_node(ns: str, name: str) -> str:
    return f"k8s:sa:{ns}/{name}"


def k8s_role_node(name: str, ns: str | None = None, is_cluster: bool = False) -> str:
    if is_cluster:
        return f"k8s:clusterrole:{name}"
    return f"k8s:role:{ns or 'default'}/{name}"


def k8s_resource_node(ns_or_cluster: str, resource: str) -> str:
    return f"k8s:resource:{ns_or_cluster}/{resource}"


def add_typed_node(
    g: nx.MultiDiGraph,
    node_id: str,
    node_type: str,
    cloud: str,
    **attrs: Any,
) -> str:
    """Add or update a typed node in the graph and return its ID."""
    if g.has_node(node_id):
        existing = g.nodes[node_id]
        existing.setdefault("node_type", node_type)
        existing.setdefault("cloud", cloud)
        for key, value in attrs.items():
            existing[key] = value
    else:
        g.add_node(node_id, node_type=node_type, cloud=cloud, **attrs)
    return node_id


def add_typed_edge(
    g: nx.MultiDiGraph,
    src: str,
    dst: str,
    edge_type: str,
    layer: str,
    risk: str = "none",
    source_ref: str = "",
    **attrs: Any,
) -> None:
    """Add a typed directed edge with standard metadata attributes."""
    g.add_edge(
        src,
        dst,
        edge_type=edge_type,
        layer=layer,
        risk=risk,
        source_ref=source_ref,
        **attrs,
    )
