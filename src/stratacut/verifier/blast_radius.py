"""Blast-radius scoring engine."""

from __future__ import annotations

import networkx as nx

from stratacut.graph.schema import HOST_NODE
from stratacut.ir.bundle import IacBundle
from stratacut.verifier.attack_paths import resolve_crown_jewels, resolve_entrypoints
from stratacut.verifier.models import AttackPath, BlastRadiusMetrics


def _is_privileged_identity(g: nx.MultiDiGraph, node_id: str) -> bool:
    if node_id == HOST_NODE:
        return True
    if not g.has_node(node_id):
        return False
    node_type = g.nodes[node_id].get("node_type", "")
    if node_type == "iam_role":
        for _, _, data in g.out_edges(node_id, data=True):
            if data.get("edge_type") == "iam_escalate":
                return True
            if data.get("edge_type") == "iam_allow" and data.get("action") == "*":
                return True
    elif node_type == "gcp_sa":
        for _, _, data in g.out_edges(node_id, data=True):
            if data.get("edge_type") == "iam_escalate":
                return True
    return False


def compute_blast_radius(
    g: nx.MultiDiGraph,
    bundle: IacBundle,
    attack_paths: list[AttackPath],
    entrypoints: list[str] | None = None,
    crown_jewels: list[str] | None = None,
) -> BlastRadiusMetrics:
    """Compute a normalized [0.0, 100.0] blast-radius score from reachability."""
    eps = entrypoints if entrypoints is not None else resolve_entrypoints(g, bundle)
    cjs = crown_jewels if crown_jewels is not None else resolve_crown_jewels(g, bundle)

    reachable_nodes: set[str] = set()
    for ep in eps:
        if g.has_node(ep):
            reachable_nodes.update(nx.descendants(g, ep))

    reachable_cjs = {p.crown_jewel for p in attack_paths}
    reachable_priv = sum(
        1 for node_id in reachable_nodes if _is_privileged_identity(g, node_id)
    )

    total_paths = len(attack_paths)
    min_hop = min((p.hop_count for p in attack_paths), default=None)
    mean_hop = (
        round(sum(p.hop_count for p in attack_paths) / total_paths, 2)
        if total_paths > 0
        else None
    )

    if total_paths == 0 and len(reachable_cjs) == 0 and reachable_priv == 0:
        score = 0.0
    else:
        cj_ratio = len(reachable_cjs) / max(len(cjs), 1)
        priv_component = min(reachable_priv / 5.0, 1.0)
        path_component = min(total_paths / 10.0, 1.0)
        score = round(cj_ratio * 50.0 + priv_component * 25.0 + path_component * 25.0, 2)

    return BlastRadiusMetrics(
        reachable_crown_jewels=len(reachable_cjs),
        total_crown_jewels=len(cjs),
        reachable_privileged_identities=reachable_priv,
        total_attack_paths=total_paths,
        min_hop_count=min_hop,
        mean_hop_count=mean_hop,
        blast_radius_score=score,
    )
