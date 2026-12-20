"""Top-level unified cross-layer graph builder."""

from __future__ import annotations

import networkx as nx

from stratacut.graph.aws_iam import add_aws_iam_to_graph
from stratacut.graph.gcp_iam import add_gcp_iam_to_graph
from stratacut.graph.k8s import add_k8s_to_graph
from stratacut.graph.network import add_network_to_graph
from stratacut.ir.bundle import IacBundle


def build_graph(bundle: IacBundle) -> nx.MultiDiGraph:
    """Build the unified AWS + GCP + Kubernetes lateral-movement graph."""
    g: nx.MultiDiGraph = nx.MultiDiGraph()

    add_aws_iam_to_graph(g, bundle)
    add_gcp_iam_to_graph(g, bundle)
    add_network_to_graph(g, bundle)
    add_k8s_to_graph(g, bundle)

    for entry in bundle.policy_spec.entrypoints:
        if g.has_node(entry.node_id):
            g.nodes[entry.node_id]["is_entrypoint"] = True
        else:
            g.add_node(
                entry.node_id,
                node_type="entrypoint",
                cloud="external",
                label=entry.label,
                is_entrypoint=True,
            )

    for jewel in bundle.policy_spec.crown_jewels:
        if g.has_node(jewel.node_id):
            g.nodes[jewel.node_id]["is_crown_jewel"] = True
        else:
            g.add_node(
                jewel.node_id,
                node_type="crown_jewel",
                cloud="external",
                label=jewel.label,
                category=jewel.category,
                is_crown_jewel=True,
            )

    return g
