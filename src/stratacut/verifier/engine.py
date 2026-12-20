"""Top-level StrataCut verification entrypoints."""

from __future__ import annotations

from stratacut.graph.builder import build_graph
from stratacut.ir.bundle import IacBundle
from stratacut.parsers.loader import load_bundle_from_files
from stratacut.verifier.attack_paths import (
    extract_findings,
    find_attack_paths,
    resolve_crown_jewels,
    resolve_entrypoints,
)
from stratacut.verifier.blast_radius import compute_blast_radius
from stratacut.verifier.flow_check import check_expected_flows
from stratacut.verifier.models import VerificationReport


def verify_bundle(
    bundle: IacBundle,
    max_hops: int = 8,
    max_paths_per_pair: int = 20,
) -> VerificationReport:
    """Build the unified graph and run attack-path, blast-radius, and flow checks."""
    g = build_graph(bundle)
    entrypoints = resolve_entrypoints(g, bundle)
    crown_jewels = resolve_crown_jewels(g, bundle)
    attack_paths = find_attack_paths(
        g, bundle, max_hops=max_hops, max_paths_per_pair=max_paths_per_pair
    )
    findings = extract_findings(g)
    flow_results = check_expected_flows(g, bundle)
    metrics = compute_blast_radius(
        g, bundle, attack_paths, entrypoints=entrypoints, crown_jewels=crown_jewels
    )
    all_passed = all(r.passed for r in flow_results)

    return VerificationReport(
        findings=findings,
        attack_paths=attack_paths,
        flow_results=flow_results,
        metrics=metrics,
        all_expected_flows_passed=all_passed,
        graph_node_count=g.number_of_nodes(),
        graph_edge_count=g.number_of_edges(),
    )


def verify_files(
    files: dict[str, str],
    max_hops: int = 8,
    max_paths_per_pair: int = 20,
) -> VerificationReport:
    """Parse raw IaC/PolicySpec file contents into an IacBundle and verify it."""
    bundle = load_bundle_from_files(files)
    return verify_bundle(bundle, max_hops=max_hops, max_paths_per_pair=max_paths_per_pair)
