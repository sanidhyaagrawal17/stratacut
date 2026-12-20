"""Attack-path enumeration and edge-level finding extraction."""

from __future__ import annotations

import itertools
import os

import networkx as nx

from stratacut.graph.schema import HOST_NODE, INTERNET_NODE, PUBLIC_USERS_NODE, aws_resource_node
from stratacut.ir.bundle import IacBundle
from stratacut.verifier.models import AttackPath, Finding

_RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
_RISK_WEIGHT = {"critical": 1.0, "high": 0.75, "medium": 0.45, "low": 0.2, "none": 0.05}


def resolve_entrypoints(g: nx.MultiDiGraph, bundle: IacBundle) -> list[str]:
    """Return entrypoint node IDs present in graph, falling back to external nodes."""
    if bundle.policy_spec.entrypoints:
        return [
            ep.node_id for ep in bundle.policy_spec.entrypoints if g.has_node(ep.node_id)
        ]
    return [n for n in (INTERNET_NODE, PUBLIC_USERS_NODE) if g.has_node(n)]


def resolve_crown_jewels(g: nx.MultiDiGraph, bundle: IacBundle) -> list[str]:
    """Return crown-jewel node IDs present in graph, falling back to high-value defaults."""
    if bundle.policy_spec.crown_jewels:
        return [
            cj.node_id for cj in bundle.policy_spec.crown_jewels if g.has_node(cj.node_id)
        ]
    defaults: list[str] = []
    for candidate in (HOST_NODE, aws_resource_node("*")):
        if g.has_node(candidate):
            defaults.append(candidate)
    for node_id in sorted(g.nodes):
        if node_id.startswith("gcp:project:") and node_id not in defaults:
            defaults.append(node_id)
    return defaults


def _best_edge(g: nx.MultiDiGraph, u: str, v: str) -> dict:
    edge_dict = g.get_edge_data(u, v) or {}
    if not edge_dict:
        return {}
    return max(
        edge_dict.values(),
        key=lambda data: _RISK_RANK.get(data.get("risk", "none"), 0),
    )


def _compute_path_risk(edge_risks: list[str], hop_count: int) -> float:
    if not edge_risks or hop_count <= 0:
        return 0.0
    max_w = max(_RISK_WEIGHT.get(r, 0.05) for r in edge_risks)
    mean_w = sum(_RISK_WEIGHT.get(r, 0.05) for r in edge_risks) / len(edge_risks)
    hop_factor = 1.0 / (1.0 + 0.15 * max(hop_count - 1, 0))
    score = (0.65 * max_w + 0.35 * mean_w) * hop_factor * 100.0
    return round(min(max(score, 0.0), 100.0), 2)


def _resolve_global_max_paths() -> int | None:
    raw = os.environ.get("MAX_ATTACK_PATHS")
    if not raw:
        return None
    try:
        val = int(raw)
    except ValueError:
        return None
    return val if val > 0 else None


def find_attack_paths(
    g: nx.MultiDiGraph,
    bundle: IacBundle,
    max_hops: int = 8,
    max_paths_per_pair: int = 20,
) -> list[AttackPath]:
    """Enumerate simple attack paths from entrypoints to crown jewels."""
    entrypoints = resolve_entrypoints(g, bundle)
    crown_jewels = resolve_crown_jewels(g, bundle)
    global_cap = _resolve_global_max_paths()
    results: list[AttackPath] = []

    for ep in entrypoints:
        for cj in crown_jewels:
            if global_cap is not None and len(results) >= global_cap:
                break
            if ep == cj:
                continue
            raw_paths = list(
                itertools.islice(
                    nx.all_simple_paths(g, source=ep, target=cj, cutoff=max_hops),
                    max_paths_per_pair,
                )
            )
            raw_paths.sort(key=len)
            for path in raw_paths:
                if global_cap is not None and len(results) >= global_cap:
                    break
                edge_types: list[str] = []
                layers: list[str] = []
                refs: list[str] = []
                risks: list[str] = []
                for u, v in zip(path[:-1], path[1:]):
                    data = _best_edge(g, u, v)
                    edge_types.append(str(data.get("edge_type", "")))
                    layer = str(data.get("layer", ""))
                    if layer and layer not in layers:
                        layers.append(layer)
                    ref = str(data.get("source_ref", ""))
                    if ref and ref not in refs:
                        refs.append(ref)
                    risks.append(str(data.get("risk", "none")))
                hop_count = len(path) - 1
                results.append(
                    AttackPath(
                        entrypoint=ep,
                        crown_jewel=cj,
                        nodes=list(path),
                        edge_types=edge_types,
                        layers_crossed=layers,
                        hop_count=hop_count,
                        risk_score=_compute_path_risk(risks, hop_count),
                        source_refs=refs,
                    )
                )
    results.sort(key=lambda p: (p.hop_count, -p.risk_score))
    return results


def _edge_rule_id(data: dict) -> str:
    edge_type = str(data.get("edge_type", "unknown")).upper()
    layer = str(data.get("layer", "unknown")).upper()
    mechanism = str(data.get("mechanism", "")).upper()
    if mechanism:
        return f"GRAPH_{layer}_{edge_type}_{mechanism}"
    return f"GRAPH_{layer}_{edge_type}"


def _edge_title(src: str, dst: str, data: dict) -> str:
    edge_type = data.get("edge_type", "edge")
    mechanism = data.get("mechanism")
    if mechanism:
        return f"{edge_type} ({mechanism}): {src} -> {dst}"
    return f"{edge_type}: {src} -> {dst}"


def extract_findings(g: nx.MultiDiGraph) -> list[Finding]:
    """Extract deduplicated findings from medium/high/critical graph edges."""
    seen: set[tuple[str, str, str, str]] = set()
    findings: list[Finding] = []
    for src, dst, data in g.edges(data=True):
        severity = str(data.get("risk", "none"))
        if severity not in {"critical", "high", "medium"}:
            continue
        rule_id = _edge_rule_id(data)
        resource_ref = str(data.get("source_ref", "") or dst)
        key = (rule_id, resource_ref, src, dst)
        if key in seen:
            continue
        seen.add(key)
        layer = str(data.get("layer", "unknown"))
        detail_parts = [f"risk={severity}", f"layer={layer}"]
        if data.get("action"):
            detail_parts.append(f"action={data['action']}")
        if data.get("role"):
            detail_parts.append(f"role={data['role']}")
        if data.get("default_allow"):
            detail_parts.append("default_allow=true")
        if data.get("from_port") is not None:
            detail_parts.append(f"ports={data['from_port']}-{data.get('to_port', data['from_port'])}")
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,  # type: ignore[arg-type]
                layer=layer,
                resource_ref=resource_ref,
                title=_edge_title(src, dst, data),
                detail=", ".join(detail_parts),
                source_node=src,
                target_node=dst,
            )
        )
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_order.get(f.severity, 9), f.rule_id, f.source_node))
    return findings
