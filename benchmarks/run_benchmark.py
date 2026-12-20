"""48-scenario ablation benchmark runner for StrataCut.

Evaluates three baselines per scenario:
1. Single-file static linter (`lint_bundle`) — no graph traversal.
2. Cross-layer graph verifier only (`verify_files`) — no patch synthesis.
3. StrataCut full closed-loop (`synthesize_patches`) — re-parse + zero-regression check.
"""

from __future__ import annotations

import csv
import json
import statistics
import time
from pathlib import Path
from typing import Any

import yaml

from stratacut.baselines import lint_bundle
from stratacut.parsers.loader import load_bundle_from_files
from stratacut.synthesizer import synthesize_patches
from stratacut.verifier import verify_files

REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_DIR = REPO_ROOT / "benchmarks" / "scenarios"
RESULTS_DIR = REPO_ROOT / "benchmarks" / "results"


def _load_scenario(scenario_dir: Path) -> tuple[dict[str, Any], dict[str, str]]:
    meta = yaml.safe_load((scenario_dir / "metadata.yaml").read_text(encoding="utf-8"))
    files: dict[str, str] = {}
    for path in sorted(scenario_dir.iterdir()):
        if not path.is_file() or path.name == "metadata.yaml":
            continue
        if path.suffix.lower() in {".tf", ".yaml", ".yml", ".json"}:
            files[path.name] = path.read_text(encoding="utf-8")
    return meta, files


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(int(round((pct / 100.0) * (len(ordered) - 1))), len(ordered) - 1)
    return round(ordered[idx], 2)


def _aggregate(rows: list[dict[str, Any]], label: str) -> dict[str, Any]:
    vuln_rows = [r for r in rows if r["expected_vulnerable"]]

    linter_tp = sum(1 for r in rows if r["expected_vulnerable"] and r["linter_flagged"])
    linter_fp = sum(1 for r in rows if not r["expected_vulnerable"] and r["linter_flagged"])
    linter_tn = sum(1 for r in rows if not r["expected_vulnerable"] and not r["linter_flagged"])
    linter_fn = sum(1 for r in rows if r["expected_vulnerable"] and not r["linter_flagged"])

    graph_tp = sum(1 for r in rows if r["expected_vulnerable"] and r["graph_flagged"])
    graph_fp = sum(1 for r in rows if not r["expected_vulnerable"] and r["graph_flagged"])
    graph_tn = sum(1 for r in rows if not r["expected_vulnerable"] and not r["graph_flagged"])
    graph_fn = sum(1 for r in rows if r["expected_vulnerable"] and not r["graph_flagged"])

    br_reductions = [
        r["blast_radius_reduction_pct"]
        for r in vuln_rows
        if r["before_blast_radius"] > 0
    ]
    mean_br_red = round(statistics.mean(br_reductions), 2) if br_reductions else 0.0
    latencies = [r["runtime_ms"] for r in rows]
    preserved_count = sum(1 for r in rows if r["zero_regression_verified"])

    return {
        "group": label,
        "scenarios": len(rows),
        "vulnerable": len(vuln_rows),
        "controls": len(rows) - len(vuln_rows),
        "linter_tp": linter_tp,
        "linter_fp": linter_fp,
        "linter_tn": linter_tn,
        "linter_fn": linter_fn,
        "linter_multi_hop_detected": 0,
        "graph_tp": graph_tp,
        "graph_fp": graph_fp,
        "graph_tn": graph_tn,
        "graph_fn": graph_fn,
        "multi_hop_paths_detected": sum(r["multi_hop_paths_detected"] for r in rows),
        "attack_paths_before": sum(r["before_attack_paths"] for r in rows),
        "attack_paths_after": sum(r["after_attack_paths"] for r in rows),
        "attack_paths_eliminated": sum(r["attack_paths_eliminated"] for r in rows),
        "mean_blast_radius_reduction_pct": mean_br_red,
        "expected_flow_preservation_pct": round(
            (preserved_count / max(len(rows), 1)) * 100.0, 2
        ),
        "median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "p95_ms": _percentile(latencies, 95.0),
    }


def run_benchmark() -> dict[str, Any]:
    scenario_dirs = sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir())
    rows: list[dict[str, Any]] = []

    for sdir in scenario_dirs:
        meta, files = _load_scenario(sdir)
        t0 = time.perf_counter()

        bundle = load_bundle_from_files(files)
        linter_findings = lint_bundle(bundle)
        linter_flagged = len(linter_findings) > 0

        graph_report = verify_files(files)
        multi_hop = sum(
            1
            for p in graph_report.attack_paths
            if p.hop_count >= 2 or len(p.layers_crossed) >= 2
        )
        graph_flagged = graph_report.metrics.total_attack_paths > 0

        synth = synthesize_patches(files)
        runtime_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        before_br = synth.before_report.metrics.blast_radius_score
        after_br = synth.after_report.metrics.blast_radius_score
        br_red_pct = (
            round(((before_br - after_br) / before_br) * 100.0, 2)
            if before_br > 0
            else 0.0
        )

        flows_passed = sum(1 for r in synth.after_report.flow_results if r.passed)
        flows_total = len(synth.after_report.flow_results)

        rows.append(
            {
                "id": meta["id"],
                "category": meta["category"],
                "title": meta["title"],
                "expected_vulnerable": bool(meta["expected_vulnerable"]),
                "linter_finding_count": len(linter_findings),
                "linter_flagged": linter_flagged,
                "linter_multi_hop_detected": 0,
                "graph_finding_count": len(graph_report.findings),
                "graph_flagged": graph_flagged,
                "multi_hop_paths_detected": multi_hop,
                "before_blast_radius": before_br,
                "after_blast_radius": after_br,
                "blast_radius_reduction_pct": br_red_pct,
                "before_attack_paths": synth.before_report.metrics.total_attack_paths,
                "after_attack_paths": synth.after_report.metrics.total_attack_paths,
                "attack_paths_eliminated": synth.attack_paths_eliminated,
                "accepted_patch_count": len(synth.accepted_patches),
                "rejected_candidate_count": len(synth.rejected_candidates),
                "zero_regression_verified": synth.zero_regression_verified,
                "all_expected_flows_passed": synth.after_report.all_expected_flows_passed,
                "expected_flows_passed": flows_passed,
                "expected_flows_total": flows_total,
                "runtime_ms": runtime_ms,
            }
        )

    categories = ["aws", "gcp", "k8s", "hybrid"]
    summary = [
        _aggregate([r for r in rows if r["category"] == cat], cat)
        for cat in categories
    ]
    summary.append(_aggregate(rows, "ALL"))

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {"summary": summary, "scenarios": rows}
    (RESULTS_DIR / "benchmark_results.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )

    csv_path = RESULTS_DIR / "ablation_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(summary[0].keys()))
        writer.writeheader()
        writer.writerows(summary)

    # Print ASCII summary table
    print(
        f"{'Group':<8} {'N':>3} {'Linter(TP/FP)':>14} {'Graph(TP/FP)':>13} "
        f"{'Paths(B->A)':>12} {'BR Red%':>8} {'FlowPres%':>10} {'Med ms':>8}"
    )
    print("-" * 82)
    for s in summary:
        linter_str = f"{s['linter_tp']}/{s['linter_fp']}"
        graph_str = f"{s['graph_tp']}/{s['graph_fp']}"
        paths_str = f"{s['attack_paths_before']}->{s['attack_paths_after']}"
        print(
            f"{s['group']:<8} {s['scenarios']:>3} {linter_str:>14} {graph_str:>13} "
            f"{paths_str:>12} {s['mean_blast_radius_reduction_pct']:>7.1f}% "
            f"{s['expected_flow_preservation_pct']:>9.1f}% {s['median_ms']:>8.1f}"
        )

    # Highlight any vulnerable scenario with remaining attack paths or broken flows
    issues = [
        r
        for r in rows
        if (r["expected_vulnerable"] and r["after_attack_paths"] > 0)
        or not r["zero_regression_verified"]
    ]
    if issues:
        print("\nScenarios needing attention:")
        for r in issues:
            print(
                f"  - {r['id']}: paths {r['before_attack_paths']}->{r['after_attack_paths']}, "
                f"zero_reg={r['zero_regression_verified']}, "
                f"flows={r['expected_flows_passed']}/{r['expected_flows_total']}"
            )
    else:
        print("\nAll 48 scenarios eliminated attack paths with 100% flow preservation.")

    return payload


if __name__ == "__main__":
    run_benchmark()
