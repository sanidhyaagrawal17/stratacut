"""Command-line interface for StrataCut offline scanning, synthesis, and API serving."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from stratacut.parsers.loader import load_bundle_from_files
from stratacut.synthesizer import synthesize_patches
from stratacut.verifier import verify_bundle


def _read_directory_files(directory: Path) -> dict[str, str]:
    if not directory.exists() or not directory.is_dir():
        raise FileNotFoundError(f"Directory not found: {directory}")
    files: dict[str, str] = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() not in {".tf", ".yaml", ".yml", ".json"}:
            continue
        if path.name == "metadata.yaml":
            continue
        rel = path.relative_to(directory).as_posix()
        files[rel] = path.read_text(encoding="utf-8")
    return files


def _cmd_scan(args: argparse.Namespace) -> int:
    directory = Path(args.dir)
    files = _read_directory_files(directory)
    bundle = load_bundle_from_files(files)
    report = verify_bundle(bundle)

    if args.json:
        print(report.model_dump_json(indent=2))
        return 0

    m = report.metrics
    print(f"StrataCut Scan: {directory}")
    print(f"  Graph: {report.graph_node_count} nodes, {report.graph_edge_count} edges")
    print(f"  Blast Radius Score: {m.blast_radius_score:.2f} / 100.00")
    print(
        f"  Attack Paths: {m.total_attack_paths} "
        f"(reachable crown jewels: {m.reachable_crown_jewels}/{m.total_crown_jewels})"
    )
    print(f"  Findings: {len(report.findings)}")
    passed = sum(1 for r in report.flow_results if r.passed)
    print(f"  Expected Flows: {passed}/{len(report.flow_results)} passed")

    if report.findings:
        print("\nTop Findings:")
        for f in report.findings[:10]:
            print(f"  [{f.severity.upper()}] {f.rule_id}: {f.title}")

    if report.attack_paths:
        print("\nAttack Paths:")
        for p in report.attack_paths[:5]:
            print(
                f"  ({p.hop_count} hops, risk={p.risk_score:.1f}) "
                + " -> ".join(p.nodes)
            )
    return 0


def _cmd_synthesize(args: argparse.Namespace) -> int:
    directory = Path(args.dir)
    files = _read_directory_files(directory)
    result = synthesize_patches(files)

    if args.write:
        base_dir = directory.resolve()
        for rel_path, content in result.patched_files.items():
            target = directory / rel_path
            if target.is_symlink():
                raise ValueError(f"Refusing to write to symlink: {rel_path}")
            resolved_target = target.resolve()
            if not resolved_target.is_relative_to(base_dir):
                raise ValueError(f"Refusing to write outside target directory: {rel_path}")
            resolved_target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(resolved_target.parent), prefix=".stratacut_tmp_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                    tmp_f.write(content)
                os.replace(tmp_name, resolved_target)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

    if args.json:
        print(result.model_dump_json(indent=2))
        return 0

    print(f"StrataCut Synthesize: {directory}")
    print(
        f"  Blast Radius: {result.before_report.metrics.blast_radius_score:.2f} -> "
        f"{result.after_report.metrics.blast_radius_score:.2f} "
        f"(delta: {result.blast_radius_delta:+.2f})"
    )
    print(
        f"  Attack Paths Eliminated: {result.attack_paths_eliminated} "
        f"({result.before_report.metrics.total_attack_paths} -> "
        f"{result.after_report.metrics.total_attack_paths})"
    )
    print(f"  Accepted Patches: {len(result.accepted_patches)}")
    print(f"  Rejected Candidates: {len(result.rejected_candidates)}")
    print(f"  Zero-Regression Verified: {result.zero_regression_verified}")

    for patch in result.accepted_patches:
        print(f"\n--- {patch.file_path} ({patch.patch_kind}) ---")
        print(f"Rationale: {patch.rationale}")
        if patch.unified_diff:
            print(patch.unified_diff)

    if args.write:
        print(f"\nWrote patched files to {directory}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "stratacut.api.main:app",
        host=args.host,
        port=args.port,
        reload=False,
        server_header=False,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stratacut",
        description="StrataCut — Cross-layer IaC policy verification and patch synthesis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Verify an IaC directory")
    p_scan.add_argument("dir", help="Path to directory containing .tf / .yaml files")
    p_scan.add_argument("--json", action="store_true", help="Output JSON report")
    p_scan.set_defaults(func=_cmd_scan)

    p_synth = sub.add_parser(
        "synthesize", help="Synthesize verified least-privilege patches"
    )
    p_synth.add_argument("dir", help="Path to directory containing .tf / .yaml files")
    p_synth.add_argument(
        "--write", action="store_true", help="Write patched files back to disk"
    )
    p_synth.add_argument("--json", action="store_true", help="Output JSON result")
    p_synth.set_defaults(func=_cmd_synthesize)

    p_serve = sub.add_parser("serve", help="Run the StrataCut FastAPI server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port")
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # pragma: no cover - top-level CLI error handler
        print(json.dumps({"error": str(exc)}) if getattr(args, "json", False) else f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
