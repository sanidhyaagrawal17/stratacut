"""Closed-loop deterministic patch synthesis with true re-parse verification."""

from __future__ import annotations

import difflib

from stratacut.parsers.loader import load_bundle_from_files
from stratacut.synthesizer.iam_patch import generate_iam_candidates
from stratacut.synthesizer.k8s_patch import generate_k8s_candidates
from stratacut.synthesizer.models import PatchEdit, SynthesisResult
from stratacut.synthesizer.net_patch import generate_network_candidates
from stratacut.verifier.engine import verify_files


def _unified_diff(file_path: str, old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )


def _is_security_improvement(before, after) -> bool:
    return (
        after.metrics.blast_radius_score < before.metrics.blast_radius_score
        or len(after.attack_paths) < len(before.attack_paths)
        or len(after.findings) < len(before.findings)
    )


def synthesize_patches(
    files: dict[str, str],
    max_iterations: int = 12,
    max_hops: int = 8,
    max_paths_per_pair: int = 20,
) -> SynthesisResult:
    """Iteratively synthesize and verify least-privilege patches via full re-parse.

    No graph shortcuts: every candidate edit is applied to an in-memory copy of the
    IaC files, re-parsed from scratch through `verify_files(...)`, and accepted ONLY
    when it preserves every baseline-passing `ExpectedFlow` and strictly improves
    security posture.
    """
    current_files = dict(files)
    before_report = verify_files(
        current_files, max_hops=max_hops, max_paths_per_pair=max_paths_per_pair
    )
    current_report = before_report
    baseline_passed_ids = {f.flow_id for f in before_report.flow_results if f.passed}

    accepted_patches: list[PatchEdit] = []
    rejected_candidates: list[str] = []
    tried_fingerprints: set[tuple[str, str, str]] = set()

    for _ in range(max_iterations):
        bundle = load_bundle_from_files(current_files)
        candidates = (
            generate_k8s_candidates(current_files, bundle, current_report)
            + generate_iam_candidates(current_files, bundle)
            + generate_network_candidates(current_files, bundle)
        )

        accepted_this_round = False
        for file_path, patch_kind, rationale, new_content in candidates:
            orig_content = current_files.get(file_path, "")
            if new_content == orig_content:
                continue
            fingerprint = (file_path, patch_kind, new_content)
            if fingerprint in tried_fingerprints:
                continue
            tried_fingerprints.add(fingerprint)

            trial_files = {**current_files, file_path: new_content}
            try:
                trial_report = verify_files(
                    trial_files,
                    max_hops=max_hops,
                    max_paths_per_pair=max_paths_per_pair,
                )
            except Exception as exc:
                rejected_candidates.append(
                    f"REJECTED [{patch_kind}] {file_path}: re-parse failed ({exc})"
                )
                continue

            trial_passed_ids = {f.flow_id for f in trial_report.flow_results if f.passed}
            broken_flows = baseline_passed_ids - trial_passed_ids
            if broken_flows:
                rejected_candidates.append(
                    f"REJECTED [{patch_kind}] {file_path}: broke expected_flows {sorted(broken_flows)}"
                )
                continue

            if not _is_security_improvement(current_report, trial_report):
                rejected_candidates.append(
                    f"REJECTED [{patch_kind}] {file_path}: no security metric improvement"
                )
                continue

            diff_text = _unified_diff(file_path, orig_content, new_content)
            accepted_patches.append(
                PatchEdit(
                    file_path=file_path,
                    patch_kind=patch_kind,
                    rationale=rationale,
                    original_content=orig_content,
                    patched_content=new_content,
                    unified_diff=diff_text,
                )
            )
            current_files = trial_files
            current_report = trial_report
            accepted_this_round = True
            break

        if not accepted_this_round:
            break
        if (
            current_report.metrics.total_attack_paths == 0
            and len(current_report.findings) == 0
        ):
            break

    after_passed_ids = {f.flow_id for f in current_report.flow_results if f.passed}
    zero_regression = baseline_passed_ids.issubset(after_passed_ids)
    delta = round(
        before_report.metrics.blast_radius_score
        - current_report.metrics.blast_radius_score,
        2,
    )
    paths_eliminated = (
        before_report.metrics.total_attack_paths
        - current_report.metrics.total_attack_paths
    )

    return SynthesisResult(
        accepted_patches=accepted_patches,
        rejected_candidates=rejected_candidates,
        patched_files=current_files,
        before_report=before_report,
        after_report=current_report,
        blast_radius_delta=delta,
        attack_paths_eliminated=paths_eliminated,
        zero_regression_verified=zero_regression,
    )
