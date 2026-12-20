"""Data models for StrataCut patch synthesis and closed-loop verification."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from stratacut.verifier.models import VerificationReport


class PatchEdit(BaseModel):
    """Single accepted least-privilege edit with its unified diff."""

    model_config = ConfigDict(extra="forbid")

    file_path: str
    patch_kind: str
    rationale: str
    original_content: str
    patched_content: str
    unified_diff: str


class SynthesisResult(BaseModel):
    """Result of running closed-loop patch synthesis on an IaC file set."""

    model_config = ConfigDict(extra="forbid")

    accepted_patches: list[PatchEdit] = Field(default_factory=list)
    rejected_candidates: list[str] = Field(default_factory=list)
    patched_files: dict[str, str] = Field(default_factory=dict)
    before_report: VerificationReport
    after_report: VerificationReport
    blast_radius_delta: float
    attack_paths_eliminated: int
    zero_regression_verified: bool
