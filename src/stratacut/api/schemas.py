"""Pydantic v2 request/response schemas for the StrataCut REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_FILES_COUNT = 50
MAX_FILE_KEY_LENGTH = 255
MAX_FILE_CONTENT_BYTES = 524_288  # 512 KiB
MAX_BUNDLE_BYTES = 2_097_152  # 2 MiB


class ScanCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=255)
    files: dict[str, str] = Field(..., min_length=1)

    @field_validator("files")
    @classmethod
    def validate_files(cls, files: dict[str, str]) -> dict[str, str]:
        if len(files) > MAX_FILES_COUNT:
            raise ValueError(f"Too many files (max {MAX_FILES_COUNT})")
        total_bytes = 0
        for key, content in files.items():
            if not key or len(key) > MAX_FILE_KEY_LENGTH:
                raise ValueError(f"Invalid file path length for '{key[:32]}'")
            if "\x00" in key or "\x00" in content:
                raise ValueError("NUL bytes are not allowed in file paths or contents")
            if "\\" in key:
                raise ValueError("Backslashes are not allowed in file paths")
            if key.startswith("/") or (len(key) >= 2 and key[1] == ":"):
                raise ValueError("Absolute file paths are not allowed")
            segments = key.split("/")
            if any(seg == ".." for seg in segments):
                raise ValueError("Path traversal segments ('..') are not allowed")
            content_bytes = len(content.encode("utf-8"))
            if content_bytes > MAX_FILE_CONTENT_BYTES:
                raise ValueError(
                    f"File '{key}' exceeds max size ({MAX_FILE_CONTENT_BYTES} bytes)"
                )
            total_bytes += content_bytes
            if total_bytes > MAX_BUNDLE_BYTES:
                raise ValueError(
                    f"Total bundle exceeds max size ({MAX_BUNDLE_BYTES} bytes)"
                )
        return files


class ScenarioSummary(BaseModel):
    id: str
    category: str = "general"
    title: str
    expected_vulnerable: bool = True
    description: str = ""


class BlastRadiusMetricsDTO(BaseModel):
    reachable_crown_jewels: int
    total_crown_jewels: int
    reachable_privileged_identities: int
    total_attack_paths: int
    min_hop_count: int | None = None
    mean_hop_count: float | None = None
    blast_radius_score: float


class ScanSummaryResponse(BaseModel):
    scan_id: str
    name: str
    status: str
    metrics: BlastRadiusMetricsDTO
    all_expected_flows_passed: bool
    finding_count: int
    attack_path_count: int
    created_at: datetime | None = None


class ScanListItem(BaseModel):
    scan_id: str
    name: str
    status: str
    blast_radius_score: float
    reachable_crown_jewels: int
    total_attack_paths: int
    expected_flows_passed: int
    expected_flows_total: int
    created_at: datetime


class GraphNodeDTO(BaseModel):
    id: str
    node_type: str
    cloud: str
    is_entrypoint: bool = False
    is_crown_jewel: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeDTO(BaseModel):
    source: str
    target: str
    edge_type: str
    layer: str
    risk: str
    source_ref: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)


class AttackPathDTO(BaseModel):
    entrypoint: str
    crown_jewel: str
    nodes: list[str]
    edge_types: list[str]
    layers_crossed: list[str]
    hop_count: int
    risk_score: float


class GraphResponse(BaseModel):
    scan_id: str
    nodes: list[GraphNodeDTO]
    edges: list[GraphEdgeDTO]
    attack_paths: list[AttackPathDTO]


class FindingDTO(BaseModel):
    rule_id: str
    severity: str
    layer: str
    resource_ref: str
    title: str
    detail: str


class FlowCheckResultDTO(BaseModel):
    flow_id: str
    flow_type: str
    source: str
    target: str
    passed: bool
    reason: str
    matched_path: list[str] = Field(default_factory=list)


class FindingsResponse(BaseModel):
    scan_id: str
    metrics: BlastRadiusMetricsDTO
    findings: list[FindingDTO]
    flow_results: list[FlowCheckResultDTO]


class PatchEditDTO(BaseModel):
    file_path: str
    patch_kind: str
    rationale: str
    unified_diff: str


class AfterGraphPayload(BaseModel):
    nodes: list[GraphNodeDTO]
    edges: list[GraphEdgeDTO]
    attack_paths: list[AttackPathDTO]


class SynthesizeResponse(BaseModel):
    scan_id: str
    accepted_patches: list[PatchEditDTO]
    rejected_candidates: list[str]
    before_metrics: BlastRadiusMetricsDTO
    after_metrics: BlastRadiusMetricsDTO
    blast_radius_delta: float
    attack_paths_eliminated: int
    zero_regression_verified: bool
    after_graph: AfterGraphPayload
