"""Policy intent, crown jewels, and untrusted entrypoint IR models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ExpectedFlow(BaseModel):
    """Legitimate flow that remediation must preserve."""

    model_config = ConfigDict(extra="forbid")

    id: str
    flow_type: Literal["network", "iam", "k8s_rbac"]
    source: str
    target: str
    protocol: str | None = None
    port: int | None = None
    action: str | None = None
    description: str = ""


class CrownJewel(BaseModel):
    """High-value asset node that untrusted entrypoints must not reach."""

    model_config = ConfigDict(extra="forbid")

    id: str
    node_id: str
    label: str = ""
    category: str = "data"


class UntrustedEntrypoint(BaseModel):
    """External or low-trust entrypoint node for reachability analysis."""

    model_config = ConfigDict(extra="forbid")

    id: str
    node_id: str
    label: str = ""


class PolicySpec(BaseModel):
    """Declared security intent consumed by the verifier and synthesizer."""

    model_config = ConfigDict(extra="forbid")

    expected_flows: list[ExpectedFlow] = Field(default_factory=list)
    crown_jewels: list[CrownJewel] = Field(default_factory=list)
    entrypoints: list[UntrustedEntrypoint] = Field(default_factory=list)
