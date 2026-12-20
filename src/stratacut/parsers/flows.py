"""Parser for StrataCut PolicySpec YAML (expected flows, crown jewels, entrypoints)."""

from __future__ import annotations

from stratacut.parsers.safety import safe_yaml_load

from stratacut.ir.flows import (
    CrownJewel,
    ExpectedFlow,
    PolicySpec,
    UntrustedEntrypoint,
)


def parse_policy_spec(yaml_text: str) -> PolicySpec:
    """Parse a PolicySpec YAML document into typed IR models."""
    data = safe_yaml_load(yaml_text, label="policy_spec")
    if not isinstance(data, dict):
        return PolicySpec()

    expected_flows = [
        ExpectedFlow.model_validate(item)
        for item in data.get("expected_flows", []) or []
    ]
    crown_jewels = [
        CrownJewel.model_validate(item)
        for item in data.get("crown_jewels", []) or []
    ]
    entrypoints = [
        UntrustedEntrypoint.model_validate(item)
        for item in data.get("entrypoints", []) or []
    ]
    return PolicySpec(
        expected_flows=expected_flows,
        crown_jewels=crown_jewels,
        entrypoints=entrypoints,
    )
