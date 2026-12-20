"""Input size and safe parsing guards for YAML and HCL2 parsers."""

from __future__ import annotations

from typing import Any

import yaml

MAX_FILE_BYTES = 1_048_576
MAX_YAML_ALIASES = 64


def check_input_size(
    text: str,
    label: str = "input",
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> None:
    """Reject oversized IaC text inputs before parsing."""
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise ValueError(
            f"Input '{label}' exceeds maximum allowed size ({size} > {max_bytes} bytes)"
        )


class _LimitedSafeLoader(yaml.SafeLoader):
    """SafeLoader subclass that caps YAML alias expansions."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._alias_count = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > MAX_YAML_ALIASES:
                raise ValueError("YAML alias limit exceeded")
        return super().compose_node(parent, index)


def safe_yaml_load(text: str, *, label: str = "yaml") -> Any:
    """Safely load a single YAML document with size and alias limits."""
    check_input_size(text, label=label)
    return yaml.load(text, Loader=_LimitedSafeLoader)


def safe_yaml_load_all(text: str, *, label: str = "yaml") -> list[Any]:
    """Safely load all YAML documents from text with size and alias limits."""
    check_input_size(text, label=label)
    return list(yaml.load_all(text, Loader=_LimitedSafeLoader))
