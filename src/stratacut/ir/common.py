"""Common IR primitives shared across cloud and Kubernetes models."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class CloudProvider(str, Enum):
    """Supported infrastructure provider namespaces."""

    AWS = "aws"
    GCP = "gcp"
    K8S = "k8s"
    EXTERNAL = "external"


class Severity(str, Enum):
    """Severity levels for findings and risk scoring."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SourceLocation(BaseModel):
    """Origin of a parsed IaC resource for traceability and patching."""

    model_config = ConfigDict(extra="forbid")

    file_path: str
    resource_type: str
    resource_name: str
    line: int | None = None
