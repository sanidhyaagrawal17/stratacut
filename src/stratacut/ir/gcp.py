"""GCP IAM and VPC firewall IR models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from stratacut.ir.common import SourceLocation


class GcpServiceAccount(BaseModel):
    """GCP service account with automatic default email resolution."""

    model_config = ConfigDict(extra="forbid")

    name: str
    account_id: str
    project: str = "default"
    email: str | None = None
    source: SourceLocation | None = None

    @model_validator(mode="after")
    def _populate_default_email(self) -> GcpServiceAccount:
        if self.email is None:
            self.email = f"{self.account_id}@{self.project}.iam.gserviceaccount.com"
        return self


class GcpIamBinding(BaseModel):
    """GCP project-level IAM binding or single member grant."""

    model_config = ConfigDict(extra="forbid")

    name: str
    project: str = "default"
    role: str
    members: list[str] = Field(default_factory=list)
    binding_type: Literal["binding", "member"] = "binding"
    source: SourceLocation | None = None


class GcpFirewallRule(BaseModel):
    """Protocol and port specification inside a GCP firewall rule."""

    model_config = ConfigDict(extra="forbid")

    protocol: str
    ports: list[str] = Field(default_factory=list)


class GcpComputeFirewall(BaseModel):
    """GCP VPC compute firewall rule."""

    model_config = ConfigDict(extra="forbid")

    name: str
    network: str = "default"
    direction: Literal["INGRESS", "EGRESS"] = "INGRESS"
    action: Literal["ALLOW", "DENY"] = "ALLOW"
    priority: int = 1000
    source_ranges: list[str] = Field(default_factory=list)
    destination_ranges: list[str] = Field(default_factory=list)
    source_tags: list[str] = Field(default_factory=list)
    target_tags: list[str] = Field(default_factory=list)
    rules: list[GcpFirewallRule] = Field(default_factory=list)
    source: SourceLocation | None = None


class GcpComputeNetwork(BaseModel):
    """GCP VPC network."""

    model_config = ConfigDict(extra="forbid")

    name: str
    auto_create_subnetworks: bool = True
    source: SourceLocation | None = None
