"""AWS IAM and VPC networking IR models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from stratacut.ir.common import SourceLocation


class AwsIamStatement(BaseModel):
    """Single statement inside an AWS IAM policy or trust document."""

    model_config = ConfigDict(extra="forbid")

    sid: str | None = None
    effect: Literal["Allow", "Deny"]
    actions: list[str]
    resources: list[str]
    principals: list[str] = Field(default_factory=list)
    conditions: dict[str, Any] = Field(default_factory=dict)


class AwsIamPolicy(BaseModel):
    """Standalone or inline AWS IAM policy."""

    model_config = ConfigDict(extra="forbid")

    name: str
    arn: str | None = None
    statements: list[AwsIamStatement] = Field(default_factory=list)
    source: SourceLocation | None = None


class AwsIamRole(BaseModel):
    """AWS IAM role with trust policy and optional inline policies."""

    model_config = ConfigDict(extra="forbid")

    name: str
    arn: str | None = None
    assume_role_statements: list[AwsIamStatement] = Field(default_factory=list)
    inline_policies: list[AwsIamPolicy] = Field(default_factory=list)
    source: SourceLocation | None = None


class AwsIamRolePolicyAttachment(BaseModel):
    """Attachment binding an IAM policy (by name or ARN) to a role."""

    model_config = ConfigDict(extra="forbid")

    name: str
    role_name: str
    policy_name_or_arn: str
    source: SourceLocation | None = None


class AwsSecurityGroupRule(BaseModel):
    """Single ingress or egress rule within an AWS security group."""

    model_config = ConfigDict(extra="forbid")

    direction: Literal["ingress", "egress"]
    protocol: str
    from_port: int
    to_port: int
    cidr_blocks: list[str] = Field(default_factory=list)
    security_groups: list[str] = Field(default_factory=list)


class AwsSecurityGroup(BaseModel):
    """AWS VPC security group."""

    model_config = ConfigDict(extra="forbid")

    name: str
    vpc_ref: str | None = None
    rules: list[AwsSecurityGroupRule] = Field(default_factory=list)
    source: SourceLocation | None = None


class AwsVpc(BaseModel):
    """AWS Virtual Private Cloud."""

    model_config = ConfigDict(extra="forbid")

    name: str
    cidr_block: str
    source: SourceLocation | None = None


class AwsSubnet(BaseModel):
    """AWS VPC subnet."""

    model_config = ConfigDict(extra="forbid")

    name: str
    vpc_ref: str
    cidr_block: str
    map_public_ip_on_launch: bool = False
    source: SourceLocation | None = None


class AwsRoute(BaseModel):
    """Single route entry inside an AWS route table."""

    model_config = ConfigDict(extra="forbid")

    destination_cidr: str
    target: str


class AwsRouteTable(BaseModel):
    """AWS VPC route table and its subnet associations."""

    model_config = ConfigDict(extra="forbid")

    name: str
    vpc_ref: str
    routes: list[AwsRoute] = Field(default_factory=list)
    associated_subnets: list[str] = Field(default_factory=list)
    source: SourceLocation | None = None
