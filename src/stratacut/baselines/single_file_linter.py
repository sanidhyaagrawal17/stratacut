"""Single-resource static linter baseline (no graph traversal or flow checks)."""

from __future__ import annotations

from stratacut.graph.network import is_public_cidr
from stratacut.ir.aws import AwsIamStatement
from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation
from stratacut.verifier.models import Finding

_AWS_ESC_ACTIONS = {
    "iam:passrole",
    "iam:attachrolepolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
}
_GCP_PRIMITIVE = {"roles/owner", "roles/editor"}
_GCP_IMPERSONATION = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
}


def _ref(source: SourceLocation | None, fallback: str) -> str:
    if source is None:
        return fallback
    return f"{source.file_path}:{source.resource_type}.{source.resource_name}"


def _lint_aws_statements(
    stmts: list[AwsIamStatement], ref: str, findings: list[Finding]
) -> None:
    for stmt in stmts:
        if stmt.effect != "Allow":
            continue
        if "*" in stmt.actions and "*" in stmt.resources:
            findings.append(
                Finding(
                    rule_id="LINT_AWS_WILDCARD_IAM",
                    severity="critical",
                    layer="aws_iam",
                    resource_ref=ref,
                    title="Wildcard AWS IAM Allow statement (* on *)",
                    detail="Allow statement grants action '*' on resource '*'",
                )
            )
        for act in stmt.actions:
            if act.lower() in _AWS_ESC_ACTIONS:
                findings.append(
                    Finding(
                        rule_id="LINT_AWS_ESCALATION_ACTION",
                        severity="high",
                        layer="aws_iam",
                        resource_ref=ref,
                        title=f"High-risk AWS IAM escalation action: {act}",
                        detail=f"Allow statement permits {act}",
                    )
                )


def lint_bundle(bundle: IacBundle) -> list[Finding]:
    """Run static single-resource checks without cross-layer graph traversal."""
    findings: list[Finding] = []

    # AWS IAM Policies & inline role policies
    for pol in bundle.aws_iam_policies:
        _lint_aws_statements(pol.statements, _ref(pol.source, pol.name), findings)
    for role in bundle.aws_iam_roles:
        for inline in role.inline_policies:
            _lint_aws_statements(
                inline.statements, _ref(inline.source or role.source, role.name), findings
            )

    # AWS Security Groups
    for sg in bundle.aws_security_groups:
        ref = _ref(sg.source, sg.name)
        for rule in sg.rules:
            if rule.direction == "ingress" and any(
                is_public_cidr(c) for c in rule.cidr_blocks
            ):
                findings.append(
                    Finding(
                        rule_id="LINT_AWS_PUBLIC_SG",
                        severity="high",
                        layer="aws_net",
                        resource_ref=ref,
                        title=f"Public ingress rule on SG '{sg.name}'",
                        detail=f"0.0.0.0/0 ingress on ports {rule.from_port}-{rule.to_port}",
                    )
                )

    # GCP IAM Bindings
    for b in bundle.gcp_iam_bindings:
        ref = _ref(b.source, b.name)
        if b.role in _GCP_PRIMITIVE:
            findings.append(
                Finding(
                    rule_id="LINT_GCP_PRIMITIVE_ROLE",
                    severity="critical",
                    layer="gcp_iam",
                    resource_ref=ref,
                    title=f"Primitive GCP role granted: {b.role}",
                    detail=f"Project {b.project} grants {b.role}",
                )
            )
        if any(m in {"allUsers", "allAuthenticatedUsers"} for m in b.members):
            findings.append(
                Finding(
                    rule_id="LINT_GCP_PUBLIC_IAM",
                    severity="critical",
                    layer="gcp_iam",
                    resource_ref=ref,
                    title=f"Public GCP IAM member in '{b.name}'",
                    detail=f"Grants {b.role} to public principal",
                )
            )
        role_low = b.role.lower()
        if (
            b.role in _GCP_IMPERSONATION
            or "serviceaccounts.actas" in role_low
            or "serviceaccounts.getaccesstoken" in role_low
        ):
            findings.append(
                Finding(
                    rule_id="LINT_GCP_SA_IMPERSONATION",
                    severity="high",
                    layer="gcp_iam",
                    resource_ref=ref,
                    title=f"GCP SA impersonation/actAs role: {b.role}",
                    detail=f"Binding '{b.name}' allows service account impersonation",
                )
            )

    # GCP Firewalls
    for fw in bundle.gcp_compute_firewalls:
        if (
            fw.direction == "INGRESS"
            and fw.action == "ALLOW"
            and any(is_public_cidr(c) for c in fw.source_ranges)
        ):
            findings.append(
                Finding(
                    rule_id="LINT_GCP_PUBLIC_FIREWALL",
                    severity="high",
                    layer="gcp_net",
                    resource_ref=_ref(fw.source, fw.name),
                    title=f"Public GCP firewall ALLOW rule '{fw.name}'",
                    detail=f"Allows ingress from 0.0.0.0/0 on network '{fw.network}'",
                )
            )

    # Kubernetes Deployments
    for deploy in bundle.k8s_deployments:
        ref = _ref(deploy.source, f"{deploy.namespace}/{deploy.name}")
        if any(c.privileged for c in deploy.containers):
            findings.append(
                Finding(
                    rule_id="LINT_K8S_PRIVILEGED",
                    severity="critical",
                    layer="k8s_runtime",
                    resource_ref=ref,
                    title=f"Privileged container in Deployment '{deploy.name}'",
                    detail="Container sets privileged: true",
                )
            )
        if deploy.host_network:
            findings.append(
                Finding(
                    rule_id="LINT_K8S_HOST_NETWORK",
                    severity="critical",
                    layer="k8s_runtime",
                    resource_ref=ref,
                    title=f"hostNetwork enabled on Deployment '{deploy.name}'",
                    detail="Deployment sets hostNetwork: true",
                )
            )
        if deploy.automount_service_account_token is not False:
            findings.append(
                Finding(
                    rule_id="LINT_K8S_AUTOMOUNT_TOKEN",
                    severity="medium",
                    layer="k8s_rbac",
                    resource_ref=ref,
                    title=f"SA token automount enabled on '{deploy.name}'",
                    detail="automountServiceAccountToken is not explicitly set to false",
                )
            )

    # Kubernetes RBAC
    for role in bundle.k8s_roles:
        ref = _ref(role.source, role.name)
        for rule in role.rules:
            if "*" in rule.verbs or "*" in rule.resources:
                findings.append(
                    Finding(
                        rule_id="LINT_K8S_WILDCARD_RBAC",
                        severity="critical",
                        layer="k8s_rbac",
                        resource_ref=ref,
                        title=f"Wildcard RBAC rule in '{role.name}'",
                        detail=f"verbs={rule.verbs}, resources={rule.resources}",
                    )
                )

    return findings
