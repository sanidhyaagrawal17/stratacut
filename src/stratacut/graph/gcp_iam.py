"""GCP IAM bindings, public access, and service account escalation graph builder."""

from __future__ import annotations

import networkx as nx

from stratacut.graph.schema import (
    INTERNET_NODE,
    PUBLIC_USERS_NODE,
    add_typed_edge,
    add_typed_node,
    gcp_project_node,
    gcp_sa_node,
)
from stratacut.ir.bundle import IacBundle
from stratacut.ir.common import SourceLocation

_PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
_SA_IMPERSONATION_ROLES = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
}


def _source_ref(source: SourceLocation | None) -> str:
    if source is None:
        return ""
    return f"{source.file_path}:{source.resource_type}.{source.resource_name}"


def _sa_project_from_email(email: str) -> str | None:
    if "@" not in email:
        return None
    domain = email.split("@", 1)[1]
    suffix = ".iam.gserviceaccount.com"
    if domain.endswith(suffix):
        return domain[: -len(suffix)]
    return None


def _normalize_member(member: str) -> tuple[str, str, str, bool]:
    """Return (node_id, node_type, cloud, is_public)."""
    if member in {"allUsers", "allAuthenticatedUsers"}:
        return (PUBLIC_USERS_NODE, "external_group", "external", True)
    if member.startswith("serviceAccount:"):
        email = member.split(":", 1)[1]
        return (gcp_sa_node(email), "gcp_sa", "gcp", False)
    if member.startswith("user:"):
        email = member.split(":", 1)[1]
        return (f"gcp:user:{email}", "gcp_user", "gcp", False)
    if member.startswith("group:"):
        email = member.split(":", 1)[1]
        return (f"gcp:group:{email}", "gcp_group", "gcp", False)
    return (f"gcp:principal:{member}", "gcp_principal", "gcp", False)


def _is_sa_escalation_role(role: str) -> bool:
    if role in _SA_IMPERSONATION_ROLES:
        return True
    role_lower = role.lower()
    return (
        "serviceaccounts.actas" in role_lower
        or "serviceaccounts.getaccesstoken" in role_lower
        or "serviceaccounttokencreator" in role_lower
        or "serviceaccountuser" in role_lower
    )


def add_gcp_iam_to_graph(g: nx.MultiDiGraph, bundle: IacBundle) -> None:
    """Populate GCP service accounts, project IAM bindings, and escalations."""
    sa_by_project: dict[str, list[str]] = {}
    sa_project_map: dict[str, str] = {}

    for sa in bundle.gcp_service_accounts:
        email = sa.email or f"{sa.account_id}@{sa.project}.iam.gserviceaccount.com"
        sa_node = add_typed_node(
            g,
            gcp_sa_node(email),
            "gcp_sa",
            "gcp",
            name=sa.name,
            account_id=sa.account_id,
            email=email,
            project=sa.project,
            source_ref=_source_ref(sa.source),
        )
        add_typed_node(
            g,
            gcp_project_node(sa.project),
            "gcp_project",
            "gcp",
            project=sa.project,
        )
        sa_by_project.setdefault(sa.project, []).append(sa_node)
        sa_project_map[email] = sa.project

    public_edge_added = False
    for binding in bundle.gcp_iam_bindings:
        proj_node = add_typed_node(
            g,
            gcp_project_node(binding.project),
            "gcp_project",
            "gcp",
            project=binding.project,
        )
        b_ref = _source_ref(binding.source)

        for member in binding.members:
            m_node, m_type, m_cloud, is_public = _normalize_member(member)
            add_typed_node(g, m_node, m_type, m_cloud, member=member)

            if is_public and not public_edge_added:
                add_typed_node(g, INTERNET_NODE, "external", "external", name="internet")
                add_typed_edge(
                    g,
                    INTERNET_NODE,
                    PUBLIC_USERS_NODE,
                    edge_type="public_access",
                    layer="gcp_iam",
                    risk="critical",
                    source_ref=b_ref,
                    member=member,
                )
                public_edge_added = True

            cross_project = False
            if member.startswith("serviceAccount:"):
                email = member.split(":", 1)[1]
                member_proj = sa_project_map.get(email) or _sa_project_from_email(email)
                if member_proj and member_proj != binding.project:
                    cross_project = True

            add_typed_edge(
                g,
                m_node,
                proj_node,
                edge_type="iam_allow",
                layer="gcp_iam",
                risk="critical" if is_public else "low",
                source_ref=b_ref,
                role=binding.role,
                cross_project=cross_project,
            )

            if binding.role in _PRIMITIVE_ROLES:
                add_typed_edge(
                    g,
                    m_node,
                    proj_node,
                    edge_type="iam_escalate",
                    layer="gcp_iam",
                    risk="critical",
                    source_ref=b_ref,
                    mechanism="primitive_role",
                    role=binding.role,
                    cross_project=cross_project,
                )

            if _is_sa_escalation_role(binding.role):
                for target_sa_node in sa_by_project.get(binding.project, []):
                    if target_sa_node == m_node:
                        continue
                    add_typed_edge(
                        g,
                        m_node,
                        target_sa_node,
                        edge_type="iam_escalate",
                        layer="gcp_iam",
                        risk="high",
                        source_ref=b_ref,
                        mechanism="gcp_sa_impersonation_or_actAs",
                        role=binding.role,
                        cross_project=cross_project,
                    )
