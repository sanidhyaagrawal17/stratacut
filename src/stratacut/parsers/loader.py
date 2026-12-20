"""Unified loader for IaC bundles from in-memory file maps or directories."""

from __future__ import annotations

import re
from pathlib import Path

from stratacut.ir.bundle import IacBundle
from stratacut.parsers.aws_tf import parse_aws_tf_into_bundle
from stratacut.parsers.flows import parse_policy_spec
from stratacut.parsers.gcp_tf import parse_gcp_tf_into_bundle
from stratacut.parsers.k8s_yaml import parse_k8s_yaml_into_bundle
from stratacut.parsers.safety import safe_yaml_load_all

_GCP_SA_EMAIL_REF_RE = re.compile(
    r"(?:\$\{)?google_service_account\.([a-zA-Z0-9_-]+)\.email(?:\})?"
)
_POLICY_SPEC_KEYS = {"expected_flows", "crown_jewels", "entrypoints"}


def _is_policy_spec_yaml(yaml_text: str) -> bool:
    """Return True if a YAML document looks like a PolicySpec rather than K8s."""
    for doc in safe_yaml_load_all(yaml_text, label="policy_spec"):
        if not isinstance(doc, dict):
            continue
        if "apiVersion" in doc or "kind" in doc:
            return False
        if _POLICY_SPEC_KEYS.intersection(doc.keys()):
            return True
    return False


def _resolve_gcp_sa_refs(bundle: IacBundle) -> None:
    """Resolve Terraform `google_service_account.<name>.email` refs in IAM bindings."""
    sa_email_by_name = {
        sa.name: sa.email for sa in bundle.gcp_service_accounts if sa.email
    }
    if not sa_email_by_name:
        return

    def _replace(match: re.Match[str]) -> str:
        tf_name = match.group(1)
        return sa_email_by_name.get(tf_name, match.group(0))

    for binding in bundle.gcp_iam_bindings:
        binding.members = [
            _GCP_SA_EMAIL_REF_RE.sub(_replace, member) for member in binding.members
        ]


def _resolve_aws_refs(bundle: IacBundle) -> None:
    """Resolve Terraform resource-label refs in AWS attachments & route tables."""
    role_name_by_tf = {
        r.source.resource_name: r.name for r in bundle.aws_iam_roles if r.source
    }
    policy_name_by_tf = {
        p.source.resource_name: p.name for p in bundle.aws_iam_policies if p.source
    }
    for att in bundle.aws_iam_role_policy_attachments:
        if att.role_name in role_name_by_tf:
            att.role_name = role_name_by_tf[att.role_name]
        if att.policy_name_or_arn in policy_name_by_tf:
            att.policy_name_or_arn = policy_name_by_tf[att.policy_name_or_arn]


def load_bundle_from_files(files: dict[str, str]) -> IacBundle:
    """Load and merge Terraform, Kubernetes YAML, and PolicySpec files into one bundle."""
    bundle = IacBundle()

    for file_path in sorted(files.keys()):
        content = files[file_path]
        lower = file_path.lower()
        if lower.endswith(".tf"):
            parse_aws_tf_into_bundle(content, bundle, file_path=file_path)
            parse_gcp_tf_into_bundle(content, bundle, file_path=file_path)
        elif lower.endswith((".yaml", ".yml")):
            if _is_policy_spec_yaml(content):
                spec = parse_policy_spec(content)
                bundle.policy_spec.expected_flows.extend(spec.expected_flows)
                bundle.policy_spec.crown_jewels.extend(spec.crown_jewels)
                bundle.policy_spec.entrypoints.extend(spec.entrypoints)
            else:
                parse_k8s_yaml_into_bundle(content, bundle, file_path=file_path)

    _resolve_aws_refs(bundle)
    _resolve_gcp_sa_refs(bundle)
    return bundle


def load_bundle_from_directory(directory: str | Path) -> IacBundle:
    """Recursively read `*.tf`, `*.yaml`, and `*.yml` files under `directory`."""
    root = Path(directory)
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() in {".tf", ".yaml", ".yml"}:
            rel = path.relative_to(root).as_posix()
            files[rel] = path.read_text(encoding="utf-8")
    return load_bundle_from_files(files)
