"""Schema and parse validation for all 48 StrataCut synthetic benchmark scenarios."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import hcl2
import pytest
import yaml

from stratacut.ir import PolicySpec
from stratacut.parsers.aws_tf import parse_aws_tf_into_bundle
from stratacut.parsers.gcp_tf import parse_gcp_tf_into_bundle
from stratacut.parsers.k8s_yaml import parse_k8s_yaml_into_bundle
from stratacut.ir.bundle import IacBundle

SCENARIOS_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "scenarios"
REQUIRED_META_KEYS = {
    "id",
    "category",
    "title",
    "expected_vulnerable",
    "attack_layers",
    "description",
}
VALID_CATEGORIES = {"aws", "gcp", "k8s", "hybrid"}


def _scenario_dirs() -> list[Path]:
    return sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir())


def test_corpus_counts_and_balance() -> None:
    dirs = _scenario_dirs()
    assert len(dirs) == 48, f"Expected 48 scenarios, found {len(dirs)}"

    cat_counts: Counter[str] = Counter()
    vuln_counts: Counter[bool] = Counter()

    for d in dirs:
        meta = yaml.safe_load((d / "metadata.yaml").read_text(encoding="utf-8"))
        assert REQUIRED_META_KEYS.issubset(meta.keys()), f"Missing meta keys in {d.name}"
        assert meta["id"] == d.name
        assert meta["category"] in VALID_CATEGORIES
        assert isinstance(meta["expected_vulnerable"], bool)
        assert isinstance(meta["attack_layers"], list) and meta["attack_layers"]
        cat_counts[meta["category"]] += 1
        vuln_counts[meta["expected_vulnerable"]] += 1

    for cat in VALID_CATEGORIES:
        assert cat_counts[cat] == 12, f"Expected 12 {cat} scenarios, got {cat_counts[cat]}"
    assert vuln_counts[True] == 40, f"Expected 40 vulnerable, got {vuln_counts[True]}"
    assert vuln_counts[False] == 8, f"Expected 8 hardened controls, got {vuln_counts[False]}"


@pytest.mark.parametrize("scenario_dir", _scenario_dirs(), ids=lambda p: p.name)
def test_scenario_files_parse_and_validate(scenario_dir: Path) -> None:
    meta_path = scenario_dir / "metadata.yaml"
    flows_path = scenario_dir / "expected_flows.yaml"
    assert meta_path.is_file()
    assert flows_path.is_file()

    tf_files = sorted(scenario_dir.glob("*.tf"))
    yaml_files = sorted(
        p for p in scenario_dir.glob("*.yaml") if p.name not in {"metadata.yaml", "expected_flows.yaml"}
    )
    assert tf_files or yaml_files, f"{scenario_dir.name} has no IaC files"

    # Validate PolicySpec strictly.
    raw_policy = yaml.safe_load(flows_path.read_text(encoding="utf-8"))
    policy = PolicySpec.model_validate(raw_policy)
    assert policy.entrypoints, f"{scenario_dir.name} missing entrypoints"
    assert policy.crown_jewels, f"{scenario_dir.name} missing crown_jewels"
    assert policy.expected_flows, f"{scenario_dir.name} missing expected_flows"

    # Validate HCL2 + YAML parsing AND StrataCut IR ingestion.
    bundle = IacBundle()
    for tf in tf_files:
        text = tf.read_text(encoding="utf-8")
        hcl_doc = hcl2.loads(text)
        assert isinstance(hcl_doc, dict)
        parse_aws_tf_into_bundle(text, bundle, file_path=str(tf))
        parse_gcp_tf_into_bundle(text, bundle, file_path=str(tf))

    for yf in yaml_files:
        text = yf.read_text(encoding="utf-8")
        docs = list(yaml.safe_load_all(text))
        assert docs, f"{yf.name} yielded no YAML documents"
        parse_k8s_yaml_into_bundle(text, bundle, file_path=str(yf))

    meta = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
    cat = meta["category"]
    if cat == "aws":
        assert bundle.aws_iam_roles or bundle.aws_security_groups
    elif cat == "gcp":
        assert bundle.gcp_service_accounts or bundle.gcp_compute_firewalls
    elif cat == "k8s":
        assert bundle.k8s_deployments
    elif cat == "hybrid":
        assert bundle.k8s_deployments
        assert bundle.aws_iam_roles or bundle.gcp_service_accounts
