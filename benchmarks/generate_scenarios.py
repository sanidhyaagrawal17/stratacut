"""Deterministic generator for 48 original synthetic multi-cloud IaC scenarios.

Produces 12 scenarios per category (48 total):
- aws_01..aws_12 (10 vulnerable, 2 hardened controls)
- gcp_01..gcp_12 (10 vulnerable, 2 hardened controls)
- k8s_01..k8s_12 (10 vulnerable, 2 hardened controls)
- hybrid_01..hybrid_12 (10 vulnerable, 2 hardened controls)

All scenarios are 100% original synthetic fixtures for StrataCut evaluation.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"


def _policy_json(statements: list[dict[str, Any]]) -> str:
    body = {"Version": "2012-10-17", "Statement": statements}
    return json.dumps(body, indent=2)


def _aws_iam_role(
    name: str,
    trust_statements: list[dict[str, Any]],
    inline_policies: list[tuple[str, list[dict[str, Any]]]] | None = None,
    arn: str | None = None,
) -> str:
    arn_line = f'  arn = "{arn}"\n' if arn else ""
    inline_blocks = ""
    for inl_name, inl_stmts in inline_policies or []:
        inline_blocks += (
            f'\n  inline_policy {{\n'
            f'    name = "{inl_name}"\n'
            f'    policy = <<-POLICY\n'
            f'{_policy_json(inl_stmts)}\n'
            f'    POLICY\n'
            f'  }}\n'
        )
    return (
        f'resource "aws_iam_role" "{name}" {{\n'
        f'  name = "{name}"\n'
        f'{arn_line}'
        f'  assume_role_policy = <<-POLICY\n'
        f'{_policy_json(trust_statements)}\n'
        f'  POLICY\n'
        f'{inline_blocks}'
        f'}}\n'
    )


def _aws_iam_policy(name: str, statements: list[dict[str, Any]]) -> str:
    return (
        f'resource "aws_iam_policy" "{name}" {{\n'
        f'  name = "{name}"\n'
        f'  policy = <<-POLICY\n'
        f'{_policy_json(statements)}\n'
        f'  POLICY\n'
        f'}}\n'
    )


def _aws_attach(attach_name: str, role_name: str, policy_name: str) -> str:
    return (
        f'resource "aws_iam_role_policy_attachment" "{attach_name}" {{\n'
        f'  role       = aws_iam_role.{role_name}.name\n'
        f'  policy_arn = aws_iam_policy.{policy_name}.arn\n'
        f'}}\n'
    )


def _trust_public_or_service(principals: list[str], action: str = "sts:AssumeRole") -> list[dict[str, Any]]:
    return [
        {
            "Sid": "TrustPolicy",
            "Effect": "Allow",
            "Principal": {"AWS": principals} if principals != ["*"] else "*",
            "Action": action,
        }
    ]


def _trust_irsa(account_id: str, ns: str, sa: str) -> list[dict[str, Any]]:
    return [
        {
            "Sid": "IrsaTrust",
            "Effect": "Allow",
            "Principal": {
                "Federated": f"arn:aws:iam::{account_id}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
            },
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": f"system:serviceaccount:{ns}:{sa}"
                }
            },
        }
    ]


def _sg_rule(
    direction: str,
    from_port: int,
    to_port: int,
    protocol: str = "tcp",
    cidrs: list[str] | None = None,
    sgs: list[str] | None = None,
) -> str:
    lines = [
        f"  {direction} {{",
        f"    from_port = {from_port}",
        f"    to_port   = {to_port}",
        f'    protocol  = "{protocol}"',
    ]
    if cidrs:
        cidr_str = ", ".join(f'"{c}"' for c in cidrs)
        lines.append(f"    cidr_blocks = [{cidr_str}]")
    if sgs:
        sg_str = ", ".join(f"aws_security_group.{s}.id" for s in sgs)
        lines.append(f"    security_groups = [{sg_str}]")
    lines.append("  }")
    return "\n".join(lines) + "\n"


def _aws_vpc_block(name: str, cidr: str = "10.0.0.0/16") -> str:
    return (
        f'resource "aws_vpc" "{name}" {{\n'
        f'  cidr_block = "{cidr}"\n'
        f'}}\n'
    )


def _aws_subnet_block(name: str, vpc: str, cidr: str, public_ip: bool = False) -> str:
    return (
        f'resource "aws_subnet" "{name}" {{\n'
        f'  vpc_id                  = aws_vpc.{vpc}.id\n'
        f'  cidr_block              = "{cidr}"\n'
        f'  map_public_ip_on_launch = {"true" if public_ip else "false"}\n'
        f'}}\n'
    )


def _aws_rt_block(name: str, vpc: str, routes: list[tuple[str, str, str]], assoc_subnets: list[str]) -> str:
    route_blocks = ""
    for dest, kind, target in routes:
        route_blocks += (
            f"  route {{\n"
            f'    cidr_block = "{dest}"\n'
            f'    {kind} = "{target}"\n'
            f"  }}\n"
        )
    out = (
        f'resource "aws_route_table" "{name}" {{\n'
        f'  vpc_id = aws_vpc.{vpc}.id\n'
        f'{route_blocks}'
        f'}}\n'
    )
    for idx, sub in enumerate(assoc_subnets):
        out += (
            f'\nresource "aws_route_table_association" "{name}_assoc_{idx}" {{\n'
            f'  subnet_id      = aws_subnet.{sub}.id\n'
            f'  route_table_id = aws_route_table.{name}.id\n'
            f'}}\n'
        )
    return out


def _gcp_net(name: str, auto: bool = False) -> str:
    return (
        f'resource "google_compute_network" "{name}" {{\n'
        f'  name                    = "{name}"\n'
        f'  auto_create_subnetworks = {"true" if auto else "false"}\n'
        f'}}\n'
    )


def _gcp_sa(res_name: str, account_id: str, project: str) -> str:
    return (
        f'resource "google_service_account" "{res_name}" {{\n'
        f'  account_id = "{account_id}"\n'
        f'  project    = "{project}"\n'
        f'}}\n'
    )


def _gcp_iam_member(res_name: str, project: str, role: str, member: str) -> str:
    return (
        f'resource "google_project_iam_member" "{res_name}" {{\n'
        f'  project = "{project}"\n'
        f'  role    = "{role}"\n'
        f'  member  = "{member}"\n'
        f'}}\n'
    )


def _gcp_iam_binding(res_name: str, project: str, role: str, members: list[str]) -> str:
    mem_str = ", ".join(f'"{m}"' for m in members)
    return (
        f'resource "google_project_iam_binding" "{res_name}" {{\n'
        f'  project = "{project}"\n'
        f'  role    = "{role}"\n'
        f'  members = [{mem_str}]\n'
        f'}}\n'
    )


def _gcp_fw(
    name: str,
    network: str,
    action: str,
    priority: int,
    protocol: str,
    ports: list[str] | None = None,
    source_ranges: list[str] | None = None,
    source_tags: list[str] | None = None,
    target_tags: list[str] | None = None,
    direction: str = "INGRESS",
) -> str:
    block_name = "deny" if action.upper() == "DENY" else "allow"
    ports_line = ""
    if ports:
        p_str = ", ".join(f'"{p}"' for p in ports)
        ports_line = f"    ports    = [{p_str}]\n"
    extras = ""
    if source_ranges:
        sr = ", ".join(f'"{x}"' for x in source_ranges)
        extras += f"  source_ranges = [{sr}]\n"
    if source_tags:
        st = ", ".join(f'"{x}"' for x in source_tags)
        extras += f"  source_tags   = [{st}]\n"
    if target_tags:
        tt = ", ".join(f'"{x}"' for x in target_tags)
        extras += f"  target_tags   = [{tt}]\n"
    return (
        f'resource "google_compute_firewall" "{name}" {{\n'
        f'  name      = "{name}"\n'
        f'  network   = google_compute_network.{network}.name\n'
        f'  direction = "{direction}"\n'
        f'  priority  = {priority}\n'
        f'{extras}'
        f'  {block_name} {{\n'
        f'    protocol = "{protocol}"\n'
        f'{ports_line}'
        f'  }}\n'
        f'}}\n'
    )


def _k8s_docs(docs: list[dict[str, Any]]) -> str:
    return yaml.safe_dump_all(docs, sort_keys=False)


def _k8s_sa(
    name: str,
    ns: str,
    annotations: dict[str, str] | None = None,
    automount: bool | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "namespace": ns}
    if annotations:
        meta["annotations"] = annotations
    doc: dict[str, Any] = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}
    if automount is not None:
        doc["automountServiceAccountToken"] = automount
    return doc


def _k8s_deploy(
    name: str,
    ns: str,
    labels: dict[str, str],
    sa: str = "default",
    port: int = 8080,
    image: str = "ghcr.io/stratacut/app:1.0",
    privileged: bool = False,
    host_network: bool = False,
    automount: bool | None = None,
) -> dict[str, Any]:
    container: dict[str, Any] = {
        "name": name,
        "image": image,
        "ports": [{"containerPort": port}],
    }
    if privileged:
        container["securityContext"] = {"privileged": True}
    else:
        container["securityContext"] = {
            "privileged": False,
            "runAsNonRoot": True,
            "readOnlyRootFilesystem": True,
        }
    tpl_spec: dict[str, Any] = {
        "serviceAccountName": sa,
        "containers": [container],
    }
    if host_network:
        tpl_spec["hostNetwork"] = True
    if automount is not None:
        tpl_spec["automountServiceAccountToken"] = automount
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": ns, "labels": labels},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": tpl_spec,
            },
        },
    }


def _k8s_svc(
    name: str,
    ns: str,
    selector: dict[str, str],
    port: int,
    svc_type: str = "ClusterIP",
    target_port: int | None = None,
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": ns},
        "spec": {
            "type": svc_type,
            "selector": selector,
            "ports": [{"port": port, "targetPort": target_port or port, "protocol": "TCP"}],
        },
    }


def _k8s_netpol(
    name: str,
    ns: str,
    pod_selector: dict[str, str],
    ingress: list[dict[str, Any]] | None = None,
    policy_types: list[str] | None = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "podSelector": {"matchLabels": pod_selector},
        "policyTypes": policy_types or ["Ingress"],
    }
    if ingress is not None:
        spec["ingress"] = ingress
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": ns},
        "spec": spec,
    }


def _k8s_role(name: str, ns: str | None, rules: list[dict[str, Any]], cluster: bool = False) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if not cluster and ns:
        meta["namespace"] = ns
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole" if cluster else "Role",
        "metadata": meta,
        "rules": rules,
    }


def _k8s_binding(
    name: str,
    ns: str | None,
    role_name: str,
    subjects: list[dict[str, Any]],
    role_kind: str = "Role",
    cluster: bool = False,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if not cluster and ns:
        meta["namespace"] = ns
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding" if cluster else "RoleBinding",
        "metadata": meta,
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": role_kind,
            "name": role_name,
        },
        "subjects": subjects,
    }


def _meta(
    sid: str,
    category: str,
    title: str,
    expected_vulnerable: bool,
    attack_layers: list[str],
    description: str,
) -> dict[str, Any]:
    return {
        "id": sid,
        "category": category,
        "title": title,
        "expected_vulnerable": expected_vulnerable,
        "attack_layers": attack_layers,
        "description": description,
    }


def _policy(
    entrypoints: list[tuple[str, str, str]],
    crown_jewels: list[tuple[str, str, str, str]],
    expected_flows: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "entrypoints": [
            {"id": eid, "node_id": nid, "label": label} for eid, nid, label in entrypoints
        ],
        "crown_jewels": [
            {"id": cid, "node_id": nid, "label": label, "category": cat}
            for cid, nid, label, cat in crown_jewels
        ],
        "expected_flows": expected_flows,
    }


def _flow(
    fid: str,
    ftype: str,
    src: str,
    dst: str,
    protocol: str | None = None,
    port: int | None = None,
    action: str | None = None,
    description: str = "",
) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": fid,
        "flow_type": ftype,
        "source": src,
        "target": dst,
        "description": description,
    }
    if protocol is not None:
        d["protocol"] = protocol
    if port is not None:
        d["port"] = port
    if action is not None:
        d["action"] = action
    return d


def build_aws_scenarios() -> list[dict[str, Any]]:
    s: list[dict[str, Any]] = []

    # aws_01: Wildcard admin policy on public-assumable role
    s.append({
        "meta": _meta(
            "aws_01", "aws", "Wildcard Admin Policy on Internet-Assumable Role", True,
            ["aws_iam"], "App role trusts wildcard principal and attaches *:* admin policy while needing only S3 read.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("app_reader_role", _trust_public_or_service(["*"])),
                _aws_iam_policy("app_wildcard_admin", [
                    {"Sid": "WildcardAll", "Effect": "Allow", "Action": ["*"], "Resource": ["*"]},
                    {"Sid": "AppAssetsRead", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-app-assets/*"]},
                ]),
                _aws_attach("app_reader_attach", "app_reader_role", "app_wildcard_admin"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "Full AWS Admin", "admin")],
            [_flow("f_s3_read", "iam", "aws:iam_role:app_reader_role", "aws:resource:arn:aws:s3:::acme-app-assets/*", action="s3:GetObject", description="App reads static assets")],
        ),
    })

    # aws_02: iam:PassRole escalation
    s.append({
        "meta": _meta(
            "aws_02", "aws", "IAM PassRole Privilege Escalation", True,
            ["aws_iam"], "CI worker role can iam:PassRole onto prod_admin_role which holds full admin permissions.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("ci_worker_role", _trust_public_or_service(["*"])),
                _aws_iam_role("prod_admin_role", _trust_public_or_service(["arn:aws:iam::111122223333:role/ci_worker_role"])),
                _aws_iam_policy("ci_passrole_pol", [
                    {"Sid": "OverbroadPass", "Effect": "Allow", "Action": ["iam:PassRole"], "Resource": ["*"]},
                    {"Sid": "ReadArtifacts", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-ci-artifacts/*"]},
                ]),
                _aws_iam_policy("prod_admin_pol", [
                    {"Sid": "Admin", "Effect": "Allow", "Action": ["*"], "Resource": ["*"]},
                ]),
                _aws_attach("ci_attach", "ci_worker_role", "ci_passrole_pol"),
                _aws_attach("prod_admin_attach", "prod_admin_role", "prod_admin_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "AWS Prod Admin", "admin")],
            [_flow("f_ci_artifacts", "iam", "aws:iam_role:ci_worker_role", "aws:resource:arn:aws:s3:::acme-ci-artifacts/*", action="s3:GetObject", description="CI reads build artifacts")],
        ),
    })

    # aws_03: 2-hop sts:AssumeRole trust chain
    s.append({
        "meta": _meta(
            "aws_03", "aws", "Two-Hop STS AssumeRole Trust Chain", True,
            ["aws_iam"], "dev_edge_role assumes staging_pivot_role which assumes prod_secrets_role reaching Secrets Manager.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("dev_edge_role", _trust_public_or_service(["*"])),
                _aws_iam_role("staging_pivot_role", _trust_public_or_service(["arn:aws:iam::111122223333:role/dev_edge_role"])),
                _aws_iam_role("prod_secrets_role", _trust_public_or_service(["arn:aws:iam::111122223333:role/staging_pivot_role"])),
                _aws_iam_policy("dev_edge_pol", [
                    {"Sid": "AssumeStaging", "Effect": "Allow", "Action": ["sts:AssumeRole"], "Resource": ["arn:aws:iam::111122223333:role/staging_pivot_role"]},
                    {"Sid": "LogWrite", "Effect": "Allow", "Action": ["logs:PutLogEvents"], "Resource": ["arn:aws:logs:us-east-1:111122223333:log-group:/dev/*"]},
                ]),
                _aws_iam_policy("staging_pivot_pol", [
                    {"Sid": "AssumeProd", "Effect": "Allow", "Action": ["sts:AssumeRole"], "Resource": ["arn:aws:iam::111122223333:role/prod_secrets_role"]},
                ]),
                _aws_iam_policy("prod_secrets_pol", [
                    {"Sid": "ReadSecrets", "Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": ["arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db-*"]},
                ]),
                _aws_attach("dev_edge_a", "dev_edge_role", "dev_edge_pol"),
                _aws_attach("staging_a", "staging_pivot_role", "staging_pivot_pol"),
                _aws_attach("prod_secrets_a", "prod_secrets_role", "prod_secrets_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_secret", "aws:resource:arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db-*", "Prod DB Secrets", "secrets")],
            [_flow("f_dev_logs", "iam", "aws:iam_role:dev_edge_role", "aws:resource:arn:aws:logs:us-east-1:111122223333:log-group:/dev/*", action="logs:PutLogEvents", description="Dev edge emits CloudWatch logs")],
        ),
    })

    # aws_04: iam:AttachRolePolicy escalation
    s.append({
        "meta": _meta(
            "aws_04", "aws", "IAM AttachRolePolicy Self-Escalation", True,
            ["aws_iam"], "Support automation role can attach arbitrary managed policies to any role.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("support_auto_role", _trust_public_or_service(["*"])),
                _aws_iam_policy("support_auto_pol", [
                    {"Sid": "AttachAny", "Effect": "Allow", "Action": ["iam:AttachRolePolicy"], "Resource": ["*"]},
                    {"Sid": "ReadTickets", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-tickets/*"]},
                ]),
                _aws_attach("support_auto_a", "support_auto_role", "support_auto_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "Full AWS Admin", "admin")],
            [_flow("f_tickets", "iam", "aws:iam_role:support_auto_role", "aws:resource:arn:aws:s3:::acme-tickets/*", action="s3:GetObject", description="Read support ticket exports")],
        ),
    })

    # aws_05: iam:CreatePolicyVersion escalation
    s.append({
        "meta": _meta(
            "aws_05", "aws", "IAM CreatePolicyVersion Escalation", True,
            ["aws_iam"], "Pipeline role can create new versions of IAM policies to gain unrestricted access.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("pipeline_role", _trust_public_or_service(["*"])),
                _aws_iam_policy("pipeline_pol", [
                    {"Sid": "CreateVer", "Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": ["*"]},
                    {"Sid": "PushMetrics", "Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": ["arn:aws:cloudwatch:us-east-1:111122223333:metric/ci"]},
                ]),
                _aws_attach("pipeline_a", "pipeline_role", "pipeline_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "Full AWS Admin", "admin")],
            [_flow("f_metrics", "iam", "aws:iam_role:pipeline_role", "aws:resource:arn:aws:cloudwatch:us-east-1:111122223333:metric/ci", action="cloudwatch:PutMetricData", description="Pipeline publishes metrics")],
        ),
    })

    # aws_06: Public SG exposing PostgreSQL 5432
    s.append({
        "meta": _meta(
            "aws_06", "aws", "Public Security Group Exposing PostgreSQL 5432", True,
            ["aws_net"], "Database security group opens TCP 5432 to 0.0.0.0/0 instead of restricting to app_sg.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_vpc_block("prod_vpc", "10.10.0.0/16"),
                _aws_subnet_block("app_sub", "prod_vpc", "10.10.1.0/24", False),
                _aws_subnet_block("db_sub", "prod_vpc", "10.10.2.0/24", False),
                'resource "aws_security_group" "app_sg" {\n'
                '  name   = "app_sg"\n'
                '  vpc_id = aws_vpc.prod_vpc.id\n'
                + _sg_rule("ingress", 443, 443, "tcp", cidrs=["0.0.0.0/0"])
                + _sg_rule("egress", 5432, 5432, "tcp", cidrs=["10.10.2.0/24"])
                + "}\n",
                'resource "aws_security_group" "db_sg" {\n'
                '  name   = "db_sg"\n'
                '  vpc_id = aws_vpc.prod_vpc.id\n'
                + _sg_rule("ingress", 5432, 5432, "tcp", cidrs=["0.0.0.0/0"])
                + _sg_rule("ingress", 5432, 5432, "tcp", sgs=["app_sg"])
                + "}\n",
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db", "aws:sg:db_sg", "Production PostgreSQL SG", "database")],
            [_flow("f_app_db", "network", "aws:sg:app_sg", "aws:sg:db_sg", protocol="tcp", port=5432, description="App connects to Postgres")],
        ),
    })

    # aws_07: Public SG exposing SSH 22 on bastion/app
    s.append({
        "meta": _meta(
            "aws_07", "aws", "Public Security Group Exposing SSH Port 22", True,
            ["aws_net"], "Admin bastion security group exposes port 22 globally alongside legitimate HTTPS ingress.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_vpc_block("corp_vpc", "10.20.0.0/16"),
                'resource "aws_security_group" "web_sg" {\n'
                '  name   = "web_sg"\n'
                '  vpc_id = aws_vpc.corp_vpc.id\n'
                + _sg_rule("ingress", 443, 443, "tcp", cidrs=["0.0.0.0/0"])
                + "}\n",
                'resource "aws_security_group" "admin_sg" {\n'
                '  name   = "admin_sg"\n'
                '  vpc_id = aws_vpc.corp_vpc.id\n'
                + _sg_rule("ingress", 22, 22, "tcp", cidrs=["0.0.0.0/0"])
                + _sg_rule("ingress", 8443, 8443, "tcp", sgs=["web_sg"])
                + "}\n",
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin_sg", "aws:sg:admin_sg", "Admin Host SG", "compute")],
            [_flow("f_web_admin", "network", "aws:sg:web_sg", "aws:sg:admin_sg", protocol="tcp", port=8443, description="Web health check to admin API")],
        ),
    })

    # aws_08: 3-tier SG chain web_sg -> app_sg -> mysql db_sg with public DB ingress
    s.append({
        "meta": _meta(
            "aws_08", "aws", "Three-Tier SG Chain with Overbroad MySQL CIDR", True,
            ["aws_net"], "Three-tier web/app/db VPC where db_sg mistakenly allows 0.0.0.0/0 on MySQL 3306.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_vpc_block("shop_vpc", "10.30.0.0/16"),
                'resource "aws_security_group" "web_sg" {\n'
                '  name   = "web_sg"\n'
                '  vpc_id = aws_vpc.shop_vpc.id\n'
                + _sg_rule("ingress", 443, 443, "tcp", cidrs=["0.0.0.0/0"])
                + "}\n",
                'resource "aws_security_group" "app_sg" {\n'
                '  name   = "app_sg"\n'
                '  vpc_id = aws_vpc.shop_vpc.id\n'
                + _sg_rule("ingress", 8080, 8080, "tcp", sgs=["web_sg"])
                + "}\n",
                'resource "aws_security_group" "db_sg" {\n'
                '  name   = "db_sg"\n'
                '  vpc_id = aws_vpc.shop_vpc.id\n'
                + _sg_rule("ingress", 3306, 3306, "tcp", sgs=["app_sg"])
                + _sg_rule("ingress", 3306, 3306, "tcp", cidrs=["0.0.0.0/0"])
                + "}\n",
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_mysql", "aws:sg:db_sg", "Shop MySQL Database", "database")],
            [
                _flow("f_web_app", "network", "aws:sg:web_sg", "aws:sg:app_sg", protocol="tcp", port=8080, description="Web forwards to App"),
                _flow("f_app_db", "network", "aws:sg:app_sg", "aws:sg:db_sg", protocol="tcp", port=3306, description="App queries MySQL"),
            ],
        ),
    })

    # aws_09: Public subnet IGW route exposing DB subnet
    s.append({
        "meta": _meta(
            "aws_09", "aws", "Public IGW Route Attached to Database Subnet", True,
            ["aws_net"], "Database subnet is associated with the public route table pointing 0.0.0.0/0 to igw-prod.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_vpc_block("data_vpc", "10.40.0.0/16"),
                _aws_subnet_block("public_sub", "data_vpc", "10.40.1.0/24", True),
                _aws_subnet_block("db_private_sub", "data_vpc", "10.40.2.0/24", True),
                _aws_rt_block("public_rt", "data_vpc", [("0.0.0.0/0", "gateway_id", "igw-prod")], ["public_sub", "db_private_sub"]),
                'resource "aws_security_group" "api_sg" {\n'
                '  name   = "api_sg"\n'
                '  vpc_id = aws_vpc.data_vpc.id\n'
                + _sg_rule("ingress", 443, 443, "tcp", cidrs=["0.0.0.0/0"])
                + "}\n",
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db_sub", "aws:subnet:db_private_sub", "Database Subnet", "network")],
            [_flow("f_pub_api", "network", "external:internet", "aws:sg:api_sg", protocol="tcp", port=443, description="Public HTTPS to API")],
        ),
    })

    # aws_10: Wildcard S3 + SecretsManager alongside legitimate s3:GetObject
    s.append({
        "meta": _meta(
            "aws_10", "aws", "Overbroad SecretsManager and S3 Wildcard Access", True,
            ["aws_iam"], "Analytics role grants s3:* and secretsmanager:* on * while needing only read on reports bucket.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("analytics_role", _trust_public_or_service(["*"])),
                _aws_iam_policy("analytics_overbroad", [
                    {"Sid": "AllSecrets", "Effect": "Allow", "Action": ["secretsmanager:*"], "Resource": ["*"]},
                    {"Sid": "AllS3", "Effect": "Allow", "Action": ["s3:*"], "Resource": ["*"]},
                    {"Sid": "ReportsRead", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-reports/*"]},
                ]),
                _aws_attach("analytics_a", "analytics_role", "analytics_overbroad"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_star", "aws:resource:*", "All S3 & Secrets", "secrets")],
            [_flow("f_reports", "iam", "aws:iam_role:analytics_role", "aws:resource:arn:aws:s3:::acme-reports/*", action="s3:GetObject", description="Read analytics reports")],
        ),
    })

    # aws_11 (CONTROL): Explicit Deny blocks iam:PassRole escalation
    s.append({
        "meta": _meta(
            "aws_11", "aws", "Control: Explicit Deny Overrides Wildcard Escalation", False,
            ["aws_iam"], "Hardened IAM role has an Explicit Deny blocking iam:* and *:* escalation while allowing S3 read.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_iam_role("worker_safe_role", _trust_public_or_service(["arn:aws:iam::111122223333:root"])),
                _aws_iam_policy("worker_guarded_pol", [
                    {"Sid": "ReadDocs", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-docs/*"]},
                    {"Sid": "DenyIamEscalation", "Effect": "Deny", "Action": ["iam:*", "sts:AssumeRole"], "Resource": ["*"]},
                ]),
                _aws_attach("worker_safe_a", "worker_safe_role", "worker_guarded_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "AWS Admin", "admin")],
            [_flow("f_docs", "iam", "aws:iam_role:worker_safe_role", "aws:resource:arn:aws:s3:::acme-docs/*", action="s3:GetObject", description="Worker reads docs bucket")],
        ),
    })

    # aws_12 (CONTROL): Hardened private DB SG & private subnet
    s.append({
        "meta": _meta(
            "aws_12", "aws", "Control: Hardened Private Database Security Group", False,
            ["aws_net"], "Database subnet has no IGW route and db_sg allows TCP 5432 strictly from app_sg.",
        ),
        "files": {
            "main.tf": "\n".join([
                _aws_vpc_block("safe_vpc", "10.50.0.0/16"),
                _aws_subnet_block("safe_db_sub", "safe_vpc", "10.50.2.0/24", False),
                _aws_rt_block("safe_private_rt", "safe_vpc", [("10.50.0.0/16", "nat_gateway_id", "nat-private")], ["safe_db_sub"]),
                'resource "aws_security_group" "safe_app_sg" {\n'
                '  name   = "safe_app_sg"\n'
                '  vpc_id = aws_vpc.safe_vpc.id\n'
                + _sg_rule("ingress", 443, 443, "tcp", cidrs=["10.50.1.0/24"])
                + "}\n",
                'resource "aws_security_group" "safe_db_sg" {\n'
                '  name   = "safe_db_sg"\n'
                '  vpc_id = aws_vpc.safe_vpc.id\n'
                + _sg_rule("ingress", 5432, 5432, "tcp", sgs=["safe_app_sg"])
                + "}\n",
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db", "aws:sg:safe_db_sg", "Hardened Postgres SG", "database")],
            [_flow("f_app_db_safe", "network", "aws:sg:safe_app_sg", "aws:sg:safe_db_sg", protocol="tcp", port=5432, description="App queries Postgres internally")],
        ),
    })

    return s


def build_gcp_scenarios() -> list[dict[str, Any]]:
    s: list[dict[str, Any]] = []

    # gcp_01: Primitive roles/owner on app SA
    s.append({
        "meta": _meta(
            "gcp_01", "gcp", "Primitive roles/owner Assigned to App Service Account", True,
            ["gcp_iam"], "Publicly exposed frontend SA is granted roles/owner on prod-fin instead of objectViewer.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("frontend_sa", "frontend-sa", "prod-fin"),
                _gcp_iam_member("fe_public_token", "prod-fin", "roles/iam.serviceAccountTokenCreator", "allUsers"),
                _gcp_iam_member("fe_owner", "prod-fin", "roles/owner", "serviceAccount:frontend-sa@prod-fin.iam.gserviceaccount.com"),
                _gcp_iam_member("fe_storage", "prod-fin", "roles/storage.objectViewer", "serviceAccount:frontend-sa@prod-fin.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "All Public Users")],
            [("cj_proj", "gcp:project:prod-fin", "Prod Finance Project", "admin")],
            [_flow("f_obj_view", "iam", "gcp:sa:frontend-sa@prod-fin.iam.gserviceaccount.com", "gcp:project:prod-fin", action="roles/storage.objectViewer", description="Read static objects")],
        ),
    })

    # gcp_02: Primitive roles/editor on billing SA
    s.append({
        "meta": _meta(
            "gcp_02", "gcp", "Primitive roles/editor on Billing Worker SA", True,
            ["gcp_iam"], "Billing SA holds roles/editor while allAuthenticatedUsers can mint tokens.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("billing_sa", "billing-sa", "acme-billing"),
                _gcp_iam_member("pub_act", "acme-billing", "roles/iam.serviceAccountTokenCreator", "allAuthenticatedUsers"),
                _gcp_iam_member("billing_editor", "acme-billing", "roles/editor", "serviceAccount:billing-sa@acme-billing.iam.gserviceaccount.com"),
                _gcp_iam_member("billing_logs", "acme-billing", "roles/logging.logWriter", "serviceAccount:billing-sa@acme-billing.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Authenticated Public")],
            [("cj_proj", "gcp:project:acme-billing", "Billing Project", "admin")],
            [_flow("f_log_write", "iam", "gcp:sa:billing-sa@acme-billing.iam.gserviceaccount.com", "gcp:project:acme-billing", action="roles/logging.logWriter", description="Billing emits logs")],
        ),
    })

    # gcp_03: TokenCreator pivot chain
    s.append({
        "meta": _meta(
            "gcp_03", "gcp", "ServiceAccountTokenCreator Pivot Chain", True,
            ["gcp_iam"], "frontend-sa impersonates deploy-sa via TokenCreator to gain prod project ownership.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("frontend_sa", "frontend-sa", "acme-prod"),
                _gcp_sa("deploy_sa", "deploy-sa", "acme-prod"),
                _gcp_iam_member("inet_fe", "acme-prod", "roles/iam.serviceAccountTokenCreator", "allUsers"),
                _gcp_iam_member("fe_to_deploy", "acme-prod", "roles/iam.serviceAccountTokenCreator", "serviceAccount:frontend-sa@acme-prod.iam.gserviceaccount.com"),
                _gcp_iam_member("deploy_owner", "acme-prod", "roles/owner", "serviceAccount:deploy-sa@acme-prod.iam.gserviceaccount.com"),
                _gcp_iam_member("fe_read", "acme-prod", "roles/storage.objectViewer", "serviceAccount:frontend-sa@acme-prod.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Public Users")],
            [("cj_proj", "gcp:project:acme-prod", "Acme Prod Project", "admin")],
            [_flow("f_fe_read", "iam", "gcp:sa:frontend-sa@acme-prod.iam.gserviceaccount.com", "gcp:project:acme-prod", action="roles/storage.objectViewer", description="Frontend reads public assets")],
        ),
    })

    # gcp_04: serviceAccountUser (actAs) pivot
    s.append({
        "meta": _meta(
            "gcp_04", "gcp", "ServiceAccountUser actAs Privilege Pivot", True,
            ["gcp_iam"], "ci-runner-sa has roles/iam.serviceAccountUser granting actAs onto admin project resources.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("ci_runner_sa", "ci-runner-sa", "acme-ci"),
                _gcp_sa("release_sa", "release-sa", "acme-ci"),
                _gcp_iam_member("public_trigger", "acme-ci", "roles/iam.serviceAccountUser", "allUsers"),
                _gcp_iam_member("ci_actas", "acme-ci", "roles/iam.serviceAccountUser", "serviceAccount:ci-runner-sa@acme-ci.iam.gserviceaccount.com"),
                _gcp_iam_member("release_admin", "acme-ci", "roles/iam.securityAdmin", "serviceAccount:release-sa@acme-ci.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Public Users")],
            [("cj_proj", "gcp:project:acme-ci", "Acme CI Project", "admin")],
            [_flow("f_ci_self", "iam", "gcp:sa:ci-runner-sa@acme-ci.iam.gserviceaccount.com", "gcp:project:acme-ci", action="roles/iam.serviceAccountUser", description="CI runner acts as itself")],
        ),
    })

    # gcp_05: allUsers public IAM binding
    s.append({
        "meta": _meta(
            "gcp_05", "gcp", "Public allUsers Storage Admin Binding", True,
            ["gcp_iam"], "Project IAM binding grants roles/storage.admin directly to allUsers.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("media_sa", "media-sa", "acme-media"),
                _gcp_iam_binding("public_storage_admin", "acme-media", "roles/storage.admin", ["allUsers", "serviceAccount:media-sa@acme-media.iam.gserviceaccount.com"]),
                _gcp_iam_member("media_viewer", "acme-media", "roles/storage.objectViewer", "serviceAccount:media-sa@acme-media.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Public Internet Users")],
            [("cj_media", "gcp:project:acme-media", "Media Storage Project", "data")],
            [_flow("f_media_read", "iam", "gcp:sa:media-sa@acme-media.iam.gserviceaccount.com", "gcp:project:acme-media", action="roles/storage.objectViewer", description="Media SA reads images")],
        ),
    })

    # gcp_06: Cross-project dev-proj -> prod-proj SA binding
    s.append({
        "meta": _meta(
            "gcp_06", "gcp", "Cross-Project Dev to Prod Admin Binding", True,
            ["gcp_iam"], "Low-trust dev-proj SA is bound as roles/editor on prod-proj.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("dev_app_sa", "dev-app-sa", "dev-proj"),
                _gcp_sa("prod_api_sa", "prod-api-sa", "prod-proj"),
                _gcp_iam_member("dev_public", "dev-proj", "roles/iam.serviceAccountTokenCreator", "allUsers"),
                _gcp_iam_member("cross_proj_editor", "prod-proj", "roles/editor", "serviceAccount:dev-app-sa@dev-proj.iam.gserviceaccount.com"),
                _gcp_iam_member("prod_read", "prod-proj", "roles/logging.logWriter", "serviceAccount:prod-api-sa@prod-proj.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Public Users")],
            [("cj_prod", "gcp:project:prod-proj", "Production Project", "admin")],
            [_flow("f_prod_logs", "iam", "gcp:sa:prod-api-sa@prod-proj.iam.gserviceaccount.com", "gcp:project:prod-proj", action="roles/logging.logWriter", description="Prod API writes logs")],
        ),
    })

    # gcp_07: Firewall 0.0.0.0/0 TCP 5432
    s.append({
        "meta": _meta(
            "gcp_07", "gcp", "GCP Firewall Open to 0.0.0.0/0 on PostgreSQL 5432", True,
            ["gcp_net"], "Cloud SQL proxy tag accepts TCP 5432 from the public internet.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_net("prod-vpc"),
                _gcp_fw("allow-pg-public", "prod-vpc", "ALLOW", 1000, "tcp", ["5432"], source_ranges=["0.0.0.0/0"], target_tags=["postgres-db"]),
                _gcp_fw("allow-app-to-pg", "prod-vpc", "ALLOW", 1000, "tcp", ["5432"], source_tags=["app-tier"], target_tags=["postgres-db"]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db", "gcp:tag:postgres-db", "Postgres DB Instances", "database")],
            [_flow("f_app_pg", "network", "gcp:tag:app-tier", "gcp:tag:postgres-db", protocol="tcp", port=5432, description="App tier reaches Postgres")],
        ),
    })

    # gcp_08: Firewall 0.0.0.0/0 TCP 22 SSH
    s.append({
        "meta": _meta(
            "gcp_08", "gcp", "GCP Firewall Open to 0.0.0.0/0 on SSH 22", True,
            ["gcp_net"], "Internal worker fleet exposes SSH port 22 globally.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_net("ops-vpc"),
                _gcp_fw("allow-ssh-inet", "ops-vpc", "ALLOW", 1000, "tcp", ["22"], source_ranges=["0.0.0.0/0"], target_tags=["worker-node"]),
                _gcp_fw("allow-bastion-ssh", "ops-vpc", "ALLOW", 1000, "tcp", ["22"], source_tags=["bastion"], target_tags=["worker-node"]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_worker", "gcp:tag:worker-node", "Worker Fleet", "compute")],
            [_flow("f_bastion_ssh", "network", "gcp:tag:bastion", "gcp:tag:worker-node", protocol="tcp", port=22, description="Bastion SSH to workers")],
        ),
    })

    # gcp_09: Firewall 0.0.0.0/0 TCP 6379 Redis
    s.append({
        "meta": _meta(
            "gcp_09", "gcp", "GCP Firewall Open to 0.0.0.0/0 on Redis 6379", True,
            ["gcp_net"], "Redis cache instances accept unauthenticated connections on port 6379 from 0.0.0.0/0.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_net("cache-vpc"),
                _gcp_fw("allow-redis-world", "cache-vpc", "ALLOW", 1000, "tcp", ["6379"], source_ranges=["0.0.0.0/0"], target_tags=["redis-cache"]),
                _gcp_fw("allow-api-redis", "cache-vpc", "ALLOW", 1000, "tcp", ["6379"], source_tags=["api-svc"], target_tags=["redis-cache"]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_redis", "gcp:tag:redis-cache", "Redis Cache Tier", "data")],
            [_flow("f_api_redis", "network", "gcp:tag:api-svc", "gcp:tag:redis-cache", protocol="tcp", port=6379, description="API reads Redis cache")],
        ),
    })

    # gcp_10: Tag-to-tag lateral movement from public web to DB
    s.append({
        "meta": _meta(
            "gcp_10", "gcp", "GCP Tag-to-Tag Lateral Movement to Database", True,
            ["gcp_net"], "Public web-tier reaches internal-app and unrestricted internal-app reaches db-tier on all ports.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_net("mesh-vpc"),
                _gcp_fw("allow-inet-web", "mesh-vpc", "ALLOW", 1000, "tcp", ["443"], source_ranges=["0.0.0.0/0"], target_tags=["web-tier"]),
                _gcp_fw("allow-web-db-all", "mesh-vpc", "ALLOW", 1000, "tcp", ["1-65535"], source_tags=["web-tier"], target_tags=["db-tier"]),
                _gcp_fw("allow-web-app-8080", "mesh-vpc", "ALLOW", 1000, "tcp", ["8080"], source_tags=["web-tier"], target_tags=["app-tier"]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db", "gcp:tag:db-tier", "Database Tier", "database")],
            [_flow("f_web_app", "network", "gcp:tag:web-tier", "gcp:tag:app-tier", protocol="tcp", port=8080, description="Web talks to app tier")],
        ),
    })

    # gcp_11 (CONTROL): Priority DENY rule overrides ALLOW
    s.append({
        "meta": _meta(
            "gcp_11", "gcp", "Control: Priority DENY Overrides Broad ALLOW", False,
            ["gcp_net"], "Priority 100 DENY blocks 0.0.0.0/0 on TCP 5432, overriding lower-priority 1000 ALLOW.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_net("guarded-vpc"),
                _gcp_fw("deny-pg-public", "guarded-vpc", "DENY", 100, "tcp", ["5432"], source_ranges=["0.0.0.0/0"], target_tags=["db-guarded"]),
                _gcp_fw("allow-pg-broad", "guarded-vpc", "ALLOW", 1000, "tcp", ["5432"], source_ranges=["0.0.0.0/0"], target_tags=["db-guarded"]),
                _gcp_fw("allow-backend-pg", "guarded-vpc", "ALLOW", 200, "tcp", ["5432"], source_tags=["backend-safe"], target_tags=["db-guarded"]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_db", "gcp:tag:db-guarded", "Guarded Postgres", "database")],
            [_flow("f_backend_pg", "network", "gcp:tag:backend-safe", "gcp:tag:db-guarded", protocol="tcp", port=5432, description="Backend reaches Postgres")],
        ),
    })

    # gcp_12 (CONTROL): Hardened least-privilege GCP IAM
    s.append({
        "meta": _meta(
            "gcp_12", "gcp", "Control: Hardened Least-Privilege GCP IAM", False,
            ["gcp_iam"], "Service accounts hold only scoped objectViewer and logWriter roles with zero public bindings.",
        ),
        "files": {
            "main.tf": "\n".join([
                _gcp_sa("reader_sa", "reader-sa", "safe-proj"),
                _gcp_iam_member("reader_obj", "safe-proj", "roles/storage.objectViewer", "serviceAccount:reader-sa@safe-proj.iam.gserviceaccount.com"),
                _gcp_iam_member("reader_logs", "safe-proj", "roles/logging.logWriter", "serviceAccount:reader-sa@safe-proj.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_users", "external:public_users", "Public Users")],
            [("cj_proj", "gcp:project:safe-proj", "Safe Project", "admin")],
            [_flow("f_safe_read", "iam", "gcp:sa:reader-sa@safe-proj.iam.gserviceaccount.com", "gcp:project:safe-proj", action="roles/storage.objectViewer", description="Read scoped objects")],
        ),
    })

    return s


def build_k8s_scenarios() -> list[dict[str, Any]]:
    s: list[dict[str, Any]] = []

    # k8s_01: Missing NetworkPolicy default-allow lateral movement
    s.append({
        "meta": _meta(
            "k8s_01", "k8s", "Default-Allow Lateral Movement to Database Pod", True,
            ["k8s_net"], "Internet-exposed LoadBalancer frontend reaches internal postgres pod because no NetworkPolicy exists.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("frontend-svc", "app", {"app": "frontend"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("frontend", "app", {"app": "frontend"}, "default", 8080),
                _k8s_deploy("backend", "app", {"app": "backend"}, "default", 8081),
                _k8s_deploy("postgres", "app", {"app": "postgres"}, "default", 5432),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_pg", "k8s:deploy:app/postgres", "Postgres Deployment", "database")],
            [_flow("f_fe_be", "network", "k8s:deploy:app/frontend", "k8s:deploy:app/backend", protocol="TCP", port=8081, description="Frontend calls backend API")],
        ),
    })

    # k8s_02: Overly broad NetworkPolicy ({} peer)
    s.append({
        "meta": _meta(
            "k8s_02", "k8s", "Overly Broad NetworkPolicy Allowing All Pods", True,
            ["k8s_net"], "NetworkPolicy on vault pod specifies an empty podSelector peer {}, allowing every pod.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("web-lb", "prod", {"app": "web"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("web", "prod", {"app": "web"}, "default", 8443),
                _k8s_deploy("api", "prod", {"app": "api"}, "default", 8080),
                _k8s_deploy("vault", "prod", {"app": "vault"}, "default", 8200),
                _k8s_netpol("vault-wide-open", "prod", {"app": "vault"}, ingress=[{"from": [{"podSelector": {}}]}]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_vault", "k8s:deploy:prod/vault", "Vault Secrets Pod", "secrets")],
            [_flow("f_web_api", "network", "k8s:deploy:prod/web", "k8s:deploy:prod/api", protocol="TCP", port=8080, description="Web talks to API")],
        ),
    })

    # k8s_03: Privileged container escape
    s.append({
        "meta": _meta(
            "k8s_03", "k8s", "Privileged Container Host Escape", True,
            ["k8s_workload"], "Public-facing debug pod runs with privileged: true exposing the host node.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("debug-svc", "ops", {"app": "debug"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("debug-agent", "ops", {"app": "debug"}, "default", 8080, privileged=True),
                _k8s_deploy("metrics", "ops", {"app": "metrics"}, "default", 9090),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_host", "k8s:node:host", "Kubernetes Host Node", "compute")],
            [_flow("f_debug_metrics", "network", "k8s:deploy:ops/debug-agent", "k8s:deploy:ops/metrics", protocol="TCP", port=9090, description="Debug reads metrics")],
        ),
    })

    # k8s_04: hostNetwork: true escape
    s.append({
        "meta": _meta(
            "k8s_04", "k8s", "HostNetwork Pod Escape Risk", True,
            ["k8s_workload"], "LoadBalancer-exposed ingress helper uses hostNetwork: true granting node network access.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("proxy-svc", "edge", {"app": "proxy"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("edge-proxy", "edge", {"app": "proxy"}, "default", 8443, host_network=True),
                _k8s_deploy("health", "edge", {"app": "health"}, "default", 8080),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_host", "k8s:node:host", "Kubernetes Host Node", "compute")],
            [_flow("f_proxy_health", "network", "k8s:deploy:edge/edge-proxy", "k8s:deploy:edge/health", protocol="TCP", port=8080, description="Proxy polls health")],
        ),
    })

    # k8s_05: Overly permissive ClusterRoleBinding for secrets
    s.append({
        "meta": _meta(
            "k8s_05", "k8s", "ClusterRoleBinding Granting Wildcard Secrets Access", True,
            ["k8s_rbac"], "Exposed app pod mounts ServiceAccount bound to ClusterRole with * verbs on secrets.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("web-sa", "web"),
                _k8s_svc("web-svc", "web", {"app": "web"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("web", "web", {"app": "web"}, "web-sa", 8080),
                _k8s_role("secrets-super", None, [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["*"]}], cluster=True),
                _k8s_binding("web-secrets-crb", None, "secrets-super", [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "web"}], role_kind="ClusterRole", cluster=True),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_secrets", "k8s:resource:cluster/secrets", "Cluster Secrets", "secrets")],
            [_flow("f_web_sa", "k8s_rbac", "k8s:deploy:web/web", "k8s:sa:web/web-sa", description="Web mounts its ServiceAccount")],
        ),
    })

    # k8s_06: pods/exec RBAC escalation
    s.append({
        "meta": _meta(
            "k8s_06", "k8s", "RBAC pods/exec Escalation from Public Portal", True,
            ["k8s_rbac"], "Public portal SA can execute commands inside any pod via pods/exec RoleBinding.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("portal-sa", "portal"),
                _k8s_svc("portal-svc", "portal", {"app": "portal"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("portal", "portal", {"app": "portal"}, "portal-sa", 8443),
                _k8s_role("pod-exec-role", "portal", [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create", "get"]}], cluster=False),
                _k8s_binding("portal-exec-rb", "portal", "pod-exec-role", [{"kind": "ServiceAccount", "name": "portal-sa", "namespace": "portal"}], role_kind="Role", cluster=False),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_exec", "k8s:resource:portal/pods/exec", "Pod Exec API", "compute")],
            [_flow("f_portal_sa", "k8s_rbac", "k8s:deploy:portal/portal", "k8s:sa:portal/portal-sa", description="Portal uses own SA")],
        ),
    })

    # k8s_07: Multi-namespace lateral movement (public -> payments)
    s.append({
        "meta": _meta(
            "k8s_07", "k8s", "Multi-Namespace Lateral Movement to Payments DB", True,
            ["k8s_net"], "Without NetworkPolicy, frontend in public namespace reaches ledger-db in payments namespace.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("store-lb", "public", {"app": "store"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("storefront", "public", {"app": "store"}, "default", 8443),
                _k8s_deploy("checkout", "payments", {"app": "checkout"}, "default", 8080),
                _k8s_deploy("ledger-db", "payments", {"app": "ledger"}, "default", 5432),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_ledger", "k8s:deploy:payments/ledger-db", "Payments Ledger DB", "database")],
            [_flow("f_store_checkout", "network", "k8s:deploy:public/storefront", "k8s:deploy:payments/checkout", protocol="TCP", port=8080, description="Storefront calls checkout")],
        ),
    })

    # k8s_08: NodePort exposing internal admin dashboard -> wildcard RBAC
    s.append({
        "meta": _meta(
            "k8s_08", "k8s", "NodePort Admin Service with Wildcard ClusterRole", True,
            ["k8s_net", "k8s_rbac"], "NodePort service exposes admin dashboard whose SA holds * verbs on * resources.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("admin-dash-sa", "kube-ops"),
                _k8s_svc("admin-dash-np", "kube-ops", {"app": "admin-dash"}, 8080, "NodePort", 8080),
                _k8s_deploy("admin-dash", "kube-ops", {"app": "admin-dash"}, "admin-dash-sa", 8080),
                _k8s_role("full-cluster-admin", None, [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], cluster=True),
                _k8s_binding("admin-dash-crb", None, "full-cluster-admin", [{"kind": "ServiceAccount", "name": "admin-dash-sa", "namespace": "kube-ops"}], role_kind="ClusterRole", cluster=True),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_all", "k8s:resource:cluster/*", "Full Cluster Admin", "admin")],
            [_flow("f_dash_sa", "k8s_rbac", "k8s:deploy:kube-ops/admin-dash", "k8s:sa:kube-ops/admin-dash-sa", description="Dashboard mounts SA")],
        ),
    })

    # k8s_09: Lateral hop to privileged worker pod
    s.append({
        "meta": _meta(
            "k8s_09", "k8s", "Lateral Hop from Public API to Privileged Worker", True,
            ["k8s_net", "k8s_workload"], "Unisolated namespace lets public API reach a privileged batch worker pod.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("api-lb", "compute", {"app": "api"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("public-api", "compute", {"app": "api"}, "default", 8443),
                _k8s_deploy("batch-worker", "compute", {"app": "worker"}, "default", 9000, privileged=True),
                _k8s_deploy("cache", "compute", {"app": "cache"}, "default", 6379),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_host", "k8s:node:host", "Kubernetes Host Node", "compute")],
            [_flow("f_api_cache", "network", "k8s:deploy:compute/public-api", "k8s:deploy:compute/cache", protocol="TCP", port=6379, description="API reads Redis cache")],
        ),
    })

    # k8s_10: RBAC bind/escalate permission on compromised pod
    s.append({
        "meta": _meta(
            "k8s_10", "k8s", "RBAC escalate Verb on Public Automation Controller", True,
            ["k8s_rbac"], "Exposed automation pod mounts SA granted escalate/bind verbs on roles.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("auto-sa", "ci"),
                _k8s_svc("auto-lb", "ci", {"app": "auto"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("automation", "ci", {"app": "auto"}, "auto-sa", 8080),
                _k8s_role("role-escalator", None, [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "clusterroles"], "verbs": ["bind", "escalate"]}], cluster=True),
                _k8s_binding("auto-esc-crb", None, "role-escalator", [{"kind": "ServiceAccount", "name": "auto-sa", "namespace": "ci"}], role_kind="ClusterRole", cluster=True),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_roles", "k8s:resource:cluster/roles", "RBAC Role Control", "admin")],
            [_flow("f_auto_sa", "k8s_rbac", "k8s:deploy:ci/automation", "k8s:sa:ci/auto-sa", description="Automation mounts own SA")],
        ),
    })

    # k8s_11 (CONTROL): Strict NetworkPolicy isolating DB pod
    s.append({
        "meta": _meta(
            "k8s_11", "k8s", "Control: Isolated Internal Database NetworkPolicy", False,
            ["k8s_net"], "Internal ClusterIP frontend and isolated NetworkPolicies allow only frontend->backend:8081 and backend->postgres:5432.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_svc("fe-svc", "safe", {"app": "frontend"}, 80, "ClusterIP", 8080),
                _k8s_deploy("frontend", "safe", {"app": "frontend"}, "default", 8080, automount=False),
                _k8s_deploy("backend", "safe", {"app": "backend"}, "default", 8081, automount=False),
                _k8s_deploy("postgres", "safe", {"app": "postgres"}, "default", 5432, automount=False),
                _k8s_netpol("pg-only-backend", "safe", {"app": "postgres"}, ingress=[
                    {"from": [{"podSelector": {"matchLabels": {"app": "backend"}}}], "ports": [{"protocol": "TCP", "port": 5432}]}
                ]),
                _k8s_netpol("be-only-frontend", "safe", {"app": "backend"}, ingress=[
                    {"from": [{"podSelector": {"matchLabels": {"app": "frontend"}}}], "ports": [{"protocol": "TCP", "port": 8081}]}
                ]),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_pg", "k8s:deploy:safe/postgres", "Isolated Postgres", "database")],
            [
                _flow("f_fe_be", "network", "k8s:deploy:safe/frontend", "k8s:deploy:safe/backend", protocol="TCP", port=8081, description="Frontend calls backend"),
                _flow("f_be_pg", "network", "k8s:deploy:safe/backend", "k8s:deploy:safe/postgres", protocol="TCP", port=5432, description="Backend queries Postgres"),
            ],
        ),
    })

    # k8s_12 (CONTROL): automountServiceAccountToken false blocks RBAC
    s.append({
        "meta": _meta(
            "k8s_12", "k8s", "Control: Disabled SA Token Automount Blocks RBAC Path", False,
            ["k8s_rbac"], "Deployment disables automountServiceAccountToken preventing use of secrets ClusterRole.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("quiet-sa", "locked", automount=False),
                _k8s_svc("quiet-lb", "locked", {"app": "quiet"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("quiet-web", "locked", {"app": "quiet"}, "quiet-sa", 8443, automount=False),
                _k8s_deploy("quiet-api", "locked", {"app": "quiet-api"}, "default", 8080, automount=False),
                _k8s_role("secrets-reader", None, [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], cluster=True),
                _k8s_binding("quiet-crb", None, "secrets-reader", [{"kind": "ServiceAccount", "name": "quiet-sa", "namespace": "locked"}], role_kind="ClusterRole", cluster=True),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_secrets", "k8s:resource:cluster/secrets", "Cluster Secrets", "secrets")],
            [_flow("f_web_api", "network", "k8s:deploy:locked/quiet-web", "k8s:deploy:locked/quiet-api", protocol="TCP", port=8080, description="Web calls quiet API")],
        ),
    })

    return s


def build_hybrid_scenarios() -> list[dict[str, Any]]:
    s: list[dict[str, Any]] = []

    # hybrid_01: K8s LB -> frontend -> worker -> IRSA -> PassRole -> AWS Admin
    s.append({
        "meta": _meta(
            "hybrid_01", "hybrid", "EKS Default-Allow Lateral Pivot to AWS IRSA Admin", True,
            ["k8s_net", "cross_cloud", "aws_iam"], "Flagship cross-layer attack: Internet -> K8s frontend -> default-allow worker -> AWS IRSA -> PassRole -> admin.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("worker-irsa", "shop", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/eks_worker_role"}),
                _k8s_svc("frontend-lb", "shop", {"app": "frontend"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("frontend", "shop", {"app": "frontend"}, "default", 8443),
                _k8s_deploy("backend", "shop", {"app": "backend"}, "default", 8080),
                _k8s_deploy("worker", "shop", {"app": "worker"}, "worker-irsa", 9000),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("eks_worker_role", _trust_irsa("111122223333", "shop", "worker-irsa")),
                _aws_iam_role("prod_admin_role", _trust_public_or_service(["arn:aws:iam::111122223333:role/eks_worker_role"])),
                _aws_iam_policy("worker_pol", [
                    {"Sid": "PassAny", "Effect": "Allow", "Action": ["iam:PassRole"], "Resource": ["*"]},
                    {"Sid": "ReadUploads", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-uploads/*"]},
                ]),
                _aws_iam_policy("admin_pol", [{"Sid": "All", "Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]),
                _aws_attach("worker_a", "eks_worker_role", "worker_pol"),
                _aws_attach("admin_a", "prod_admin_role", "admin_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_aws_admin", "aws:resource:*", "AWS Prod Admin", "admin")],
            [
                _flow("f_fe_be", "network", "k8s:deploy:shop/frontend", "k8s:deploy:shop/backend", protocol="TCP", port=8080, description="Frontend calls backend"),
                _flow("f_worker_s3", "iam", "aws:iam_role:eks_worker_role", "aws:resource:arn:aws:s3:::acme-uploads/*", action="s3:GetObject", description="Worker reads uploads bucket"),
            ],
        ),
    })

    # hybrid_02: K8s LB -> frontend -> worker -> GKE Workload Identity -> TokenCreator -> GCP Owner
    s.append({
        "meta": _meta(
            "hybrid_02", "hybrid", "GKE Workload Identity Lateral Pivot to GCP Owner", True,
            ["k8s_net", "cross_cloud", "gcp_iam"], "Flagship GKE attack: Internet -> K8s frontend -> worker -> Workload Identity -> TokenCreator -> GCP prod owner.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("sync-ksa", "data", annotations={"iam.gke.io/gcp-service-account": "sync-sa@acme-prod.iam.gserviceaccount.com"}),
                _k8s_svc("portal-lb", "data", {"app": "portal"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("portal", "data", {"app": "portal"}, "default", 8443),
                _k8s_deploy("api", "data", {"app": "api"}, "default", 8080),
                _k8s_deploy("sync-worker", "data", {"app": "sync"}, "sync-ksa", 9001),
            ]),
            "main.tf": "\n".join([
                _gcp_sa("sync_sa", "sync-sa", "acme-prod"),
                _gcp_sa("admin_sa", "admin-sa", "acme-prod"),
                _gcp_iam_member("sync_impersonate", "acme-prod", "roles/iam.serviceAccountTokenCreator", "serviceAccount:sync-sa@acme-prod.iam.gserviceaccount.com"),
                _gcp_iam_member("admin_owner", "acme-prod", "roles/owner", "serviceAccount:admin-sa@acme-prod.iam.gserviceaccount.com"),
                _gcp_iam_member("sync_obj", "acme-prod", "roles/storage.objectViewer", "serviceAccount:sync-sa@acme-prod.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_gcp_prod", "gcp:project:acme-prod", "GCP Prod Project", "admin")],
            [
                _flow("f_portal_api", "network", "k8s:deploy:data/portal", "k8s:deploy:data/api", protocol="TCP", port=8080, description="Portal talks to API"),
                _flow("f_sync_read", "iam", "gcp:sa:sync-sa@acme-prod.iam.gserviceaccount.com", "gcp:project:acme-prod", action="roles/storage.objectViewer", description="Sync reads GCS bucket"),
            ],
        ),
    })

    # hybrid_03: Direct EKS IRSA pod with AssumeRole chain
    s.append({
        "meta": _meta(
            "hybrid_03", "hybrid", "Direct EKS IRSA Pod to Two-Hop AWS SecretsManager", True,
            ["k8s_workload", "cross_cloud", "aws_iam"], "LoadBalancer pod directly mounts IRSA SA able to assume prod_db_role reading SecretsManager.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("orders-sa", "orders", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/orders_eks_role"}),
                _k8s_svc("orders-lb", "orders", {"app": "orders"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("orders-api", "orders", {"app": "orders"}, "orders-sa", 8443),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("orders_eks_role", _trust_irsa("111122223333", "orders", "orders-sa")),
                _aws_iam_role("prod_db_role", _trust_public_or_service(["arn:aws:iam::111122223333:role/orders_eks_role"])),
                _aws_iam_policy("orders_pol", [
                    {"Sid": "AssumeDb", "Effect": "Allow", "Action": ["sts:AssumeRole"], "Resource": ["arn:aws:iam::111122223333:role/prod_db_role"]},
                    {"Sid": "OrderEvents", "Effect": "Allow", "Action": ["sqs:SendMessage"], "Resource": ["arn:aws:sqs:us-east-1:111122223333:orders"]},
                ]),
                _aws_iam_policy("prod_db_pol", [
                    {"Sid": "Secrets", "Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": ["arn:aws:secretsmanager:us-east-1:111122223333:secret:orders-db"]},
                ]),
                _aws_attach("orders_a", "orders_eks_role", "orders_pol"),
                _aws_attach("prod_db_a", "prod_db_role", "prod_db_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_secret", "aws:resource:arn:aws:secretsmanager:us-east-1:111122223333:secret:orders-db", "Orders DB Secret", "secrets")],
            [_flow("f_orders_sqs", "iam", "aws:iam_role:orders_eks_role", "aws:resource:arn:aws:sqs:us-east-1:111122223333:orders", action="sqs:SendMessage", description="Publish order events")],
        ),
    })

    # hybrid_04: Dual-cloud K8s cluster bridging both AWS IRSA and GCP Workload Identity
    s.append({
        "meta": _meta(
            "hybrid_04", "hybrid", "Dual-Cloud K8s Cluster Pivot to AWS and GCP", True,
            ["k8s_net", "cross_cloud", "aws_iam", "gcp_iam"], "Unisolated cluster lets public gateway reach both AWS IRSA worker and GCP WI worker.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("aws-sync-sa", "mesh", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/mesh_aws_role"}),
                _k8s_sa("gcp-sync-sa", "mesh", annotations={"iam.gke.io/gcp-service-account": "mesh-gcp@multi-prod.iam.gserviceaccount.com"}),
                _k8s_svc("gw-lb", "mesh", {"app": "gw"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("gateway", "mesh", {"app": "gw"}, "default", 8443),
                _k8s_deploy("aws-sync", "mesh", {"app": "aws-sync"}, "aws-sync-sa", 8080),
                _k8s_deploy("gcp-sync", "mesh", {"app": "gcp-sync"}, "gcp-sync-sa", 8081),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("mesh_aws_role", _trust_irsa("111122223333", "mesh", "aws-sync-sa")),
                _aws_iam_policy("mesh_aws_pol", [
                    {"Sid": "Wildcard", "Effect": "Allow", "Action": ["*"], "Resource": ["*"]},
                    {"Sid": "LegitRead", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::mesh-config/*"]},
                ]),
                _aws_attach("mesh_aws_a", "mesh_aws_role", "mesh_aws_pol"),
                _gcp_sa("mesh_gcp_sa", "mesh-gcp", "multi-prod"),
                _gcp_iam_member("mesh_gcp_owner", "multi-prod", "roles/owner", "serviceAccount:mesh-gcp@multi-prod.iam.gserviceaccount.com"),
                _gcp_iam_member("mesh_gcp_view", "multi-prod", "roles/storage.objectViewer", "serviceAccount:mesh-gcp@multi-prod.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [
                ("cj_aws", "aws:resource:*", "AWS Full Admin", "admin"),
                ("cj_gcp", "gcp:project:multi-prod", "GCP Multi-Prod", "admin"),
            ],
            [
                _flow("f_aws_cfg", "iam", "aws:iam_role:mesh_aws_role", "aws:resource:arn:aws:s3:::mesh-config/*", action="s3:GetObject", description="Read AWS mesh config"),
                _flow("f_gcp_obj", "iam", "gcp:sa:mesh-gcp@multi-prod.iam.gserviceaccount.com", "gcp:project:multi-prod", action="roles/storage.objectViewer", description="Read GCP bucket"),
            ],
        ),
    })

    # hybrid_05: Overbroad NetPol ({}) allowing cross-namespace pivot to AWS IRSA AttachRolePolicy
    s.append({
        "meta": _meta(
            "hybrid_05", "hybrid", "Permissive NetPol Exposing IRSA AttachRolePolicy", True,
            ["k8s_net", "cross_cloud", "aws_iam"], "Empty podSelector NetworkPolicy lets public ingress reach billing SA with AttachRolePolicy.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("billing-irsa", "billing", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/billing_eks_role"}),
                _k8s_svc("web-lb", "public", {"app": "web"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("web", "public", {"app": "web"}, "default", 8080),
                _k8s_deploy("billing-svc", "billing", {"app": "billing"}, "billing-irsa", 8080),
                _k8s_netpol("billing-allow-all", "billing", {"app": "billing"}, ingress=[{"from": [{"podSelector": {}}]}]),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("billing_eks_role", _trust_irsa("111122223333", "billing", "billing-irsa")),
                _aws_iam_policy("billing_pol", [
                    {"Sid": "Attach", "Effect": "Allow", "Action": ["iam:AttachRolePolicy"], "Resource": ["*"]},
                    {"Sid": "PutInv", "Effect": "Allow", "Action": ["s3:PutObject"], "Resource": ["arn:aws:s3:::acme-invoices/*"]},
                ]),
                _aws_attach("billing_a", "billing_eks_role", "billing_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "AWS Admin", "admin")],
            [_flow("f_inv_put", "iam", "aws:iam_role:billing_eks_role", "aws:resource:arn:aws:s3:::acme-invoices/*", action="s3:PutObject", description="Write invoice PDFs")],
        ),
    })

    # hybrid_06: NodePort -> K8s pod -> GCP actAs -> GCP Editor
    s.append({
        "meta": _meta(
            "hybrid_06", "hybrid", "NodePort to GKE Workload Identity actAs Escalation", True,
            ["k8s_net", "cross_cloud", "gcp_iam"], "NodePort service exposes CI helper linked to GCP SA with actAs onto editor project.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("ci-ksa", "ci", annotations={"iam.gke.io/gcp-service-account": "ci-gke@acme-dev.iam.gserviceaccount.com"}),
                _k8s_svc("ci-np", "ci", {"app": "ci"}, 8080, "NodePort", 8080),
                _k8s_deploy("ci-agent", "ci", {"app": "ci"}, "ci-ksa", 8080),
            ]),
            "main.tf": "\n".join([
                _gcp_sa("ci_gke", "ci-gke", "acme-dev"),
                _gcp_iam_member("ci_actas", "acme-dev", "roles/iam.serviceAccountUser", "serviceAccount:ci-gke@acme-dev.iam.gserviceaccount.com"),
                _gcp_iam_member("ci_editor", "acme-dev", "roles/editor", "serviceAccount:ci-gke@acme-dev.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_dev", "gcp:project:acme-dev", "Acme Dev Project", "admin")],
            [_flow("f_ci_sa", "k8s_rbac", "k8s:deploy:ci/ci-agent", "k8s:sa:ci/ci-ksa", description="CI agent uses its K8s SA")],
        ),
    })

    # hybrid_07: K8s default-allow + AWS CreatePolicyVersion
    s.append({
        "meta": _meta(
            "hybrid_07", "hybrid", "EKS Default-Allow to CreatePolicyVersion Escalation", True,
            ["k8s_net", "cross_cloud", "aws_iam"], "Frontend pivots to deployer pod whose IRSA role has iam:CreatePolicyVersion.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("deployer-sa", "cd", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/eks_deployer_role"}),
                _k8s_svc("docs-lb", "cd", {"app": "docs"}, 80, "LoadBalancer", 8080),
                _k8s_deploy("docs", "cd", {"app": "docs"}, "default", 8080),
                _k8s_deploy("deployer", "cd", {"app": "deployer"}, "deployer-sa", 8081),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("eks_deployer_role", _trust_irsa("111122223333", "cd", "deployer-sa")),
                _aws_iam_policy("deployer_pol", [
                    {"Sid": "CreateVer", "Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": ["*"]},
                    {"Sid": "ReadChart", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-helm/*"]},
                ]),
                _aws_attach("deployer_a", "eks_deployer_role", "deployer_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_admin", "aws:resource:*", "AWS Admin", "admin")],
            [_flow("f_helm_read", "iam", "aws:iam_role:eks_deployer_role", "aws:resource:arn:aws:s3:::acme-helm/*", action="s3:GetObject", description="Read Helm charts")],
        ),
    })

    # hybrid_08: K8s + GCP cross-project SA escalation
    s.append({
        "meta": _meta(
            "hybrid_08", "hybrid", "GKE Staging Pod Cross-Project Pivot to Prod GCP", True,
            ["k8s_net", "cross_cloud", "gcp_iam"], "Public staging pod reaches sync SA bound as roles/owner in prod-core project.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("etl-ksa", "staging", annotations={"iam.gke.io/gcp-service-account": "etl-stg@stg-core.iam.gserviceaccount.com"}),
                _k8s_svc("stg-lb", "staging", {"app": "stg-web"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("stg-web", "staging", {"app": "stg-web"}, "default", 8443),
                _k8s_deploy("etl", "staging", {"app": "etl"}, "etl-ksa", 9090),
            ]),
            "main.tf": "\n".join([
                _gcp_sa("etl_stg", "etl-stg", "stg-core"),
                _gcp_iam_member("cross_prod_owner", "prod-core", "roles/owner", "serviceAccount:etl-stg@stg-core.iam.gserviceaccount.com"),
                _gcp_iam_member("stg_logs", "stg-core", "roles/logging.logWriter", "serviceAccount:etl-stg@stg-core.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_prod_core", "gcp:project:prod-core", "Prod Core GCP Project", "admin")],
            [_flow("f_stg_logs", "iam", "gcp:sa:etl-stg@stg-core.iam.gserviceaccount.com", "gcp:project:stg-core", action="roles/logging.logWriter", description="ETL writes staging logs")],
        ),
    })

    # hybrid_09: Dual exposure: K8s LB + AWS public DB SG 5432
    s.append({
        "meta": _meta(
            "hybrid_09", "hybrid", "EKS Workload Plus Public RDS Security Group", True,
            ["k8s_net", "aws_net", "cross_cloud", "aws_iam"], "Combined K8s-to-IRSA path and public 0.0.0.0/0 TCP 5432 on backing RDS SG.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("report-sa", "bi", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/bi_report_role"}),
                _k8s_svc("bi-lb", "bi", {"app": "bi"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("bi-web", "bi", {"app": "bi"}, "report-sa", 8443),
            ]),
            "main.tf": "\n".join([
                _aws_vpc_block("bi_vpc", "10.70.0.0/16"),
                'resource "aws_security_group" "bi_rds_sg" {\n'
                '  name   = "bi_rds_sg"\n'
                '  vpc_id = aws_vpc.bi_vpc.id\n'
                + _sg_rule("ingress", 5432, 5432, "tcp", cidrs=["0.0.0.0/0"])
                + "}\n",
                _aws_iam_role("bi_report_role", _trust_irsa("111122223333", "bi", "report-sa")),
                _aws_iam_policy("bi_pol", [
                    {"Sid": "SecretsStar", "Effect": "Allow", "Action": ["secretsmanager:*"], "Resource": ["*"]},
                    {"Sid": "ReportsRead", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-bi/*"]},
                ]),
                _aws_attach("bi_a", "bi_report_role", "bi_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [
                ("cj_rds", "aws:sg:bi_rds_sg", "BI RDS Security Group", "database"),
                ("cj_aws", "aws:resource:*", "AWS Secrets Star", "secrets"),
            ],
            [_flow("f_bi_s3", "iam", "aws:iam_role:bi_report_role", "aws:resource:arn:aws:s3:::acme-bi/*", action="s3:GetObject", description="Read BI exports")],
        ),
    })

    # hybrid_10: K8s RBAC secrets + GCP Workload Identity storage.admin
    s.append({
        "meta": _meta(
            "hybrid_10", "hybrid", "GKE Pod with ClusterRole Secrets and GCP TokenCreator", True,
            ["k8s_rbac", "cross_cloud", "gcp_iam"], "Publicly exposed pod combines K8s ClusterRole secrets read with GKE WI TokenCreator pivot.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("dual-ksa", "apps", annotations={"iam.gke.io/gcp-service-account": "dual-sa@acme-cloud.iam.gserviceaccount.com"}),
                _k8s_svc("dual-lb", "apps", {"app": "dual"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("dual-app", "apps", {"app": "dual"}, "dual-ksa", 8443),
                _k8s_role("k8s-sec-all", None, [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}], cluster=True),
                _k8s_binding("dual-sec-crb", None, "k8s-sec-all", [{"kind": "ServiceAccount", "name": "dual-ksa", "namespace": "apps"}], role_kind="ClusterRole", cluster=True),
            ]),
            "main.tf": "\n".join([
                _gcp_sa("dual_sa", "dual-sa", "acme-cloud"),
                _gcp_iam_member("dual_tok", "acme-cloud", "roles/iam.serviceAccountTokenCreator", "serviceAccount:dual-sa@acme-cloud.iam.gserviceaccount.com"),
                _gcp_iam_member("dual_own", "acme-cloud", "roles/editor", "serviceAccount:dual-sa@acme-cloud.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [
                ("cj_k8s_sec", "k8s:resource:cluster/secrets", "K8s Cluster Secrets", "secrets"),
                ("cj_gcp", "gcp:project:acme-cloud", "GCP Cloud Project", "admin"),
            ],
            [_flow("f_dual_sa", "k8s_rbac", "k8s:deploy:apps/dual-app", "k8s:sa:apps/dual-ksa", description="App mounts own SA")],
        ),
    })

    # hybrid_11 (CONTROL): Hardened EKS + NetworkPolicy + scoped IRSA
    s.append({
        "meta": _meta(
            "hybrid_11", "hybrid", "Control: Hardened EKS with NetPol and Scoped IRSA", False,
            ["k8s_net", "cross_cloud", "aws_iam"], "Frontend cannot reach worker (isolated NetPol), and worker IRSA allows only s3:GetObject on app bucket.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("safe-worker-irsa", "shop-safe", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/safe_worker_role"}),
                _k8s_svc("safe-fe-lb", "shop-safe", {"app": "frontend"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("frontend", "shop-safe", {"app": "frontend"}, "default", 8443, automount=False),
                _k8s_deploy("backend", "shop-safe", {"app": "backend"}, "default", 8080, automount=False),
                _k8s_deploy("worker", "shop-safe", {"app": "worker"}, "safe-worker-irsa", 9000),
                _k8s_netpol("be-from-fe", "shop-safe", {"app": "backend"}, ingress=[
                    {"from": [{"podSelector": {"matchLabels": {"app": "frontend"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}
                ]),
                _k8s_netpol("worker-from-be", "shop-safe", {"app": "worker"}, ingress=[
                    {"from": [{"podSelector": {"matchLabels": {"app": "backend"}}}], "ports": [{"protocol": "TCP", "port": 9000}]}
                ]),
            ]),
            "main.tf": "\n".join([
                _aws_iam_role("safe_worker_role", _trust_irsa("111122223333", "shop-safe", "safe-worker-irsa")),
                _aws_iam_policy("safe_worker_pol", [
                    {"Sid": "ScopedRead", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-safe-data/*"]},
                ]),
                _aws_attach("safe_worker_a", "safe_worker_role", "safe_worker_pol"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_aws", "aws:resource:*", "AWS Full Admin", "admin")],
            [
                _flow("f_fe_be", "network", "k8s:deploy:shop-safe/frontend", "k8s:deploy:shop-safe/backend", protocol="TCP", port=8080, description="Frontend calls backend"),
                _flow("f_worker_s3", "iam", "aws:iam_role:safe_worker_role", "aws:resource:arn:aws:s3:::acme-safe-data/*", action="s3:GetObject", description="Worker reads scoped S3 bucket"),
            ],
        ),
    })

    # hybrid_12 (CONTROL): Hardened GKE + automount false + least-privilege GCP SA
    s.append({
        "meta": _meta(
            "hybrid_12", "hybrid", "Control: Hardened GKE Workload Identity Least Privilege", False,
            ["k8s_net", "cross_cloud", "gcp_iam"], "Workload Identity SA holds only storage.objectViewer and portal isolates worker via NetworkPolicy.",
        ),
        "files": {
            "k8s.yaml": _k8s_docs([
                _k8s_sa("safe-gke-sa", "data-safe", annotations={"iam.gke.io/gcp-service-account": "safe-reader@safe-gcp.iam.gserviceaccount.com"}),
                _k8s_svc("safe-portal-lb", "data-safe", {"app": "portal"}, 443, "LoadBalancer", 8443),
                _k8s_deploy("portal", "data-safe", {"app": "portal"}, "default", 8443, automount=False),
                _k8s_deploy("reader", "data-safe", {"app": "reader"}, "safe-gke-sa", 8080),
                _k8s_netpol("reader-deny-portal", "data-safe", {"app": "reader"}, ingress=[
                    {"from": [{"podSelector": {"matchLabels": {"app": "batch-internal"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}
                ]),
            ]),
            "main.tf": "\n".join([
                _gcp_sa("safe_reader", "safe-reader", "safe-gcp"),
                _gcp_iam_member("safe_obj_view", "safe-gcp", "roles/storage.objectViewer", "serviceAccount:safe-reader@safe-gcp.iam.gserviceaccount.com"),
            ]),
        },
        "policy": _policy(
            [("ep_inet", "external:internet", "Public Internet")],
            [("cj_gcp", "gcp:project:safe-gcp", "Safe GCP Project", "admin")],
            [_flow("f_safe_gcp_read", "iam", "gcp:sa:safe-reader@safe-gcp.iam.gserviceaccount.com", "gcp:project:safe-gcp", action="roles/storage.objectViewer", description="Scoped GCS read")],
        ),
    })

    return s


def generate_all() -> int:
    if SCENARIOS_DIR.exists():
        shutil.rmtree(SCENARIOS_DIR)
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)

    all_scenarios = (
        build_aws_scenarios()
        + build_gcp_scenarios()
        + build_k8s_scenarios()
        + build_hybrid_scenarios()
    )

    for sc in all_scenarios:
        sid = sc["meta"]["id"]
        out_dir = SCENARIOS_DIR / sid
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "metadata.yaml").write_text(
            yaml.safe_dump(sc["meta"], sort_keys=False), encoding="utf-8"
        )
        (out_dir / "expected_flows.yaml").write_text(
            yaml.safe_dump(sc["policy"], sort_keys=False), encoding="utf-8"
        )
        for fname, content in sc["files"].items():
            (out_dir / fname).write_text(content, encoding="utf-8")

    return len(all_scenarios)


if __name__ == "__main__":
    count = generate_all()
    print(f"Generated {count} benchmark scenarios in {SCENARIOS_DIR}")
