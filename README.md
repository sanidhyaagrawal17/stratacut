# StrataCut

**Multi-Cloud IaC (AWS + GCP Terraform) & Kubernetes Cross-Layer Policy Verifier and Deterministic Least-Privilege Patch Synthesizer.**

StrataCut parses AWS/GCP Terraform HCL2 (`python-hcl2`), Kubernetes manifests (`Deployments`, `Services`, `RBAC`, `NetworkPolicy`), and declared `expected_flows.yaml` completely offline at $0 cloud cost into a unified NetworkX attack-surface graph. It proves multi-hop lateral-movement and privilege-escalation reachability from untrusted entrypoints to crown jewels, then synthesizes syntactically valid `.tf`/`.yaml` least-privilege patches verified via **closed-loop re-parse** with a strict **100% zero-regression invariant** on legitimate application traffic.

---

## Architecture

```
Terraform (.tf) + Kubernetes (.yaml) + expected_flows.yaml
        │
        ▼
  parsers/      → Safe HCL2 / YAML ingestion (size, alias-bomb & recursion guards) → Pydantic v2 IR
        │
        ▼
  graph/        → Unified NetworkX DiGraph (AWS/GCP IAM precedence & escalation, CIDR/firewall, K8s RBAC/NetPol, IRSA/WI bridges)
        │
        ▼
  verifier/     → Multi-hop attack paths, quantitative blast-radius score (0–100), expected-flow verification
        │
        ├── baselines/single_file_linter.py  (per-resource static ablation baseline)
        ▼
  synthesizer/  → Deterministic IAM, Network & K8s patches → closed-loop re-parse & backtracking
        │
        ▼
  db/ + api/    → 8-table PostgreSQL 16 / SQLAlchemy 2.0 + Alembic + hardened FastAPI + zero-build UI
```

---

## Verified Benchmark Results (48 Synthetic Multi-Cloud Scenarios)

Evaluated across 48 reproducible scenarios (`aws`, `gcp`, `k8s`, `hybrid`: 40 vulnerable, 8 hardened controls) in `benchmarks/results/ablation_summary.csv`:

| Metric | Single-File Linter Baseline | StrataCut Graph Verifier + Synthesizer |
| :--- | :---: | :---: |
| Vulnerable Scenarios Detected (TP) | 38 / 40 | **39 / 40** |
| Clean Controls Flagged (FP) | 3 / 8 | **0 / 8** |
| Multi-Hop Attack Paths Detected | 0 | **111** |
| Attack Paths (Before → After Patch) | — | **124 → 4 (96.8% eliminated)** |
| Mean Blast-Radius Reduction | — | **96.6%** (`96.56%`) |
| Legitimate `expected_flows` Preserved | — | **100.0%** |
| End-to-End Median / p95 Latency | — | **75.5 ms** / **265.4 ms** |

---

## Key Features

- **Cross-Layer Policy Semantics:** Models AWS IAM (`Explicit Deny > Explicit Allow > Default Deny`, wildcards, `iam:PassRole`, `sts:AssumeRole`, `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`), GCP IAM (`roles/owner`, `roles/editor`, `actAs`, `allUsers`, cross-project bindings), CIDR/port firewall reachability, Kubernetes `NetworkPolicy` isolation, pod security flags, and K8s-to-cloud identity bridges (IRSA / Workload Identity).
- **Zero-Regression Patch Synthesis:** Re-parses every candidate Terraform/YAML patch into a fresh graph and automatically backtracks any candidate that breaks a declared `expected_flow` or fails to reduce risk.
- **Hardened FastAPI + PostgreSQL 16 Backend:** Normalized 8-table schema (`scans`, `iac_artifacts`, `graph_nodes`, `graph_edges`, `findings`, `attack_paths`, `synthesized_patches`, `verification_runs`) with Alembic migrations, `pg_advisory_xact_lock` multi-replica boot guard, SQLite WAL fallback, 7 HTTP security headers, body/rate limits, and optional `STRATACUT_API_KEY` enforcement.
- **Zero-Build Interactive UI:** Vanilla HTML/CSS/ES module workspace (`ui/`) with light/dark `color-scheme` support, searchable scenario rail, interactive cross-layer SVG attack graph with path isolation and pinned node inspection, resizable drawer, numbered unified HCL/YAML diffs with copy & backtracked-candidate disclosures, and native `<dialog>` custom-bundle uploader.
- **Production Container & Kubernetes Manifests:** Multi-stage non-root `Dockerfile` (`uid=10001`, read-only rootfs, `cap_drop: ALL`), `docker-compose.yml` (`postgres:16-alpine`), and hardened `deploy/k8s/` manifests (liveness/readiness probes, `HPA`, `automountServiceAccountToken: false`, and dogfooded `NetworkPolicy`).

---

## Quickstart (Python 3.12+)

```bash
# Create virtual environment and install in editable mode
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Run the full test suite (114 tests) and vulnerability audit
pytest -q
pip-audit --skip-editable
```

## CLI Usage

```bash
# Scan a directory of Terraform + Kubernetes manifests (add --json for JSON output)
stratacut scan benchmarks/scenarios/hybrid_01

# Synthesize zero-regression least-privilege patches (add --write to apply on disk)
stratacut synthesize benchmarks/scenarios/hybrid_01

# Start FastAPI server + minimalist UI at http://127.0.0.1:8000/
stratacut serve --host 127.0.0.1 --port 8000
```

## Docker Compose & Kubernetes

```bash
# Run API + PostgreSQL 16 via Docker Compose
docker compose -f deploy/docker-compose.yml up --build

# Validate and apply hardened Kubernetes manifests
kubectl apply --validate=strict -f deploy/k8s/
```

## REST API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe (verifies database schema & connectivity) |
| `GET` | `/api/scenarios` | List benchmark scenarios from `benchmarks/scenarios/` |
| `POST` | `/api/scans` | Scan & persist a custom IaC bundle (`{name, files}`) |
| `POST` | `/api/scans/scenario/{id}` | Scan & persist a benchmark scenario |
| `GET` | `/api/scans` | List recent scans |
| `GET` | `/api/scans/{id}/graph` | Fetch nodes, edges, and attack paths |
| `GET` | `/api/scans/{id}/findings` | Fetch metrics, findings, and expected-flow results |
| `POST` | `/api/scans/{id}/synthesize` | Run closed-loop synthesis and persist patches + verification run |

## Reproducing the Benchmark Ablation

```bash
# Regenerate all 48 synthetic scenarios (idempotent)
python benchmarks/generate_scenarios.py

# Run 3-baseline ablation and write results to benchmarks/results/
python benchmarks/run_benchmark.py

# Dogfood self-scan on deploy/k8s/*.yaml
pytest tests/test_self_scan.py -q
```

## Quick Verification Output

Summary from `benchmarks/results/ablation_summary.csv` across all 48 synthetic scenarios:

| Group | Scenarios | Graph TP / Vuln | Graph FP / Ctrl | Multi-Hop Paths | Paths (Before → After) | Mean Blast-Radius Reduction | Expected Flows Preserved | Median / p95 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `aws` | 12 | 10 / 10 | 0 / 2 | 24 | 28 → 0 | 100.0% | 100.0% | 76.76 ms / 126.81 ms |
| `gcp` | 12 | 10 / 10 | 0 / 2 | 18 | 26 → 0 | 100.0% | 100.0% | 51.69 ms / 83.27 ms |
| `k8s` | 12 | 10 / 10 | 0 / 2 | 14 | 14 → 0 | 100.0% | 100.0% | 62.05 ms / 162.38 ms |
| `hybrid` | 12 | 9 / 10 | 0 / 2 | 55 | 56 → 4 | 85.09% | 100.0% | 127.27 ms / 318.62 ms |
| **ALL** | **48** | **39 / 40** | **0 / 8** | **111** | **124 → 4** | **96.56%** | **100.0%** | **75.5 ms / 265.35 ms** |

