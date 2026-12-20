"""Static validation tests for StrataCut deployment artifacts."""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_DIR = REPO_ROOT / "deploy"
K8S_DIR = DEPLOY_DIR / "k8s"


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} did not parse as a YAML mapping"
    return data


def test_dockerfile_multistage_nonroot_and_healthcheck() -> None:
    content = (DEPLOY_DIR / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [line.strip() for line in content.splitlines() if line.strip().startswith("FROM ")]
    assert len(from_lines) >= 2, "Dockerfile must use a multi-stage build"
    assert "AS builder" in from_lines[0]
    assert "AS runtime" in from_lines[-1]

    # Ensure build-essential is only in the builder stage, not the final runtime stage.
    runtime_stage = content.split("AS runtime", 1)[1]
    assert "build-essential" not in runtime_stage
    assert "USER stratacut" in runtime_stage
    assert "EXPOSE 8000" in runtime_stage
    assert "HEALTHCHECK" in runtime_stage
    assert "http://127.0.0.1:8000/healthz" in runtime_stage
    assert "COPY ui ./ui" in runtime_stage
    assert "COPY benchmarks ./benchmarks" in runtime_stage
    assert "COPY alembic.ini ./" in runtime_stage
    assert "COPY alembic ./alembic" in runtime_stage
    assert "/install/lib/python3.12/site-packages" in runtime_stage
    assert 'STRATACUT_APP_ROOT="/app"' in runtime_stage
    assert 'pip>=26.2' in runtime_stage
    assert 'CMD ["uvicorn", "stratacut.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]' in runtime_stage


def test_postgres_url_normalization_uses_psycopg_v3() -> None:
    from stratacut.db.session import normalize_database_url

    assert normalize_database_url("postgresql://u:p@db:5432/stratacut") == "postgresql+psycopg://u:p@db:5432/stratacut"
    assert normalize_database_url("postgres://u:p@db:5432/stratacut") == "postgresql+psycopg://u:p@db:5432/stratacut"
    assert normalize_database_url("postgresql+psycopg://u:p@db:5432/stratacut") == "postgresql+psycopg://u:p@db:5432/stratacut"
    assert normalize_database_url("sqlite:///./stratacut.db") == "sqlite:///./stratacut.db"


def test_docker_compose_db_and_api_hardening() -> None:
    compose = _load_yaml(DEPLOY_DIR / "docker-compose.yml")
    services = compose["services"]
    assert "db" in services and "api" in services

    db = services["db"]
    assert db["image"].startswith("postgres:16")
    assert "healthcheck" in db
    assert "pg_isready" in " ".join(db["healthcheck"]["test"])
    assert "pgdata" in compose.get("volumes", {})

    api = services["api"]
    assert api["build"]["dockerfile"] == "deploy/Dockerfile"
    assert api["depends_on"]["db"]["condition"] == "service_healthy"
    assert "127.0.0.1:8000:8000" in api["ports"]
    assert api["read_only"] is True
    assert "ALL" in api["cap_drop"]
    assert "no-new-privileges:true" in api["security_opt"]
    assert "${DATABASE_URL:?set DATABASE_URL}" == api["environment"]["DATABASE_URL"]
    assert "${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}" == db["environment"]["POSTGRES_PASSWORD"]
    assert "/healthz" in " ".join(api["healthcheck"]["test"])
    assert "DATABASE_URL" in api["environment"]


def test_k8s_configmap_and_serviceaccount() -> None:
    cm = _load_yaml(K8S_DIR / "configmap.yaml")
    assert cm["kind"] == "ConfigMap"
    assert cm["metadata"]["namespace"] == "stratacut"
    assert cm["data"]["APP_ENV"] == "production"
    assert cm["data"]["LOG_LEVEL"] == "INFO"
    assert cm["data"]["MAX_ATTACK_PATHS"] == "50"

    sa = _load_yaml(K8S_DIR / "serviceaccount.yaml")
    assert sa["kind"] == "ServiceAccount"
    assert sa["metadata"]["name"] == "stratacut-api"
    assert sa["metadata"]["namespace"] == "stratacut"
    assert sa["automountServiceAccountToken"] is False


def test_k8s_deployment_security_probes_and_resources() -> None:
    dep = _load_yaml(K8S_DIR / "deployment.yaml")
    assert dep["kind"] == "Deployment"
    assert dep["metadata"]["name"] == "stratacut-api"
    assert dep["metadata"]["namespace"] == "stratacut"
    assert dep["spec"]["replicas"] == 2

    pod_spec = dep["spec"]["template"]["spec"]
    assert pod_spec["serviceAccountName"] == "stratacut-api"
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["hostNetwork"] is False

    container = pod_spec["containers"][0]
    assert container["ports"][0]["containerPort"] == 8000

    sc = container["securityContext"]
    assert sc["privileged"] is False
    assert sc["runAsNonRoot"] is True
    assert sc["runAsUser"] == 10001
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"]["drop"] == ["ALL"]

    resources = container["resources"]
    assert resources["requests"]["cpu"] == "200m"
    assert resources["requests"]["memory"] == "256Mi"
    assert resources["limits"]["cpu"] == "1000m"
    assert resources["limits"]["memory"] == "1Gi"

    assert container["livenessProbe"]["httpGet"]["path"] == "/healthz"
    assert container["livenessProbe"]["httpGet"]["port"] == 8000
    assert container["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert container["readinessProbe"]["httpGet"]["port"] == 8000

    db_env = next(e for e in container["env"] if e["name"] == "DATABASE_URL")
    assert db_env["valueFrom"]["secretKeyRef"]["name"] == "stratacut-db-secret"


def test_k8s_service_and_hpa() -> None:
    svc = _load_yaml(K8S_DIR / "service.yaml")
    dep = _load_yaml(K8S_DIR / "deployment.yaml")
    assert svc["kind"] == "Service"
    assert svc["metadata"]["namespace"] == "stratacut"
    assert svc["spec"]["type"] == "ClusterIP"
    assert svc["spec"]["selector"] == dep["spec"]["template"]["metadata"]["labels"]
    assert svc["spec"]["ports"][0]["port"] == 8000

    hpa = _load_yaml(K8S_DIR / "hpa.yaml")
    assert hpa["apiVersion"] == "autoscaling/v2"
    assert hpa["kind"] == "HorizontalPodAutoscaler"
    assert hpa["metadata"]["namespace"] == "stratacut"
    assert hpa["spec"]["scaleTargetRef"]["kind"] == "Deployment"
    assert hpa["spec"]["scaleTargetRef"]["name"] == "stratacut-api"
    assert hpa["spec"]["minReplicas"] == 2
    assert hpa["spec"]["maxReplicas"] == 8
    cpu_metric = hpa["spec"]["metrics"][0]
    assert cpu_metric["resource"]["name"] == "cpu"
    assert cpu_metric["resource"]["target"]["averageUtilization"] == 70


def test_k8s_networkpolicy_least_privilege_no_wildcard() -> None:
    raw = (K8S_DIR / "networkpolicy.yaml").read_text(encoding="utf-8")
    assert "0.0.0.0/0" not in raw

    np = _load_yaml(K8S_DIR / "networkpolicy.yaml")
    assert np["kind"] == "NetworkPolicy"
    assert np["metadata"]["name"] == "stratacut-api-netpol"
    assert np["metadata"]["namespace"] == "stratacut"
    assert np["spec"]["podSelector"]["matchLabels"] == {"app": "stratacut-api"}
    assert set(np["spec"]["policyTypes"]) == {"Ingress", "Egress"}

    ingress = np["spec"]["ingress"]
    assert len(ingress) == 1
    assert ingress[0]["from"][0]["podSelector"]["matchLabels"] == {"app": "ingress-gateway"}
    assert ingress[0]["ports"] == [{"protocol": "TCP", "port": 8000}]

    egress = np["spec"]["egress"]
    assert len(egress) == 2
    assert egress[0]["to"][0]["podSelector"]["matchLabels"] == {"app": "postgres"}
    assert egress[0]["ports"] == [{"protocol": "TCP", "port": 5432}]
    dns_ports = {(p["protocol"], p["port"]) for p in egress[1]["ports"]}
    assert dns_ports == {("UDP", 53), ("TCP", 53)}
