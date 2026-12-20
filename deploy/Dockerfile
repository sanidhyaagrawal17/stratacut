# Stage 1: build Python dependencies into /install without leaking compilers into runtime.
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY src ./src

RUN pip install --upgrade "pip>=26.2" && \
    pip install --prefix=/install .

# Stage 2: minimal non-root runtime image.
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/install/bin:${PATH}" \
    PYTHONPATH="/app/src:/install/lib/python3.12/site-packages" \
    STRATACUT_APP_ROOT="/app"

WORKDIR /app

COPY --from=builder /install /install
COPY alembic.ini ./
COPY alembic ./alembic
COPY src ./src
COPY ui ./ui
COPY benchmarks ./benchmarks

RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2" && \
    groupadd --system --gid 10001 stratacut && \
    useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin stratacut && \
    chown -R stratacut:stratacut /app

USER stratacut

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["uvicorn", "stratacut.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
