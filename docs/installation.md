# Installation Guide

Wattle Ward is packaged as a Python 3.12+ **`uv` workspace monorepo** with 6 independently installable packages and a single multi-stage Docker image supporting multiple entry points.

---

## Prerequisites

| Mode | Requirements |
|---|---|
| **Local Development (`uv`)** | Python `3.12+`, [`uv`](https://docs.astral.sh/uv/) `0.6+` |
| **Container Hosting (Docker)** | Docker Engine `20.10+` (and Docker Compose v2 for `docker compose`) |
| **Cloud Backends (Optional)** | AWS SDK extra (`wattle-ward-aws[sdk]`) or GCP SDK extra (`wattle-ward-gcp[sdk]`) |

---

## Option 1: Local Workspace Install (`uv`)

Clone the repository and install all 6 workspace packages plus dev tooling (`pytest`, `ruff`, `mypy`):

```bash
git clone git@github.com:klietus/wattle-ward.git
cd wattle-ward
uv sync --all-packages
```

Verify the installation by running the built-in end-to-end demo:

```bash
uv run wattle-ward demo
```

You should see JSON output showing the complete lifecycle (`gate_action`, `enrichment_status: validated`, `repro_status_confirmed: confirmed`, `evidence_bundle_id`, `enforced_control_id`, `remediation_ready: true`, `naked_repro_retired_controls`, and `regression_gate_passed: true`).

---

## Option 2: Selective Package Installation (`pip` / `uv pip`)

Because Wattle Ward enforces clean package separation, you can install only the runtime and the adapter provider(s) you need:

```bash
# Local / SQLite / Docker runtime (includes Jev HTTP adapter & local CVE enrichment)
uv pip install ./packages/wattle-ward-core ./packages/wattle-ward-local ./packages/wattle-ward-runtime

# AWS Option A runtime (with optional boto3 SDK extra)
uv pip install ./packages/wattle-ward-core "./packages/wattle-ward-aws[sdk]" ./packages/wattle-ward-runtime

# GCP Option B runtime (with optional Google Cloud SDK extras)
uv pip install ./packages/wattle-ward-core "./packages/wattle-ward-gcp[sdk]" ./packages/wattle-ward-runtime
```

> **How adapter discovery works**: `wattle-ward-runtime` never hard-imports `local`, `aws`, or `gcp` in Python code. Installing any adapter package automatically registers its provider via Python `entry_points` (`wattle_ward.adapters` and `wattle_ward.enrichment_providers`).

---

## Option 3: Docker Single-Image Hosting

A single multi-stage `Dockerfile` builds a non-root (`uid=10001`) Python 3.12 image with `ENTRYPOINT ["wattle-ward"]` and a persistent `/data` volume.

### Build the Image

```bash
docker build -t wattle-ward:local .
```

### Run Any Operational Entry Point From the Same Image

```bash
# 1. End-to-end local walkthrough (ephemeral, zero external dependencies)
docker run --rm wattle-ward:local demo

# 2. HTTP Control Plane (webhooks, calibrated feed gates, OAuth/JWT AuthN+RBAC, CI gate, AuthN-gated rollback)
docker run -d --name wattle-ward-api \
  -p 8000:8000 \
  -v wattle_data:/data \
  -e WATTLE_ENV=dev \
  wattle-ward:local serve --host 0.0.0.0 --port 8000

# 3. Verify container readiness
curl -sf http://localhost:8000/healthz
curl -sf http://localhost:8000/readyz

# 4. Run the CI/CD Canonical Security Corpus regression gate
docker run --rm -v wattle_data:/data wattle-ward:local \
  regression-gate --service svc:payments-ingress --image img:payments:v1.2.1
```

### Docker Compose

- **Single-container local mode (default)** — runs API, calibrated feed gates, in-process reactive bus, and circuit breaker in one container sharing `wattle_data:/data`:
  ```bash
  docker compose up -d api
  ```
- **Distributed cloud mode (`--profile distributed`)** — scales `worker` and `mcp` separately when backed by a distributed `EventBus` (AWS EventBridge/MSK or GCP Pub/Sub):
  ```bash
  docker compose --profile distributed up -d
  ```

- **Live interactive showcase stack** — launches Wattle Ward, an intentionally vulnerable staging target app, and Prometheus:
  ```bash
  docker compose -f docker-compose.demo.yml up --build
  python3 demo/run_live_demo.py
  ```

---

## Connecting to Claude Code / Claude Desktop (MCP)

Wattle Ward ships with an official MCP server (`MCPServer`) supporting two privilege levels:

- **`--mode readonly` (17 tools)**: Safe for all developers and read-only agents (blast radius, compensating controls, deployment lineage, reasoning traces, posture changelog, unresolved queue, evidence bundle read, AST/GitHub dependency reachability, telemetry snapshot, multi-app environment listing, read-only rule designer, pack inspection, side-effect-free live-graph dry-run evaluation, FIFO fact queue inspection, plus durable agent task & workflow run status inspection).
- **`--mode full` (32 tools)**: For AppSec operators and agent workers (adds `dispatch_enrichment`, `dispatch_reproduction`, `compile_evidence_bundle`, `request_enforcement_token`, `submit_attestation`, instant `abort_mitigation_rollback`, all 6 rule governance tools: `propose_rule_pack`, `validate_rule_pack_proposal`, `deploy_shadow_rule_pack`, `request_rule_promotion_challenge`, Ed25519 `promote_rule_pack`, instant `rollback_rule_pack`, plus async agent task worker tools `claim_agent_task`, `heartbeat_agent_task`, and `report_agent_task_result`).

### Example MCP Client Configuration (`stdio`)

```json
{
  "mcpServers": {
    "wattle-ward": {
      "command": "uv",
      "args": [
        "--directory", "/path/to/wattle-ward",
        "run", "wattle-ward", "mcp",
        "--mode", "readonly",
        "--transport", "stdio"
      ],
      "env": {
        "WATTLE_DATA_DIR": "/path/to/wattle-ward/data"
      }
    }
  }
}
```

Or run MCP over `stdio` directly via Docker sharing the same mounted volume:

```bash
docker run -i --rm -v wattle_data:/data wattle-ward:local mcp --mode readonly --transport stdio
```

---

## Verifying Your Development Environment

Run the full quality gate suite before making changes:

```bash
uv run ruff check packages tests
uv run ruff format --check packages tests
uv run mypy --strict \
  packages/wattle-ward-core/src \
  packages/wattle-ward-local/src \
  packages/wattle-ward-aws/src \
  packages/wattle-ward-gcp/src \
  packages/wattle-ward-runtime/src \
  packages/wattle-ward-contracts/src
uv run pytest -v --cov=wattle_ward_core --cov=wattle_ward_local \
  --cov=wattle_ward_aws --cov=wattle_ward_gcp --cov=wattle_ward_runtime \
  --cov-report=term-missing --cov-fail-under=90
```
