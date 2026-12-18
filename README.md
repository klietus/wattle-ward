# Wattle Ward

[![CI — Lint, Typecheck, Tests & Container](https://github.com/klietus/wattle-ward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/klietus/wattle-ward/actions/workflows/ci.yml)
[![Security Scanning](https://github.com/klietus/wattle-ward/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/klietus/wattle-ward/actions/workflows/security.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![Typechecked mypy strict](https://img.shields.io/badge/mypy-strict-2A6DB2)
![Linter ruff](https://img.shields.io/badge/lint-ruff-D7FF64?labelColor=261230)

**Agentic Vulnerability Triage, Reproduction, and Deterministic Mitigation Platform** implemented in Python 3.12.

Wattle Ward enforces a strict **Neuro-Symbolic Separation of Concerns** and **Operational Asymmetry**:
- **Hard to Roll Forward**: Calibrated feed decision gates (with [Jev System One](docs/providers.md#2-calibrated-decision-model-providers-calibrateddecisionmodel--jev) adapter support) → ordered enrichment (`osv_live` + multi-repo AST `code_reachability`) → Stage 1 synthesis → Stage 2 virgin cold-boot oracle validation (supporting both **self-hosted snapshot sandboxes** and **SaaS remote staging/preview endpoints**) → lower-environment validation → historical traffic replay ($\le 0.0001\%$ false-positive rate) → shadow observation → content-addressed `EvidenceBundle` → single-use challenge-nonce **Ed25519 HITL attestation token**.
- **Trivial to Roll Back**: Zero-auth atomic rollback executing CAS-verified `rollback_spec` in `<100ms`, bypassing feed debounce/decision gates, retrying across optimistic-lock races, forcing `rolled_back` state, and re-opening exposure alerts.
- **Symbolic Graph as Single Source of Truth**: 13 cleanly separated per-node schemas (one file per node type, including `ApplicationNode` + per-app `EnvironmentNode` staging resolution), executable Node Mutation Matrix, persisted deterministic Reasoning Traces ("Check My Work"), Naked Repro Gate stopgap retirement, CI/CD Canonical Security Corpus regression gating, and pluggable Prometheus/OTLP/StatsD/CloudWatch/Cloud Monitoring telemetry.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Feeds["External Signals (HMAC Webhooks)"]
        F1["CVE / SAST / Bounty"]
        F2["GitHub PRs / Deployments / Docs / Jira"]
    end

    subgraph Gate["Calibrated Feed Gate"]
        G1["Validate + 2-Tier Dedup + Debounce"]
        G2["Jev System One / Rule Model"]
        G1 --> G2
    end

    subgraph Core["Deterministic Control Plane (wattle-ward-core)"]
        SG["Symbolic Graph (13 Node Types) + Mutation Matrix + Outbox"]
        FQ["FIFO FactQueue + Flat-Storage Symbolic Rules Engine (Dry-Run + Shadow)"]
        CAS["WORM Content-Addressed Artifact Store (SHA-256)"]
        ENR["Ordered Enrichment: OSV Live -> AST Code Reachability"]
        S2["Stage 2 Virgin Cold-Boot Oracle Validation"]
        HITL["Ed25519 Single-Use Nonce HITL Gate (Controls & Rules)"]
        NRG["Naked Repro Gate & CI Regression Corpus"]
        RB["Zero-Auth Atomic Rollback (<100ms, Bypasses Gates & Queue)"]
    end

    subgraph Neural["Unprivileged Neural / Probabilistic Plane"]
        SYN["SynthesisAgent -> repro.sh + OracleSpec"]
        DEF["DefenseAgent -> WAF/Envoy Rule + rollback_spec"]
        REM["RemediationAgent -> Minimal-Churn Patch"]
    end

    subgraph Surfaces["Execution, Edge & Observability"]
        SBX["Ephemeral Sandbox (Self-Hosted or SaaS Staging Allowlist)"]
        EDGE["Edge Enforcer (Shadow -> Enforced)"]
        OBS["Prometheus /metrics, OTLP, StatsD, MCP (readonly/full)"]
    end

    F1 --> G1
    F2 --> G1
    G2 -->|"Route / Escalate"| SG
    SG --> ENR
    ENR -->|"Validated + In-Use"| SYN
    SYN --> SBX
    SBX --> S2
    S2 -->|"Confirmed"| DEF
    DEF -->|"FP <= 0.0001% + Shadow"| HITL
    HITL -->|"Signed Ed25519 Token"| EDGE
    EDGE -.->|"5xx / p99 Breach or Operator"| RB
    RB -->|"Instant Unbind"| EDGE
    SG --> REM
    REM --> NRG
    S2 --> CAS
    SG --> OBS
    RB --> OBS
```

### Package Dependency DAG (Enforced by AST Boundary Tests)

```mermaid
flowchart TB
    LOCAL["wattle-ward-local (SQLite + FIFO Queue, Flat Rules, CAS, Ed25519, Jev, OSV, AST/GitHub Reachability, SaaS Sandbox, LLM, Telemetry)"]
    AWS["wattle-ward-aws (Neptune, DynamoDB, SQS FIFO, S3 Rules & Lock, EventBridge, Firecracker, KMS, WAFv2, CloudWatch)"]
    GCP["wattle-ward-gcp (Spanner, Firestore, Pub/Sub Ordered, GCS Rules & WORM, gVisor, Cloud KMS, Cloud Armor, Monitoring)"]
    CONTRACTS["wattle-ward-contracts (16 Reusable Port Contract Suites)"]
    RUNTIME["wattle-ward-runtime (FastAPI, FastMCP 15/26 Tools, CLI, ProviderRegistry via entry_points)"]
    CORE["wattle-ward-core (PURE PYTHON: pydantic + uuid6 ONLY)"]

    LOCAL --> CORE
    AWS --> CORE
    GCP --> CORE
    CONTRACTS --> CORE
    RUNTIME --> CORE
    RUNTIME -.->|"entry_points discovery only"| LOCAL
    RUNTIME -.->|"entry_points discovery only"| AWS
    RUNTIME -.->|"entry_points discovery only"| GCP
```

---

## Quickstart & Live Demo Output

```bash
# Local (uv)
uv sync --all-packages
uv run wattle-ward demo
uv run wattle-ward serve --host 127.0.0.1 --port 8000
uv run wattle-ward mcp --mode readonly --transport stdio

# Docker (single multi-entrypoint image)
docker build -t wattle-ward:local .
docker run --rm wattle-ward:local demo
docker compose up -d api
curl -sf http://localhost:8000/healthz
curl -sf http://localhost:8000/metrics

# Live Interactive Showcase Stack (Wattle Ward + Staging Target + Prometheus)
docker compose -f docker-compose.demo.yml up --build
python3 demo/run_live_demo.py
```

Running `uv run wattle-ward demo` executes the full deterministic lifecycle end-to-end (calibrated feed gate → CVE enrichment → Stage 1 synthesis & Stage 2 virgin cold-boot verification → replay FP check & shadow bundle → Ed25519 HITL enforcement → remediation → Naked Repro stopgap retirement → CI regression gate):

```json
{
  "status": "ok",
  "vulnerability_id": "vuln:VULN-2026-0812",
  "gate_action": "escalate",
  "enrichment_status": "validated",
  "repro_status_confirmed": "confirmed",
  "evidence_bundle_id": "sha256:c3b61d6045e809ea9874a98c62dc0ec163205456b38ca61ca72012a9593621ae",
  "enforced_control_id": "ctrl:vuln:VULN-2026-0812:491a3b6d",
  "remediation_ready": true,
  "naked_repro_retired_controls": [
    "ctrl:vuln:VULN-2026-0812:491a3b6d"
  ],
  "regression_gate_passed": true
}
```

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/installation.md`](docs/installation.md) | `uv` workspace setup, selective package installs (`[local\|aws\|gcp]`), single-image Docker & Compose hosting, Claude MCP setup |
| [`docs/configuration.md`](docs/configuration.md) | Complete `WATTLE_*` environment variable reference, per-port backend selection, Jev config, `FeedGateCalibration`, SaaS staging target config, LLM & telemetry config, AWS/GCP config models |
| [`docs/architecture.md`](docs/architecture.md) | 6-package dependency DAG, Self-Hosted Snapshot vs. SaaS Remote Staging topologies, 13 per-node schemas (`ApplicationNode` + multi-app `EnvironmentNode`) + upcasters, Mutation Matrix, concurrency & outbox guarantees |
| [`docs/providers.md`](docs/providers.md) | All 19 `Protocol` ports (including `FactQueue` & flat-storage `RuleSetProvider`), Local/AWS/GCP matrix, Jev wire contract, Live OSV & Code Reachability Enrichment, Pluggable Metrics & Telemetry Providers (`prometheus`/`otlp`/`statsd`/`cloudwatch`/`gcp`), SaaS staging runner & typed LLM agents, writing & contract-testing custom providers |
| [`docs/workflows.md`](docs/workflows.md) | All 8 deterministic workflows (Feed Gate, Intake & Enrichment, Two-Stage Verification, Mitigation & HITL, Code Remediation, Naked Repro & CI Regression Gate, Zero-Auth Rollback, Causal FIFO Reconciliation & Governed Rules) + reactive bus subscriptions |
| [`docs/rules-engine-design.md`](docs/rules-engine-design.md) | Design & architecture for typed Fact Contracts, partitioned FIFO Fact Queue, deterministic Symbolic Reconciler, flat-storage versioned/promotable/rollbackable Rule Packs, Rule Designer, side-effect-free Live-Graph Dry-Run Evaluator, and 11 rule MCP tools |
| [`docs/use-cases.md`](docs/use-cases.md) | End-to-end operational scenarios with concrete HTTP, CLI, and MCP (`readonly` & `full`) examples |
| [`docs/system-design.md`](docs/system-design.md) | Source technical specification & cloud reference architectures (AWS Option A & GCP Option B) |
| [`AGENTS.md`](AGENTS.md) | Engineering handbook & strict architectural invariants for contributors and AI coding agents |

---

## Workspace Structure (`uv` Monorepo)

| Package | Role |
|---|---|
| `packages/wattle-ward-core` | Pure-Python domain (`pydantic` + `uuid6` only), 13 per-node schema files (`ApplicationNode` + per-app `EnvironmentNode`), Fact Contracts & Rule DSL, canonical hashing, Mutation Matrix, 19 `Protocol` ports, Symbolic Rules Engine (evaluator, designer, live-graph dry-run, FIFO reconciler, Ed25519 + zero-auth rule governance), calibrated feed gates, services, workflows, governance, and watchers |
| `packages/wattle-ward-contracts` | 16 reusable `pytest` port contract test suites for all storage, FIFO fact queue, flat-storage rule set provider, bus, gate-state, decision-model, enrichment, repo-inspector, replay, metrics, telemetry, sandbox, and security adapters |
| `packages/wattle-ward-local` | Local/Docker adapters (SQLite WAL graph/ledger/gate-state/FIFO fact queue, FlatFile rule store, Local WORM CAS, memory bus, subprocess & SaaS staging sandboxes, Ed25519 keys, local & Jev HTTP decision models, live OSV advisory, local AST & remote GitHub code-reachability + draft PR creator, live HTTP corpus traffic replay, typed OpenAI-compatible LLM agents, Prometheus/OTLP/StatsD telemetry & metrics providers) |
| `packages/wattle-ward-aws` | AWS Option A typed configs & `boto3` adapter implementations (Neptune openCypher, DynamoDB ledger/gate-state, SQS FIFO fact queue, S3 flat rule store & Object Lock CAS, EventBridge, Firecracker SSM, KMS, WAFv2, CloudWatch), 100% verified against `wattle-ward-contracts` |
| `packages/wattle-ward-gcp` | GCP Option B typed configs & `google-cloud-*` adapter implementations (Spanner, Firestore ledger/gate-state, Pub/Sub Ordered fact queue, GCS flat rule store & WORM CAS, Pub/Sub bus, gVisor GCE, Cloud KMS, Cloud Armor, Cloud Monitoring), 100% verified against `wattle-ward-contracts` |
| `packages/wattle-ward-runtime` | 12-factor `WattleWardSettings`, entry-point `ProviderRegistry`, DI container, FastAPI API (HMAC webhooks, `/rules/*` designer/dry-run/governance, `/facts/*`, `/metrics`, `/telemetry/snapshot`, `/reachability/dependency`, CI gate, zero-auth mitigation & rule rollbacks), official MCP server (`--mode readonly`: 15 tools \| `--mode full`: 26 tools), and CLI |

---

## Verification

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
