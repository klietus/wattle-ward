# Wattle Ward

**Agentic Vulnerability Triage, Reproduction, and Deterministic Mitigation Platform** implemented in Python 3.12.

Wattle Ward enforces a strict **Neuro-Symbolic Separation of Concerns** and **Operational Asymmetry**:
- **Hard to Roll Forward**: Calibrated feed decision gates (with [Jev](docs/providers.md#2-calibrated-decision-model-providers-calibrateddecisionmodel--jev) adapter support) → pluggable enrichment workflow providers → Stage 1 synthesis → Stage 2 virgin cold-boot oracle validation (supporting both **self-hosted snapshot sandboxes** and **SaaS remote staging/preview endpoints**) → lower-environment validation → historical traffic replay ($\le 0.0001\%$ false-positive rate) → shadow observation → content-addressed `EvidenceBundle` → single-use challenge-nonce **Ed25519 HITL attestation token**.
- **Trivial to Roll Back**: Zero-auth atomic rollback executing CAS-verified `rollback_spec` in `<100ms`, bypassing feed debounce/decision gates, retrying across optimistic-lock races, forcing `rolled_back` state, and re-opening exposure alerts.
- **Symbolic Graph as Single Source of Truth**: 12 cleanly separated per-node schemas (one file per node type), executable Node Mutation Matrix, persisted deterministic Reasoning Traces ("Check My Work"), Naked Repro Gate stopgap retirement, and CI/CD Canonical Security Corpus regression gating.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/installation.md`](docs/installation.md) | `uv` workspace setup, selective package installs (`[local\|aws\|gcp]`), single-image Docker & Compose hosting, Claude MCP setup |
| [`docs/configuration.md`](docs/configuration.md) | Complete `WATTLE_*` environment variable reference, per-port backend selection, Jev config, `FeedGateCalibration`, SaaS staging target config, AWS/GCP config models |
| [`docs/architecture.md`](docs/architecture.md) | 6-package dependency DAG, Self-Hosted Snapshot vs. SaaS Remote Staging topologies, 12 per-node schemas + upcasters, Mutation Matrix, concurrency & outbox guarantees |
| [`docs/providers.md`](docs/providers.md) | All 17 `Protocol` ports, Local/AWS/GCP matrix, Jev wire contract, Live OSV & Code Reachability Enrichment, Pluggable Metrics & Telemetry Providers (`prometheus`/`otlp`/`statsd`/`cloudwatch`/`gcp`), SaaS staging runner pattern, writing & contract-testing custom providers |
| [`docs/workflows.md`](docs/workflows.md) | All 7 deterministic workflows (Feed Gate, Intake & Enrichment, Two-Stage Verification, Mitigation & HITL, Code Remediation, Naked Repro & CI Regression Gate, Zero-Auth Rollback) + reactive bus subscriptions |
| [`docs/use-cases.md`](docs/use-cases.md) | End-to-end operational scenarios with concrete HTTP, CLI, and MCP (`readonly` & `full`) examples |
| [`docs/system-design.md`](docs/system-design.md) | Source technical specification & cloud reference architectures (AWS Option A & GCP Option B) |
| [`AGENTS.md`](AGENTS.md) | Engineering handbook & strict architectural invariants for contributors and AI coding agents |

---

## Workspace Structure (`uv` Monorepo)

| Package | Role |
|---|---|
| `packages/wattle-ward-core` | Pure-Python domain (`pydantic` + `uuid6` only), 12 per-node schema files, canonical hashing, Mutation Matrix, 17 `Protocol` ports, calibrated feed gates, services, workflows, governance, and watchers |
| `packages/wattle-ward-contracts` | 13 reusable `pytest` port contract test suites for all storage, bus, gate-state, decision-model, enrichment, repo-inspector, metrics, telemetry, sandbox, and security adapters |
| `packages/wattle-ward-local` | Local/Docker adapters (SQLite WAL graph/ledger/gate-state, Local WORM CAS, memory bus, subprocess sandbox, Ed25519 keys, local & Jev HTTP decision models, live OSV advisory & AST/manifest code-reachability enrichment, Prometheus/OTLP/StatsD telemetry & metrics providers) |
| `packages/wattle-ward-aws` | AWS Option A typed configs & `Protocol`-compliant adapter stubs (Neptune, DynamoDB, S3 Object Lock, EventBridge/MSK, Firecracker, KMS, WAF) |
| `packages/wattle-ward-gcp` | GCP Option B typed configs & `Protocol`-compliant adapter stubs (Spanner, Firestore, GCS WORM, Pub/Sub, gVisor GCE, Cloud KMS, Cloud Armor) |
| `packages/wattle-ward-runtime` | 12-factor `WattleWardSettings`, entry-point `ProviderRegistry`, DI container, FastAPI API (HMAC webhooks, CI gate, zero-auth rollback), official MCP server (`--mode readonly\|full`), and CLI |

---

## Quickstart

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
```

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
