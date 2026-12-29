# AGENTS.md — Wattle Ward Engineering & Architecture Guide

> **Authoritative guide for human engineers and AI coding agents working in this repository.**
> Read this file before creating, modifying, or reviewing any code in `wattle-ward`.

---

## 1. Mission & Non-Negotiable Architectural Invariants

**Wattle Ward** is a Python 3.12 implementation of the *Agentic Vulnerability Triage, Reproduction, and Deterministic Mitigation Platform* specified in `docs/system-design.md`.

Every design and code change MUST preserve four invariants:

1. **Neuro-Symbolic Separation of Concerns**
   - **Neural / Probabilistic Plane** (`CalibratedDecisionModel` e.g. Jev, `EnrichmentProvider`, `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`): Probabilistic and strictly unprivileged. Models and agents ONLY emit typed proposals or calibrated decision scores (`DecisionModelOutput`, `EnrichmentResult`, `repro.sh`, `OracleSpec`, candidate WAF/eBPF rule manifests, `rollback_spec`, minimal-churn source patches). They hold zero direct write privileges to production enforcement or graph lifecycle transitions.
   - **Deterministic Systems Plane** (`wattle-ward-core` feed gates, services, workflows, governance, mutation matrix): Owns all validation, deduplication, debouncing, safety-override fallbacks, state transitions, isolated sandboxes, oracle evaluations, cryptographic gates, and rollbacks.
2. **Operational Asymmetry**
   - **Hard to Roll Forward**: Promoting any `ControlNode` to `enforced` requires:
     1. Feed gate validation + enrichment validation (`enrichment_status == validated` where applicable).
     2. Stage 1 synthesis + Stage 2 independent virgin cold-boot oracle validation (`repro_status == confirmed`).
     3. Lower-environment validation (exploit blocked + regression suite passes).
     4. Historical traffic replay false-positive rate $\le 0.0001\%$ (`1e-6`).
     5. Shadow-mode observation telemetry compiled into a content-addressed `EvidenceBundle`.
     6. A short-lived, **single-use challenge-nonce** Ed25519 HITL attestation token verified against an authorized AppSec public key.
   - **Trivial to Roll Back (Behind AuthN, Zero HITL Attestation)**: Reverting an active mitigation requires **caller AuthN** (a valid, non-revoked short-lived EdDSA System JWT obtained by trading an external OAuth2/OIDC token via `/auth/token/exchange`) — **zero Ed25519 HITL attestation tokens or elevated AppSec approval** — and **explicitly bypasses** all feed debounce/rate-limit/decision gates. Rollback loads the pre-verified, CAS-checked `rollback_spec`, executes within `<100ms`, automatically retries on optimistic version conflicts so benign concurrent writes can never block an emergency revert, forces `ControlNode.enforcement_state = rolled_back`, writes an immutable audit record attributing the authenticated principal, emits anomaly/rate telemetry, and re-opens exposure alerts. A `rolled_back` control **cannot** jump directly back to `enforced`—it must re-enter `draft -> shadow -> enforced` with a new human signature.
3. **Symbolic Graph as Single Source of Truth**
   - All domain entities live in the typed Symbolic Graph (`GraphStore`) paired with an append-only `LedgerStore` and WORM Content-Addressed `ArtifactStore`.
   - Do **not** introduce a parallel/duplicate vulnerability database. The Section 2 Canonical Vulnerability view (`CanonicalVulnerabilityRecord`) is a deterministic read projection over `VulnerabilityNode` and its attached edges.
4. **Clean Per-Node Schemas**
   - Model each node type cleanly around its own domain data, **one file per node type**, so schemas remain straightforward to read and evolve.

---

## 2. Repository & Package Structure (`uv` Workspace Monorepo)

The workspace is structured as **6 independently installable Python packages** under `packages/` to enforce separation of concerns at the packaging layer:

```text
wattle-ward/
├── AGENTS.md                         # This file
├── README.md                         # Project overview & quickstart
├── docs/
│   └── system-design.md              # Source technical specification
├── .github/workflows/
│   ├── ci.yml                        # Ruff, mypy --strict, pytest >=90%, Docker smoke
│   └── security.yml                  # Bandit SAST, pip-audit SCA, Gitleaks, Trivy
├── pyproject.toml                    # Root uv workspace + ruff/mypy/pytest/coverage config
├── Dockerfile                        # Single multi-stage image, multiple CLI entrypoints
├── docker-compose.yml                # Local & distributed multi-entrypoint stack
├── packages/
│   ├── wattle-ward-core/             # Pure Python domain (pydantic + uuid6 ONLY), 13 node files, ports, feed gates, services, workflows, governance, watchers
│   ├── wattle-ward-contracts/        # Reusable pytest contract suites for all infrastructure, gate, decision-model & enrichment ports
│   ├── wattle-ward-local/            # Local/Docker adapters (SQLite, Local CAS, Memory Bus, Subprocess Sandbox, Ed25519, local/Jev decision model, CVE enrichment)
│   ├── wattle-ward-aws/              # AWS Option A typed configs & boto3 adapter implementations (contract-verified)
│   ├── wattle-ward-gcp/              # GCP Option B typed configs & google-cloud-* adapter implementations (contract-verified)
│   └── wattle-ward-runtime/          # Settings, entry-point ProviderRegistry, DI container, FastAPI API, FastMCP, CLI; optional extras [local|aws|gcp]
└── tests/                            # Workspace integration, E2E, contract, and AST boundary tests
```

### Strict Dependency DAG (Enforced by Automated AST Boundary Tests)

```text
wattle-ward-local   ──┐
wattle-ward-aws     ──┼──► wattle-ward-core  (PURE PYTHON: ONLY pydantic, uuid6)
wattle-ward-gcp     ──┤
wattle-ward-contracts ┘
wattle-ward-runtime ────► wattle-ward-core   (optional extras [local|aws|gcp] in pyproject.toml;
                                              Python source discovers adapters ONLY via entry_points)
```

**Forbidden Imports (Will Fail `tests/test_architecture_boundaries.py`):**
- `wattle_ward_core` MUST NEVER import `wattle_ward_local`, `wattle_ward_aws`, `wattle_ward_gcp`, `wattle_ward_runtime`, `cryptography`, `fastapi`, `uvicorn`, `mcp`, `aiosqlite`, `sqlite3`, `httpx`, `boto3`, or `google`.
- `wattle_ward_local`, `wattle_ward_aws`, and `wattle_ward_gcp` MUST NEVER import each other or `wattle_ward_runtime`.
- `wattle_ward_runtime` Python source MUST NEVER hard-import `wattle_ward_local`, `wattle_ward_aws`, or `wattle_ward_gcp` (always resolve through `ProviderRegistry` / `entry_points`).
- Domain services, workflows, ingestion gates, watchers, and governance engines MUST ONLY depend on `wattle_ward_core.ports.*` `Protocol` interfaces—never concrete adapter classes.

---

## 3. Node Schema Rules (One File Per Node Type)

All 13 node types live in `packages/wattle-ward-core/src/wattle_ward_core/domain/nodes/`, with **strictly one file per node type**:

| File | Model Class | Primary Responsibility |
|---|---|---|
| `base.py` | `BaseNode` | Shared immutable envelope (`node_id`, `node_type`, `schema_version`, `version`, `state_version_hash`, timestamps, `extensions`) |
| `environment.py` | `EnvironmentNode` | Per-app environment lifecycle (`dev`\|`qa`\|`staging`\|`pr_preview`\|`canary`\|`production`), blast-radius ring, `base_url`, `repro_target_eligible` (forced `False` for `production`) |
| `project.py` | `ProjectNode` | Ownership, lifecycle state, compliance scope, invariants |
| `application.py` | `ApplicationNode` | Enterprise application grouping 1..N `ServiceNode`s and owning its own `EnvironmentNode` matrix (`default_staging_env_id`) |
| `service.py` | `ServiceNode` | Repo metadata, `CODEOWNERS`, git velocity owner, issue queue |
| `endpoint.py` | `EndpointNode` | HTTP/RPC route, ingress exposure, auth scheme, commit SHA |
| `pull_request.py` | `PRNode` | PR lifecycle + inherited upstream compliance/ring/invariants |
| `deployment.py` | `DeploymentNode` | Rollout state (`canary` → `prod_100`), image digest, feature flags |
| `vulnerability.py` | `VulnerabilityNode` | Canonical UUIDv7 finding, CWE/CVE, `enrichment_status`, `repro_hypotheses`, `repro_status`, priority score |
| `oracle.py` | `OracleNode` | Deterministic assertion contract, `repro.sh` CAS ref, regression status |
| `control.py` | `ControlNode` | WAF/eBPF mitigation lifecycle, replay FP score, shadow telemetry, rollback ref |
| `threat_model.py` | `ThreatModelNode` | Trust boundaries, security invariants, assumed compensating controls |
| `adr.py` | `ADRNode` | Architectural decision records, invariants, trust boundaries |
| `ticket.py` | `TicketNode` | Issue tracker state, deprecation timelines, feature flags |
| `registry.py` | `NODE_REGISTRY` | Maps `NodeType -> BaseNode` subclass, `parse_node()`, and schema upcaster hooks |

### How to Edit an Existing Node Type
1. Edit ONLY its file in `packages/wattle-ward-core/src/wattle_ward_core/domain/nodes/<node>.py`.
2. For additive changes, provide sensible defaults so older persisted JSON payloads deserialize cleanly.
3. For breaking field renames or structural changes, bump `schema_version` on the node class and register a pure upcaster function via `register_upcaster(NodeType.<X>, from_version=1, upcaster=...)` in `domain/nodes/registry.py` so persisted payloads migrate transparently on read with zero DB downtime.
4. Update `mutation_matrix.py` if new restricted fields require specific `MutatorPrincipal` ownership.
5. Update/add unit tests in `tests/test_domain_and_mutation_matrix.py`.

### How to Add a Brand-New Node Type
1. Add the enum value to `NodeType` in `domain/enums.py`.
2. Create `domain/nodes/<new_node>.py` subclassing `BaseNode` (`model_config = ConfigDict(frozen=True, extra="forbid")`).
3. Register it in `domain/nodes/registry.py` (`NODE_REGISTRY`).
4. Add allowed edge endpoints in `domain/edges.py` and authoritative mutators/FSM rules in `domain/mutation_matrix.py`.
5. Run `uv run pytest tests/test_architecture_boundaries.py` to confirm every `NodeType` has a matching file and policy entry.

---

## 4. Calibrated Feed Decision Gates, Enrichment Providers & Reactive Bus Rules

- **Calibrated Feed Decision Gate (`wattle_ward_core.ingestion.gate`)**:
  - Every external data feed (`cve_findings`, `github_pr`, `docs_as_code`, `jira_project`, `deployments`, `policy_controls`, `telemetry`) MUST pass through a per-feed `FeedDecisionGate` before hitting watchers or workflows:
    1. **Validation**: Authenticity (HMAC), Pydantic schema, freshness bounds.
    2. **Two-Tier Deduplication**: Exact `(feed_id, external_delivery_id)` + semantic `(feed_id, entity_key, canonical_payload_hash)` with configurable TTL.
    3. **Event-Based Debouncing / Coalescing**: Per `(feed_id, entity_key)` quiet window (`leading` / `trailing` / `coalesce`) with `max_wait_ms`, backed by `GateStateStore`. Safety-critical signals (Ring-0 active exploitation, control rollbacks) declare `bypass_predicates` so they NEVER wait in a debounce buffer.
    4. **Calibrated Routing (`CalibratedDecisionModel` — e.g. Jev)**: Delegates fast classification/routing to the configured `CalibratedDecisionModel` adapter, then applies deterministic `FeedGateCalibration` thresholds (`confidence_floor`, `allow_drop_below`, `fallback_action`) so uncertain or timed-out model responses **fail safe** (never silently dropping high-consequence signals).
  - Every `GateDecision` MUST record `calibration_version`, `model_id`, `model_version`, `calibrated_probabilities`, and override/fallback reason in `LedgerStore` for auditability and calibration tuning.
- **Multi-Platform Bug Bounty Firewall (`wattle_ward_core.watchers.bug_bounty`)**:
  - Untrusted external bug bounty webhooks (`POST /webhooks/bug-bounty/{platform}` for `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `generic`) MUST pass **Step 1** (`deterministic_safety_scan` + quarantined zero-tool `BugBountySafetyClassifier` with per-call nonce isolation and fail-closed error handling) before **Step 2** (`BugBountyExtractor` concurrent Pass A + Pass B over sanitized text → `compute_dual_pass_intersection` → `CalibratedDecisionModel` Jev discrepancy arbitration).
  - Unsafe / prompt-injection reports MUST quarantine in CAS with **zero** Step 2 invocations and **zero** emitted facts; unresolved `affected_service` mismatches MUST fail safe to `quarantined_discrepancy`.
  - Validated outcomes emit strictly typed `FactEnvelope(VULNERABILITY_OBSERVED, source_type=BOUNTY)` onto `FactQueue` (zero direct `GraphStore` imports).
- **Enrichment Workflow Providers (`wattle_ward_core.workflows.enrichment`)**:
  - `EnrichmentProvider` implementations (agentic CVE researchers, NVD/OSV/GHSA lookups, repo topology analyzers, SAST/bounty parsers) NEVER mutate the graph directly.
  - `EnrichmentWorkflow` persists raw evidence to `ArtifactStore` (CAS), deterministically cross-checks applicability against live graph topology, commits ONLY enrichment fields under `MutatorPrincipal.ENRICHMENT_PIPELINE` (strictly barred from mutating `repro_status`), emits a persisted `ReasoningTrace`, and routes `validated` findings into Stage 1 `TwoStageVerificationWorkflow` with structured `repro_hypotheses`.
- **Canonical Serialization & Hashing (`wattle_ward_core.domain.canonical`)**:
  - ALL cryptographic digests (`state_version_hash`, `EvidenceBundle.bundle_id`, `ReasoningTrace.deterministic_proof_ref`, semantic dedup hashes, and Ed25519 signing payloads) MUST be computed via `canonical_json_bytes(...)` and `sha256_canonical(...)`:
    - UTF-8 encoded JSON with `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`.
    - Datetimes normalized to UTC ISO-8601 (`Z` suffix).
    - `state_version_hash` explicitly excludes volatile envelope fields (`version`, `state_version_hash`, `created_at`, `updated_at`).
- **Single Write Gate & Optimistic Concurrency**:
  - NEVER write directly to `GraphStore` from watchers, gates, enrichment providers, workflows, MCP tools, or API handlers. All mutations MUST go through `SymbolicGraphService.commit_node(...)` / `commit_edge(...)` with an explicit `MutatorPrincipal`.
  - `GraphStore.upsert_node(...)` enforces optimistic concurrency via `expected_version: int | None` (raising `ConcurrencyConflictError` on mismatch).
  - **Rollback Priority Exception**: `ZeroAuthRollbackEngine` (`MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER`) retries read-modify-write automatically on `ConcurrencyConflictError` so an emergency rollback can NEVER be blocked by a concurrent telemetry update.
- **Transactional Outbox & Event Replay**:
  - Every graph mutation follows a strict write order:
    1. Commit node/edge to `GraphStore` (with optimistic version check).
    2. Append durable `StateChangeEvent` (`published=False`) to `LedgerStore`. *(In `wattle-ward-local`, `SQLiteGraphStore` and `SQLiteLedgerStore` share an `aiosqlite` connection so steps 1–2 commit atomically in one transaction.)*
    3. Publish the event to `EventBus` and call `LedgerStore.mark_event_published(event_id)`.
  - `SymbolicGraphService.replay_unpublished_events()` sweeps unpublished events from `LedgerStore` so no reactive trigger is ever silently lost.
- **Reasoning Traces ("Check My Work")**:
  - Every automated priority score, enrichment applicability verdict, triage verdict, or PR inheritance decision MUST emit and persist a `ReasoningTrace` referencing exact traversed symbols/edges and its `deterministic_proof_ref`.
- **Loop Safety**:
  - Reactive workflow dispatches MUST be deduplicated via `(node_id, state_version_hash, subscription_id)` and bounded by `hop_count <= max_hops`.

---

## 5. Ports & Adapters Guide (Local, AWS, GCP, Jev & Custom Providers)

Infrastructure and model dependencies are isolated behind focused `Protocol` interfaces in `wattle_ward_core.ports`:
- **Storage**: `GraphStore`, `LedgerStore`, `ArtifactStore`, `GateStateStore`, `RuleSetProvider`.
- **Messaging & Fact Queues**: `EventBus`, `FactQueue` (causal per-`ordering_key` FIFO: SQLite FIFO, AWS SQS FIFO, GCP Pub/Sub Ordered).
- **Ingestion & Decision**: `CalibratedDecisionModel` (supports local rules, **Jev** HTTP/SDK calibrated decision model, or custom classifiers).
- **Bug Bounty Digestion**: `BugBountyPlatformParser` (HackerOne, Bugcrowd, Intigriti, YesWeHack, Generic), `BugBountySafetyClassifier` (Step 1 quarantined safety/injection firewall), `BugBountyExtractor` (Step 2 dual-pass extraction).
- **Enrichment**: `EnrichmentProvider` (supports deterministic CVE/graph providers, agentic LLM CVE researchers, NVD/OSV/GHSA plugins).
- **Execution**: `SandboxRunner`, `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`, `TrafficReplayEngine`.
- **Security**: `KeyVerifier`, `EdgeEnforcer`.
- **Observability**: `MetricsProvider` (`local`, `prometheus`, `otlp`, `statsd`, `aws_cloudwatch`, `gcp_monitoring`), `TelemetryProvider` (`StructuredTelemetryProvider`).

### How to Implement or Swap an Adapter / Provider
1. Implement the target `Protocol` in `wattle-ward-aws`, `wattle-ward-gcp`, `wattle-ward-local`, or a new provider package.
2. Expose a provider factory via `[project.entry-points."wattle_ward.adapters"]` (infrastructure & decision models), `[project.entry-points."wattle_ward.enrichment_providers"]` (enrichment workflows), or `[project.entry-points."wattle_ward.metrics_providers"]` (metrics backends) in that package's `pyproject.toml`.
3. Select the backend via environment variables (`WATTLE_GRAPH_BACKEND`, `WATTLE_LEDGER_BACKEND`, `WATTLE_ARTIFACTS_BACKEND`, `WATTLE_GATE_STATE_BACKEND`, `WATTLE_FACT_QUEUE_BACKEND`, `WATTLE_RULES_BACKEND`, `WATTLE_RULES_DIR`, `WATTLE_DECISION_MODEL_BACKEND=local|jev`, `WATTLE_JEV_ENDPOINT`, `WATTLE_ENRICHMENT_PROVIDERS`, `WATTLE_METRICS_BACKEND=local|prometheus|otlp|statsd|aws_cloudwatch|gcp_monitoring`, `WATTLE_BUS_BACKEND`, `WATTLE_SANDBOX_BACKEND`, `WATTLE_KEY_VERIFIER_BACKEND`, `WATTLE_ENFORCER_BACKEND`).
4. **Mandatory Conformance**: Subclass the corresponding test suite in `wattle-ward-contracts` and verify 100% pass before merging.

---

## 6. Engineering, Security & Quality Standards (No Shortcuts)

- **Python 3.12+**, strict type annotations everywhere (`mypy --strict` must pass with 0 errors across all 6 packages).
- **Immutable Domain Models**: Pydantic v2 `frozen=True, extra="forbid"` for domain models and contracts; update via `model_copy(update=...)`.
- **Error Handling**: Raise typed exceptions from `wattle_ward_core.domain.errors`. Never swallow exceptions silently; route reactive bus handler failures and malformed feed events to the Dead-Letter Queue.
- **Security Hygiene**:
  - Never log or commit private keys, API keys, secrets, or `.env` files.
  - External webhook routes (`/webhooks/*`) MUST verify HMAC-SHA256 signatures (`WATTLE_WEBHOOK_SECRET`, e.g., `X-Hub-Signature-256` / `X-Wattle-Signature-256`) unless `WATTLE_ENV=dev` explicitly disables verification for local testing.
  - Control-plane HTTP endpoints enforce **OAuth2/OIDC → short-lived EdDSA System JWT** AuthN (`POST /auth/token/exchange`, `POST /auth/token/refresh`, `POST /auth/token/revoke`, `GET /.well-known/jwks.json`) and fine-grained RBAC AuthZ outside `WATTLE_ENV=dev` (fail-closed by default).
  - Emergency rollback (`/emergency/rollback/{vuln_id}`, `/emergency/rules/rollback/{pack_id}`) requires **AuthN** (valid non-revoked System JWT, any authenticated operator/responder role — zero Ed25519 HITL approval required), bypasses feed debounce/decision gates and the FIFO fact queue, is strictly scoped to CAS-verified `rollback_spec` or flat-storage rule pointer revert, and emits structured audit (with authenticated principal) + rollback-anomaly telemetry events.
  - MCP server supports `--mode readonly` (developer graph, reachability, multi-environment, telemetry, rule designer, agent task/workflow status, and side-effect-free live-graph dry-run queries — 17 tools) and `--mode full` (all 32 operational + rule governance + agent worker + query tools).
  - Always verify SHA-256 digests when reading from `ArtifactStore` before executing `repro.sh` or `rollback_spec`.
  - Always scrub environment variables and wipe ephemeral directories on `SandboxRunner.destroy()`.
- **Mandatory Verification Before Completion**:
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

---

## 7. Single Docker Image & Multi-Entrypoint Reference

One container image (`Dockerfile`) ships with `ENTRYPOINT ["wattle-ward"]` and supports multiple operational roles:

| Command | Role |
|---|---|
| `wattle-ward serve` | FastAPI calibrated feed gates + webhooks, OAuth2/OIDC → EdDSA System JWT AuthN/AuthZ, CI regression gate, AuthN-gated `<100ms` emergency rollback, `/healthz`, `/readyz`, in-process reactive bus + debounce flusher + circuit breaker (+ optional MCP HTTP) |
| `wattle-ward mcp --mode readonly\|full --transport stdio\|streamable-http` | Official MCP server exposing developer, reachability, environment, telemetry, rule designer & dry-run tools (`readonly`: 15 tools) or all 26 operational + rule governance + query tools (`full`) |
| `wattle-ward worker` | Standalone reactive workflow, debounce flusher & circuit-breaker worker (for distributed `EventBus` backends such as AWS EventBridge/MSK or GCP Pub/Sub) |
| `wattle-ward regression-gate --service <id> --image <digest>` | Runs the Canonical Security Corpus (`OracleNode`s) for a release candidate and reports pass/fail |
| `wattle-ward demo` | End-to-end local scenario walkthrough (calibrated feed gate → CVE enrichment → Stage 1/2 → replay → shadow → Ed25519 HITL → rollback → remediation → Naked Repro Gate) |
| `wattle-ward healthcheck` | Container `HEALTHCHECK` probe against `/healthz` |

### Local vs. Distributed Deployment Topology
- **Local / Single-Container Mode (`SQLite` + `InMemoryAsyncEventBus`)**: Run `wattle-ward serve` as a single container (`api`). Because `InMemoryAsyncEventBus` is in-process, reactive workflows, debounce flushes, and the circuit breaker execute inside `serve`; `wattle-ward mcp --transport stdio` can share the mounted SQLite `/data` volume safely via WAL mode + `busy_timeout=5000`.
- **Distributed Cloud Mode (AWS EventBridge/MSK or GCP Pub/Sub)**: Scale `serve` (API), `worker` (reactive orchestration), and `mcp` independently from the exact same container image.

```bash
# Build & verify locally
docker build -t wattle-ward:local .
docker run --rm wattle-ward:local demo
docker compose up -d api
```
