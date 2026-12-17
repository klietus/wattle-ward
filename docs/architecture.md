# Software Architecture & Design

This document describes the implemented Python software architecture of **Wattle Ward**, translating the platform specification in [`docs/system-design.md`](system-design.md) into a cleanly separated, hexagonal, container-hostable system.

---

## 1. Core Architectural Invariants

1. **Neuro-Symbolic Separation of Concerns**
   - **Probabilistic / Neural Plane** (`CalibratedDecisionModel`, `EnrichmentProvider`, `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`): Unprivileged. Emits strictly typed proposals (`DecisionModelOutput`, `EnrichmentResult`, `repro.sh`, `OracleSpec`, declarative WAF/eBPF rules, `rollback_spec`, unified diffs). Holds zero write privileges to production enforcement or graph lifecycle states.
   - **Deterministic Systems Plane** (`wattle-ward-core`): Owns validation, deduplication, debouncing, safety-override fallbacks, Node Mutation Matrix enforcement, isolated sandboxes, objective oracle assertions, Ed25519 HITL verification, and atomic rollbacks.
2. **Operational Asymmetry**
   - **Hard to Roll Forward**: Feed Gate → Enrichment validation → Stage 1 synthesis → Stage 2 virgin cold-boot oracle confirmation → lower-env validation → historical replay ($\text{FP} \le 0.0001\%$) → shadow observation → CAS `EvidenceBundle` → single-use challenge-nonce **Ed25519 HITL attestation token**.
   - **Trivial to Roll Back**: Zero-auth, bypasses all feed gates, CAS-verified `rollback_spec`, `<100ms` execution, automatic retry on optimistic-lock conflicts, forces `rolled_back` state (cannot jump back to `enforced` without re-shadowing and a new human signature).
3. **Symbolic Graph as Single Source of Truth**
   - All domain state lives in the typed Symbolic Graph (`GraphStore`) backed by an append-only `LedgerStore` and WORM Content-Addressed `ArtifactStore`.
   - `CanonicalVulnerabilityRecord` is a deterministic read projection over `VulnerabilityNode` and its attached edges—never a duplicate database.

---

## 2. Six-Package Monorepo & Enforced Dependency DAG

```mermaid
flowchart TD
    LOCAL["wattle-ward-local\n(SQLite, Local CAS, Memory Bus,\nSubprocess Sandbox, Ed25519,\nJev HTTP & Local Models, CVE Enrichment)"]
    AWS["wattle-ward-aws\n(AWS Option A Configs & Stubs)"]
    GCP["wattle-ward-gcp\n(GCP Option B Configs & Stubs)"]
    CONTRACTS["wattle-ward-contracts\n(10 Reusable Port Contract Suites)"]
    RUNTIME["wattle-ward-runtime\n(Settings, Entry-Point Registry,\nDI Container, FastAPI, MCP, CLI)"]
    CORE["wattle-ward-core\n(PURE PYTHON: pydantic + uuid6 ONLY)"]

    LOCAL --> CORE
    AWS --> CORE
    GCP --> CORE
    CONTRACTS --> CORE
    RUNTIME --> CORE
    RUNTIME -. "entry_points discovery" .-> LOCAL
    RUNTIME -. "entry_points discovery" .-> AWS
    RUNTIME -. "entry_points discovery" .-> GCP
```

Automated AST import-boundary tests (`tests/test_architecture_boundaries.py`) enforce that:
- `wattle-ward-core` never imports `local`, `aws`, `gcp`, `runtime`, `cryptography`, `fastapi`, `uvicorn`, `mcp`, `aiosqlite`, `sqlite3`, `httpx`, `boto3`, or `google`.
- `local`, `aws`, and `gcp` never import each other or `runtime`.
- `runtime` Python source never hard-imports concrete adapter packages (resolves strictly via `ProviderRegistry` and Python `entry_points`).

---

## 3. Execution Topologies: Self-Hosted Snapshot vs. SaaS Remote Staging

Wattle Ward's `SandboxRunner` and `TwoStageVerificationWorkflow` support **two distinct operational topologies** without changing any core domain logic:

```mermaid
flowchart LR
    subgraph SelfHosted["Mode A: Self-Hosted Snapshot Sandbox (Air-Gapped)"]
        SNAP["CI/CD Container Snapshot\n(Target App Inside Sandbox)"]
        VM1["Stage 1 MicroVM/Container\n(Agent + Target App, network=none)"]
        VM2["Stage 2 Virgin Sandbox\n(repro.sh + Target App, network=none)"]
        SNAP --> VM1
        SNAP --> VM2
    end

    subgraph SaaS["Mode B: SaaS / Remote Staging Target"]
        STAGE["Tenant Staging / Preview Endpoint\n(e.g., https://staging.tenant.example)"]
        AGENT_SBX1["Stage 1 Agentic Sandbox\n(Egress allowlisted ONLY to Staging URL)"]
        AGENT_SBX2["Stage 2 Virgin Runner Sandbox\n(Clean state, runs repro.sh -> Staging URL)"]
        AGENT_SBX1 -- "Allowlisted HTTP/RPC" --> STAGE
        AGENT_SBX2 -- "Allowlisted HTTP/RPC" --> STAGE
    end
```

### Mode A: Self-Hosted Snapshot Mode (Air-Gapped MicroVM / Container)
- Best when Wattle Ward runs inside the organization's own VPC with access to private container registries (Firecracker on AWS, gVisor on GCP, or Docker locally).
- Both the target application snapshot and the probe toolchain boot inside the same isolated sandbox with **zero external egress** (`network_isolated=True`).
- Supports full kernel/host inspection (`strace`, `gdb`, eBPF, coredumps) and naked binary testing (`controls=[]`).

### Mode B: SaaS / Remote-Target Mode (Staging Endpoints + Agentic Repro Sandbox)
- Best when Wattle Ward runs as a **SaaS control plane** or evaluates managed/multi-service environments that cannot be packed into a single container image.
- The tenant exposes **non-production staging, canary, or ephemeral PR preview endpoints** (registered as `EnvironmentNode` + `EndpointNode` with scoped auth/test headers and WAF toggle or bypass header for Naked Repro).
- The **agentic sandbox** does *not* host the target app—it provides an isolated, zero-trust execution environment solely for running the Stage 1 synthesis agent and the clean Stage 2 `repro.sh` runner against the allowlisted staging endpoint:
  - Strict egress firewall: permits outbound traffic **only** to the target staging hostname/CIDR; blocks production networks, cloud metadata IPs (`169.254.169.254`), and arbitrary internet hosts.
  - Stage 1 and Stage 2 still execute in completely separate, destroyed sandboxes with zero shared state.
  - Lower-environment mitigation testing and Naked Repro Gate execute against staging with the candidate WAF/edge rule enabled vs. bypassed/disabled.

---

## 4. Symbolic Graph Schema Design (One File Per Node Type)

Each of the 12 domain node types lives in its own dedicated Pydantic v2 file (`frozen=True, extra="forbid"`) under `packages/wattle-ward-core/src/wattle_ward_core/domain/nodes/`:

| Node Type | File | Purpose |
|---|---|---|
| `EnvironmentNode` | `environment.py` | Trust ring (`ring_0`–`ring_3`), exposure tier, compliance domains, staging target metadata |
| `ProjectNode` | `project.py` | Team ownership, lifecycle state, compliance scope, invariants |
| `ServiceNode` | `service.py` | Repo URL, `CODEOWNERS`, git velocity owner, routing queue, deprecation flag |
| `EndpointNode` | `endpoint.py` | HTTP/RPC method, path, ingress exposure, auth scheme, API version |
| `PRNode` | `pull_request.py` | PR status, commit SHA, candidate image, inherited compliance/ring/invariants/oracles |
| `DeploymentNode` | `deployment.py` | Rollout state (`pending -> canary -> prod_100 / rolled_back`), image digest, feature flags |
| `VulnerabilityNode` | `vulnerability.py` | Canonical UUIDv7 finding, CWE/CVE, enrichment status, `repro_hypotheses`, `repro_status`, priority |
| `OracleNode` | `oracle.py` | Objective pass/fail contract, `repro.sh` CAS ref, regression corpus registration |
| `ControlNode` | `control.py` | WAF/eBPF lifecycle (`draft -> shadow -> enforced -> queued_for_retirement -> retired / rolled_back`), FP score, bundle/rollback refs |
| `ThreatModelNode` | `threat_model.py` | Trust boundaries, security invariants, assumed controls |
| `ADRNode` | `adr.py` | Architectural decision records, invariants, trust boundaries |
| `TicketNode` | `ticket.py` | Issue tracker state, deprecation timelines, feature flags |

### Schema Evolution Without Downtime
- `GraphStore` persists an indexed envelope (`node_id`, `node_type`, `version`, `state_version_hash`, timestamps) alongside JSON-serialized payloads.
- Additive fields with defaults deserialize transparently.
- Breaking changes bump `schema_version` and register a pure upcaster in `domain/nodes/registry.py` (`register_upcaster(...)`), migrating stored JSON on read with zero SQL DDL migrations.

---

## 5. Consistency, Concurrency & Determinism Guarantees

1. **Deterministic Canonical Hashing (`domain/canonical.py`)**: All digests (`state_version_hash`, `EvidenceBundle.bundle_id`, `ReasoningTrace.deterministic_proof_ref`, semantic dedup hashes, and Ed25519 signing payloads) use UTF-8 JSON with `sort_keys=True`, `separators=(",", ":")`, UTC ISO-8601 (`Z`) timestamps, and volatile-field exclusion (`version`, `state_version_hash`, `created_at`, `updated_at`).
2. **Executable Mutation Matrix (`domain/mutation_matrix.py`)**: `SymbolicGraphService` validates both `MutatorPrincipal` field-level permissions and entity FSM transitions before any write. For example, `ENRICHMENT_PIPELINE` is barred from modifying `repro_status`; only `HITL_ATTESTATION_GATE` may promote `ControlNode` `shadow -> enforced`; a `rolled_back` control cannot jump directly back to `enforced`.
3. **Optimistic Concurrency & Rollback Priority**: `GraphStore.upsert_node(..., expected_version=...)` raises `ConcurrencyConflictError` on concurrent watcher races. `ZeroAuthRollbackEngine` automatically retries read-modify-write on conflict so benign concurrent telemetry updates can never block an emergency rollback.
4. **Transactional Outbox & Loop Safety**: Every mutation writes `GraphStore` → durable `StateChangeEvent(published=False)` in `LedgerStore` → `EventBus.publish` → `mark_event_published`. `replay_unpublished_events()` recovers events after transient bus failures. Subscriptions deduplicate via `(node_id, state_version_hash, subscription_id)` and enforce `hop_count <= max_hops`.
5. **Deterministic Reasoning Traces ("Check My Work")**: Every priority score, enrichment applicability verdict, PR inheritance decision, and Naked Repro evaluation persists an immutable `ReasoningTrace` with exact traversed symbols and a SHA-256 proof hash.
