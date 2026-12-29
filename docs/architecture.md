# Software Architecture & Design

This document describes the implemented Python software architecture of **Wattle Ward**, translating the platform specification in [`docs/system-design.md`](system-design.md) into a cleanly separated, hexagonal, container-hostable system.

---

## 1. Core Architectural Invariants

1. **Neuro-Symbolic Separation of Concerns**
   - **Probabilistic / Neural Plane** (`CalibratedDecisionModel`, `EnrichmentProvider`, `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`): Unprivileged. Emits strictly typed proposals (`DecisionModelOutput`, `EnrichmentResult`, `repro.sh`, `OracleSpec`, declarative WAF/eBPF rules, `rollback_spec`, unified diffs). Holds zero write privileges to production enforcement or graph lifecycle states.
   - **Deterministic Systems Plane** (`wattle-ward-core`): Owns validation, deduplication, debouncing, safety-override fallbacks, Node Mutation Matrix enforcement, isolated sandboxes, objective oracle assertions, Ed25519 HITL verification, and atomic rollbacks.
2. **Operational Asymmetry**
   - **Hard to Roll Forward**: Feed Gate → Enrichment validation → Stage 1 synthesis → Stage 2 virgin cold-boot oracle confirmation → lower-env validation → historical replay ($\text{FP} \le 0.0001\%$) → shadow observation → CAS `EvidenceBundle` → `appsec`/`admin` RBAC + single-use challenge-nonce **Ed25519 HITL attestation token**.
   - **Trivial to Roll Back (Behind AuthN, Zero HITL)**: Requires caller **AuthN** (any valid, non-revoked short-lived EdDSA System JWT traded from an OAuth2/OIDC provider via `POST /auth/token/exchange` — **no Ed25519 HITL signature or elevated AppSec approval required**), bypasses all feed gates and the FIFO queue, uses CAS-verified `rollback_spec`, executes in `<100ms`, retries on optimistic-lock conflicts, attributes the authenticated operator in the audit ledger, and forces `rolled_back` state (cannot jump back to `enforced` without re-shadowing and a new human signature).
3. **Symbolic Graph as Single Source of Truth**
   - All domain state lives in the typed Symbolic Graph (`GraphStore`) backed by an append-only `LedgerStore` and WORM Content-Addressed `ArtifactStore`.
   - `CanonicalVulnerabilityRecord` is a deterministic read projection over `VulnerabilityNode` and its attached edges—never a duplicate database.

---

## 2. Six-Package Monorepo & Enforced Dependency DAG

```mermaid
flowchart TD
    LOCAL["wattle-ward-local\n(SQLite Graph/Ledger/Gate/FIFO Queue,\nFlat Rules, Local CAS, Ed25519, Jev, OSV,\nAST/GitHub Reachability, SaaS Sandbox, LLM, Telemetry)"]
    AWS["wattle-ward-aws\n(AWS Option A boto3 Implementations:\nNeptune, DynamoDB, SQS FIFO, S3 Rules/CAS,\nEventBridge, Firecracker, KMS, WAFv2, CloudWatch)"]
    GCP["wattle-ward-gcp\n(GCP Option B google-cloud-* Implementations:\nSpanner, Firestore, Pub/Sub Ordered, GCS Rules/CAS,\ngVisor GCE, Cloud KMS, Cloud Armor, Monitoring)"]
    CONTRACTS["wattle-ward-contracts\n(20 Reusable Port Contract Suites)"]
    RUNTIME["wattle-ward-runtime\n(Settings, Entry-Point Registry, OAuth/JWT AuthN+RBAC,\nDI Container, FastAPI, MCP 17/32 Tools, CLI)"]
    CORE["wattle-ward-core\n(PURE PYTHON: pydantic + uuid6 ONLY;\n13 Node Types, 28 Ports, Symbolic Rules Engine)"]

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

Each of the **13 domain node types** lives in its own dedicated Pydantic v2 file (`frozen=True, extra="forbid"`) under `packages/wattle-ward-core/src/wattle_ward_core/domain/nodes/`:

| Node Type | File | Purpose |
|---|---|---|
| `EnvironmentNode` | `environment.py` | Per-app environment lifecycle (`dev`\|`qa`\|`staging`\|`pr_preview`\|`canary`\|`production`), trust ring, exposure tier, `base_url`, `repro_target_eligible` (forced `False` for `production`) |
| `ProjectNode` | `project.py` | Team ownership, lifecycle state, compliance scope, invariants |
| `ApplicationNode` | `application.py` | Enterprise application grouping 1..N `ServiceNode`s and owning its own `EnvironmentNode` matrix (`default_staging_env_id`) |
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
5. **Deterministic Reasoning Traces ("Check My Work")**: Every priority score, enrichment applicability verdict, PR inheritance decision, symbolic rule reconciliation, and Naked Repro evaluation persists an immutable `ReasoningTrace` with exact traversed symbols and a SHA-256 proof hash.

---

## 6. Fact Contracts, Causal FIFO Reconciliation & Flat-Storage Symbolic Rules

In addition to direct reactive `EventBus` workflows, Wattle Ward implements a declarative, versioned **Symbolic Rules Engine** (full specification in [`docs/rules-engine-design.md`](rules-engine-design.md)):

- **Typed Fact Contracts (`domain/facts.py`)**: Immutable, content-hashed `FactEnvelope` records across 11 discriminated `FactPayload` schemas with sequential `schema_version` upcasters.
- **Partitioned Causal FIFO Fact Queue (`ports/facts.py`)**: Enforces strict head-of-line exclusivity per `ordering_key` with exact deduplication and DLQ routing across `SQLiteFIFOFactQueue` (Local), `SQSFIFOFactQueue` (AWS), and `PubSubOrderedFactQueue` (GCP).
- **Flat-Storage Versioned Rule Packs (`ports/rules.py`)**: Immutable SHA-256-verified manifests plus ETag-locked atomic pointers (`active`, `shadow`, `previous_active`) across `FlatFileRuleSetProvider` (Local), `S3RuleSetProvider` (AWS), and `GCSRuleSetProvider` (GCP).
- **Rule Designer & Side-Effect-Free Live-Graph Dry-Run (`rules/designer.py`)**: Allows engineers and MCP agents to introspect the DSL (`describe_rule_dsl`), statically lint drafts (ReDoS, cycles, Mutation Matrix), and run copy-on-write dry-runs against the live Symbolic Graph (`dry_run_evaluate_rule_pack`) returning exact projected diffs with zero writes.
- **Operational Asymmetry Over Rules (`rules/governance.py`)**: Rolling forward requires `rules:propose` / `rules:promote` RBAC plus `propose` → `validate` → optional `shadow` → single-use nonce **Ed25519 HITL promotion**; rolling back (`POST /emergency/rules/rollback/{pack_id}` or MCP `rollback_rule_pack`) requires **caller AuthN only** (any authenticated System JWT, zero HITL required), bypasses the FIFO queue, completes in `<100ms`, attributes the caller in the audit log, and prevents direct re-promotion of reverted versions.

---

## 7. Authentication, Authorization & OAuth2/OIDC Token Exchange (`domain/auth.py`, `services/auth.py`)

Wattle Ward separates external enterprise identity (IdP) from internal control-plane authorization via a **Token Exchange** architecture:

- **External OAuth2/OIDC Verification (`OAuthTokenVerifier`)**: Validates IdP credentials via OIDC JWKS (`RS256/384/512`, `ES256/384/512`, `EdDSA` — strictly rejecting `alg: "none"` and symmetric key-confusion), OAuth2 UserInfo, RFC 7662 Token Introspection, or Authorization Code + PKCE (`POST /auth/token/exchange`).
- **Short-Lived EdDSA System JWTs (`SystemTokenService`)**: Maps verified IdP groups/scopes to RBAC roles (`viewer`, `responder`, `operator`, `appsec`, `agent_worker`, `admin`) and mints asymmetric **Ed25519 (`EdDSA`)** access tokens (default 15m TTL) paired with single-use rotatable refresh tokens (replay revokes the entire token family), SQLite-persisted JTI revocation (`POST /auth/token/revoke`), and zero-downtime key rotation exposed at `GET /.well-known/jwks.json`.
- **Fail-Closed Control-Plane Policy (`api/auth.py`)**: Automatically enforced outside `WATTLE_ENV=dev` (or with `WATTLE_AUTH_ENABLED=true`). Emergency rollback routes (`/emergency/rollback/{vuln_id}`, `/emergency/rules/rollback/{pack_id}`) enforce **AuthN** (`401` if anonymous, allowed for any authenticated human/operator role without HITL), webhooks enforce HMAC-SHA256, and every remaining control-plane endpoint enforces fine-grained RBAC `Permission` checks (`403` on missing permission).

---

## 8. Untrusted External Text Ingestion: Dual-Step Bug Bounty Firewall (`domain/bug_bounty.py`, `watchers/bug_bounty.py`)

External bug bounty submissions (HackerOne, Bugcrowd, Intigriti, YesWeHack, and Generic portals) are untrusted attacker-controlled prose that could carry indirect prompt injections targeting downstream triage LLMs. `BugBountyWatcher` isolates untrusted text behind a strict **two-step neuro-symbolic boundary**:

```mermaid
flowchart LR
    WH["POST /webhooks/bug-bounty/{platform}\n(HMAC-SHA256 Verified)"]
    PARSE["Platform Parser\n(H1 / Bugcrowd VRT / Intigriti / YWH / Generic)"]
    S1A["Step 1A: Deterministic Scanner\n(Override, Delimiter, Tool Hijack, Exfil, Bidi)"]
    S1B["Step 1B: Quarantined Safety Classifier\n(Zero Tools, Per-Call Nonce Tag, Fail-Closed)"]
    Q1["WORM CAS Quarantine\n(status=quarantined_unsafe)\nStep 2 NEVER Called"]
    FILT["Filtered Non-Actionable\n(informational / spam / out_of_scope)"]
    PA["Step 2 Pass A\n(Primary Technical Extractor)"]
    PB["Step 2 Pass B\n(Skeptical Cross-Verifier)"]
    INTER["Deterministic Field Intersection\n(compute_dual_pass_intersection)"]
    JEV["Jev Calibrated Arbiter\n(feed_id=bug_bounty_arbiter)"]
    Q2["WORM CAS Quarantine\n(status=quarantined_discrepancy)"]
    FQ["FIFO FactQueue\n(VULNERABILITY_OBSERVED, source_type=bounty)"]

    WH --> PARSE --> S1A
    S1A -- "High/Critical Signal" --> Q1
    S1A -- "Clean" --> S1B
    S1B -- "Unsafe / Injection / Error" --> Q1
    S1B -- "Non-Actionable" --> FILT
    S1B -- "Valid & Safe" --> PA & PB
    PA & PB --> INTER
    INTER -- "Unanimous" --> FQ
    INTER -- "Discrepancies" --> JEV
    JEV -- "Resolved (>= Floor or Conservative Merge)" --> FQ
    JEV -- "Drop / Low-Conf Service Mismatch" --> Q2
```

- **Strict Context Isolation**: Step 1 runs with zero tools and zero graph context; unsafe reports are persisted to WORM CAS and exit before Step 2 extractors are ever called.
- **Anti-Hallucination & Cross-Model Consensus**: Step 2 runs Pass A and Pass B concurrently (optionally across two distinct models via `WATTLE_BOUNTY_PASS_B_MODEL`). Unanimous fields pass straight through; disagreements route to **Jev (`CalibratedDecisionModel`)**. If Jev confidence falls below `WATTLE_BOUNTY_ARBITER_CONFIDENCE_FLOOR`, secondary fields fall back to conservative intersection while `affected_service` disagreements fail safe to `quarantined_discrepancy`.
- **Single-Write-Gate Compliance**: `BugBountyWatcher` never imports `GraphStore`, `SymbolicGraphService`, or `domain.nodes`—it emits strictly typed `FactEnvelope` payloads onto `FactQueue` for `FactReconciler`.
