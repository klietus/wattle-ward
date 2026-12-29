# Symbolic Rules Engine, Fact Contracts & FIFO Reconciliation — Architecture & Implementation

> **Status**: Implemented & Verified (Local, AWS Option A & GCP Option B contract-tested; 125 tests passing at 90.87% coverage)  
> **Implemented Packages**: `wattle-ward-core`, `wattle-ward-contracts`, `wattle-ward-local`, `wattle-ward-aws`, `wattle-ward-gcp`, `wattle-ward-runtime`  
> **Alignment**: Strictly preserves all 4 `AGENTS.md` invariants (Neuro-Symbolic Separation, Operational Asymmetry, Symbolic Graph as Single Source of Truth, Pure-Python Core).

---

## 1. Motivation & Design Goals

Wattle Ward's original watchers (`DeploymentInfraWatcher`, `GitHubPRWatcher`, `DocsAsCodeWatcher`, `JiraProjectWatcher`, `PolicyControlWatcher`) mutated graph nodes directly via imperative Python logic, with reactive consequences encoded in `workflows/subscriptions.py` and `services/scoring.py`.

As enterprise deployments scale across dozens of applications, environments, and compliance regimes, hard-coding all domain rules in Python creates three bottlenecks:
1. **Causal Ordering Races**: Concurrent webhooks (`Environment` updates, `Deployment` rollouts, `PR` merges, `Control` health events) can arrive and mutate the graph out of order, causing stale priority scores or transient false alerts.
2. **Rigid Policy Evolution**: Security teams need to author, test, shadow-evaluate, promote, and instantaneously roll back symbolic triage/escalation/governance rules without redeploying the Wattle Ward container.
3. **Untyped Fact Coupling**: Watchers should emit immutable, contract-validated **Facts** rather than coupling external webhook payload formats directly to downstream graph side effects.

### Non-Negotiable Design Goals
1. **Fact-Based Contracts**: Every watcher translates external signals into strictly typed, immutable, content-hashed `FactEnvelope` records (Pydantic v2 `frozen=True, extra="forbid"`).
2. **Causal FIFO Ordering**: All fact updates flow through an ordered **FIFO Fact Queue** partitioned by `ordering_key` (e.g., `app:checkout`, `svc:payments-ingress`) with at-least-once delivery, crash-safe leases, idempotency, and a Dead-Letter Queue (DLQ).
3. **Deterministic Symbolic Reconciliation**: A single `FactReconciler` consumes FIFO facts, materializes base state changes, evaluates declarative **Symbolic Rule Packs** in deterministic stratified order, commits authorized graph changes via `SymbolicGraphService`, and emits cryptographically hashed `ReasoningTrace` ("Check My Work") proofs referencing exact `pack_id`, `pack_version`, `pack_hash`, and fired `rule_id`s.
4. **Flat-Storage, Versioned, Governable Rule Packs**: Rule packs are stored as immutable content-addressed JSON/YAML files in flat object/file storage (`RuleSetProvider`) with atomic pointer files supporting **propose → validate → shadow → promote (Ed25519 HITL) → rollback (`<100ms`, AuthN-gated, zero HITL)**.
5. **Operational Asymmetry Preserved**: Emergency control rollbacks and emergency rule pack rollbacks **never** queue behind the FIFO Fact Queue and **never** require Ed25519 HITL approval — they require only caller **AuthN** (a valid, non-revoked OAuth-exchanged EdDSA System JWT) so anonymous attackers cannot strip controls while any authenticated operator can revert in `<100ms`.

---

## 2. End-to-End Architecture

```mermaid
flowchart LR
    subgraph Ingress["External Feeds & Calibrated Gate"]
        WH["Webhooks (GitHub, K8s/CI, Jira, Docs, Controls, CVEs)"]
        GATE["FeedDecisionGateEngine (Validate -> Dedup -> Debounce -> Jev)"]
        WH --> GATE
    end

    subgraph Watchers["Stateless Fact Emitters"]
        W1["DeploymentInfraWatcher"]
        W2["GitHubPRWatcher"]
        W3["DocsAsCodeWatcher"]
        W4["JiraProjectWatcher"]
        W5["PolicyControlWatcher"]
    end

    subgraph Queue["Ordered FIFO Fact Queue (FactQueue Port)"]
        FQ["Partitioned FIFO Queue (ordering_key = app/service)"]
        FDLQ["Fact Dead-Letter Queue"]
    end

    subgraph Rules["Flat-Storage Rule Set Provider (RuleSetProvider Port)"]
        PACKS["Immutable Versioned Rule Packs (packs/<pack_id>/vN.<sha256>.json)"]
        PTR["Atomic Pointers (pointers/<pack_id>.json: active, shadow, previous)"]
        PROP["Proposals (proposals/<proposal_id>.json)"]
    end

    subgraph Engine["Deterministic Reconciler (wattle-ward-core)"]
        REC["FactReconciler (Lease -> Delta -> Stratified Rule Eval -> Shadow Diff)"]
        MAT["SymbolicGraphService + Mutation Matrix (MutatorPrincipal.SYMBOLIC_RECONCILER)"]
        TRACE["LedgerStore (ReasoningTrace + RulePackShadowDiff + Audits)"]
    end

    subgraph Gov["Rule Pack Governance"]
        HITL["Ed25519 HITL Promotion Gate (Hard Roll-Forward)"]
        RRB["AuthN-Gated Rule Pack Rollback (<100ms, Zero HITL, Bypasses Queue)"]
    end

    GATE --> W1 & W2 & W3 & W4 & W5
    W1 & W2 & W3 & W4 & W5 -->|"Typed FactEnvelope"| FQ
    FQ -->|"FIFO Lease per ordering_key"| REC
    FQ -.->|"Poison / Schema Error"| FDLQ
    PTR --> REC
    PACKS -->|"SHA-256 Verified Read"| REC
    REC --> MAT
    REC --> TRACE
    PROP --> HITL -->|"Atomic Pointer Swap"| PTR
    RRB -->|"Instant Pointer Revert"| PTR
```

---

## 3. Fact-Based Contracts (`wattle_ward_core.domain.facts`)

Watchers stop performing multi-step business logic directly and instead emit strictly typed, immutable **Fact Contracts**.

### 3.1 Immutable Fact Envelope

```python
class FactType(StrEnum):
    ENVIRONMENT_OBSERVED = "environment_observed"
    APPLICATION_OBSERVED = "application_observed"
    PROJECT_OBSERVED = "project_observed"
    SERVICE_OBSERVED = "service_observed"
    ENDPOINT_OBSERVED = "endpoint_observed"
    DEPLOYMENT_OBSERVED = "deployment_observed"
    PR_OBSERVED = "pr_observed"
    DOCS_INVARIANT_OBSERVED = "docs_invariant_observed"
    TICKET_OBSERVED = "ticket_observed"
    CONTROL_TELEMETRY_OBSERVED = "control_telemetry_observed"
    VULNERABILITY_OBSERVED = "vulnerability_observed"
    DERIVED_FACT = "derived_fact"


class FactEnvelope(BaseModel):
    """Canonical immutable fact contract placed on the FIFO FactQueue."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_id: str = Field(default_factory=lambda: f"fact-{uuid6.uuid7()}")
    schema_version: int = 1
    fact_type: FactType
    source_watcher: str                      # e.g. "deployments", "github_pr", "policy_controls"
    external_delivery_id: str                # Idempotency key from upstream webhook/poller
    ordering_key: str                        # FIFO partition key (e.g. "app:checkout" or "svc:payments")
    subject_node_id: str                     # Primary Symbolic Graph node affected
    subject_node_type: NodeType
    observed_at: datetime                    # Source event timestamp (UTC)
    enqueued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: FactPayload                     # Strict Pydantic discriminated union (Section 3.2)
    derivation_depth: int = 0                # 0 for watcher facts; >0 for rule-derived facts
    parent_fact_id: str | None = None
    fact_hash: str = ""                      # sha256_canonical(fact_type, subject_node_id, payload)
```

### 3.2 Per-Domain Typed Fact Payloads

Every fact family has an explicit frozen Pydantic contract (strictly `extra="forbid"`):

| Fact Contract | Emitted By | Primary Key Fields | Causal `ordering_key` |
|---|---|---|---|
| `EnvironmentFactPayload` | `DeploymentInfraWatcher` | `name`, `environment_kind`, `application_id`, `tier`, `exposure_tier`, `base_url`, `egress_allowlist`, `repro_target_eligible`, `compliance_domains`, `active_status` | `application_id` or `node_id` |
| `ApplicationFactPayload` | `DeploymentInfraWatcher` | `name`, `project_id`, `owner_team`, `tier`, `default_staging_env_id`, `service_ids`, `compliance_scope` | `app:<id>` |
| `ProjectFactPayload` | `JiraProjectWatcher` | `name`, `state`, `owner_team`, `repo_urls`, `compliance_scope`, `trust_ring`, `data_sensitivity`, `invariants`, `owns_service_ids` | `proj:<id>` |
| `ServiceFactPayload` | `DeploymentInfraWatcher` | `name`, `repo_url`, `commit_sha`, `codeowners`, `trust_ring`, `data_sensitivity`, `deprecated`, `application_id`, `environment_id` | `application_id` or `svc:<id>` |
| `EndpointFactPayload` | `DeploymentInfraWatcher` | `service_id`, `method`, `path`, `protocol`, `ingress`, `auth_scheme`, `commit_sha` | `svc:<service_id>` |
| `DeploymentFactPayload` | `DeploymentInfraWatcher` | `service_id`, `environment_id`, `rollout_state`, `image_digest`, `commit_sha`, `version_tag`, `replica_count`, `feature_flags` | `application_id` or `svc:<service_id>` |
| `PullRequestFactPayload` | `GitHubPRWatcher` | `repo`, `pr_number`, `title`, `status`, `commit_sha`, `author`, `candidate_image_digest`, `remediates_vuln_ids`, `advances_project_ids` | `repo:<repo>` or `svc:<id>` |
| `DocsInvariantFactPayload` | `DocsAsCodeWatcher` | `doc_kind` (`adr`\|`threat_model`), `title`, `service_ids`, `trust_boundaries`, `invariants`, `assumed_controls`, `commit_sha` | `svc:<primary>` |
| `TicketFactPayload` | `JiraProjectWatcher` | `ticket_key`, `state`, `project_id`, `service_id`, `deprecation_deadline`, `feature_flag_key` | `proj:<project_id>` |
| `ControlTelemetryFactPayload` | `PolicyControlWatcher` | `control_id`, `health_check_status`, `error_5xx_delta_pct`, `p99_latency_delta_ms`, `shadow_telemetry_digest` | `ctrl:<control_id>` |
| `VulnerabilityFactPayload` | `VulnerabilityIntakeService` / `EnrichmentWorkflow` | `cve_id`, `cwe_id`, `cwe_severity`, `affected_service`, `affected_package`, `affected_repos`, `dependency_in_use`, `enrichment_status`, `repro_status`, `reachability_verdict` | `svc:<affected_service>` |

### 3.3 Fact Validation & Evolution Guarantees
- **Schema Validation at Enqueue**: `FactQueue.enqueue()` rejects malformed payloads before persistence and routes unparseable watcher inputs to the Fact DLQ.
- **Immutable History**: Facts are never mutated in place; subsequent changes emit a new `FactEnvelope` with a new UUIDv7 `fact_id`.
- **Upcasters**: Breaking changes to any `FactPayload` bump `schema_version` and register a pure upcaster `register_fact_upcaster(fact_type, from_version, fn)` so replaying historical facts from `LedgerStore` during rule-pack validation works transparently.

---

## 4. Ordered FIFO Fact Queue (`wattle_ward_core.ports.facts`)

### 4.1 Partitioned FIFO Semantics

A single global lock would bottleneck enterprise scale, while an unordered queue breaks causal consistency (e.g., `Deployment(prod_100)` processed before `Environment(ring_0)`).

Wattle Ward therefore enforces **Partitioned Causal FIFO**:
- Every `FactEnvelope` carries an `ordering_key` (defaulting to the owning `application_id`, falling back to `service_id` or `subject_node_id`).
- Facts sharing the same `ordering_key` are strictly delivered in **FIFO enqueue sequence order** (`seq_num` ascending), with **at most one leased/in-flight fact per `ordering_key`** at any instant.
- Distinct `ordering_key`s (`app:checkout` vs. `app:billing`) reconcile in parallel with zero head-of-line blocking across applications.
- Exact deduplication on `(source_watcher, external_delivery_id)` and `fact_hash` prevents duplicate processing on webhook retries.

### 4.2 `FactQueue` Port Interface (`Protocol`)

```python
@dataclass(frozen=True)
class LeasedFact:
    lease_id: str
    sequence_number: int
    ordering_key: str
    attempt: int
    leased_until: datetime
    fact: FactEnvelope


@dataclass(frozen=True)
class EnqueueReceipt:
    fact_id: str
    sequence_number: int | None
    ordering_key: str
    deduplicated: bool


@dataclass(frozen=True)
class FactDeadLetter:
    fact: FactEnvelope
    reason: str
    attempts: int
    failed_at: datetime


@runtime_checkable
class FactQueue(Protocol):
    """Causal per-ordering_key FIFO queue for watcher-emitted FactEnvelopes."""

    async def initialize(self) -> None: ...

    async def enqueue(self, fact: FactEnvelope) -> EnqueueReceipt:
        """Append fact to its FIFO partition; idempotent on (source_watcher, external_delivery_id)."""
        ...

    async def lease_next(
        self,
        *,
        consumer_id: str,
        max_items: int = 16,
        visibility_timeout_s: float = 30.0,
    ) -> list[LeasedFact]:
        """Lease up to `max_items` ready facts (at most 1 in-flight per ordering_key)."""
        ...

    async def ack(self, lease_id: str) -> None:
        """Mark leased fact reconciled and release the ordering_key head lock."""
        ...

    async def nack(
        self,
        lease_id: str,
        *,
        reason: str,
        dead_letter: bool = False,
        retry_delay_s: float = 1.0,
    ) -> None:
        """Release lease for retry (preserving FIFO order) or move poison fact to DLQ."""
        ...

    async def list_dead_letters(self, limit: int = 100) -> list[FactDeadLetter]: ...

    async def depth(self) -> dict[str, int]:
        """Return {'pending': N, 'in_flight': M, 'dead_lettered': K} for telemetry gauges."""
        ...

    async def close(self) -> None: ...
```

### 4.3 Multi-Cloud Adapter Mapping

| Package | Implementation | Ordering Mechanism | Crash Recovery |
|---|---|---|---|
| `wattle-ward-local` | `SQLiteFIFOFactQueue` | `seq INTEGER PRIMARY KEY AUTOINCREMENT` + transactional head-of-line lock per `ordering_key` in shared WAL SQLite DB | Expired `leased_until < now` automatically reclaimed on next `lease_next()` |
| `wattle-ward-aws` | `SQSFIFOFactQueue` | Amazon SQS FIFO (`*.fifo`) with `MessageGroupId = fact.ordering_key` and `MessageDeduplicationId = fact.fact_hash` | Native SQS `VisibilityTimeout` + Redrive Policy to SQS FIFO DLQ |
| `wattle-ward-gcp` | `PubSubOrderedFactQueue` | Cloud Pub/Sub subscription with `enable_message_ordering=True` and `ordering_key = fact.ordering_key` | Native Pub/Sub ack deadline + Dead-Letter Topic |

---

## 5. Declarative Symbolic Rule DSL & Rule Packs

To guarantee **determinism, termination, auditability, and zero code-injection risk**, Wattle Ward uses a **pure, declarative, stratified JSON/YAML Rule DSL** — **never `eval()` or arbitrary Python scripts**.

### 5.1 Rule Pack Schema (`wattle_ward_core.domain.rules`)

```python
class RulePackState(StrEnum):
    PROPOSED = "proposed"         # Submitted by human, GitOps PR, or unprivileged agent
    VALIDATED = "validated"       # Passed static stratification, regex, mutation-matrix & replay checks
    SHADOW = "shadow"             # Active dry-run side-by-side against live FIFO facts (zero writes)
    ACTIVE = "active"             # Promoted via Ed25519 HITL; authoritative for reconciliation
    DEPRECATED = "deprecated"     # Superseded by a newer promoted version
    ROLLED_BACK = "rolled_back"   # Reverted via AuthN-gated emergency rollback (cannot jump to ACTIVE)
```

- **`RulePackManifest`** (`frozen=True, extra="forbid"`):
  - `pack_id`: Logical pack identifier (e.g., `"core-posture-scoring"`, `"pr-inheritance"`, `"prod-escalation"`, `"pci-compliance"`).
  - `version`: Monotonically increasing integer version (`1`, `2`, `3`, ...).
  - `schema_version`: DSL schema version (`1`).
  - `description`, `owner_team`, `tags`.
  - `parent_version: int | None` (lineage pointer).
  - `rules: list[SymbolicRule]`.
  - `content_hash: str` (`sha256_canonical` over `pack_id`, `version`, `schema_version`, `rules` — excludes mutable lifecycle metadata).
- **`RulePackPointer`** (stored as flat pointer JSON):
  - `pack_id`
  - `active_version: int | None` & `active_content_hash: str | None`
  - `shadow_version: int | None` & `shadow_content_hash: str | None`
  - `previous_active_version: int | None` & `previous_active_content_hash: str | None` *(enables `<100ms` AuthN-gated rollback!)*
  - `version_states: dict[str, RulePackState]`
  - `updated_at`, `updated_by`, `last_attestation_token_hash`
  - `history: list[RulePackTransitionRecord]` (append-only audit trail inside the pointer + mirrored to `LedgerStore`).

### 5.2 Rule Structure: Trigger, Conditions & Typed Actions

Each `SymbolicRule` specifies:
- **`rule_id`**: Unique within the pack (e.g., `"ring0_prod_rollout_escalate_vulns"`).
- **`stratum`** (`int`, `0..10`): Stratification layer. Rules in stratum `k` may read facts/graph state derived in strata `< k`, guaranteeing **stratified Datalog-style convergence** with zero negation cycles.
- **`priority`** (`int`, default `100`): Deterministic tie-breaker within a stratum (`(stratum, priority, rule_id)`).
- **`when`** (`RuleConditionGroup`):
  - `fact_types`: Which `FactType`s trigger evaluation.
  - `changed_fields` *(optional)*: Fire only when specific fields actually changed in `FactChangeDelta` (prevents redundant work!).
  - `predicates`: Composable AST (`all` / `any` / `not`) over:
    - `fact.<field>` (incoming fact attributes)
    - `delta.old.<field>` / `delta.new.<field>` (before/after transition values)
    - `subject.<field>` (current graph node attributes)
    - `graph.exists_neighbor(edge_type, direction, node_type, where=...)` (bounded 1..3-hop neighborhood queries!)
    - `graph.count_neighbors(...)`
  - Pure operators: `eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `contains`, `startswith`, `regex` (validated against ReDoS complexity bounds at `validate_pack` time).
- **`then`** (`list[RuleAction]`): Strictly typed, finite action vocabulary:
  1. `set_node_fields`: Update allowed fields on `subject` or matched neighbor nodes (strictly enforced by `MutationPolicy` under `MutatorPrincipal.SYMBOLIC_RECONCILER` — **cannot** set `repro_status=confirmed` or `enforcement_state=enforced`!).
  2. `upsert_edge`: Create/annotate typed edges validated against `ALLOWED_EDGE_ENDPOINTS`.
  3. `adjust_priority_score`: Apply deterministic bounded score delta (`+15.0`, `min_score=85.0`, `reason="..."`) recorded in `ReasoningTrace`.
  4. `emit_derived_fact`: Emit a `DERIVED_FACT` (incrementing `derivation_depth + 1`, hard-capped at `MAX_DERIVATION_DEPTH = 6`) for downstream strata.
  5. `dispatch_workflow`: Emit an explicit workflow intent (`enrichment`, `two_stage_verification`, `mitigation_synthesis`, `code_remediation`, `regression_gate`, `naked_repro_gate`, `zero_auth_rollback`, `pr_context_inheritance`, `check_broken_invariants`, `re_score`) routed cleanly to Wattle Ward's deterministic workflows.

### 5.3 Example Flat-Storage Rule Pack (YAML / JSON)

```yaml
pack_id: "core-posture-rules"
version: 3
schema_version: 1
description: "Core enterprise blast-radius escalation, PR inheritance, and dependency triage rules"
owner_team: "appsec-platform"
rules:
  - rule_id: "prod_ring0_rollout_escalates_open_vulns"
    stratum: 0
    priority: 10
    description: "When a service rolls to prod_100 in a Ring-0 production environment, escalate unmitigated vulns."
    when:
      fact_types: ["deployment_observed"]
      changed_fields: ["rollout_state"]
      predicates:
        all:
          - field: "fact.payload.rollout_state"
            op: "eq"
            value: "prod_100"
          - graph_exists_neighbor:
              from: "fact.payload.environment_id"
              node_type: "environment"
              where:
                all:
                  - field: "tier"
                    op: "eq"
                    value: "ring_0"
                  - field: "environment_kind"
                    op: "eq"
                    value: "production"
    then:
      - action: "adjust_priority_score"
        target: "linked_open_vulnerabilities"
        delta: 20.0
        floor: 85.0
        reason: "Service promoted to Ring-0 production environment"
      - action: "dispatch_workflow"
        workflow: "re_score"
        target: "linked_open_vulnerabilities"

  - rule_id: "unused_dependency_deprioritize"
    stratum: 1
    priority: 20
    description: "If AST code reachability proves a dependency is not in use in production code, suppress repro."
    when:
      fact_types: ["vulnerability_observed"]
      predicates:
        all:
          - field: "fact.payload.dependency_in_use"
            op: "eq"
            value: false
          - field: "fact.payload.reachability_verdict"
            op: "eq"
            value: "unreachable"
    then:
      - action: "set_node_fields"
        target: "subject"
        fields:
          priority_score: 5.0
      - action: "emit_derived_fact"
        derived_kind: "repro_suppressed_unused_dependency"

  - rule_id: "pr_merge_triggers_naked_repro_gate"
    stratum: 1
    priority: 5
    description: "Merged PR with remediates edge triggers Naked Repro Gate to safely retire active stopgaps."
    when:
      fact_types: ["pr_observed"]
      changed_fields: ["status"]
      predicates:
        all:
          - field: "delta.new.status"
            op: "eq"
            value: "merged"
          - field: "fact.payload.remediates_vuln_ids"
            op: "not_empty"
    then:
      - action: "dispatch_workflow"
        workflow: "naked_repro_gate"
        target: "subject"
```

### 5.4 Preloaded Default Lifecycle Rule Pack (`core-lifecycle-rules` v1)

Out of the box, Wattle Ward ships with a built-in default rule pack defined in `wattle_ward_core.rules.defaults` (`DEFAULT_LIFECYCLE_PACK_ID = "core-lifecycle-rules"`, version `1`) containing **15 stratified rules** across strata `0` and `1` that launch **every core Wattle Ward workflow**.

#### Startup Preload & Idempotency
- Controlled by `WATTLE_PRELOAD_DEFAULT_RULES` (default: `true`; see [docs/configuration.md](configuration.md)).
- On container startup (`WattleWardContainer.start()`), `preload_default_rule_packs(rule_set_provider)` checks `rule_set_provider.get_pointer("core-lifecycle-rules")`:
  - **First boot (no pointer exists)**: Persists immutable `core-lifecycle-rules` v1 (SHA-256 hashed) and commits an initial pointer with `active_version=1`, `updated_by="system_preload"`.
  - **Subsequent boots (pointer already exists)**: **No-op**. Existing pointers—whether operators have promoted v2+, attached a shadow version, or executed an emergency rollback (`active_version=None`)—are **never overwritten** on restart.
- Operators and MCP agents can customize any default rule without touching Python code via the standard governance lifecycle: `dry_run_evaluate_rule_pack` → `propose_rule_pack` (v2) → `validate_rule_pack_proposal` → `deploy_shadow_rule_pack` → `promote_rule_pack` (Ed25519 HITL), or revert instantaneously via `rollback_rule_pack` (`<100ms`, AuthN-gated, zero HITL).

#### All 15 Built-In Rules (`core-lifecycle-rules` v1)

| # | Rule ID | Stratum | Priority | Trigger `FactType` & Predicates | Actions, Derived Facts & Dispatched Workflows |
|---|---|---|---|---|---|
| 1 | `vuln_detected_dispatch_enrichment` | 0 | 5 | `vulnerability_observed`: `enrichment_status == "pending"` | `dispatch_workflow("enrichment")` on `subject` |
| 2 | `vuln_validated_reachable_dispatch_verification` | 0 | 10 | `vulnerability_observed`: `enrichment_status == "validated"` AND `reachability_verdict != "unreachable"` AND `repro_status == "unverified"` | `set_node_fields(exposure_alert_open=True)` + `dispatch_workflow("two_stage_verification")` on `subject` |
| 3 | `vuln_confirmed_dispatch_mitigation` | 0 | 12 | `vulnerability_observed`: `repro_status == "confirmed"` | `dispatch_workflow("mitigation_synthesis")` on `subject` |
| 4 | `vuln_confirmed_dispatch_code_remediation` | 0 | 13 | `vulnerability_observed`: `repro_status == "confirmed"` | `dispatch_workflow("code_remediation")` on `subject` |
| 5 | `vuln_unused_dependency_deprioritize` | 0 | 15 | `vulnerability_observed`: `dependency_in_use == False` AND `reachability_verdict == "unreachable"` | `set_node_fields(priority_score=5.0, exposure_alert_open=False)` + `emit_derived_fact("repro_suppressed_unused_dependency")` |
| 6 | `vuln_critical_cvss_escalate` | 0 | 20 | `vulnerability_observed`: `cwe_severity >= 9.0` AND `NOT (reachability_verdict == "unreachable")` | `adjust_priority_score(+25.0, floor=90.0)` + `set_node_fields(exposure_alert_open=True)` + `emit_derived_fact("critical_exposure_detected")` |
| 7 | `canary_deployment_triggers_regression_gate` | 0 | 22 | `deployment_observed`: `rollout_state == "canary"` AND `image_digest not_empty` | `dispatch_workflow("regression_gate")` on `subject` |
| 8 | `prod_ring0_rollout_escalates_open_vulns` | 0 | 25 | `deployment_observed`: `rollout_state == "prod_100"` AND neighbor `environment_id` (`EnvironmentNode`) has `tier == "ring_0"` AND `environment_kind == "production"` | On `linked_open_vulnerabilities`: `adjust_priority_score(+20.0, floor=85.0)` + `set_node_fields(exposure_alert_open=True)` + `dispatch_workflow("re_score")` |
| 9 | `internet_endpoint_exposed_escalates_vulns` | 0 | 30 | `endpoint_observed`: `ingress == "internet_facing"` | On `linked_open_vulnerabilities`: `adjust_priority_score(+15.0, floor=75.0)` + `set_node_fields(exposure_alert_open=True)` |
| 10 | `env_ring0_prod_triggers_rescore` | 0 | 35 | `environment_observed`: `tier == "ring_0"` AND `environment_kind == "production"` | `dispatch_workflow("re_score")` on `subject` |
| 11 | `pr_opened_triggers_context_inheritance` | 1 | 8 | `pr_observed`: `status == "open"` | `dispatch_workflow("pr_context_inheritance")` on `subject` |
| 12 | `pr_merge_triggers_naked_repro_gate` | 1 | 10 | `pr_observed`: `status == "merged"` AND `remediates_vuln_ids not_empty` | `dispatch_workflow("naked_repro_gate")` on `subject` |
| 13 | `docs_invariant_changed_checks_broken_invariants` | 1 | 12 | `docs_invariant_observed` (any ADR or ThreatModel update) | `dispatch_workflow("check_broken_invariants")` on `subject` |
| 14 | `control_degraded_telemetry_emits_anomaly` | 1 | 15 | `control_telemetry_observed`: `error_5xx_delta_pct >= 0.05` OR `p99_latency_delta_ms >= 5.0` | `emit_derived_fact("edge_control_anomaly_detected")` + `dispatch_workflow("zero_auth_rollback")` + `dispatch_workflow("re_score")` on `subject` |
| 15 | `ticket_deprecated_triggers_rescore` | 1 | 20 | `ticket_observed`: `state == "deprecated"` | `dispatch_workflow("re_score")` on `subject` |

#### Workflow Intent Routing (`WattleWardContainer._dispatch_reconciler_workflow`)

When `WATTLE_ENABLE_REACTIVE_WORKFLOWS=true` (default), `FactReconciler` routes every `dispatch_workflow` intent emitted by active rules to its deterministic runtime workflow:

| Workflow Intent | Deterministic Target Service / Workflow | Method Invoked |
|---|---|---|
| `enrichment` | `EnrichmentWorkflow` | `enrich_vulnerability(target)` |
| `two_stage_verification` | `TwoStageVerificationWorkflow` | `execute(target)` |
| `mitigation_synthesis` | `MitigationSynthesisWorkflow` | `synthesize_and_shadow(target)` |
| `code_remediation` | `CodeRemediationWorkflow` | `generate_and_verify_patch(target)` |
| `regression_gate` | `RegressionGateWorkflow` | `evaluate_release_candidate(service_id=dep.service_id, candidate_image_digest=dep.image_digest)` |
| `naked_repro_gate` | `NakedReproGateWorkflow` | `evaluate_merged_pr(target)` |
| `zero_auth_rollback` | `ZeroAuthRollbackEngine` | `rollback_control(target, reason="rule_triggered:<rule_id>", trigger_source="symbolic_rule")` |
| `pr_context_inheritance` | `PRContextInheritanceService` | `inherit_context(target, mutator=MutatorPrincipal.SYMBOLIC_RECONCILER)` |
| `check_broken_invariants` | `LineageService` | `detect_broken_invariants()` |
| `re_score` | `BlastRadiusScorer` | `score_vulnerability(target)` *(when target is a `VulnerabilityNode`)* |

> **Note on Operational Asymmetry**: Emergency rollbacks triggered via `/emergency/rollback/{vuln_id}` or `EdgeTelemetryAlertWatcher` continue to invoke `ZeroAuthRollbackEngine` directly on the fast path **without** waiting behind the FIFO Fact Queue. Rule #14 (`control_degraded_telemetry_emits_anomaly`) provides an additional declarative safety net for telemetry facts reconciled through the queue.

---

## 6. Flat-Storage Rule Set Provider (`wattle_ward_core.ports.rules`)

### 6.1 Flat Storage Layout (Zero Separate Rule DB Required)

Rule packs live in plain, human-inspectable, GitOps-friendly flat storage (local directory, S3 prefix, or GCS prefix) using immutable content-addressed pack snapshots + a single atomic pointer file per pack:

```text
<rules_root>/
├── packs/
│   ├── core-posture-rules/
│   │   ├── v1.a41c89e0.json       # Immutable WORM snapshot (SHA-256 verified on every load)
│   │   ├── v2.7b92f014.json
│   │   └── v3.e83d11c2.json
│   └── pci-compliance-rules/
│       └── v1.9012ab44.json
├── pointers/
│   ├── core-posture-rules.json    # Atomic pointer: active_version=2, shadow_version=3, previous_active_version=1
│   └── pci-compliance-rules.json
└── proposals/
    └── prop-0194b2a1.json         # Candidate proposal + static validation + shadow replay report
```

**Why this flat layout works everywhere**:
- **Local / Docker (`FlatFileRuleSetProvider`)**: Reads/writes JSON/YAML files directly in `WATTLE_RULES_DIR` using atomic `write_tmp -> fsync -> os.replace()` for pointer swaps. Zero DB migrations; trivially mounted from a Git repo or Kubernetes ConfigMap/PVC.
- **AWS Option A (`S3RuleSetProvider`)**: Stores immutable packs in S3 (`Object Lock` compatible) and updates `pointers/<pack_id>.json` with S3 conditional writes (`IfMatch` ETag) for optimistic concurrency.
- **GCP Option B (`GCSRuleSetProvider`)**: Stores immutable packs in GCS WORM and updates `pointers/<pack_id>.json` with `if_generation_match` optimistic concurrency.

### 6.2 `RuleSetProvider` Port Interface (`Protocol`)

```python
@runtime_checkable
class RuleSetProvider(Protocol):
    """Flat-storage provider for versioned, proposable, promotable, rollbackable rule packs."""

    provider_id: str

    async def list_packs(self) -> list[RulePackPointer]: ...

    async def get_pointer(self, pack_id: str) -> RulePackPointer | None: ...

    async def get_pack_version(
        self, pack_id: str, version: int
    ) -> RulePackManifest | None:
        """Load pack snapshot and verify its SHA-256 content_hash before returning."""
        ...

    async def get_active_packs(self) -> list[RulePackManifest]:
        """Load all currently active (promoted) rule packs, SHA-256 verified."""
        ...

    async def get_shadow_packs(self) -> list[RulePackManifest]:
        """Load all currently shadowed rule packs for side-by-side dry-run diffing."""
        ...

    async def save_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        """Persist a proposed pack immutably as version N+1 in `proposed` state."""
        ...

    async def update_proposal(self, proposal: RulePackProposal) -> RulePackProposal: ...

    async def get_proposal(self, proposal_id: str) -> RulePackProposal | None: ...

    async def list_proposals(
        self, *, pack_id: str | None = None, state: RulePackState | None = None
    ) -> list[RulePackProposal]: ...

    async def commit_pointer(
        self,
        pointer: RulePackPointer,
        *,
        expected_etag: str | None = None,
    ) -> RulePackPointer:
        """Atomically swap `pointers/<pack_id>.json` with optimistic concurrency check."""
        ...
```

### 6.3 Rule Pack Lifecycle & Governance (Operational Asymmetry)

```mermaid
stateDiagram-v2
    [*] --> proposed: "propose_pack (Human / GitOps / Agent)"
    proposed --> validated: "validate_pack (Static + Stratification + Fact Replay)"
    validated --> shadow: "deploy_shadow_pack (Dry-Run Diffing)"
    shadow --> active: "promote_pack (Ed25519 Single-Use HITL Token)"
    validated --> active: "promote_pack (Ed25519 HITL, if shadow_required=False)"
    active --> deprecated: "Superseded by newer active version"
    active --> rolled_back: "rollback_pack (AuthN Only, <100ms, Bypasses Queue)"
    shadow --> rolled_back: "rollback_pack (AuthN Only)"
    rolled_back --> [*]: "Must submit NEW proposal version to re-enter"
```

1. **Propose (`propose_pack`)**:
   - Humans, CI/GitOps pipelines, or unprivileged LLM agents can submit a candidate `RulePackManifest` (e.g., proposing a new suppression or escalation rule).
   - Stored immutably under `packs/<pack_id>/v{N}.{hash[:8]}.json` and `proposals/<proposal_id>.json` with `state = proposed`. Zero effect on live reconciliation.
2. **Validate & Historical Replay (`validate_pack`)**:
   - **Static Validator** checks:
     - Schema & operator validity.
     - **Stratification & Acyclicity**: Verifies no rule in stratum `k` depends negatively on stratum `>= k` and no `emit_derived_fact` cycle exists.
     - **Mutation Matrix Pre-Check**: Rejects any `set_node_fields` action targeting fields outside `MutatorPrincipal.SYMBOLIC_RECONCILER` (e.g. attempting to mutate `repro_status` or `enforcement_state` fails validation immediately!).
     - **ReDoS Guard**: Rejects unbounded nested-quantifier regex patterns.
   - **Historical Fact Replay**: Runs the candidate pack in pure dry-run mode against the last `K` persisted `FactEnvelope`s from `LedgerStore` and compiles a `RulePackValidationReport` (how many facts matched, exact diff vs. current active pack, max evaluation latency in ms, error count == 0).
3. **Shadow Evaluation (`deploy_shadow_pack`)**:
   - Sets `pointer.shadow_version = candidate.version`.
   - `FactReconciler` evaluates both `active` and `shadow` packs on every live FIFO fact, commits **only** `active` effects, and records `RulePackShadowDiff` metrics (`wattle_ward.rules.shadow_divergence_total`) so operators observe live impact before promotion.
4. **Promote (`promote_pack` — Hard Roll-Forward)**:
   - Requires `state in {validated, shadow}`, `validation_report.passed == True`, and a **single-use challenge-nonce Ed25519 HITL attestation token** binding `(pack_id, version, content_hash, validation_report_hash, challenge_nonce)` verified via `KeyVerifier`!
   - Atomically swaps `pointers/<pack_id>.json`: `previous_active_version = old_active`, `active_version = new_version`, `shadow_version = None`.
5. **Rollback (`rollback_pack` — Trivial `<100ms` AuthN-Gated Reversal)**:
   - Exposed via `POST /emergency/rules/rollback/{pack_id}` and MCP `rollback_rule_pack(pack_id, reason)`.
   - **Behind Caller AuthN** (requires a valid, non-revoked EdDSA System JWT traded from OAuth2/OIDC — **zero Ed25519 HITL approval required**) and **bypasses the FIFO Fact Queue and Feed Gate**.
   - Loads `previous_active_version` (or an explicitly requested prior validated version), verifies its SHA-256 `content_hash`, atomically restores `pointers/<pack_id>.json` with conflict-retry, attributes the authenticated principal (`auth_http:<sub_id>`), marks the reverted version `rolled_back` (cannot jump directly back to `active`), and appends an immutable `RulePackRollbackReceipt` to `LedgerStore`.

---

## 7. Symbolic Reconciler Engine (`wattle_ward_core.reconciler`)

### 7.1 Reconciliation Algorithm (Per Leased FIFO Fact)

For each `LeasedFact` returned by `FactQueue.lease_next()`:

1. **Materialize Base Fact Delta**:
   - Load current `existing = await graph_service.get_node(fact.subject_node_id)` (if present).
   - Construct the updated base node from `fact.payload` and commit via `SymbolicGraphService.commit_node(...)` using the fact's originating watcher `MutatorPrincipal` (e.g. `DEPLOYMENT_WATCHER`, `INFRA_WATCHER`, `GITHUB_WATCHER`).
   - Compute `FactChangeDelta(old_state, new_state, changed_fields)`.
2. **Load Verified Active (+ Shadow) Rule Packs**:
   - Fetch active packs via `RuleSetProvider.get_active_packs()` (cached in-memory by `(pack_id, version, content_hash)` and invalidated immediately on pointer change or `content_hash` mismatch).
3. **Stratified Fixed-Point Evaluation**:
   - Sort all enabled rules across active packs by `(stratum ASC, priority ASC, pack_id ASC, rule_id ASC)`.
   - Maintain a working set of facts `[fact]` and bounded step counter (`max_rule_firings = 100`, `max_derivation_depth = 6`).
   - Evaluate predicates against an immutable read-only graph snapshot (bounded neighborhood depth `<= 3`) + `FactChangeDelta`.
   - Collect all emitted `RuleAction`s and `RuleMatchRecord`s (`pack_id`, `pack_version`, `pack_hash`, `rule_id`, `matched_bindings`, `actions_emitted`).
4. **Apply Authorized Graph Mutations & Workflow Intents**:
   - Execute `set_node_fields`, `upsert_edge`, and `adjust_priority_score` strictly through `SymbolicGraphService` under **`MutatorPrincipal.SYMBOLIC_RECONCILER`** (which is strictly barred by `MUTATION_MATRIX` from mutating `repro_status`, `enforcement_state`, `hitl_attestation_token_hash`, or `rollback_spec_ref`).
   - Dispatch `dispatch_workflow` intents idempotently (deduplicated by `(fact.fact_hash, rule_id, workflow_name)` in `LedgerStore`).
5. **Persist Deterministic Reasoning Trace ("Check My Work")**:
   - Append a `ReasoningTrace` with `verdict`, `subject_node_id`, traversed `symbol_trace`, `triggering_event_hash = fact.fact_hash`, and `rationale` including exact `active_pack_versions`, `fired_rules`, and `actions_applied`, stamped with `deterministic_proof_ref`.
6. **Optional Shadow Pack Evaluation**:
   - If any `shadow` packs are attached, evaluate them against the exact same `FactChangeDelta` in dry-run mode (catching any shadow error cleanly so a broken shadow pack can **never** fail live reconciliation!).
   - Persist `RulePackShadowDiff` when active vs. shadow actions diverge.
7. **Ack / Retry / DLQ**:
   - Call `await fact_queue.ack(leased.lease_id)`.
   - On transient error (e.g., `ConcurrencyConflictError` after retry budget), `nack(lease_id, dead_letter=False)`.
   - After `max_attempts` (default `5`), `nack(lease_id, dead_letter=True)` and emit DLQ telemetry.

### 7.2 Mutation Matrix Enforcement (`MutatorPrincipal.SYMBOLIC_RECONCILER`)

`MutatorPrincipal.SYMBOLIC_RECONCILER = "symbolic_reconciler"` is enforced in `domain/enums.py` and `MUTATION_MATRIX`:
- **Allowed**:
  - `VulnerabilityNode`: `priority_score`, `trust_ring`, `exposure_tier`, `data_sensitivity`, `exposure_alert_open` *(strictly FORBIDDEN: `repro_status`, `enrichment_status`, `repro_script_ref`, `oracle_spec_hash`)*.
  - `PRNode`: `inherited_compliance`, `inherited_trust_ring`, `inherited_invariants`, `blocking_reason`.
  - `ServiceNode` / `ApplicationNode` / `ProjectNode`: non-lifecycle metadata tags/invariants.
  - Typed edges validated by `ALLOWED_EDGE_ENDPOINTS`.
- **Explicitly Forbidden**:
  - `ControlNode.enforcement_state`, `ControlNode.hitl_attestation_token_hash`, `ControlNode.rollback_spec_ref`
  - `VulnerabilityNode.repro_status`
  - `OracleNode` (owned exclusively by `ORACLE_RUNNER`)

---

## 8. Rule Designer & Live-Graph Dry-Run Evaluator (MCP Agent Loop)

To make rule authoring safe, fast, and directly usable by both AppSec engineers and connected MCP AI agents, Wattle Ward provides a first-class **Rule Designer (`RuleDesignerService`)** and **Live-Graph Dry-Run Evaluator (`RuleDryRunEvaluator`)**.

```mermaid
flowchart LR
    AGENT["AppSec Engineer / MCP Agent"]
    DSL["describe_rule_dsl() (Schemas + Allowed Fields)"]
    DRY["dry_run_evaluate_rule_pack() (Read-Only Live Graph + Effective Changes)"]
    PROP["propose_rule_pack() (Immutable vN+1, state=proposed)"]
    VAL["validate_rule_pack_proposal() + deploy_shadow_rule_pack()"]
    CHAL["request_rule_promotion_challenge() -> Ed25519 Nonce"]
    PROM["promote_rule_pack(signed_token) (Authenticated Ed25519 HITL)"]
    RB["rollback_rule_pack(pack_id, reason) (AuthN Only, <100ms)"]

    AGENT --> DSL --> DRY
    DRY -->|"Iterate until effective diff is exact"| DRY
    DRY -->|"Satisfied"| PROP --> VAL --> CHAL --> PROM
    PROM -.->|"Any anomaly"| RB
```

### 8.1 Rule Designer (`RuleDesignerService`)

An agent or human designing a rule pack should never guess node field names, operators, or Mutation Matrix restrictions:
- **Schema & Policy Introspection (`describe_rule_dsl`)**: Returns a machine-readable catalog of:
  - All 10 `FactType`s and their Pydantic JSON schemas (`FactPayload` fields).
  - All 13 `NodeType`s and `ALLOWED_EDGE_ENDPOINTS`.
  - Exact fields authorized for `MutatorPrincipal.SYMBOLIC_RECONCILER` (and explicit forbidden fields like `repro_status` and `enforcement_state`).
  - Supported predicate operators, graph neighborhood selectors, and action templates with canonical examples.
- **Draft Linting (`lint_rule_pack`)**: Runs static checks before persistence (schema validation, stratification/negation cycle analysis, ReDoS regex guard, Mutation Matrix field authorization check, duplicate `rule_id` check) and returns structured `RuleLintDiagnostic(severity, rule_id, field, message, suggestion)` items so an MCP agent can self-correct deterministically.

### 8.2 Live-Graph Dry-Run Evaluation (`RuleDryRunEvaluator`)

Before proposing or promoting a rule pack, any engineer or MCP agent can run **`dry_run_evaluate_rule_pack`** against the **real live Symbolic Graph** with **strictly zero side effects** (an in-memory copy-on-write overlay sits in front of `GraphStore` — `GraphStore`, `LedgerStore`, and `EventBus` are NEVER mutated).

#### Supported Evaluation Modes
1. **Live Graph Sweep**: Evaluates the candidate pack against matching nodes currently in the Symbolic Graph (optionally scoped by `target_node_ids`, `application_id`, `service_id`, or `node_type`) by synthesizing current-state `FactEnvelope`s.
2. **Hypothetical / What-If Facts**: Evaluates caller-supplied `sample_facts` (e.g., *"what happens if `svc:checkout-api` rolls to `prod_100` in `env:checkout-prod`?"*) against the live graph topology.
3. **Historical Fact Replay**: Replays the last `N` real persisted `FactEnvelope`s from `LedgerStore` to measure real-world blast radius before promotion.

#### `RuleDryRunReport` (Exact Effective Changes Returned to MCP Agents)

```json
{
  "pack_id": "core-posture-rules",
  "candidate_version": 3,
  "candidate_content_hash": "sha256:e83d11c2...",
  "evaluation_mode": "live_graph_plus_sample_facts",
  "facts_evaluated": 12,
  "rules_fired": [
    {
      "rule_id": "prod_ring0_rollout_escalates_open_vulns",
      "stratum": 0,
      "match_count": 2,
      "matched_node_ids": ["vuln:CVE-2026-0812", "vuln:CVE-2026-1001"]
    }
  ],
  "effective_node_diffs": [
    {
      "node_id": "vuln:CVE-2026-0812",
      "node_type": "vulnerability",
      "changed_fields": ["priority_score", "trust_ring"],
      "before": { "priority_score": 65.0, "trust_ring": "ring_1" },
      "after": { "priority_score": 85.0, "trust_ring": "ring_0" }
    }
  ],
  "effective_edges_added": [],
  "effective_priority_deltas": [
    {
      "vulnerability_id": "vuln:CVE-2026-0812",
      "old_score": 65.0,
      "new_score": 85.0,
      "delta": 20.0,
      "reasons": ["Service promoted to Ring-0 production environment"]
    }
  ],
  "effective_workflows_triggered": [
    { "workflow": "re_score", "target_node_id": "vuln:CVE-2026-0812", "rule_id": "prod_ring0_rollout_escalates_open_vulns" }
  ],
  "effective_derived_facts": [],
  "baseline_diff_vs_active": {
    "active_pack_version": 2,
    "newly_affected_node_ids": ["vuln:CVE-2026-1001"],
    "removed_effect_node_ids": [],
    "changed_priority_deltas": 2,
    "new_workflow_dispatches": 2
  },
  "lint_diagnostics": [],
  "mutation_matrix_violations": [],
  "safe_to_propose": true,
  "evaluation_duration_ms": 4.2,
  "side_effects_committed": false,
  "deterministic_proof_ref": "sha256:9f20aa41..."
}
```

**Key Guarantees of Dry-Run Evaluation**:
- **Zero Side Effects**: Uses an in-memory overlay (`DryRunOverlayGraphStore`) wrapping the live read-only `GraphStore`, so multi-stratum derived rules see the *effective* changes produced by earlier strata within the same dry run without writing a single byte to the real database!
- **Mutation Matrix Enforcement During Dry Run**: Runs the real `MutationPolicy.validate(...)` on every projected mutation so any unauthorized field write surfaces immediately in `mutation_matrix_violations` with `safe_to_propose = false`.
- **Active vs. Candidate Diff**: Always computes `baseline_diff_vs_active` so connected MCP agents can present an exact human-readable impact summary (*"This proposed rule pack increases priority on 2 Ring-0 vulnerabilities and triggers 0 unintended regressions across 48 existing findings"*).

---

## 9. API, MCP & Observability Surfaces

### 9.1 HTTP Control Plane Endpoints (`wattle-ward-runtime`)

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /rules/dsl` | JWT (`rules:read`) | Return machine-readable Fact schemas, operators, actions, and `SYMBOLIC_RECONCILER` matrix rules |
| `POST /rules/dry-run` | JWT (`rules:read`) | Execute side-effect-free dry-run evaluation of an inline draft or `proposal_id` against the live graph |
| `GET /rules/packs` | JWT (`rules:read`) | List all rule packs with active, shadow, and previous rollback versions |
| `GET /rules/packs/{pack_id}/versions/{version}` | JWT (`rules:read`) | Fetch SHA-256 verified rule pack manifest |
| `POST /rules/proposals` | JWT (`rules:propose`) | Propose a new rule pack version (`state=proposed`) |
| `POST /rules/proposals/{proposal_id}/validate` | JWT (`rules:propose`) | Run static stratification/Matrix checks + historical fact replay |
| `POST /rules/proposals/{proposal_id}/shadow` | JWT (`rules:propose`) | Attach validated proposal as live `shadow_version` |
| `POST /rules/proposals/{proposal_id}/challenge` | JWT (`rules:promote`) | Mint single-use Ed25519 HITL promotion challenge |
| `POST /rules/proposals/{proposal_id}/promote` | **JWT (`rules:promote`) + Ed25519 HITL** | Verify signed HITL token & atomically swap `active_version` |
| `POST /emergency/rules/rollback/{pack_id}` | **JWT AuthN Only (Zero HITL)** | Instant `<100ms` atomic pointer revert to `previous_active_version` |
| `GET /facts/queue/stats` | JWT (`graph:read`) | Inspect FIFO queue depth (`pending`, `in_flight`, `dead_lettered`) |
| `POST /facts/reconcile/drain` | JWT (`scheduler:manage`) | Deterministically drain pending FIFO facts (dev/CI/ops trigger) |

### 9.2 MCP Server Tools (Designer, Dry-Run Eval, Propose, Authenticated Promote & Instant Rollback)

| MCP Tool | Mode | Auth Requirement | Purpose |
|---|---|---|---|
| `describe_rule_dsl` | `readonly` & `full` | None (read-only) | Returns Fact Contract schemas, node/edge topology rules, allowed operators, and writable fields for rule design |
| `list_rule_packs` | `readonly` & `full` | None (read-only) | Lists all rule packs with `active`, `shadow`, `previous_active` versions and lifecycle states |
| `get_rule_pack` | `readonly` & `full` | None (read-only) | Fetches a SHA-256 verified rule pack manifest (`pack_id`, optional `version`) |
| `dry_run_evaluate_rule_pack` | `readonly` & `full` | None (read-only, **zero writes**) | Evaluates an inline draft or `proposal_id` against the live Symbolic Graph (+ optional sample/historical facts) and returns exact effective changes & active-vs-proposed diff |
| `inspect_fact_queue_status` | `readonly` & `full` | None (read-only) | Returns FIFO Fact Queue depth (`pending`, `in_flight`, `dead_lettered`) and recent DLQ entries |
| `propose_rule_pack` | `full` | Unprivileged (cannot self-promote) | Lints and persists a candidate rule pack immutably as version `N+1` in `proposed` state |
| `validate_rule_pack_proposal` | `full` | Unprivileged | Runs static stratification/ReDoS/Mutation-Matrix checks + historical fact replay (`proposed -> validated`) |
| `deploy_shadow_rule_pack` | `full` | Unprivileged | Attaches a `validated` proposal as live `shadow_version` for side-by-side dry-run diffing |
| `request_rule_promotion_challenge` | `full` | Pre-promotion gate | Verifies validation/shadow prerequisites and issues a short-lived **single-use Ed25519 challenge nonce** |
| `promote_rule_pack` | `full` | **Ed25519 HITL Signature** | Verifies the signed single-use Ed25519 attestation token via `KeyVerifier`, burns the nonce, and atomically swaps `active_version` |
| `rollback_rule_pack` | `full` | **Zero HITL (`<100ms`)** | Bypasses FIFO queue, SHA-256 verifies `previous_active_version` (or requested prior version), atomically reverts pointer, and writes audit record |

### 9.3 Telemetry & Canonical `MetricNames`
- `wattle_ward.facts.enqueued_total` (`fact_type`, `source_watcher`, `deduplicated`)
- `wattle_ward.facts.queue_depth` (`state=pending|in_flight|dead_lettered`)
- `wattle_ward.reconciler.runs_total` (`fact_type`, `outcome`)
- `wattle_ward.reconciler.duration_ms` (`fact_type`)
- `wattle_ward.reconciler.rules_fired_total` (`pack_id`, `pack_version`, `rule_id`)
- `wattle_ward.rules.dry_run_total` (`pack_id`, `safe_to_propose`)
- `wattle_ward.rules.shadow_divergence_total` (`pack_id`, `shadow_version`)
- `wattle_ward.rules.promotions_total` (`pack_id`)
- `wattle_ward.rules.rollbacks_total` (`pack_id`, `slo_met`)

---

## 10. Contract Testing, Implementation Status & Next Steps

### Reusable Port Contracts (`wattle-ward-contracts`) — Implemented & Passing
1. **`FactQueueContractSuite`** (`facts_contract.py`): Verified against `SQLiteFIFOFactQueue`, `SQSFIFOFactQueue`, and `PubSubOrderedFactQueue` (causal FIFO ordering per `ordering_key`, parallel leasing across distinct keys, head-of-line exclusivity, exact dedup, and DLQ routing).
2. **`RuleSetProviderContractSuite`** (`rules_contract.py`): Verified against `FlatFileRuleSetProvider`, `S3RuleSetProvider`, and `GCSRuleSetProvider` (immutable versioned pack persistence, idempotent saves & hash conflict checks, SHA-256 tamper rejection, atomic pointer updates with ETag optimistic concurrency, proposal listing/updating, and active/shadow pack queries).

### Implementation Status
- [x] **Phase 1 — Core Contracts & Ports (`wattle-ward-core` + `wattle-ward-contracts`)**: `domain/facts.py` (11 discriminated `FactPayload` schemas + upcaster registry), `domain/rules.py`, `ports/facts.py`, `ports/rules.py`, `MutatorPrincipal.SYMBOLIC_RECONCILER` in `mutation_matrix.py`, 9 `MetricNames`, and both reusable contract suites.
- [x] **Phase 2 — Reconciler, Designer, Dry-Run Evaluator & Governance (`wattle-ward-core`)**: `SymbolicRuleEvaluator` (all operators, neighbor queries, stratified derived facts, ReDoS/cycle/Mutation-Matrix linter), `RuleDesignerService`, copy-on-write `DryRunOverlayGraphStore` & `RuleDryRunEvaluator`, `FactReconciler` (active + passive shadow diffing + `ReasoningTrace` persistence + retry/DLQ), `RulePackGovernanceService` (propose → validate → shadow → single-use Ed25519 HITL promote → `<100ms` AuthN-gated rollback), and the built-in 15-rule `core-lifecycle-rules` v1 pack (`default_lifecycle_rule_pack()` + idempotent `preload_default_rule_packs()`).
- [x] **Phase 3 — Local, AWS & GCP Adapters (`wattle-ward-local`, `wattle-ward-aws`, `wattle-ward-gcp`)**: `SQLiteFIFOFactQueue`, `FlatFileRuleSetProvider`, `SQSFIFOFactQueue`, `S3RuleSetProvider`, `PubSubOrderedFactQueue`, and `GCSRuleSetProvider` — all 6 contract-verified.
- [x] **Phase 4 — Runtime Wiring, HTTP Endpoints & MCP Tools (`wattle-ward-runtime`)**: `WATTLE_FACT_QUEUE_BACKEND`, `WATTLE_WATCHERS_AUTO_RECONCILE`, `WATTLE_RULES_BACKEND`, `WATTLE_RULES_DIR`, `WATTLE_PRELOAD_DEFAULT_RULES` in `WattleWardSettings`, `ProviderRegistry`, `WattleWardContainer` (including `_dispatch_reconciler_workflow` for all 10 workflow intents and distributed `fact_reconciler_drain` worker scheduling), all 12 HTTP endpoints (`/rules/*`, `/emergency/rules/rollback/{pack_id}`, `/facts/*`), and MCP tools (`17` readonly / `32` full).
- [x] **Phase 5 — 100% FactQueue Watcher Routing (AST-Enforced)**: All watchers (`VulnerabilityFindingWatcher`, `DeploymentInfraWatcher`, `DocsAsCodeWatcher`, `GitHubPRWatcher`, `JiraProjectWatcher`, `PolicyControlWatcher`, `GitHubOrgWebhookWatcher`, `KubernetesHTTPPollingWatcher`, `OutOfBandRepoWatcher`, `CartographySnapshotWatcher`, and `EdgeTelemetryAlertWatcher`) emit immutable `FactEnvelope`s strictly onto `FactQueue` with zero direct `GraphStore`/`SymbolicGraphService` imports (enforced by `tests/test_architecture_boundaries.py`).

### Future Enhancements (Post-Implementation)
- **YAML Rule Pack Serialization**: Optional YAML front-end parser alongside canonical flat JSON for GitOps-managed rule repositories.
