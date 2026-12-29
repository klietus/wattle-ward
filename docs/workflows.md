# Workflows & Reactive Pipelines

Wattle Ward runs **8 deterministic workflows** connected by an idempotent, loop-safe reactive `EventBus` and a partitioned causal FIFO `FactQueue`. Every graph mutation records an immutable `StateChangeEvent` in `LedgerStore` and triggers subscribed workflows keyed by `(node_id, state_version_hash, subscription_id)`.

---

## End-to-End Lifecycle Overview

```mermaid
flowchart TD
    FEED["1. External Feed Webhook\n(HMAC-SHA256 Verified)"]
    GATE["2. Calibrated Feed Decision Gate\n(Validate -> Dedup -> Debounce -> Jev Route)"]
    INTAKE["3. VulnerabilityIntakeService\n(Structural Dedup -> UUIDv7, pending)"]
    ENRICH["4. EnrichmentWorkflow\n(CVE/Graph Providers -> CAS -> ReasoningTrace)"]
    SKIP["enrichment_status=not_applicable\n(Patched / Unreachable — No Sandbox Spend)"]
    VERIFY["5. TwoStageVerificationWorkflow\n(Stage 1 Synthesis -> CAS -> Stage 2 Virgin Validation)"]
    MIT["6. MitigationSynthesisWorkflow\n(WAF/eBPF + Rollback -> Lower-Env -> Replay <=0.0001% -> Shadow)"]
    HITL["7. Ed25519 HITL Attestation Gate\n(Single-Use Nonce -> ENFORCED)"]
    REM["8. CodeRemediationWorkflow\n(Correlate -> Patch -> Isolated Oracle + Regression Test)"]
    NRG["9. Naked Repro Gate (PR Merged)\n(Clean Sandbox controls=[] -> Retire or Lock Stopgap)"]
    CI["10. CI/CD Regression Gate\n(All Service OracleNodes vs. Release Candidate)"]
    RB["Emergency AuthN-Gated Rollback\n(Authenticated Operator / 30s Circuit Breaker -> <100ms -> ROLLED_BACK)"]

    FEED --> GATE --> INTAKE --> ENRICH
    ENRICH -- "Not Applicable" --> SKIP
    ENRICH -- "Validated" --> VERIFY --> MIT --> HITL
    VERIFY --> REM
    HITL -- "PR Merged" --> NRG --> CI
    HITL -. "5xx >=0.05% or p99 >=5ms (30s) / Operator" .-> RB
```

---

## Workflow 1: Calibrated Feed Decision Gate (`ingestion/gate.py`)

Every external webhook (`/webhooks/findings`, `/webhooks/github`, `/webhooks/docs-as-code`, `/webhooks/jira`, `/webhooks/deployments`, `/webhooks/controls`) passes through `FeedDecisionGateEngine`:

1. **Validate**: Checks HMAC-SHA256 signature (in `api/auth.py`), required payload fields, non-empty `entity_key`, and freshness (`max_event_age_seconds`). Invalid events emit `GateAction.REJECT` → `dlq:<feed_id>`.
2. **Two-Tier Deduplication**:
   - Exact delivery dedup: `(feed_id, external_delivery_id)` in `LedgerStore`.
   - Semantic payload dedup: `(feed_id, entity_key, sha256_canonical(payload))` within `dedup_ttl_seconds` in `GateStateStore`.
3. **Event-Based Debouncing & Coalescing**: Rapid bursts for the same `(feed_id, entity_key)` merge in `GateStateStore` until the quiet window (`window_ms`) or hard ceiling (`max_wait_ms`) expires—**unless** `bypass_predicates` match (e.g., `trust_ring=ring_0`, `active_exploit=True`, `status=merged`), which immediately bypass debouncing.
4. **Calibrated Routing (`CalibratedDecisionModel` — Local or Jev)**: Evaluates the event and enforces deterministic confidence floors (`confidence_floor`, `allow_drop_below`) and safety overrides. Every verdict is audited in `LedgerStore` and tracked via `GET /gates/metrics`.

---

## Workflow 1B: Multi-Platform Bug Bounty Digestion (`watchers/bug_bounty.py`, `POST /webhooks/bug-bounty/{platform}`)

External bug bounty submissions from **HackerOne**, **Bugcrowd**, **Intigriti**, **YesWeHack**, and **Generic** webhooks are untrusted attacker-controlled text and pass through a **dual-step neuro-symbolic firewall** before entering the FIFO `FactQueue`:

```mermaid
flowchart TD
    HOOK["POST /webhooks/bug-bounty/{platform}\n(HMAC-SHA256 Verified)"]
    NORM["Platform Parser\n(H1 / Bugcrowd VRT / Intigriti / YWH / Generic)"]
    S1["Step 1: Deterministic Scanner + Quarantined Safety Classifier\n(Prompt Injection / Jailbreak / Tool Hijack / Exfil / Bidi)"]
    QU["WORM CAS Quarantine\n(quarantined_unsafe — Step 2 Never Called)"]
    NA["Filtered Out\n(informational / spam / out_of_scope)"]
    S2["Step 2: Concurrent Dual-Pass LLM Extraction\n(Pass A Primary + Pass B Skeptical Verifier)"]
    INT["Deterministic Field Intersection"]
    JEV["Jev Calibrated Discrepancy Arbiter\n(select_pass_a | select_pass_b | merge_conservative | quarantine)"]
    QD["WORM CAS Quarantine\n(quarantined_discrepancy)"]
    FQ["FIFO FactQueue\n(VULNERABILITY_OBSERVED, source_type=bounty)"]

    HOOK --> NORM --> S1
    S1 -- "Unsafe / Injection" --> QU
    S1 -- "Non-Actionable" --> NA
    S1 -- "Safe & Valid" --> S2 --> INT
    INT -- "Unanimous" --> FQ
    INT -- "Discrepancy" --> JEV
    JEV -- "Resolved" --> FQ
    JEV -- "Quarantined / Service Mismatch" --> QD
```

1. **Platform Normalization (`BugBountyPlatformParser`)**: Verifies HMAC-SHA256 webhook signature (`X-Wattle-Signature-256`, `X-H1-Signature`, `X-Bugcrowd-Signature`, `X-Intigriti-Signature`, `X-YesWeHack-Signature`) and normalizes platform payloads (including Bugcrowd VRT→CWE and P1–P5 mapping) into a frozen `RawBugBountyReport`.
2. **Step 1 — Quarantined Safety & Prompt-Injection Gate (`deterministic_safety_scan` + `BugBountySafetyClassifier`)**:
   - Runs an un-bypassable deterministic scanner for instruction overrides, fake system delimiters, jailbreaks, control-plane tool hijacking (`promote_rule_pack`, `set repro_status = 'confirmed'`), prompt/secret exfiltration, XML delimiter smuggling, and invisible/bidi Unicode obfuscation.
   - Runs a strictly isolated, zero-tool Step 1 classifier with randomized per-call nonce delimiters (`<untrusted_bounty_<nonce>>`) and fail-closed error handling.
   - Unsafe reports are **immediately quarantined** in WORM CAS (`status="quarantined_unsafe"`) and **never reach Step 2's LLM ingestion context**; non-actionable reports (`informational`, `duplicate_or_spam`, `out_of_scope`) are filtered cleanly (`status="filtered_non_actionable"`).
3. **Step 2 — Dual-Pass Sanitized LLM Digestion + Intersection + Jev Arbiter**:
   - Executes two independent extraction passes concurrently (`pass_a` primary technical extractor + `pass_b` skeptical cross-verifier, optionally on a distinct `WATTLE_BOUNTY_PASS_B_MODEL`) over sanitized text.
   - Computes exact deterministic field-level intersection (`compute_dual_pass_intersection`). Unanimous reports emit directly without arbitration.
   - Any field discrepancy invokes **`CalibratedDecisionModel` (Jev)** (`feed_id="bug_bounty_arbiter"`) with `select_pass_a`, `select_pass_b`, `merge_conservative`, and `quarantine_for_review` routes. Below `WATTLE_BOUNTY_ARBITER_CONFIDENCE_FLOOR`, secondary disagreements fall back to conservative intersection while `affected_service` mismatches **fail safe to `quarantined_discrepancy`**.
4. **Canonical Fact Emission**: Emits a typed `FactEnvelope(fact_type=VULNERABILITY_OBSERVED, payload=VulnerabilityFactPayload(source_type=BOUNTY, ...))` onto `FactQueue` for `FactReconciler` and downstream Enrichment → Two-Stage Verification.

---

## Workflow 2: Vulnerability Intake & Enrichment (`services/intake.py`, `workflows/enrichment.py`)

1. **`VulnerabilityIntakeService`**: Computes a deterministic structural `dedup_fingerprint` over `(affected_service, endpoint_id, cve_id, cwe_id, affected_package)` under `MutatorPrincipal.INTAKE_AGENT`. Duplicates return the existing node; novel findings mint a UUIDv7 `VulnerabilityNode` (`enrichment_status=pending`).
2. **`EnrichmentWorkflow` (Ordered Enrichment Chaining)**:
   - Dispatches matching `EnrichmentProvider` plugins in order: advisory providers (`osv_live`, `cve_research`) populate `affected_package`, `affected_ecosystem`, `patched_versions`, and `affected_symbols` first, then pass those discovered attributes straight into `code_reachability` and `graph_context`.
   - `code_reachability` scans configured repositories (`RepoInspector`) to answer **"which repos have this dependency?"** and **"is it actually in use in production code (vs. unused or test-only)?"** via Python AST and manifest/source analysis.
   - Persists raw advisory and reachability evidence immutably to `ArtifactStore` (CAS).
   - Cross-checks applicability, patched versions, and code reachability against live `DeploymentNode`s; marks unused/test-only or patched dependencies `not_applicable` (`ENRICHMENT_DEPENDENCY_NOT_IN_USE_SKIP_REPRO`) to avoid wasting sandbox budget.
   - Commits **only** enrichment fields (`enrichment_status`, `cwe_id`, `cwe_severity`, `affected_package`, `affected_repos`, `dependency_in_use`, `repro_hypotheses`, `enrichment_artifact_refs`, `reachability_verdict`) under `MutatorPrincipal.ENRICHMENT_PIPELINE` (strictly barred from modifying `repro_status`).
   - Persists a verifiable `ReasoningTrace` ("Check My Work") and re-runs `BlastRadiusScorer` when `validated`.

---

## Workflow 3: Two-Stage Verification (`workflows/verification.py`)

Supports both **Self-Hosted Snapshot Sandboxes** and **SaaS Remote Staging Endpoint Runners**:

1. **Stage 1 (Synthesis)**: Provisions an ephemeral isolated sandbox (`stage1_sandbox_id`), invokes `SynthesisAgent` (guided by validated `repro_hypotheses`), captures `ReportResultPayload` (`repro_script`, `oracle_spec`, `execution_trace`), stores all artifacts immutably in CAS, and immediately destroys Stage 1.
2. **Stage 2 (Independent Cold-Boot Validation)**: Provisions a **virgin** sandbox (`stage2_sandbox_id`, zero shared state, no synthesis agent present), fetches SHA-256-verified `repro.sh` from CAS, executes it, evaluates `OracleSpec` via `DeterministicOracleEvaluator` (`http_status`, `regex_match`, `exit_code`, `coredump`), and destroys Stage 2.
3. **Confirmation**: On `oracle_matched == True`, commits `OracleNode` (`regression_test_registered=True`) and transitions `VulnerabilityNode.repro_status` to `confirmed` under `MutatorPrincipal.ORACLE_RUNNER`.

---

## Workflow 4: Mitigation Synthesis, Replay & Ed25519 HITL (`workflows/mitigation.py`, `governance/attestation.py`)

1. **Rule Synthesis**: `DefenseAgent` emits a declarative WAF/eBPF rule and a matching `rollback_spec`; both are persisted to CAS.
2. **Lower-Environment Validation**: Provisions a test sandbox with the candidate control active; verifies `repro.sh` is **blocked** (`oracle_matched == False`) AND the service regression suite passes (`exit_code == 0`).
3. **Historical Traffic Replay Gate**: Evaluates the rule via `TrafficReplayEngine` and rejects if $\text{false\_positive\_rate} > 0.0001\%$ (`1e-6`).
4. **Shadow Deployment & `EvidenceBundle`**: Deploys via `EdgeEnforcer.deploy_shadow(...)`, sets `ControlNode.enforcement_state = shadow`, attaches `mitigates` / `bound_to` edges, and compiles shadow telemetry into a content-addressed `EvidenceBundle` in CAS.
5. **Ed25519 HITL Promotion**:
   - Operator invokes `request_enforcement_token(bundle_hash)` → validates all roll-forward gates and mints a short-lived, single-use `challenge_nonce` bound to `(bundle_hash, mitigation_hash, rollback_hash, control_state_version_hash)`.
   - Operator signs with their hardware Ed25519 key and calls `submit_attestation(token)` → verifies signature against `KeyVerifier`, checks TTL and live hashes, atomically burns the single-use nonce, calls `EdgeEnforcer.enforce(...)`, and transitions `ControlNode` to `enforced` under `MutatorPrincipal.HITL_ATTESTATION_GATE`.

---

## Workflow 5: Code Remediation (`workflows/remediation.py`)

Implements Section 3's `Correlate -> Fix -> Test` loop:
1. Reads the confirmed `OracleNode`, `repro.sh`, and Stage 2 trace from CAS.
2. Invokes `RemediationAgent` to produce a minimal-churn unified diff (`RemediationPatchProposal`), stored immutably in CAS linked to `canonical_id`.
3. Boots a **naked** isolated sandbox (`controls=[]`) with `patch_diff` applied, verifies `repro.sh` fails (exploit defeated) and the service regression suite passes, and returns `RemediationValidationResult(ready_for_appsec_pr=True)`.

---

## Workflow 6: Naked Repro Gate & CI/CD Regression Gate (`workflows/naked_repro_gate.py`, `workflows/regression_gate.py`)

- **Naked Repro Gate** (triggered automatically when a PR with a `remediates`/`closes` edge merges):
  1. Flips linked enforced `ControlNode`s to `queued_for_retirement`.
  2. Boots the candidate image (or hits the staging preview without WAF bound) **naked (`controls=[]`)** and runs the original `repro.sh`.
  3. **Exploit Defeated**: Executes `rollback_spec` to unbind the stopgap, sets `ControlNode -> retired`, records retirement timestamp/commit SHA/trace digest on the `mitigates` edge, and marks `VulnerabilityNode -> resolved`.
  4. **Still Exploitable**: Locks `ControlNode` back to `enforced`, rejects closure, and emits an `incomplete_remediation_alert` + `ReasoningTrace`.
- **CI/CD Regression Gate** (`POST /ci/regression-gate` or `wattle-ward regression-gate`):
  - Executes **all** registered `OracleNode`s for a service against a release candidate image in a single naked sandbox, returning a `RegressionGateReport` and optionally retiring stopgaps on 100% pass.

---

## Workflow 7: AuthN-Gated Atomic Rollback & Circuit Breaker (`governance/rollback.py`, `governance/circuit_breaker.py`)

- **Manual Trigger**: `POST /emergency/rollback/{vuln_id}` (behind **AuthN** — requires a valid, non-revoked OAuth-exchanged EdDSA System JWT; **zero Ed25519 HITL approval required**, bypasses all feed gates and FIFO queue) or MCP `abort_mitigation_rollback(vuln_id, reason)`.
- **Automated Circuit Breaker**: `CircuitBreakerMonitor` watches `GatewayTelemetrySample` streams and triggers rollback automatically if `error_5xx_delta_pct >= 0.05` or `p99_latency_delta_ms >= 5.0` sustained for `>= 30s`.
- **Atomic Execution**: Verifies `rollback_spec` SHA-256 against CAS, unbinds edge filter (`<100ms` SLO), retries across `ConcurrencyConflictError` so concurrent telemetry updates can never block a revert, forces `ControlNode -> rolled_back`, re-opens exposure alerts, emits repeated-rollback anomaly telemetry, and persists a `RollbackReceipt` attributing the authenticated operator.

---

## Workflow 8: Causal FIFO Fact Reconciliation & Governed Symbolic Rules (`rules/reconciler.py`, `rules/designer.py`, `rules/governance.py`)

1. **Fact Enqueue & Causal FIFO Lease (`FactQueue`)**: Watcher-emitted `FactEnvelope`s enqueue onto partitioned FIFO queues (`ordering_key`, e.g. `app:checkout`). `FactReconciler` leases at most one in-flight fact per `ordering_key`, deduplicates exact replays, retries transient errors, and dead-letters poison payloads after `max_attempts`.
2. **Materialize & Stratified Rule Evaluation (`SymbolicRuleEvaluator`)**: Materializes base node updates, loads SHA-256-verified active rule packs from flat storage (`RuleSetProvider`), evaluates rules in deterministic `(stratum, priority, pack_id, rule_id)` order (supporting neighbor queries and derived facts), applies mutations strictly under `MutatorPrincipal.SYMBOLIC_RECONCILER`, and writes a verifiable `ReasoningTrace`.
3. **Passive Shadow Evaluation**: Simultaneously runs any attached `shadow_version` pack in dry-run mode on live FIFO facts without committing side effects, emitting `RulePackShadowDiff` records when active vs. shadow diverge.
4. **Designer, Live-Graph Dry-Run & Governed Lifecycle**:
   - Engineers and MCP agents call `describe_rule_dsl` and `dry_run_evaluate_rule_pack` (zero writes via `DryRunOverlayGraphStore`) to preview exact projected diffs and `baseline_diff_vs_active`.
   - `propose_pack` → `validate_proposal` → optional `deploy_shadow_pack` → `request_promotion_challenge` → **Ed25519 signed `promote_rule_pack`** atomically swaps the active pointer.
   - `POST /emergency/rules/rollback/{pack_id}` (behind **AuthN**, zero HITL required) or MCP `rollback_rule_pack` executes a **`<100ms`** atomic revert bypassing the FIFO queue, attributing the authenticated caller, and marking the reverted version `rolled_back`.

---

## Default Reactive EventBus Subscriptions (`workflows/subscriptions.py`)

| Subscription ID | Trigger Transition | Automated Action |
|---|---|---|
| `vuln_created_enrich` | `VulnerabilityNode` created (`enrichment_status=pending`) | Dispatches `EnrichmentWorkflow` |
| `vuln_enriched_verify` | `VulnerabilityNode` (`enrichment_status -> validated`) | Dispatches `TwoStageVerificationWorkflow` |
| `vuln_confirmed_mitigate` | `VulnerabilityNode` (`repro_status: unverified -> confirmed`) | Dispatches `MitigationSynthesisWorkflow` |
| `pr_merged_naked_repro_gate` | `PRNode` (`status: open -> merged`) | Dispatches `NakedReproGateWorkflow` |
| `deployment_prod100_rescore` | `DeploymentNode` (`rollout_state: canary -> prod_100`) | Re-scores open findings for service |
| `ticket_deprecated_rescore` | `TicketNode` (`state -> deprecated`) | Re-scores tracked vulnerabilities |
| `control_rolled_back_reopen_alerts` | `ControlNode` (`enforcement_state: enforced -> rolled_back`) | Re-opens `exposure_alert_open` & re-scores |
| `environment_tier_rescore` | `EnvironmentNode` (`tier` changed) | Re-scores all child vulnerabilities in blast radius |
