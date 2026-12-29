# Agentic Vulnerability Triage, Reproduction, and Deterministic Mitigation Platform

**Technical Specification & Architecture Design**
*Author: Brett Earley | December 16, 2026*

---

## 1. Executive Overview & Architectural Philosophy

### Problem Statement

Modern enterprise infrastructure, distributed cloud microservices, and autonomous operational fleets emit an overwhelming volume of vulnerability alerts across SAST, DAST, dependency manifests, and bug bounties. A standard two-person Application Security (AppSec) team is routinely tasked with managing thousands of weekly signals across high-consequence endpoints. Manual triage, reproduction, patch validation, and rollback operations cannot scale against this surface area, leading to critical alert fatigue, missed zero-days, and prolonged windows of exposure.

### Core Design Principle: Neuro-Symbolic Separation of Concerns

This platform enforces a strict separation between probabilistic reasoning and deterministic execution:

- **Neural / Agentic Layer**: Handles non-deterministic, semantic tasks—unstructured alert ingestion, contextual dependency analysis, exploit hypothesis formulation, reproduction script synthesis, and rule/patch generation.
- **Deterministic Systems Layer**: Governs state, verification, and boundary containment—isolated ephemeral microVMs, immutable base image snapshots, cryptographic attestation gates, live shadow-telemetry verification, and atomic rollbacks.

> No AI agent possesses autonomous authorization to deploy active runtime modifications or merge production pull requests. Agents merely synthesize proposals and executable artifacts; deterministic oracles and humans hold the enforcement gates.

### Operational Asymmetry

To ensure operational stability and safety in mission-critical environments:

- **Hard to Roll Forward**: Transitioning any mitigation from shadow mode to active production enforcement requires an exhaustive evidence chain, zero-defect execution against an independent cold-boot verification oracle, passing a production-replay false-positive threshold, and a cryptographically signed Human-in-the-Loop (HITL) attestation token.
- **Trivial to Roll Back (Behind AuthN, Zero HITL)**: Reverting an active mitigation requires no elevated AppSec approval or Ed25519 HITL attestation tokens. Rollbacks can be executed instantly via automated circuit-breaker telemetry triggers (e.g., latency spikes, 5xx rate elevation) or via a single-command override by any **authenticated** operator (valid short-lived EdDSA System JWT traded from OAuth2/OIDC — blocking anonymous rollback abuse). Rollbacks execute deterministic reversal scripts atomically and record structured audit logs attributing the caller.

| Dimension | Neural / Agentic Plane | Deterministic Systems Plane |
|---|---|---|
| **Operational Domain** | Semantic inference, payload construction, hypothesis testing | State tracking, sandbox lifecycle, traffic telemetry, gating |
| **Failure Modes** | Hallucinations, syntax defects, malformed payloads | Execution timeouts, strict assertion failures, policy rejections |
| **Security Envelope** | Zero-trust execution, restricted context, ephemeral toolchains | Hardware-isolated microVMs, immutable snapshots, PKI |
| **Production Impact** | Strictly zero direct egress or infrastructure write permissions | Governed runtime enforcement, atomic rule rollback |

---

## 2. Canonical Vulnerability Database (Single Source of Truth)

The Canonical Vulnerability Database acts as the centralized system of record. Heterogeneous scanner outputs and external disclosures are ingested, deduplicated, and mapped to a single normalized entity that continuously accrues verifiable metadata across its operational lifecycle.

| Lifecycle Stage | Schema Field Category | Description & Technical Attributes |
|---|---|---|
| **Triage & Identity** | Core Identifiers | `canonical_id` (UUIDv7), `source_type` (`sast`, `dast`, `sca`, `cve`, `crashdump`, `bounty`), `cve_id`, `cwe_id`, `affected_service`, `commit_sha`. |
| **Triage & Identity** | Target Environment | `target_snapshot_id` (content-addressed hash of the base OS, dependencies, and application container tree). |
| **Triage & Identity** | Ownership Routing | `codeowners_entry`, `git_velocity_owner`, `routing_issue_queue_ref`. |
| **Triage & Identity** | Blast-Radius Metadata | `exposure_tier` (`internet_facing`, `edge_mesh`, `internal_vpc`), `trust_ring` (Ring 0–3), `data_sensitivity` (`pii`, `pci`, `operational_safety`). |
| **Reproduction** | Execution State | `repro_status` (`unverified`, `confirmed`, `non_reproducible`, `flaky`). |
| **Reproduction** | Artifact References | `repro_script_ref` (Git LFS/S3 content-addressed URI), `oracle_spec_hash` (SHA-256 of the verification oracle contract). |
| **Reproduction** | Runtime Telemetry | `trace_artifact_ref` (strace log, eBPF syscall capture, raw HTTP traffic capture bundle). |
| **Mitigation** | Rule Synthesis | `mitigation_type` (`waf_rule`, `ebpf_filter`, `source_patch`), `mitigation_artifact` (declarative rule definition or unified diff). |
| **Mitigation** | Pre-Flight Validation | `lower_env_validation` (`passed`, `failed`), `false_positive_score` (computed over historical traffic replay corpus). |
| **Mitigation** | Reversibility | `rollback_spec` (deterministic declarative inversion recipe, e.g., removal manifest or ipset flush). |
| **Enforcement** | Pipeline State | `enforcement_state` (`draft`, `shadow`, `enforced`, `rolled_back`). |
| **Enforcement** | Telemetry & Audit | `shadow_telemetry_digest` (match count, false-alarm baseline, p99 latency delta), `hitl_attestation_token` (Ed25519 signature payload). |
| **Enforcement** | Rollout Health | `rollout_timestamp`, `health_check_status`, `active_error_budget_consumption`. |

---

## 3. Asynchronous Enrichment & Verification Workflows

```text
Alert Ingest ──► Blast Radius & Routing ──► Stage 1: Synthesis & Repro (MicroVM 1)
                                                         │
                                                         ▼
                                            Stage 2: Cold Validation (MicroVM 2)
                                                         │
                                                         ▼
                                            Mitigation Synthesis & Replay
                                                         │
                                                         ▼
                                             Staged Shadow Deployment
                                                         │
                                                         ▼
                                            Attested HITL Enforcement
```

### Blast Radius & Ownership Routing Workflow

1. **Metadata Aggregation**: Ingest pipeline parses static repository metadata (`CODEOWNERS`, `security.yaml`, directory-level Git commit velocity).
2. **Topology Synthesis**: Correlates service identity with ground-truth infrastructure graphs:
   - Load balancer and API gateway bindings to determine internet-facing vs. internal ingress.
   - Service mesh egress/ingress policies and VPC peering boundaries.
   - IAM privilege boundaries and access to Tier-0 safety control loops.
3. **Priority Scoring**: Ranks items via an absolute consequence index:

$$\text{Priority} = f(\text{CWE Severity}, \text{Ingress Exposure}, \text{Data Classification}, \text{Safety Criticality})$$

### Two-Stage Sandboxed Reproduction Workflow

```text
┌────────────────────────────────────────────────────────────────────────┐
│ Stage 1: Synthesis & Repro (Isolated Ephemeral MicroVM 1)              │
│ ┌──────────────────────┐      ┌──────────────────────────────────────┐ │
│ │ Ephemeral Agent      │ ───► │ Target Snapshot + Probe Tools        │ │
│ └──────────────────────┘      └──────────────────┬───────────────────┘ │
│                                                  │                     │
│               Outputs Single Artifact:           ▼                     │
│               repro.sh + oracle_spec ───► Content-Addressed Storage    │
└──────────────────────────────────────────────────┼─────────────────────┘
                                                   │
                                                   ▼
┌────────────────────────────────────────────────────────────────────────┐
│ Stage 2: Independent Cold-Boot Validation (Clean MicroVM 2)            │
│ ┌──────────────────────┐      ┌──────────────────────────────────────┐ │
│ │ Clean Agent Context  │ ───► │ Target Snapshot (Virgin State)       │ │
│ └──────────────────────┘      └──────────────────┬───────────────────┘ │
│                               Executes repro.sh  │                     │
│                                                  ▼                     │
│                               Deterministic Oracle Validation Check    │
│                               [ pass / fail ] Hard Halt                │
└────────────────────────────────────────────────────────────────────────┘
```

#### Ephemeral Air-Gapped Environment Setup
The platform leverages isolated microVM instances (e.g., AWS Firecracker or Cloud Hypervisor) booted directly from immutable, versioned container snapshots generated during the target application's original CI/CD pipeline run. The VM runtime enforces strict network namespace isolation with all public egress severed.

#### Stage 1: Synthesis & Reproduction
The vulnerability ingestion bundle is delivered into an isolated microVM along with an execution-constrained LLM agent and baseline diagnostic tools (`curl`, `gdb`, `strace`, Python runtime). The agent's external surface area is strictly limited to an internal mock interface and a single output tool:

```json
{
  "tool": "report_result",
  "parameters": {
    "repro_script": "string (bash/python standalone script)",
    "oracle_spec": {
      "assertion_type": "http_status | regex_match | exit_code | coredump",
      "expected_value": "string"
    },
    "execution_trace": "string (base64 encoded trace telemetry)"
  }
}
```

The agent iteratively probes the local target application until the vulnerability manifests, generating a reproducible execution script (`repro.sh`) and an objective pass/fail validation oracle contract.

#### Stage 2: Independent Cold-Boot Validation
A completely clean, unpolluted microVM instance is instantiated from the identical base snapshot. It shares zero persistent volume state, memory context, or intermediate logs with Stage 1. A fresh, unprivileged validation runner invokes the synthesized `repro.sh` directly against the virgin environment without the synthesis agent present. The deterministic oracle validates the vulnerability state:

```json
{
  "tool": "report_validation",
  "parameters": {
    "status": "pass | fail",
    "stdout": "string",
    "stderr": "string",
    "oracle_matched": true
  }
}
```

If `oracle_matched` is `true`, the vulnerability transitions to `repro_status: confirmed`. The microVM is immediately destroyed via a hard memory zero-fill.

### Mitigation Synthesis Workflow

1. **Rule Generation**: Using the confirmed trace and execution script, a defense agent synthesizes declarative mitigations:
   - **L7 WAF**: ModSecurity/Coraza CRS expressions or Envoy WASM filters targeting normalized parameters.
   - **Kernel/Host**: eBPF LSM / socket-filter programs blocking malicious syscall transitions or payloads.
   - **Inversion Manifest**: A deterministic, matching `rollback_spec` to instantly unbind the filter.
2. **Lower-Environment Validation**: The candidate rule is loaded into a test-stage microVM running the application snapshot.
   - The confirmed `repro.sh` is executed; the rule must cause the reproduction attempt to fail (e.g., HTTP 403 or blocked syscall).
   - Standard unit/integration suites are replayed against the protected snapshot; the rule must produce zero regressions.
3. **Historical Traffic Replay**: The mitigation is evaluated against an anonymized historical production traffic stream:

$$\text{False Positive Rate} = \frac{\text{Interception of Valid Historical Transactions}}{\text{Total Historical Volume}} \le 0.0001\%$$

### Staged Shadow-to-Enforced Workflow

1. **Deployment to Edge/Mesh (Shadow Mode)**: The mitigation rule is deployed into production infrastructure with enforcement set to `log_only` / `dry_run`.
2. **Telemetry Aggregation Window**: For an observation period (e.g., 24 hours), production traffic is evaluated. Telemetry pipelines capture total rule matches, false-positive indicators (e.g., valid user session IDs triggering drops), and ingress p99 latency deltas.
3. **Evidence Compilation**: Aggregates all Stage 1, Stage 2, and Shadow telemetry into a content-addressed bundle.

### Code Remediation Workflow (`Correlate -> Fix -> Test`)

1. **Source Mapping**: Correlates the `strace` path, stack frame addresses, and HTTP paths to concrete source files, classes, and Git line-level blame within the target repository.
2. **Patch Generation**: A coding agent generates a targeted source code fix minimizing line churn to remediate root causes without altering surrounding API contracts.
3. **Deterministic Oracle Test**: The patch is applied to the repository snapshot in an isolated build runner. The `repro.sh` script is re-run against the patched build; the test must report complete remediation, and the service regression test suite must pass cleanly.
4. **Turnkey Delivery**: The validated patch, linked directly to the `canonical_id` and test proof, is routed first to AppSec review and subsequently deposited directly into the engineering team's active issue queue as a pull request.

---

## 4. Governance, Attested HITL Enforcement & Rollback Asymmetry

```text
                ┌────────────────────────────────────────┐
                │     Content-Addressed Evidence Bundle   │
                │  - Repro Proof & Stage 2 Clean Trace   │
                │  - Shadow Mode Match & Latency Telemetry│
                │  - Validated Rollback Specification    │
                └───────────────────┬────────────────────┘
                                    │
                                    ▼
                     Human Security Engineer Review
                                    │
                Signs with Private Ed25519 Engineering Key
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ Cryptographic Attestation Token Delivered to Control Plane             │
│ [ vuln_id + artifact_hash + rollback_hash + telemetry_digest ]         │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
                      ACTIVE PRODUCTION ENFORCEMENT
                                    │
    ┌───────────────────────────────┴───────────────────────────────┐
    │                                                               │
    ▼                                                               ▼
Normal Operations                                 Anomaly Detected (5xx / Latency)
                                                                    │
                                                  Circuit Breaker Triggered (Zero HITL)
                                                                    │
                                                                    ▼
                                                  IMMEDIATE ATOMIC ROLLBACK
                                                  - Revert to Base Routing
                                                  - Telemetry Audit Record
```

### Content-Addressed Evidence Bundle

All assets supporting a proposed mitigation are bundled into a signed, immutable manifest referenced by its SHA-256 root hash:

```json
{
  "bundle_id": "sha256:d8e8fca2dc0f896bc7bf4d8e8b02c89284d4262723f3579bfa67e522961f3699",
  "vulnerability_id": "VULN-2025-0812",
  "target_service": "payments-ingress",
  "commit_sha": "9f83ab28e469273c52e4a68e612948bbef61a384",
  "reproduction_oracle_hash": "sha256:4a38f36c57917c2f6d8a203e4811cfba7843825f32b814ef2d99d34346bc458a",
  "mitigation_artifact_hash": "sha256:1a2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c",
  "rollback_spec_hash": "sha256:b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2",
  "shadow_telemetry_digest": {
    "observation_window_hours": 24,
    "evaluated_requests": 14205500,
    "simulated_drops": 4,
    "false_positive_probability": 0.00000028,
    "p99_latency_delta_ms": 0.08
  }
}
```

### Cryptographically Attested HITL Tokens

Active enforcement is blocked at the gateway configuration layer unless accompanied by a short-lived cryptographic attestation token:

- **Signing Algorithm**: Ed25519 signature generated via a hardware security key (FIDO2/WebAuthn or personal YubiKey) held by an authorized AppSec Engineer.
- **Token Structure**:

```json
{
  "token_type": "HITL_ENFORCEMENT_AUTHORIZATION",
  "issued_at": 1740873600,
  "expires_at": 1740877200,
  "subject": {
    "vuln_id": "VULN-2025-0812",
    "bundle_hash": "sha256:d8e8fca2dc0f896bc7bf4d8e8b02c89284d4262723f3579bfa67e522961f3699",
    "mitigation_artifact_hash": "sha256:1a2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c",
    "rollback_spec_hash": "sha256:b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2"
  },
  "signer_identity": "sec-eng-04@infra.internal",
  "signature": "3b6f849c...ed25519_sig...84fa201b"
}
```

Agents, control plane APIs, and automated systems lack the private key material required to craft this token. Production ingress controllers reject any mitigation rollout without verifying this cryptographic payload against the internal AppSec public keyset.

### Instant Rollback Engine (Behind AuthN, Zero HITL)

While promotion requires `appsec`/`admin` RBAC, multi-party verification, and Ed25519 HITL PKI tokens, rollbacks require **only caller AuthN** (a valid, non-revoked System JWT) and zero HITL sign-off:

- **Trigger Conditions**:
  - *Automated*: Gateway 5xx rate increases by $\ge 0.05\%$, or p99 latency increases by $\ge 5\text{ms}$ sustained for 30 seconds.
  - *Manual*: Any authenticated engineer or on-call developer invokes the rollback endpoint with their OAuth-exchanged System JWT via terminal, web console, or MCP tool (anonymous unauthenticated callers are rejected with `401 Unauthorized`).
- **Execution**: Production nodes immediately execute the pre-verified `rollback_spec`, unbinding the filter in $<100\text{ms}$.
- **Post-Rollback State**: Mitigation state is instantly forced to `rolled_back`. Re-enabling the rule requires entering the complete shadow pipeline again and acquiring a new human attestation signature.

---

## 5. MCP Control Plane & Continuous Security Regression

### MCP (Model Context Protocol) Server Integration

The platform implements an MCP server boundary. Engineers interact with vulnerabilities, execution sandboxes, and evidence files directly from local AI-assisted development environments without requiring raw SSH, cloud infrastructure access, or ingress control plane privileges.

| Tool Name | Scope | Input Schema | Return Payload |
|---|---|---|---|
| `list_unresolved_vulnerabilities` | Query | `{"tier": "string", "min_priority": 0}` | Array of canonical vulnerability records matching criteria. |
| `get_evidence_bundle` | Read | `{"vuln_id": "string"}` | Complete JSON content-addressed evidence bundle with metrics. |
| `dispatch_reproduction` | Execution | `{"vuln_id": "string", "force_fresh": true}` | `workflow_run_id`, live trace streaming socket URI. |
| `request_enforcement_token` | Auth Prompt | `{"bundle_hash": "string"}` | Challenge string for hardware token / YubiKey signing. |
| `submit_attestation` | Mutation | `{"token": "string"}` | Deployment status, active edge confirmation timestamps. |
| `abort_mitigation_rollback` | Emergency | `{"vuln_id": "string", "reason": "string"}` | Immediate rollback receipt, execution timing, logs. |

### Engineer Morning Operations Loop

1. **Queue Retrieval**: `list_unresolved_vulnerabilities(min_priority=80, state="shadow_complete")`
2. **Evidence Evaluation**: Calls `get_evidence_bundle` for top items, surfacing reproduction trace, Stage 2 independent validation log, and shadow window metrics (e.g., `"0 false positives over 14.2M requests"`).
3. **Hardware Sign-Off**: Verifies the diff, invokes `request_enforcement_token`, signs with hardware security key, and calls `submit_attestation`. Active mitigation applies within seconds.

### CI/CD Security Regression Gate

Runtime mitigations (WAF rules, eBPF maps) represent transient stopgaps, not permanent fixes. The platform enforces full closure via the software development lifecycle:

1. **Regression Corpus Ingestion**: Every confirmed Stage 1 / Stage 2 `repro.sh` script is automatically converted into an integration test case within the Canonical Security Corpus.
2. **Pipeline Enforcement**: On every release candidate build, the CI/CD orchestrator boots an ephemeral container from the candidate image, executes all historical vulnerability reproduction scripts mapped to that service, and verifies all oracle conditions register as resolved.
3. **Safe Rule Deprecation**: Once a release candidate containing the confirmed source fix passes the regression gate and rolls out to 100% of production traffic, the platform issues an automated, auditable retirement order for the corresponding transient WAF or eBPF mitigation.

---

## 6. Organizational Security Second Brain: Symbolic Graph, Live Watcher Agents & MCP Interface

### Concept & Core Architecture

To transcend static, isolated vulnerability records and avoid context fragmentation across disparate tools, the platform establishes a unified, queryable organizational "second brain" backed by a strongly typed symbolic graph representing enterprise infrastructure, organizational context, and security posture as first-class entities with validated directional relationships.

| Symbol Type | Graph Representation & Scope | Key Properties & Downstream Relationships |
|---|---|---|
| **Environment & Project** | `EnvironmentNode`, `ProjectNode` | Blast-radius tiers (Ring 0–3, prod/staging), ownership boundaries, compliance domains (PCI-DSS, FedRAMP), repository linkages. |
| **Service & Endpoint** | `ServiceNode`, `EndpointNode` | RPC/HTTP endpoints, ingress visibility (internet vs. VPC), protocol boundaries, authentication schemes, API version lineages. |
| **Compensating Control** | `ControlNode` (WAF/eBPF) | Declarative rule definitions, runtime status (shadow vs. enforced), latency impact, matching expressions, cryptographic rollback manifests. |
| **Threat Model & Spec** | `ThreatModelNode`, `ADRNode` | Structured trust boundaries, assumed security invariants, cryptographic data flows, active Architectural Decision Records. |
| **Ticket & Deployment** | `TicketNode`, `DeploymentNode` | Jira epics, sprint assignments, feature flags, running container image SHAs, Kubernetes replica state, canary progression. |
| **Finding & Oracle** | `VulnerabilityNode`, `OracleNode` | Canonical lifecycle state machine, validation scripts (`repro.sh`), regression test links, attestation tokens. |

### Complementary to Docs-as-Code

Docs-as-code paradigms (in-repo Markdown threat models, OpenAPIs, ADRs, and security specifications) provide peer-reviewed version control and localized single source of truth per microservice, while fracturing at cross-repository boundaries. The symbolic graph acts as the living indexing and cross-repo reasoning layer positioned above decentralized docs-as-code repositories:

- **Cross-Service Boundary Queries**: Correlates how identity tokens flow across API gateways, service mesh boundaries, and downstream asynchronous worker queues.
- **Compensating Control Invariant Validation**: Continuously verifies whether an upstream WAF rule or API gateway assumed by Service B is actually active, enforced, and properly parameterized.
- **Continuous Verification of In-Repo Invariants**: Traverses dependent external symbols across organizational repositories whenever a PR alters an internal security assumption.

### Event-Driven Watcher Agents (Live State Synchronization)

Narrow, deterministic watcher agents continuously synchronize dedicated, typed, and timestamped slices of the symbolic graph via streaming webhooks and event buses:

- **Jira / Project Agent**: Synchronizes ticket transitions, epic milestones, service deprecation timelines, ownership reassignments, and live feature-flag states.
- **Deployment / Infrastructure Agent**: Continuously updates `Deployment -> Endpoint -> Environment` edges, binding live container digests and routing topologies to git commit SHAs in real time.
- **Policy & Control Agent**: Monitors Envoy WASM, WAF rule engines, and host eBPF maps, attaching active compensating controls in shadow/enforced mode and detaching them upon retirement or rollback.
- **Docs-as-Code Agent**: Ingests merged PRs containing threat models, ADRs, and OpenAPI manifests, extracting typed symbols and highlighting newly introduced risks or modified trust boundaries.

### Deterministic Reasoning Traces ("Check My Work")

Every automated triage decision, severity assessment, or mitigation synthesis emits a typed, auditable reasoning trace referencing the exact symbols and directional edges traversed across the graph:

```json
{
  "decision_id": "dec-98421a-e8",
  "timestamp": "2025-02-28T14:32:10Z",
  "verdict": "P1_CRITICAL_ESCALATION_BLOCKED_BY_COMPENSATING_CONTROL",
  "symbol_trace": [
    { "type": "Environment", "id": "env:prod-us-west", "tier": "Ring-0" },
    { "type": "Project", "id": "proj:payments-api", "owner": "team-core-checkout" },
    { "type": "Endpoint", "id": "ep:payments-api/POST/v2/webhooks", "ingress": "public_internet" },
    { "type": "Ticket", "id": "jira:SEC-412", "state": "in_progress", "deprecation_target": "2025-03-15" },
    { "type": "Control", "id": "waf:rule-payload-sanitizer-v4", "enforcement": "enforced", "p99_latency_ms": 0.08 }
  ],
  "deterministic_proof_ref": "sha256:7c9e120...88ab1"
}
```

If an automated triage outcome appears erroneous or stale, engineers do not prompt-engineer; they correct the precise symbolic node or edge in the graph, instantly rectifying current and future evaluations deterministically.

### MCP Interface & Developer Self-Service

| MCP Tool Name | Parameters | Functional Execution & Output |
|---|---|---|
| `query_symbolic_blast_radius` | `{"target_symbol": "ep:POST /v2/webhooks", "depth": 3}` | Traverses graph to return upstream callers, downstream sinks, active WAF/eBPF controls, and compliance scope. |
| `verify_compensating_controls` | `{"service_id": "payments-ingress", "cwe_id": "CWE-89"}` | Returns live WAF/eBPF filters shielding the service, enforcement modes (`shadow` vs. `enforced`), and latency metrics. |
| `get_deployment_lineage` | `{"commit_sha": "9f83ab28", "env": "prod-us-west"}` | Maps git commit to running pods, active feature flags, and historical security verification test runs. |
| `inspect_reasoning_trace` | `{"decision_id": "dec-98421a-e8"}` | Returns full deterministic graph path, timestamps, and node attributes used during an automated assessment. |

### PR Lineage, Upstream Context Inheritance & Automated Stopgap Retirement (Naked Repro Gate)

Pull requests are modeled as first-class nodes that inherit upstream security context (compliance boundaries, trust rings, invariants, and verification oracle contracts) directly from parent `VulnerabilityNode` or `ProjectNode` entities via typed directional edges:

- `PR -> remediates / closes -> VulnerabilityNode`: Triggers cold-boot verification, permanent regression test registration, and automated stopgap retirement.
- `PR -> advances / completes -> ProjectNode`: Transitions milestone metrics, updates attack-surface boundaries, and triggers threat-model re-validation.

#### Naked Repro Gate
To eliminate temporary rule debt where WAF and eBPF stopgaps linger indefinitely after source patches land:

1. **Merge & Queue for Retirement**: When a remediating PR merges and builds, linked `ControlNode`s transition immediately to `queued_for_retirement`.
2. **Naked Repro Verification**: A clean Stage 2 cold-boot microVM boots from the candidate container image in a **naked** state—explicitly without the WAF rule or eBPF filter bound. The runner executes the original `repro.sh` directly against raw application binaries.
3. **Conditional Retirement & Graph Recording**:
   - *Repro Fails (Exploit Defeated)*: Executes `rollback_spec` to unbind the stopgap filter, transitions the `mitigates` edge to `retired` with retirement timestamp, commit SHA, and trace digest.
   - *Repro Passes (Vulnerability Still Present)*: Locks the stopgap in `enforced`, rejects closure, and raises an incomplete remediation alert.

### Reactive Node State-Change Triggers & Workflow Dispatch

Every graph mutation emits a timestamped state-change event onto an orchestration bus. Declarative workflow subscriptions decouple ingestion from downstream execution:

- `VulnerabilityNode (repro_status: unverified -> confirmed)`: Dispatches mitigation synthesis and historical traffic replay.
- `PRNode (merged with remediates edge)`: Flips linked `ControlNode`s to `queued_for_retirement` and fires the Naked Repro Gate.
- `DeploymentNode (rollout_state: canary -> prod_100)`: Triggers post-deploy invariant validation and re-scores open findings.
- `TicketNode (state: active -> deprecated | completed)`: Re-scores linked vulnerabilities and flags dependent services.
- `ControlNode (enforcement_state: enforced -> rolled_back)`: Re-opens exposure alerts on linked vulnerabilities and wakes on-call.

Every workflow dispatch is keyed by `(node_id, state_version_hash)` for idempotency and loop prevention.

---

## 7. Phased Development Roadmap, Node Mutation Matrix & Cloud Architecture

### Phased Development Roadmap

- **Phase 1 — Symbolic Graph Core & Read-Only Watchers (Weeks 1–4)**: Typed graph store, immutable `(node_id, state_version_hash)` event log, GitHub/Docs-as-Code & Jira/Project watchers, single-direction MCP query server.
- **Phase 2 — PR Lineage, Upstream Context Inheritance & Reasoning Traces (Weeks 5–8)**: PR ingestion with inherited upstream compliance/invariants/oracles and mandatory deterministic reasoning traces.
- **Phase 3 — Air-Gapped MicroVM Sandbox & Naked Repro Gate (Weeks 9–14)**: Two-stage isolated runner backed by CI/CD container snapshots plus automated Naked Repro Gate.
- **Phase 4 — Synthesized Controls, HITL Attestation & Reactive Bus (Weeks 15–18)**: Policy/Control watcher, shadow-mode WAF/eBPF synthesis, historical replay, Ed25519 HITL attestation tokens, OAuth2/OIDC → System JWT AuthN/AuthZ, and AuthN-gated `<100ms` atomic rollback circuit breaker.
- **Phase 5 — SOC War-Room Voice Layer & Live Topology Display (Weeks 19–22)**: Full-duplex voice/TTS gateway subscribing to high-consequence bus events, paired with live rotating force-directed graph visualization.

### Deterministic Node Mutation Matrix

| Node Type | Deterministic Mutator (Source of Truth) | Allowed State Transitions / Key Fields | Primary Attached Edges | Downstream Workflow Trigger |
|---|---|---|---|---|
| `EnvironmentNode` | Infra/IaC Watcher (Terraform, AWS/GCP Org API) | `tier` (Ring 0–3), `exposure_tier`, `active_status` | `hosts -> ServiceNode, DeploymentNode` | Re-scores blast radius for child `VulnerabilityNode`s on tier change. |
| `ProjectNode` | Jira / Epic Watcher + Docs-as-Code Watcher | `state` (`active -> completed / deprecated`), `compliance_scope` | `advances / completes <- PRNode`; `owns -> ServiceNode` | Flags orphaned services; triggers threat-model re-validation. |
| `ServiceNode` / `EndpointNode` | Deployment / CI/CD Watcher (K8s, Envoy/API GW) | `ingress` (`public / vpc`), `commit_sha`, `auth_scheme` | `deployed_by <- DeploymentNode`; `protected_by -> ControlNode` | Fires post-deploy invariant checks; updates attack-surface graph. |
| `PRNode` | GitHub / GitLab Webhook Watcher | `status` (`open -> merged / closed`), inherited context | `remediates / closes -> VulnerabilityNode`; `advances -> ProjectNode` | On merge: flips linked `ControlNode`s to `queued_for_retirement` & fires Naked Repro Gate. |
| `DeploymentNode` | CI/CD Pipeline Watcher | `rollout_state` (`canary -> prod_100 / rolled_back`), `image_digest` | `deploys -> EndpointNode`; `bundles <- PRNode` | Re-evaluates open findings tied to promoted endpoints. |
| `VulnerabilityNode` | Intake Agent (dedup) + Enrichment + Oracle Runner (state) | `repro_status` (`unverified -> confirmed / resolved`), `oracle_hash` | `affects -> EndpointNode`; `mitigated_by <- ControlNode` | On confirmed: dispatches mitigation synthesis & traffic replay. |
| `ControlNode` (WAF/eBPF) | Policy Watcher + HITL Attestation Gate / Circuit Breaker | `enforcement_state` (`draft -> shadow -> enforced -> queued_for_retirement -> retired / rolled_back`) | `mitigates -> VulnerabilityNode`; `bound_to -> EndpointNode` | On `rolled_back`: re-opens exposure alerts & wakes on-call. |
| `ThreatModelNode` / `ADRNode` | Docs-as-Code Watcher (PR merge parser) | `invariants[]`, `trust_boundaries[]`, `spec_hash` | `governs -> ServiceNode`; `assumes -> ControlNode` | Diffs broken upstream assumptions across dependent repos. |

### System & Control Plane Architecture

#### Option A: AWS Implementation (Firecracker-Native)

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               EXTERNAL & IN-ORG FEEDS                                 │
│  [GitHub PRs / Repos]   [Jira / LaunchDarkly]   [CI/CD & EKS]   [WAF/eBPF]   [CVEs/Bounties] │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │ Ingestion Webhooks / Telemetry
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                INGESTION & DISPATCH LAYER                              │
│                     Amazon API Gateway  ──►  Amazon EventBridge Bus                     │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │ Scoped Event Subscriptions
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     DETERMINISTIC WATCHERS (AWS LAMBDA / FARGATE)                      │
│  [Docs-as-Code Watcher]  [Jira/Project Watcher]  [Deployment Watcher]  [Control Watcher]  │
│  • Computes idempotency key: hash(node_id + state_version_hash)                        │
│  • Emits atomic node / edge updates and state-transition events                         │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │
                   ┌────────────────────────┴────────────────────────┐
                   ▼                                                 ▼
┌───────────────────────────────────────┐         ┌──────────────────────────────────────┐
│       SYMBOLIC GRAPH STORE            │         │         INTERNAL EVENT BUS           │
│  • Amazon Neptune (Graph Topology)    │         │  • Amazon MSK / EventBridge Pipes    │
│  • DynamoDB (Immutable Traces & Logs) │         │  • Ordered State-Transition Streams  │
│  • S3 + Object Lock (Artifact Bundles)│         │  • Dead-Letter Queue & Replay Buffer │
└──────────────────┬────────────────────┘         └──────────────────┬───────────────────┘
                   │                                                 │
         ┌─────────┴───────────────────────┬─────────────────────────┴─────────┐
         ▼                                 ▼                                   ▼
┌──────────────────┐             ┌─────────────────────┐             ┌───────────────────┐
│ MCP QUERY PLANE  │             │ VERIFICATION PLANE  │             │ SOC WAR ROOM & UI │
│ • Fargate MCP    │             │ • AWS Step Funcs    │             │ • WebSocket APIGW │
│   Server Service │             │ • EC2 Bare-Metal    │             │ • LiveKit / WebRTC│
│ • Query Tools    │             │   ASG (i3en/m5zn)   │             │   Full-Duplex TTS │
│ • Claude Code /  │             │ • MicroVM 1 (Repro) │             │ • Rotating Force  │
│   Desktop Access │             │ • MicroVM 2 (Naked) │             │   Topology Visual │
└──────────────────┘             └──────────┬──────────┘             └───────────────────┘
                                            │ Signed Artifacts & Test Proofs
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                         ENFORCEMENT & ROLLBACK CONTROL PLANE                           │
│ • AWS KMS / FIDO2 Ed25519 Token Verification Gate (Blocks unauthorized push)          │
│ • Target Edge Enforcers: AWS WAF, Envoy WASM on EKS, Cilium / Tetragon eBPF DS         │
│ • AuthN-Gated Atomic Rollback: CloudWatch Metric Alarms ──► Immediate Inversion (<100ms)│
└────────────────────────────────────────────────────────────────────────────────────────┘
```

#### Option B: GCP Implementation (Cloud Run + GKE Sandbox)

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               EXTERNAL & IN-ORG FEEDS                                 │
│ [GitHub PRs / Repos]   [Jira / LaunchDarkly]   [Cloud Build / GKE]   [Armor]   [Bounties]     │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │ Ingestion Webhooks / Audit Logs
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                INGESTION & DISPATCH LAYER                              │
│                           Eventarc  ──►  Cloud Pub/Sub Ingest Topic                    │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │ Scoped Event Pushes
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     DETERMINISTIC WATCHERS (GOOGLE CLOUD RUN)                          │
│  [Docs-as-Code Watcher]  [Jira/Project Watcher]  [Deployment Watcher]  [Control Watcher]  │
│  • Computes idempotency key: hash(node_id + state_version_hash)                        │
│  • Emits atomic node / edge updates and state-transition events                         │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │
                   ┌────────────────────────┴────────────────────────┐
                   ▼                                                 ▼
┌───────────────────────────────────────┐         ┌──────────────────────────────────────┐
│       SYMBOLIC GRAPH STORE            │         │         INTERNAL EVENT BUS           │
│  • Spanner Graph / Neo4j Aura         │         │  • Cloud Pub/Sub Orchestration Topic │
│  • Cloud Firestore (Traces & Events)  │         │  • BigQuery Event Stream / Long-Term │
│  • Cloud Storage WORM Bucket (Proofs) │         │  • Pub/Sub Dead-Letter Subscriptions │
└──────────────────┬────────────────────┘         └──────────────────┬───────────────────┘
                   │                                                 │
         ┌─────────┴───────────────────────┬─────────────────────────┴─────────┐
         ▼                                 ▼                                   ▼
┌──────────────────┐             ┌─────────────────────┐             ┌───────────────────┐
│ MCP QUERY PLANE  │             │ VERIFICATION PLANE  │             │ SOC WAR ROOM & UI │
│ • Cloud Run MCP  │             │ • Cloud Workflows   │             │ • Cloud Run Push  │
│   Sidecar Host   │             │ • GCE Nested-Virt   │             │   WebSocket Host  │
│ • Fast JSON API  │             │   Pool (c2-standard)│             │ • WebRTC STT/TTS  │
│ • Claude Code /  │             │ • MicroVM 1 (Repro) │             │   Audio Gateway   │
│   Desktop Access │             │ • MicroVM 2 (Naked) │             │ • D3 Live Topology│
└──────────────────┘             └──────────┬──────────┘             └───────────────────┘
                                            │ Signed Artifacts & Test Proofs
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                         ENFORCEMENT & ROLLBACK CONTROL PLANE                           │
│ • Cloud KMS / WebAuthn Ed25519 Token Verification Gate (Rejects unverified rollouts)   │
│ • Target Edge Enforcers: Cloud Armor Security Policy, Traffic Director WASM, GKE eBPF  │
│ • AuthN-Gated Atomic Rollback: Cloud Monitoring Alert Policy ──► Cloud Function (<100ms)│
└────────────────────────────────────────────────────────────────────────────────────────┘
```
