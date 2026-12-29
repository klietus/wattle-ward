# Wattle Ward

[![CI — Lint, Typecheck, Tests & Container](https://github.com/klietus/wattle-ward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/klietus/wattle-ward/actions/workflows/ci.yml)
[![Security Scanning](https://github.com/klietus/wattle-ward/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/klietus/wattle-ward/actions/workflows/security.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![Typechecked mypy strict](https://img.shields.io/badge/mypy-strict-2A6DB2)
![Linter ruff](https://img.shields.io/badge/lint-ruff-D7FF64?labelColor=261230)

**Wattle Ward** is an agentic vulnerability triage, reproduction, and deterministic mitigation platform written in Python 3.12. It connects external security and infrastructure signals to an auditable **Symbolic Graph**, verifies exploitability in isolated sandboxes, synthesizes and shadow-tests edge mitigations, and governs production changes with OAuth2/OIDC-backed RBAC, cryptographic Ed25519 human-in-the-loop sign-off, and instant AuthN-gated (`<100ms`, zero-HITL) rollback.

<p align="center">
  <img src="docs/soc-console.png" alt="Wattle Ward SOC Symbolic Operations Console showing the live interactive Symbolic Graph, Top 10 Severe Vulnerabilities tracker, and real-time streaming workflow feed" width="100%" />
</p>
<p align="center">
  <em>Wattle Ward SOC Operations Console — live Symbolic Graph topology, Top 10 severe vulnerability tracker with instant AuthN-gated rollback, and real-time SSE workflow stream (served directly by <code>wattle-ward serve</code> at <code>/</code>).</em>
</p>

---

## Why Neuro-Symbolic AI?

Production security automation sits between two failure modes:

- **Purely symbolic / rule-based security tools** are deterministic and auditable, but brittle. Scanners flood teams with theoretical CVEs lacking deployment context, static rules cannot synthesize novel exploit reproductions (`repro.sh`) or minimal-churn code patches, and hard-coded heuristics struggle to filter ambiguous, high-noise external feeds.
- **Purely neural / LLM-driven agents** are creative at research and synthesis, but fundamentally unsafe as a production control plane. LLMs hallucinate reachability, drift across runs, are vulnerable to prompt injection from untrusted advisory/code inputs, and cannot be trusted with direct write access to production WAF rules or vulnerability closure states.

**Wattle Ward combines both planes behind a hard boundary:**
- The **Neural / Probabilistic Plane** (calibrated classifiers like Jev System One, CVE research agents, synthesis/defense/remediation LLM agents) is strictly **unprivileged**. It handles high-ambiguity classification and creative artifact generation—emitting only typed proposals (`DecisionModelOutput`, `repro.sh`, `OracleSpec`, candidate WAF rules, `rollback_spec`, unified diffs).
- The **Deterministic Symbolic Plane** (`wattle-ward-core`) owns **ground truth, verification, and authority**. It resolves blast radius over a typed Symbolic Graph, executes proposed artifacts in virgin sandboxes against objective pass/fail oracles, enforces field-level mutation policies, verifies OAuth-exchanged EdDSA System JWTs and hardware-key Ed25519 attestations, and guarantees `<100ms` AuthN-gated rollback without HITL friction.

In short: **neural models do the searching and drafting; symbolic systems do the proving and enforcing.**

---

## Overall System Design

```mermaid
flowchart LR
    subgraph Feeds["1. External Signals (HMAC Webhooks)"]
        F1["CVE / SAST / Advisories"]
        F2["GitHub PRs / Deployments / Docs / Jira / Controls"]
        F3["Bug Bounty (HackerOne / Bugcrowd / Intigriti / YesWeHack)"]
    end

    subgraph Gate["2. Calibrated Feed Gate & Bounty Firewall"]
        G1["Validate + 2-Tier Dedup + Debounce"]
        G2["Calibrated Decision Model (Jev / Rules)"]
        BB["Step 1 Prompt-Injection Gate -> Step 2 Dual-Pass + Jev Arbiter"]
        G1 --> G2
    end

    subgraph Core["3. Deterministic Control Plane (wattle-ward-core)"]
        SG["Symbolic Graph (13 Node Types) + Mutation Matrix + Outbox"]
        FQ["Causal FIFO FactQueue + Flat-Storage Rules Engine"]
        CAS["WORM Content-Addressed Store (SHA-256)"]
        ENR["Ordered Enrichment (OSV Live -> AST/GitHub Reachability)"]
        S2["Stage 2 Virgin Cold-Boot Oracle Validation"]
        HITL["Ed25519 Single-Use Nonce HITL Gate"]
        NRG["Naked Repro Gate & CI Regression Corpus"]
        RB["AuthN-Gated Atomic Rollback (<100ms, Zero HITL)"]
    end

    subgraph Neural["4. Unprivileged Neural Plane"]
        SYN["SynthesisAgent -> repro.sh + OracleSpec"]
        DEF["DefenseAgent -> WAF/eBPF Rule + rollback_spec"]
        REM["RemediationAgent -> Minimal-Churn Patch"]
    end

    subgraph Surfaces["5. Execution, Edge & Interfaces"]
        SBX["Isolated Sandbox (Self-Hosted or SaaS Staging)"]
        EDGE["Edge Enforcer (Shadow -> Enforced)"]
        OBS["FastAPI (OAuth -> EdDSA JWT) + MCP (17 readonly / 32 full) + Telemetry"]
    end

    F1 & F2 --> G1
    F3 --> BB
    G2 -->|"Route / Escalate"| SG & FQ
    BB -->|"Safe Reconciled BOUNTY Fact"| FQ
    FQ -->|"Stratified Rules + ReasoningTrace"| SG
    SG --> ENR -->|"Validated + In-Use"| SYN --> SBX --> S2
    S2 -->|"Confirmed"| DEF -->|"Replay FP <= 0.0001% + Shadow"| HITL
    HITL -->|"Signed Ed25519 Token"| EDGE
    EDGE -.->|"5xx / p99 Breach or Operator"| RB -->|"Instant Unbind"| EDGE
    SG --> REM --> NRG
    S2 --> CAS
    SG & RB --> OBS
```

### How a Signal Moves Through the Platform

1. **Calibrated Gating & Bug Bounty Prompt-Injection Firewall**: Every external webhook passes through `FeedDecisionGateEngine` (HMAC verification, delivery + semantic deduplication, burst coalescing with safety-critical Ring-0 bypasses, and calibrated routing via local rules or [Jev System One](docs/providers.md#2-calibrated-decision-model-providers-calibrateddecisionmodel--jev)). Untrusted external bug bounty reports (`/webhooks/bug-bounty/{platform}` for HackerOne, Bugcrowd, Intigriti, YesWeHack, and Generic) pass through a dedicated **two-step neuro-symbolic firewall**: **Step 1** screens for prompt injection, jailbreaks, tool hijacking, exfiltration, delimiter smuggling, and Unicode obfuscation (quarantining unsafe submissions before any ingestion LLM sees them), and **Step 2** runs dual-pass LLM extraction with deterministic field intersection and **Jev** calibrated discrepancy arbitration before emitting a `VULNERABILITY_OBSERVED` (`source_type=bounty`) fact onto `FactQueue`.
2. **Causal Fact Reconciliation & Governed Rules**: Infrastructure, environment, PR, and deployment changes can flow as typed `FactEnvelope`s through a partitioned **FIFO `FactQueue`** into `FactReconciler`, which evaluates versioned flat-storage **Symbolic Rule Packs** and emits auditable `ReasoningTrace` proofs.
3. **Ordered Enrichment Before Sandbox Spend**: Incoming findings are enriched by advisory lookups (`osv_live`) chained into AST/manifest code-reachability (`code_reachability`) and live graph topology checks. Findings that are already patched or unreachable in production code are closed as `not_applicable` with a verifiable trace—before spinning up a single sandbox.
4. **Two-Stage Virgin Reproduction**: Validated findings enter Stage 1 synthesis (in an isolated self-hosted snapshot or an egress-allowlisted SaaS staging runner). The synthesized `repro.sh` is stored in WORM CAS and re-executed in a **brand-new Stage 2 virgin sandbox** with no synthesis agent present. Only an objective `OracleSpec` match promotes `repro_status -> confirmed`.
5. **Shadowed Mitigation & Cryptographic Promotion**: `DefenseAgent` proposes a declarative WAF/eBPF rule paired with a `rollback_spec`. The control plane proves the rule blocks the exploit without breaking service regressions, verifies historical traffic replay false-positive rate $\le 0.0001\%$, runs shadow observation, compiles a content-addressed `EvidenceBundle`, and requires a **single-use challenge-nonce Ed25519 signature** before enforcing at the edge.
6. **Naked Repro Stopgap Retirement & CI Corpus**: When a remediation PR merges, the **Naked Repro Gate** runs `repro.sh` against the candidate build *without* the WAF stopgap (`controls=[]`) to prove the underlying code fix actually resolves the bug before retiring the edge filter. Confirmed `OracleNode`s remain registered as permanent CI/CD regression tests.

---

## Core Design Choices & Engineering Rationale

### 1. Operational Asymmetry: Hard to Roll Forward, Trivial to Roll Back
In production security, **false-positive outages hurt immediately** while rolling forward can afford rigorous gating. Wattle Ward encodes this asymmetry into the control plane itself:
- **Rolling forward** (both WAF/eBPF mitigations and Symbolic Rule Packs) requires `appsec`/`admin` RBAC authorization, multi-stage objective validation, shadow evaluation, content-addressed evidence, and a short-lived, single-use Ed25519 HITL attestation token verified against an authorized AppSec public key.
- **Rolling back** (`POST /emergency/rollback/{vuln_id}`, `POST /emergency/rules/rollback/{pack_id}`, or automated 30-second circuit breakers) is **gated strictly by caller AuthN** (any valid, non-revoked EdDSA System JWT traded from an external OAuth2/OIDC provider via `POST /auth/token/exchange` — **zero Ed25519 HITL approval or elevated AppSec role required**). It blocks anonymous rollback abuse while bypassing feed debounce gates and the FIFO fact queue, retries across optimistic concurrency conflicts so benign writes can never block an emergency revert, executes in `<100ms`, attributes the authenticated operator in the immutable audit ledger, and marks the reverted artifact `rolled_back` so it cannot silently re-enable without fresh human sign-off.

### 2. Symbolic Graph as Single Source of Truth + "Check My Work" Traces
Rather than scattering posture across a vulnerability tracker, a CMDB, and prompt context windows, all 13 domain entities (`ApplicationNode`, per-app `EnvironmentNode`, `ServiceNode`, `EndpointNode`, `DeploymentNode`, `PRNode`, `VulnerabilityNode`, `OracleNode`, `ControlNode`, `ProjectNode`, `ThreatModelNode`, `ADRNode`, `TicketNode`) live in one typed graph—**one schema file per node type** with read-time schema upcasters for zero-downtime evolution.
- **Executable Mutation Matrix**: Every write passes through `SymbolicGraphService` with an explicit `MutatorPrincipal` (e.g., `ENRICHMENT_PIPELINE` and `SYMBOLIC_RECONCILER` are structurally barred from mutating `VulnerabilityNode.repro_status` or `ControlNode.enforcement_state`).
- **Deterministic Provenance**: Every priority score, reachability verdict, and rule firing persists a `ReasoningTrace` containing the exact traversed nodes, edges, and SHA-256 proof hash. When a verdict looks wrong, engineers fix the stale graph fact—not a prompt.

### 3. Causal FIFO Facts, Flat-Storage Rules & Side-Effect-Free Live-Graph Dry-Run
Hard-coding enterprise posture logic in Python requires container redeploys and invites webhook race conditions when concurrent deployment/environment events arrive out of order.
- **Partitioned FIFO Ordering**: `FactQueue` enforces strict head-of-line exclusivity per `ordering_key` (e.g., `app:checkout`) while processing independent applications in parallel.
- **Flat-Storage Versioned Packs**: `RuleSetProvider` stores immutable SHA-256-verified JSON packs alongside ETag-locked atomic pointers (`active`, `shadow`, `previous_active`)—deployable on local disk, S3, or GCS with no extra database.
- **Safe Agent Rule Design (`DryRunOverlayGraphStore`)**: Connected MCP agents and engineers can introspect the DSL (`describe_rule_dsl`) and run proposed rules against the **live Symbolic Graph** (`dry_run_evaluate_rule_pack`) inside a copy-on-write overlay, inspecting exact projected node diffs, priority deltas, workflow triggers, and active-vs-proposed deltas with **zero committed side effects**.

### 4. Two-Stage Virgin Verification & Self-Hosted vs. SaaS Topologies
An agent that synthesizes an exploit inside a dirty workspace can easily fool itself with leftover files or mock state. Separating Stage 1 (synthesis) from Stage 2 (fresh cold-boot execution of CAS-verified `repro.sh`) eliminates self-attestation bias. Because real enterprises split between air-gapped VPCs and managed SaaS architectures, `SandboxRunner` and `EnvironmentTargetResolver` support both **self-hosted container snapshots** and **egress-allowlisted remote staging/preview environments** (unconditionally forbidding `production` as a repro target).

### 5. Packaging-Enforced Hexagonal Architecture (`uv` Monorepo)
Clean boundaries decay when left to convention. Wattle Ward enforces hexagonal separation across **6 independently installable packages** verified by automated AST import-boundary tests:
- `wattle-ward-core` is **pure Python (`pydantic` + `uuid6` only)**—zero database drivers, web frameworks, HTTP clients, cryptography libraries, or cloud SDKs.
- All 28 infrastructure, execution, model, auth, bug-bounty digestion, queue, rule-store, and telemetry dependencies sit behind narrow Python `Protocol` ports discovered at runtime via `entry_points`.
- `wattle-ward-local`, `wattle-ward-aws` (Option A `boto3`), and `wattle-ward-gcp` (Option B `google-cloud-*`) are verified against **20 shared contract test suites** in `wattle-ward-contracts`, and ship inside a **single multi-entrypoint Docker image** (`serve`, `mcp`, `worker`, `regression-gate`, `demo`, `healthcheck`).

---

## Quickstart

```bash
# Install workspace locally and run the end-to-end lifecycle walkthrough
uv sync --all-packages
uv run wattle-ward demo

# Start the HTTP control plane + live SOC Operations Console (http://127.0.0.1:8000/)
uv run wattle-ward serve --host 127.0.0.1 --port 8000

# Connect an AI assistant via MCP (readonly: 17 tools | full: 32 tools)
uv run wattle-ward mcp --mode readonly --transport stdio

# Or run the full interactive showcase stack (Wattle Ward + Staging Target + Prometheus)
docker compose -f docker-compose.demo.yml up --build
python3 demo/run_live_demo.py
```

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | 6-package dependency DAG, Self-Hosted vs. SaaS Staging topologies, 13 per-node schemas, Mutation Matrix, concurrency & outbox guarantees |
| [`docs/rules-engine-design.md`](docs/rules-engine-design.md) | Fact Contracts, partitioned FIFO `FactQueue`, flat-storage `RuleSetProvider`, Symbolic Reconciler, Rule Designer, Live-Graph Dry-Run & 11 MCP rule tools |
| [`docs/workflows.md`](docs/workflows.md) | All 8 deterministic workflows (Feed Gate, Enrichment, Two-Stage Verification, Mitigation & HITL, Remediation, Naked Repro & CI Gate, Rollback, FIFO Rules) |
| [`docs/providers.md`](docs/providers.md) | All 28 `Protocol` ports, Local/AWS/GCP provider matrix, Jev System One wire contract, multi-platform bug bounty digestion, live OSV & AST/GitHub reachability, telemetry backends, custom provider guide |
| [`docs/use-cases.md`](docs/use-cases.md) | End-to-end operational walkthroughs with HTTP, CLI, and MCP (`readonly` & `full`) examples |
| [`docs/installation.md`](docs/installation.md) | `uv` setup, selective `[local\|aws\|gcp]` installs, single-image Docker/Compose hosting, Claude MCP config, verification commands |
| [`docs/configuration.md`](docs/configuration.md) | Complete `WATTLE_*` environment variable reference, per-port backend switching, Jev, SaaS staging, LLM & telemetry settings |
| [`docs/system-design.md`](docs/system-design.md) | Source technical specification & AWS/GCP reference architectures |
| [`AGENTS.md`](AGENTS.md) | Engineering handbook & strict architectural invariants for contributors and AI coding agents |
