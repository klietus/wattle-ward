# Providers & Adapters Guide

Wattle Ward isolates every infrastructure, execution, observability, model, scheduling, rules, auth, bug-bounty digestion, and research dependency behind **28 focused Python `Protocol` interfaces** (`packages/wattle-ward-core/src/wattle_ward_core/ports/`).

---

## 1. Complete Port & Provider Matrix

| Category | Port (`wattle_ward_core.ports`) | `wattle-ward-local` (Ready Today) | `wattle-ward-aws` (Option A `boto3`, Contract-Verified) | `wattle-ward-gcp` (Option B `google-cloud-*`, Contract-Verified) |
|---|---|---|---|---|
| **Storage** | `GraphStore` | `SQLiteGraphStore` (WAL + optimistic lock) | `NeptuneGraphStore` | `SpannerGraphStore` |
| **Storage** | `LedgerStore` | `SQLiteLedgerStore` (outbox + nonces) | `DynamoDBLedgerStore` | `FirestoreLedgerStore` |
| **Storage** | `ArtifactStore` | `LocalCASArtifactStore` (WORM SHA-256) | `S3ObjectLockArtifactStore` | `GCSWormArtifactStore` |
| **Rules & Facts** | `FactQueue` | `SQLiteFIFOFactQueue` (causal per-key FIFO + DLQ) | `SQSFIFOFactQueue` (`MessageGroupId`) | `PubSubOrderedFactQueue` (`ordering_key`) |
| **Rules & Facts** | `RuleSetProvider` | `FlatFileRuleSetProvider` (atomic flat JSON + SHA-256) | `S3RuleSetProvider` (flat S3 keys + ETag lock) | `GCSRuleSetProvider` (flat GCS blobs + ETag lock) |
| **Scheduling** | `SchedulerLeaseStore` | `SQLiteSchedulerLeaseStore` (atomic fenced leases) | `DynamoDBSchedulerLeaseStore` (conditional writes) | `FirestoreSchedulerLeaseStore` (Firestore leases) |
| **Zero-Touch Watchers** | `PollingWatcher` | `KubernetesHTTPPollingWatcher`, `OutOfBandRepoWatcher` | Pluggable (`DistributedWorkerCoordinator`) | Pluggable (`DistributedWorkerCoordinator`) |
| **Ingestion** | `GateStateStore` | `SQLiteGateStateStore` (debounce + TTL) | `DynamoDBGateStateStore` | `FirestoreGateStateStore` |
| **Ingestion** | `CalibratedDecisionModel` | `DeterministicRuleDecisionModel` & `JevHTTPDecisionModel` | Pluggable (`local` \| `jev` \| custom) | Pluggable (`local` \| `jev` \| custom) |
| **Bug Bounty** | `BugBountyPlatformParser` | `HackerOnePlatformParser`, `BugcrowdPlatformParser` (VRT→CWE & P1–P5), `IntigritiPlatformParser`, `YesWeHackPlatformParser`, `GenericBugBountyPlatformParser` | Built-in (`wattle-ward-core`) | Built-in (`wattle-ward-core`) |
| **Bug Bounty** | `BugBountySafetyClassifier` | `DeterministicBugBountyClassifier` & `LLMBugBountyClassifier` (nonce-isolated, zero-tool, fail-closed) | Pluggable (`local` \| `llm` \| custom) | Pluggable (`local` \| `llm` \| custom) |
| **Bug Bounty** | `BugBountyExtractor` | `DeterministicBugBountyExtractor` & `LLMBugBountyExtractor` (`pass_a` primary + `pass_b` skeptical verifier) | Pluggable (`local` \| `llm` \| custom) | Pluggable (`local` \| `llm` \| custom) |
| **Enrichment** | `EnrichmentProvider` | `OSVLiveEnrichmentProvider` (live `api.osv.dev`), `CodeReachabilityEnrichmentProvider` (AST/manifest), `LLMCVEResearchProvider` (`llm_cve_research`), `DeterministicCVEResearchProvider`, `GraphContextEnrichmentProvider` | Pluggable (`wattle_ward.enrichment_providers`) | Pluggable (`wattle_ward.enrichment_providers`) |
| **Enrichment** | `RepoInspector` | `LocalFilesystemRepoInspector` (Python AST + manifests) & `GitHubRepoInspector` (remote GitHub REST API) | Pluggable (GitHub / Sourcegraph / CodeCommit) | Pluggable (GitHub / Sourcegraph / Cloud Source) |
| **Messaging** | `EventBus` | `InMemoryAsyncEventBus` (dedup + DLQ) | `EventBridgeMSKEventBus` | `PubSubEventBus` |
| **Execution** | `SandboxRunner` | `SubprocessSandboxRunner` & `SaaSStagingSandboxRunner` (`saas_staging` / hardened `saas_docker`) | `FirecrackerEC2SandboxRunner` | `GVisorGCESandboxRunner` |
| **Neural Plane** | `SynthesisAgent` | `DeterministicSynthesisAgent` & `LLMSynthesisAgent` (OpenAI-compat JSON + script safety filter) | Pluggable LLM provider | Pluggable LLM provider |
| **Neural Plane** | `DefenseAgent` | `DeterministicDefenseAgent` & `LLMDefenseAgent` (typed WAF/eBPF + `rollback_spec`) | Pluggable LLM provider | Pluggable LLM provider |
| **Neural Plane** | `RemediationAgent` | `DeterministicRemediationAgent` & `LLMRemediationAgent` (typed minimal-churn unified diff) | Pluggable LLM provider | Pluggable LLM provider |
| **Validation** | `TrafficReplayEngine` | `LocalTrafficReplayEngine` & `HTTPTrafficReplayEngine` (real NDJSON/JSON HTTP corpus replay) | Streaming / HTTP replay adapter | Streaming / HTTP replay adapter |
| **Security** | `KeyVerifier` | `LocalEd25519KeyVerifier` (`cryptography`) | `AWSKMSKeyVerifier` | `CloudKMSKeyVerifier` |
| **Security** | `EdgeEnforcer` | `InMemoryEdgeEnforcer` | `AWSWAFEnvoyEnforcer` | `CloudArmorEnforcer` |
| **Observability** | `MetricsProvider` | `InMemoryMetricsProvider` (`local`), `PrometheusMetricsProvider` (`prometheus`), `OTLPHTTPMetricsProvider` (`otlp`), `StatsDMetricsProvider` (`statsd`) | `CloudWatchMetricsProvider` (`aws_cloudwatch`) | `CloudMonitoringMetricsProvider` (`gcp_monitoring`) |
| **Observability** | `TelemetryProvider` | `StructuredTelemetryProvider` (nested `contextvars` spans + redacted JSON logs) | Composes with any `MetricsProvider` | Composes with any `MetricsProvider` |

---

## 2. Calibrated Decision Model Providers (`CalibratedDecisionModel` / Jev)

Every incoming feed event (after validation, dedup, and debouncing) is routed via `CalibratedDecisionModel`:

```python
@runtime_checkable
class CalibratedDecisionModel(Protocol):
    @property
    def model_id(self) -> str: ...
    @property
    def model_version(self) -> str: ...
    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput: ...
```

### Jev System One HTTP Adapter (`JevHTTPDecisionModel`)
Built into `wattle-ward-local` and enabled with `WATTLE_DECISION_MODEL_BACKEND=jev`, targeting **TypeSafe AI's System One API** ([docs.typesafe.ai](https://docs.typesafe.ai/introduction)):

- **Why Jev Fits Neuro-Symbolic Feed Gating**: Jev is a non-autoregressive "System One" calibrated decision model trained with *Reinforcement Learning for Calibrated Decisions (RLCD)*. It generates **zero free-form text** (eliminating malformed JSON / schema drift) and evaluates typed question primitives (`Choice`, `Noul`, `Score`) in a single parallel forward pass (70–500 ms hot-path latency; input-token metered, output tokens free).
- **Endpoint**: `POST https://api.typesafe.ai/v1/systemone` (or `https://api.us.typesafe.ai/v1/systemone` for US-only processing) with `Authorization: Bearer $WATTLE_JEV_API_KEY`.
- **Request JSON**:
  ```json
  {
    "model": "jev-latest",
    "state": {
      "feed_id": "cve_findings",
      "entity_key": "CVE-2026-0812",
      "calibration_version": "cve-v1",
      "coalesced_count": 1,
      "payload": { "cve_id": "CVE-2026-0812", "trust_ring": "ring_0" },
      "context": { "safety_bypass": true }
    },
    "questions": {
      "gate_action": {
        "type": "choice",
        "instructions": "Select the calibrated ingestion gate action for this security or infrastructure feed event.",
        "criteria": {
          "escalate": "High-consequence Ring-0, active exploitation, or critical vulnerability requiring immediate escalation",
          "route": "Valid security, PR, deployment, or control event to route to its downstream watcher or enrichment workflow",
          "defer": "Ambiguous or incomplete non-urgent event that can be deferred",
          "drop_calibrated": "Confirmed low-signal noise, benign chatter, or non-actionable alert"
        }
      },
      "is_valid_signal": {
        "type": "noul",
        "instructions": "Is this event a valid, actionable security or infrastructure state change?"
      },
      "consequence_score": {
        "type": "score",
        "instructions": "Rate the operational security consequence of this feed event.",
        "criteria": ["Low consequence", "Medium consequence", "High or critical consequence"]
      }
    }
  }
  ```
- **Response JSON (`SystemOneResponse`)**:
  ```json
  {
    "model": "jev-1.16.0",
    "answers": {
      "gate_action": {
        "type": "choice",
        "choice": "escalate",
        "confidence": 0.96,
        "probabilities": {
          "escalate": 0.96,
          "route": 0.03,
          "defer": 0.005,
          "drop_calibrated": 0.005
        }
      },
      "is_valid_signal": { "type": "noul", "noul": 0.99 },
      "consequence_score": {
        "type": "score",
        "score": 1.94,
        "confidence": 0.95,
        "probabilities": { "0": 0.01, "1": 0.04, "2": 0.95 }
      }
    },
    "usage": { "input_tokens": 118, "output_tokens": 20 }
  }
  ```
- **Fail-Safe Guarantees**: If Jev times out (`WATTLE_JEV_TIMEOUT_MS`), returns non-200, or responds below `confidence_floor` / `allow_drop_below`, `FeedDecisionGateEngine` deterministically overrides to `fallback_action` (or `ESCALATE` on safety-bypass events) and logs `override_reason`, resolved model version (e.g. `jev-1.16.0`), `noul`, `consequence_score`, and `input_tokens` in `LedgerStore`.

---

## 3. Enrichment Workflow Providers (`EnrichmentProvider`)

Enrichment providers research incoming findings (e.g., CVE advisories, reachability, graph topology) **before** spending sandbox budget on reproduction:

```python
@runtime_checkable
class EnrichmentProvider(Protocol):
    @property
    def provider_id(self) -> str: ...
    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]: ...
    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult: ...
```

- **Built-In Providers**:
  - `osv_live` (`OSVLiveEnrichmentProvider`): live HTTP client querying Google's unauthenticated OSV API (`https://api.osv.dev/v1/vulns/{cve_id}` and `/v1/query`) for CVE/GHSA advisories, CWE/CVSS, `affected_package`, `patched_versions`, `affected_symbols`, and raw CAS evidence.
  - `code_reachability` (`CodeReachabilityEnrichmentProvider` + `RepoInspector`): scans configured repositories (`WATTLE_REPO_ROOTS`) across Python (`pyproject.toml`, `requirements*.txt` + real Python `ast` import/call-site analysis), JS/TS (`package.json`), Go (`go.mod`), and Rust (`Cargo.toml`) to answer **"which repos have this dependency?"** and **"is this in use in production code?"**.
  - `cve_research` (`DeterministicCVEResearchProvider`): offline deterministic CVE/SCA catalog for air-gapped dev & tests.
  - `graph_context` (`GraphContextEnrichmentProvider`): enriches from live `ServiceNode` / `EndpointNode` / `DeploymentNode` / `ThreatModelNode` topology.
  - `AgenticCVEResearchProvider` (stub): template for wiring an LLM agent with read-only advisory and repo-search tools.
- **Registration**: Declare `[project.entry-points."wattle_ward.enrichment_providers"]` in your plugin's `pyproject.toml` and include its name in `WATTLE_ENRICHMENT_PROVIDERS`.

---

## 4. Execution & Sandbox Providers (Self-Hosted vs. SaaS Remote Staging)

### Self-Hosted Snapshot Sandboxes
Implement `SandboxRunner` to boot immutable CI/CD container images air-gapped (`network_isolated=True`):
- **Local Dev/CI**: `SubprocessSandboxRunner` (shipped) or a `DockerSandboxRunner` (`docker run --network=none --rm`).
- **AWS Option A**: `FirecrackerEC2SandboxRunner` (bare-metal EC2 ASG).
- **GCP Option B**: `GVisorGCESandboxRunner` (GCE nested-virt / gVisor pool).

### SaaS / Remote Staging Endpoint Runner Pattern
In a **SaaS deployment**, Wattle Ward does not host the customer's application inside the sandbox. Instead, a **SaaS Agentic Sandbox Provider** implements `SandboxRunner` with:
1. **`provision(target_ref, controls=..., network_isolated=...)`**:
   - Resolves the allowlisted **staging / canary / PR-preview endpoint** from `target_ref` (never production).
   - Boots a fresh, zero-trust ephemeral container/microVM containing *only* the diagnostic/probe toolchain (`curl`, `python3`, `httpx`) and an egress firewall allowing traffic **exclusively** to the staging target hostname/CIDR (explicitly blocking RFC1918 internal control-plane nets, `169.254.169.254`, and arbitrary internet).
   - Injects scoped non-production test credentials/headers via ephemeral env vars (wiped on `destroy()`).
   - For lower-env mitigation tests (`controls=[...]`) vs. Naked Repro Gate (`controls=[]`), toggles the staging edge/WAF rule or routes via the staging naked bypass route.
2. **`exec_script(handle, repro_script)`**:
   - Executes Stage 1 synthesis probes or Stage 2 virgin `repro.sh` cleanly against the staging endpoint and captures `stdout`, `stderr`, `exit_code`, and `http_status`.
3. **`destroy(handle)`**:
   - Hard-destroys the ephemeral runner and scrubs all temporary credentials/files so Stage 1 and Stage 2 share zero state.

---

## 5. Telemetry, Instrumentation & Pluggable Metrics Providers (`MetricsProvider` / `TelemetryProvider`)

All core services, calibrated feed gates, workflows, governance engines, HTTP endpoints, and MCP tools emit canonical `wattle_ward.*` metrics (`wattle_ward_core.domain.telemetry.MetricNames`) and nested spans via `TelemetryProvider`:

- **Built-in Metrics Providers** (`[project.entry-points."wattle_ward.metrics_providers"]`):
  - `local` (`InMemoryMetricsProvider`) & `prometheus` (`PrometheusMetricsProvider`): Thread-safe counters, gauges, bounded quantile histograms (`p50`/`p95`/`p99`), and native Prometheus/OpenMetrics text exposition served at `GET /metrics`.
  - `otlp` (`OTLPHTTPMetricsProvider`): Exports OpenTelemetry OTLP/HTTP JSON (`resourceMetrics`) to `WATTLE_OTLP_ENDPOINT` (OTel Collector, Grafana Cloud, Datadog, Honeycomb) with fail-safe error handling so collector outages never block control-plane operations or `<100ms` emergency rollbacks.
  - `statsd` (`StatsDMetricsProvider`): Emits DogStatsD/StatsD UDP datagrams (`|c`, `|g`, `|ms` with `#tag:value`) while keeping local `/metrics` and `/telemetry/snapshot` views intact.
  - `aws_cloudwatch` (`CloudWatchMetricsProvider`) & `gcp_monitoring` (`CloudMonitoringMetricsProvider`): Typed cloud option stubs ready for `boto3` CloudWatch `PutMetricData` / `google-cloud-monitoring` `CreateTimeSeries`.
- **Canonical Instrumented Signals**:
  - **Feed Gate**: `wattle_ward.gate.events_total`, `wattle_ward.gate.decision_duration_ms`, `wattle_ward.gate.model_fallback_total`
  - **Symbolic Graph**: `wattle_ward.graph.mutations_total`, `wattle_ward.graph.conflicts_total`, `wattle_ward.graph.mutation_duration_ms`
  - **Enrichment & Reachability**: `wattle_ward.enrichment.runs_total`, `wattle_ward.enrichment.duration_ms`, `wattle_ward.enrichment.provider_duration_ms`, `wattle_ward.reachability.queries_total`
  - **Verification, Mitigation & HITL**: `wattle_ward.verification.runs_total`, `wattle_ward.verification.duration_ms`, `wattle_ward.mitigation.shadow_total`, `wattle_ward.mitigation.enforced_total`, `wattle_ward.hitl.attestations_total`
  - **AuthN-Gated Rollback (`<100ms` SLO) & Circuit Breaker**: `wattle_ward.rollback.executions_total`, `wattle_ward.rollback.duration_ms`, `wattle_ward.rollback.slo_breach_total`, `wattle_ward.rollback.anomaly_total`, `wattle_ward.circuit_breaker.samples_total`, `wattle_ward.circuit_breaker.trips_total`
  - **AuthN / AuthZ & OAuth Token Exchange**: `wattle_ward.auth.token_exchanges_total`, `wattle_ward.auth.refresh_total`, `wattle_ward.auth.revocations_total`, `wattle_ward.auth.requests_total`, `wattle_ward.auth.denials_total`
  - **Durable Agent Task Queue & Workflow Runs**: `wattle_ward.agent_tasks.enqueued_total`, `wattle_ward.agent_tasks.claimed_total`, `wattle_ward.agent_tasks.reported_total`, `wattle_ward.agent_tasks.reaped_total`, `wattle_ward.agent_tasks.duration_ms`, `wattle_ward.workflow_runs.total`
  - **Bug Bounty Safety Gate & Jev Arbitration**: `wattle_ward.bounty.reports_total`, `wattle_ward.bounty.injections_blocked_total`, `wattle_ward.bounty.discrepancies_total`, `wattle_ward.bounty.jev_arbitrations_total`
  - **HTTP API & MCP**: `wattle_ward.http.requests_total`, `wattle_ward.http.request_duration_ms`, `wattle_ward.mcp.tool_calls_total`, `wattle_ward.mcp.tool_duration_ms`
- **Secret Hygiene**: `StructuredTelemetryProvider` automatically redacts sensitive span attributes and JSON log fields (`secret`, `token`, `api_key`, `password`, `private_key`, `authorization`).

---

## 5.5 External Asset Graph Integration: Cartography (Neo4j)

Wattle Ward integrates with **Cartography** (Lyft/CNCF open-source asset graph in Neo4j) **strictly as an upstream read-only discovery source**—never sharing Neo4j as a mutable backing store, so Cartography's periodic cleanup jobs can never interfere with Wattle Ward's `MutationPolicy`, `OracleNode`s, `ControlNode`s, or `<100ms` rollback specs.

1. **`CartographyPollingWatcher` → `FactQueue` (`wattle_ward_local.cartography_adapter`)**:
   - Enabled automatically when `WATTLE_CARTOGRAPHY_NEO4J_URL` is set, registered under `DistributedWorkerCoordinator` as a fenced-lease singleton (`poll:cartography_topology`).
   - Uses incremental read-only Cypher queries (`WHERE coalesce(n.lastupdated, 0) > $since_update_tag`) over Neo4j's HTTP Transactional Cypher API (`/db/{database}/tx/commit`, zero extra SDK dependencies) and normalizes rows via pure-Python `wattle_ward_core.watchers.cartography`:
     - `AWSAccount` / `GCPProject` / `KubernetesCluster` / `KubernetesNamespace` → `ENVIRONMENT_OBSERVED` (`repro_target_eligible` forced `False` for production)
     - `GitHubRepository` / `ECSService` / `KubernetesDeployment` / `GCPCloudRunService` → `SERVICE_OBSERVED` + `DEPLOYMENT_OBSERVED`
     - `LoadBalancerV2` / `APIGatewayRestAPI` / `KubernetesIngress` / `GCPForwardingRule` (`exposed_internet=true`) → `ENDPOINT_OBSERVED` (`ingress="internet_facing"`, firing default Rule #9 automatically)
     - `GitHubTeam` / `OktaGroup` repo ownership → `SERVICE_OBSERVED` (`partial_update=True`)
     - `CVE` / image findings → `VULNERABILITY_OBSERVED`
   - For push-based post-sync pipelines, `POST /webhooks/cartography` (HMAC-SHA256 verified) accepts a Cartography snapshot JSON via `CartographySnapshotWatcher` and enqueues all normalized facts onto `FactQueue`.
2. **`CartographyEnrichmentProvider` (`cartography_cloud_context`)**:
   - Registered under `[project.entry-points."wattle_ward.enrichment_providers"]` and contract-verified against `EnrichmentProviderContractSuite`.
   - Enable by adding `cartography_cloud_context` to `WATTLE_ENRICHMENT_PROVIDERS` alongside `cve_research,code_reachability,graph_context`.
   - Runs a targeted read-only Cypher blast-radius query per finding to detect internet-exposed endpoints (`LoadBalancerV2`/`APIGatewayRestAPI`/`KubernetesIngress`) and IAM-reachable sensitive cloud data stores (`S3Bucket`/`GCSBucket`/`RDSInstance`/`SecretsManagerSecret`), emitting CAS-stored `EvidenceSourceRef` snapshots and Stage 1 `ReproHypothesis` hints.

---

## 5.6 Sidecar Red/Blue Agents: Decepticon & AutoBot (`wattle_ward_local.sidecar_agents`)

Wattle Ward supports external offensive and defensive agent sidecars (such as **BitterSecurity/Decepticon** and **AutoBot**) over either **HTTP JSON** or **MCP JSON-RPC 2.0 (`tools/call`)**, while preserving strict Neuro-Symbolic Separation:

- **`DecepticonSynthesisAgent` (`WATTLE_SYNTHESIS_BACKEND=decepticon`)**:
  - Receives deterministic **`RulesOfEngagement`** generated from the resolved staging target—unconditionally rejecting production hostnames, cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`), hosts outside `WATTLE_STAGING_ALLOWED_HOSTS`, and C2/lateral-movement/persistence playbooks.
  - Distills Decepticon's output into a standalone `repro.sh` + `OracleSpec` (`ReportResultPayload`), filters prohibited offensive/C2 patterns (`sliver`, `meterpreter`, `msfvenom`, `crontab`, `/etc/shadow`), and submits it to Wattle Ward's independent **Stage 2 virgin cold-boot verification** (Decepticon can never self-confirm a vulnerability).
- **`AutoBotDefenseAgent` (`WATTLE_DEFENSE_BACKEND=autobot`) & `AutoBotRemediationAgent` (`WATTLE_REMEDIATION_BACKEND=autobot`)**:
  - Consume verified `OracleNode` + `repro.sh` artifacts and emit strictly schema-validated `MitigationProposal` (with mandatory `rollback_spec`) and `RemediationPatchProposal` diffs—never mutating production controls or source repositories directly.
- **Bounded Purple-Team Bypass Hardening (`WATTLE_PURPLE_TEAM_MAX_BYPASS_ROUNDS=1..5`)**:
  - Inside `MitigationSynthesisWorkflow`, Wattle Ward provisions a mitigated staging sandbox and challenges the candidate control with `adversarial_agent` (e.g., Decepticon).
  - Any claimed bypass is **cold-boot confirmed** on a virgin mitigated sandbox, registered permanently as an additional `OracleNode` in the Canonical Security Corpus, and fed back to `DefenseAgent` (e.g., AutoBot) to harden the rule against all known corpus exploits before replay (`<= 0.0001%` FP), shadow deployment, and Ed25519 HITL sign-off.

---

## 5.7 Multi-Platform Bug Bounty Digestion Providers (`wattle_ward_core.ports.bug_bounty`, `wattle_ward_local.bug_bounty_adapters`)

External bug bounty reports enter via `POST /webhooks/bug-bounty/{platform}` and traverse three pluggable ports:

1. **`BugBountyPlatformParser`** (5 built-in parsers in `wattle_ward_core.watchers.bug_bounty`, extensible via `BugBountyWatcher.register_platform_parser(...)`):
   - `hackerone` (`HackerOnePlatformParser`): Parses JSON:API `data.attributes`, `relationships.{weakness,severity,structured_scope,reporter}`, and `cve_ids` → `h1-<id>`.
   - `bugcrowd` (`BugcrowdPlatformParser`): Maps Bugcrowd VRT IDs (`sql_injection`, `ssrf`, `idor`, `xss`, `rce`, etc.) to canonical CWEs and P1–P5 priorities to CVSS hints → `bc-<uuid>`.
   - `intigriti` (`IntigritiPlatformParser`): Parses `submission` / `severity.vector_score`, `domain.endpoint`, `poc`, and `cwe` → `intigriti-<code>`.
   - `yeswehack` (`YesWeHackPlatformParser`): Parses `report`, strips HTML from `description_html` when plaintext is absent, extracts `cvss.score` and `bug_type.cwe` → `ywh-<local_id>`.
   - `generic` (`GenericBugBountyPlatformParser`): Fallback for `security@` email gateways and custom portals → `bounty-<id>`.
2. **`BugBountySafetyClassifier` (Step 1 — Pre-Ingestion Prompt-Injection Firewall)**:
   - `DeterministicBugBountyClassifier` (`WATTLE_BOUNTY_DIGEST_BACKEND=local`): Screens `static_signals` plus soft LLM-addressing, pipe-to-shell lures, spam, out-of-scope, and informational patterns offline.
   - `LLMBugBountyClassifier` (`WATTLE_BOUNTY_DIGEST_BACKEND=llm`): Short-circuits before calling the LLM if deterministic scanning already found threats, wraps untrusted text in a randomized per-call nonce tag (`<untrusted_bounty_<nonce>>`), runs with zero tools/graph context, and fails closed (`is_safe_for_ingestion=False`) on transport or schema errors.
3. **`BugBountyExtractor` (Step 2 — Dual-Pass Digestion) + Jev Arbiter**:
   - `DeterministicBugBountyExtractor` (`local`) and `LLMBugBountyExtractor` (`llm`): Run Pass A (primary technical extractor) and Pass B (independent skeptical cross-verifier — optionally on a distinct model via `WATTLE_BOUNTY_PASS_B_MODEL`) concurrently over sanitized text.
   - When `compute_dual_pass_intersection(...)` finds any discrepancy, `BugBountyWatcher` calls `CalibratedDecisionModel` (`feed_id="bug_bounty_arbiter"`) with candidate routes `["select_pass_a", "select_pass_b", "merge_conservative", "quarantine_for_review"]`. Both `DeterministicRuleDecisionModel` and `JevHTTPDecisionModel` implement this contract cleanly.
   - **Mandatory Contract Suite**: Subclass `BugBountyDigestContractSuite` from `wattle-ward-contracts` when implementing custom Step 1 classifiers or Step 2 extractors.

---

## 6. Live Readiness Matrix (17 of 17 Ports Implemented & Contract-Verified)

All **17 of 17 `Protocol` ports** now have real, contract-verified implementations across `wattle-ward-local`, `wattle-ward-aws` (`boto3`), and `wattle-ward-gcp` (`google-cloud-*`):

- **Local / Self-Hosted / SaaS**: SQLite WAL, Local WORM CAS, In-Memory Bus, Ed25519 Keys, Jev System One, OSV Live, Local AST & Remote GitHub `RepoInspector`, Draft `GitHubPRCreator`, `SaaSStagingSandboxRunner` (`subprocess` & hardened `docker`), Typed OpenAI-compatible LLM Agents, `HTTPTrafficReplayEngine`, and Prometheus/OTLP/StatsD Telemetry.
- **AWS Option A (`wattle-ward-aws[sdk]`)**: Neptune openCypher, DynamoDB Ledger & Gate State, S3 Object Lock CAS, EventBridge, Firecracker SSM Sandbox, AWS KMS, AWS WAFv2, and CloudWatch Metrics.
- **GCP Option B (`wattle-ward-gcp[sdk]`)**: Spanner, Firestore Ledger & Gate State, GCS WORM CAS, Cloud Pub/Sub, gVisor GCE Sandbox, Cloud KMS, Cloud Armor, and Cloud Monitoring.

---

## 7. Writing & Contract-Testing a Custom Provider

1. Create a Python package depending **only** on `wattle-ward-core` (plus your provider SDK).
2. Implement the target `Protocol` interface(s) and a provider factory class.
3. Register entry points in your package's `pyproject.toml`:
   ```toml
   [project.entry-points."wattle_ward.adapters"]
   my_cloud = "my_pkg.provider:MyAdapterProvider"

   [project.entry-points."wattle_ward.enrichment_providers"]
   osv_live = "my_pkg.osv:OSVEnrichmentProvider"

   [project.entry-points."wattle_ward.metrics_providers"]
   datadog_custom = "my_pkg.metrics:DatadogMetricsProvider"
   ```
4. **Mandatory Contract Verification**: Subclass the matching contract suite from `wattle-ward-contracts` and verify 100% pass:
   ```python
   import pytest
   from wattle_ward_contracts import (
       ArtifactStoreContractSuite,
       BugBountyDigestContractSuite,
       CalibratedDecisionModelContractSuite,
       EnrichmentProviderContractSuite,
       GraphStoreContractSuite,
       MetricsProviderContractSuite,
       SandboxRunnerContractSuite,
       TelemetryProviderContractSuite,
   )

   class TestMySandboxRunner(SandboxRunnerContractSuite):
       @pytest.fixture
       def sandbox_runner(self):
           return MySandboxRunner()
   ```
