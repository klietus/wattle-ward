# Providers & Adapters Guide

Wattle Ward isolates every infrastructure, execution, model, and research dependency behind **14 focused Python `Protocol` interfaces** (`packages/wattle-ward-core/src/wattle_ward_core/ports/`).

---

## 1. Complete Port & Provider Matrix

| Category | Port (`wattle_ward_core.ports`) | `wattle-ward-local` (Ready Today) | `wattle-ward-aws` (Option A Stubs) | `wattle-ward-gcp` (Option B Stubs) |
|---|---|---|---|---|
| **Storage** | `GraphStore` | `SQLiteGraphStore` (WAL + optimistic lock) | `NeptuneGraphStore` | `SpannerGraphStore` |
| **Storage** | `LedgerStore` | `SQLiteLedgerStore` (outbox + nonces) | `DynamoDBLedgerStore` | `FirestoreLedgerStore` |
| **Storage** | `ArtifactStore` | `LocalCASArtifactStore` (WORM SHA-256) | `S3ObjectLockArtifactStore` | `GCSWormArtifactStore` |
| **Ingestion** | `GateStateStore` | `SQLiteGateStateStore` (debounce + TTL) | `DynamoDBGateStateStore` | `FirestoreGateStateStore` |
| **Ingestion** | `CalibratedDecisionModel` | `DeterministicRuleDecisionModel` & `JevHTTPDecisionModel` | Pluggable (`local` \| `jev` \| custom) | Pluggable (`local` \| `jev` \| custom) |
| **Enrichment** | `EnrichmentProvider` | `OSVLiveEnrichmentProvider` (live `api.osv.dev`), `CodeReachabilityEnrichmentProvider` (AST/manifest), `DeterministicCVEResearchProvider`, `GraphContextEnrichmentProvider`, `AgenticCVEResearchProvider` (stub) | Pluggable (`wattle_ward.enrichment_providers`) | Pluggable (`wattle_ward.enrichment_providers`) |
| **Enrichment** | `RepoInspector` | `LocalFilesystemRepoInspector` (Python AST + `pyproject.toml`, `requirements*.txt`, `package.json`, `go.mod`, `Cargo.toml`) | Pluggable (GitHub / Sourcegraph / CodeCommit) | Pluggable (GitHub / Sourcegraph / Cloud Source) |
| **Messaging** | `EventBus` | `InMemoryAsyncEventBus` (dedup + DLQ) | `EventBridgeMSKEventBus` | `PubSubEventBus` |
| **Execution** | `SandboxRunner` | `SubprocessSandboxRunner` | `FirecrackerEC2SandboxRunner` | `GVisorGCESandboxRunner` |
| **Neural Plane** | `SynthesisAgent` | `DeterministicSynthesisAgent` | Pluggable LLM provider | Pluggable LLM provider |
| **Neural Plane** | `DefenseAgent` | `DeterministicDefenseAgent` | Pluggable LLM provider | Pluggable LLM provider |
| **Neural Plane** | `RemediationAgent` | `DeterministicRemediationAgent` | Pluggable LLM provider | Pluggable LLM provider |
| **Validation** | `TrafficReplayEngine` | `LocalTrafficReplayEngine` | Streaming replay adapter | Streaming replay adapter |
| **Security** | `KeyVerifier` | `LocalEd25519KeyVerifier` (`cryptography`) | `AWSKMSKeyVerifier` | `CloudKMSKeyVerifier` |
| **Security** | `EdgeEnforcer` | `InMemoryEdgeEnforcer` | `AWSWAFEnvoyEnforcer` | `CloudArmorEnforcer` |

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

## 5. What You Need to Move From Local Simulation to Real Live Execution

Seven ports are already real locally (`SQLiteGraphStore`, `SQLiteLedgerStore`, `LocalCASArtifactStore`, `SQLiteGateStateStore`, `InMemoryAsyncEventBus`, `LocalEd25519KeyVerifier`, `JevHTTPDecisionModel`). To move the remaining 7 simulated ports to real execution requires **4 concrete provider integrations**:

1. **Execution Runner (`SandboxRunner`)**: Either a `DockerSandboxRunner` (self-hosted snapshot mode) **or** a `SaaSStagingSandboxRunner` (egress-allowlisted ephemeral container probing tenant staging/preview endpoints).
2. **Advisory Feed (`EnrichmentProvider`)**: Live OSV / NVD / GHSA HTTP provider (OSV requires no API key) + optional `AgenticCVEResearchProvider`.
3. **LLM Client SDK** (e.g., Gemini or Anthropic): Powers `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`, and `AgenticCVEResearchProvider` behind strict typed output schemas.
4. **Edge WAF / Proxy Controller (`EdgeEnforcer` + `TrafficReplayEngine`)**: Local Envoy/Coraza, AWS WAF/Cilium, or GCP Cloud Armor + HTTP corpus replay.

---

## 6. Writing & Contract-Testing a Custom Provider

1. Create a Python package depending **only** on `wattle-ward-core` (plus your provider SDK).
2. Implement the target `Protocol` interface(s) and a provider factory class.
3. Register entry points in your package's `pyproject.toml`:
   ```toml
   [project.entry-points."wattle_ward.adapters"]
   my_cloud = "my_pkg.provider:MyAdapterProvider"

   [project.entry-points."wattle_ward.enrichment_providers"]
   osv_live = "my_pkg.osv:OSVEnrichmentProvider"
   ```
4. **Mandatory Contract Verification**: Subclass the matching contract suite from `wattle-ward-contracts` and verify 100% pass:
   ```python
   import pytest
   from wattle_ward_contracts import (
       ArtifactStoreContractSuite,
       CalibratedDecisionModelContractSuite,
       EnrichmentProviderContractSuite,
       GraphStoreContractSuite,
       SandboxRunnerContractSuite,
   )

   class TestMySandboxRunner(SandboxRunnerContractSuite):
       @pytest.fixture
       def sandbox_runner(self):
           return MySandboxRunner()
   ```
