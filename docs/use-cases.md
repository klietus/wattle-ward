# Operational Use Cases

Concrete walkthroughs showing how AppSec engineers, platform operators, developers, and CI/CD pipelines interact with Wattle Ward via **HTTP webhooks**, **MCP**, and the **CLI**.

---

## Use Case 1: Incoming CVE Zero-Day → Enriched → Verified → Shadowed Automatically

**Scenario**: A critical CVE (`CVE-2026-0812`) targeting `svc:payments-ingress` arrives from an external scanner or advisory feed.

1. **Ingest via Calibrated Feed Gate**:
   ```bash
   curl -X POST http://localhost:8000/webhooks/findings \
     -H "Content-Type: application/json" \
     -H "X-Wattle-Delivery-Id: cve-2026-0812-001" \
     -d '{
       "external_id": "VULN-2026-0812",
       "source_type": "cve",
       "cve_id": "CVE-2026-0812",
       "affected_service": "svc:payments-ingress",
       "endpoint_id": "ep:payments-ingress/POST/v2/webhooks",
       "affected_version": "1.2.0",
       "trust_ring": "ring_0"
     }'
   ```
2. **What happens automatically**:
   - `FeedDecisionGateEngine` validates the payload, confirms it's not a delivery or semantic duplicate, triggers the `ring_0` safety bypass (zero debounce wait), and routes through the calibrated decision model (local or Jev) with `ESCALATE`.
   - `VulnerabilityIntakeService` mints a UUIDv7 `VulnerabilityNode` (`enrichment_status=pending`).
   - `EnrichmentWorkflow` runs `cve_research` + `graph_context`, stores raw advisory evidence in CAS, cross-checks deployed versions, emits a `ReasoningTrace`, attaches structured `repro_hypotheses`, and transitions `enrichment_status -> validated`.
   - `TwoStageVerificationWorkflow` boots Stage 1 synthesis → stores `repro.sh` in CAS → boots virgin Stage 2 validation → confirms `repro_status=confirmed` and registers the `OracleNode`.
   - `MitigationSynthesisWorkflow` synthesizes a WAF rule + `rollback_spec`, validates in lower-env, verifies replay FP $\le 0.0001\%$, and deploys in `shadow` mode.

**Contrast — Already Patched Version**: If the live `DeploymentNode` for `svc:payments-ingress` is already running patched version `1.2.1`, `EnrichmentWorkflow` marks `enrichment_status=not_applicable` with a verifiable `ReasoningTrace` and **skips Stage 1/2 sandbox spend completely**.

---

## Use Case 2: SaaS Environment — Staging Endpoint + Agentic Repro Sandbox

**Scenario**: Wattle Ward runs as a SaaS platform protecting a multi-service tenant whose application cannot be pulled into a local container snapshot.

1. **Register Staging Target in the Symbolic Graph**:
   - `DeploymentInfraWatcher` registers `EnvironmentNode(node_id="env:tenant-staging", tier="ring_1", extensions={"staging_base_url": "https://staging.tenant.example", "egress_allowlist": ["staging.tenant.example"]})` and `EndpointNode(node_id="ep:tenant/POST/v2/webhooks", path="/v2/webhooks")`.
2. **Agentic Repro Execution**:
   - Stage 1 provisions an ephemeral agentic runner container with egress restricted *exclusively* to `https://staging.tenant.example` (blocking prod and metadata IPs). The agent probes staging and emits a standalone `repro.sh` + `OracleSpec`.
   - Stage 2 provisions a fresh, clean runner container with zero shared state and runs the CAS-verified `repro.sh` directly against staging to confirm `repro_status=confirmed`.
   - When the tenant deploys a fix to their PR preview/staging environment, the **Naked Repro Gate** runs `repro.sh` against staging without the candidate WAF filter bound to prove the underlying code fix works before retiring the production WAF stopgap.

---

## Use Case 3: AppSec Morning Operations Loop (MCP `--mode full`)

At shift start, an AppSec engineer connects their AI workstation to `wattle-ward mcp --mode full --transport stdio`:

1. **Retrieve ready mitigations**:
   - Calls `list_unresolved_vulnerabilities(min_priority=80, state="shadow_complete")`.
2. **Inspect content-addressed proof**:
   - Calls `get_evidence_bundle(vuln_id="vuln:VULN-2026-0812")` to verify the Stage 2 validation log, rollback spec hash, and 24-hour shadow metrics (`0 false positives over 14.2M requests, +0.08ms p99`).
3. **Hardware-key Ed25519 sign-off**:
   - Calls `request_enforcement_token(bundle_hash="sha256:...")` to obtain a single-use challenge nonce.
   - Signs the challenge payload with their YubiKey / Ed25519 private key and calls `submit_attestation(token={...})`.
   - `HITLAttestationGate` verifies the signature, burns the single-use nonce, enforces at the edge, and transitions `ControlNode -> enforced`.

---

## Use Case 4: Zero-Auth Emergency Rollback During Production 5xx Spike

**Scenario**: Ten minutes after enforcing a WAF rule, an edge anomaly causes a 5xx spike or latency regression.

- **Automated path**: `CircuitBreakerMonitor` observes `error_5xx_delta_pct >= 0.05` (or `p99_latency_delta_ms >= 5.0`) sustained for 30 seconds and triggers `ZeroAuthRollbackEngine` automatically.
- **Manual one-command override (Zero Auth)**: Any on-call engineer can invoke rollback immediately with **no credentials, no HMAC header, and no HITL token**:
  ```bash
  curl -X POST http://localhost:8000/emergency/rollback/vuln:VULN-2026-0812 \
    -H "Content-Type: application/json" \
    -d '{"reason": "checkout_5xx_elevation"}'
  ```
  Or via MCP: `abort_mitigation_rollback(vuln_id="vuln:VULN-2026-0812", reason="checkout_5xx_elevation")`.
- **Outcome**: Unbinds the filter using the CAS-verified `rollback_spec` in `<100ms`, forces `ControlNode -> rolled_back`, re-opens `exposure_alert_open`, records an immutable `RollbackReceipt`, and permanently invalidates the prior Ed25519 token so re-enabling requires a fresh shadow cycle and new human signature.

---

## Use Case 5: Automated Stopgap Retirement (Naked Repro Gate) & CI Regression Gate

**Scenario**: The checkout engineering team merges PR `#412` claiming to fix `VULN-2026-0812`.

1. **Automatic PR Merge Check**: `GitHubPRWatcher` ingests the merged PR (`remediates_vuln_ids=["vuln:VULN-2026-0812"]`), inherits the upstream compliance scope & Ring-0 posture, and transitions `PRNode` to `merged`.
2. **Naked Repro Gate**:
   - Flips the active WAF `ControlNode` to `queued_for_retirement`.
   - Runs the original `repro.sh` against the candidate build **naked (`controls=[]`)**.
   - **If exploit is defeated**: Unbinds the WAF stopgap, transitions `ControlNode -> retired`, stamps `mitigates` edge with commit SHA + retirement timestamp + trace digest, and resolves `VulnerabilityNode`.
   - **If still exploitable**: Locks the WAF `ControlNode` in `enforced`, rejects closure, and emits an `incomplete_remediation_alert`.
3. **Release-Candidate CI Gate**: Every future release candidate runs the entire Canonical Security Corpus for the service:
   ```bash
   wattle-ward regression-gate \
     --service svc:payments-ingress \
     --image img:payments-ingress:v1.3.0
   ```
   Or via HTTP: `POST /ci/regression-gate`.

---

## Use Case 6: Developer Self-Service Queries & "Check My Work" Audits (MCP `--mode readonly`)

Software engineers run `wattle-ward mcp --mode readonly --transport stdio` from Claude Code / Claude Desktop without AppSec write privileges:

- **Blast Radius**: `query_symbolic_blast_radius(target_symbol="ep:payments-ingress/POST/v2/webhooks", depth=3)` → returns upstream callers, downstream services, active WAF/eBPF controls, and compliance domains in `<50ms`.
- **Compensating Controls**: `verify_compensating_controls(service_id="svc:payments-ingress", cwe_id="CWE-89")` → returns active controls, shadow vs. enforced state, and p99 latency impact.
- **Deployment Provenance**: `get_deployment_lineage(commit_sha="9f83ab28", env="env:prod-us-west")` → maps git commits to running deployments, feature flags, PRs, and security oracles.
- **Audit Automated Verdicts ("Check My Work")**: `inspect_reasoning_trace(decision_id="dec-...")` → shows the exact graph nodes, attributes, and SHA-256 proof hash that produced a P0/P1 priority or `not_applicable` verdict. Fixing a stale node in the graph deterministically updates the verdict without prompt engineering.
- **Dependency Reachability ("Which repos have this dependency & is it in use?")**:
  - MCP: `check_dependency_reachability(package_name="PyYAML", ecosystem="PyPI", symbols=["load"])`
  - HTTP: `GET /reachability/dependency?package=PyYAML&ecosystem=PyPI&symbols=load`
  - Returns exact matched repos, manifest paths & version specs, `file:line` AST import/call-site locations (separating production vs. test code), and an objective `in_use: true | false` verdict.
- **Morning Standup Changelog**: `get_posture_changelog(since_timestamp="2026-12-16T00:00:00Z")` → returns all new findings, merged remediations, retired stopgaps, and rollbacks since yesterday.

---

## Use Case 7: High-Noise Feed Debouncing & Jev Calibrated Routing

**Scenario**: A developer force-pushes 8 commits to an open PR in 30 seconds, or noisy low-severity scanner alerts flood `/webhooks/findings`.

- With `DebouncePolicy(mode=DebounceMode.COALESCE, window_ms=5000, max_wait_ms=15000)`, `FeedDecisionGateEngine` collapses the 8 PR webhook pushes into **1 coalesced event**, preventing redundant graph churn and sandbox spins.
- `JevHTTPDecisionModel` calls TypeSafe AI's System One API (`/v1/systemone`) with parallel `Choice` (`gate_action`), `Noul` (`is_valid_signal`), and `Score` (`consequence_score`) primitives in a single forward pass—dropping high-confidence noise (`confidence >= allow_drop_below`) with zero free-text parsing while deterministically failing safe to `ROUTE` / `ESCALATE` whenever confidence is low, Jev times out, or a Ring-0 safety predicate matches.
- Operators inspect live signal-to-noise and fallback rates at `GET /gates/metrics` to tune per-feed `FeedGateCalibration` versions.

---

## Use Case 8: Live Observability, Rollback SLO Monitoring & Telemetry Inspection

**Scenario**: SRE and AppSec teams want to scrape Wattle Ward into Prometheus/Grafana, push OTLP metrics to an OpenTelemetry Collector, or inspect live spans and `<100ms` rollback SLO health from an AI assistant.

- **Prometheus Scrape Endpoint**:
  ```bash
  curl -s http://localhost:8000/metrics
  # Exposes wattle_ward_gate_events_total, wattle_ward_rollback_duration_ms_*,
  # wattle_ward_enrichment_runs_total, wattle_ward_http_requests_total, etc.
  ```
- **JSON Telemetry & Recent Spans Snapshot**:
  - HTTP: `GET /telemetry/snapshot?limit=50`
  - MCP (`--mode readonly` or `--mode full`): `get_telemetry_snapshot(span_limit=25)`
- **Push to OTLP / DogStatsD**:
  ```bash
  WATTLE_METRICS_BACKEND=otlp \
  WATTLE_OTLP_ENDPOINT=https://otel-collector.internal:4318/v1/metrics \
  WATTLE_STRUCTURED_LOGS=true \
  wattle-ward serve
  ```
