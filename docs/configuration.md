# Configuration Guide

Wattle Ward uses 12-factor configuration via `WattleWardSettings` (`packages/wattle-ward-runtime/src/wattle_ward_runtime/config.py`). All settings can be supplied via environment variables prefixed with `WATTLE_` or a local `.env` file (never commit `.env`).

---

## Core Runtime Settings

| Environment Variable | Default | Description |
|---|---|---|
| `WATTLE_ENV` | `dev` | Runtime environment (`dev`, `staging`, `prod`). Outside `dev`, `WATTLE_WEBHOOK_SECRET` is mandatory for `/webhooks/*` and OAuth/JWT AuthN + RBAC AuthZ are enabled by default (fail-closed). |
| `WATTLE_HOST` | `127.0.0.1` | Bind address for `wattle-ward serve` (set to `0.0.0.0` in containers). |
| `WATTLE_PORT` | `8000` | Listen port for `wattle-ward serve`. |
| `WATTLE_DATA_DIR` | `<tempdir>/wattle-ward` | Local directory for SQLite WAL DB (`wattle_ward.db`) and WORM CAS (`cas/`). Use `:memory:` for ephemeral runs/tests. |
| `WATTLE_WEBHOOK_SECRET` | *(unset)* | Shared HMAC-SHA256 secret verifying `X-Wattle-Signature-256` / `X-Hub-Signature-256` on `/webhooks/*`. Emergency rollback endpoints (`/emergency/rollback/{vuln_id}`, `/emergency/rules/rollback/{pack_id}`) authenticate via System JWT Bearer AuthN rather than webhook HMAC. |
| `WATTLE_MCP_MODE` | `readonly` | Default MCP privilege scope (`readonly` = 17 query/designer/status tools, `full` = all 32 tools). Overridden by `--mode`. |
| `WATTLE_MAX_HOPS` | `8` | Maximum reactive `EventBus` cascade hops before `LoopLimitExceededError` halts recursion. |
| `WATTLE_HITL_TOKEN_TTL_SECONDS` | `3600` | Expiry window (seconds) for Ed25519 HITL enforcement signing challenges and tokens. |
| `WATTLE_AUTHORIZED_KEYS_PATH` | *(unset)* | Optional path to JSON file containing authorized AppSec Ed25519 public keys (`[{"signer_identity", "key_id", "public_key_hex"|"public_key_b64"}]`) loaded automatically on startup. |
| `WATTLE_ENABLE_REACTIVE_WORKFLOWS` | `true` | Automatically registers default reactive workflow subscriptions on startup. |
| `WATTLE_SERVE_BACKGROUND_LOOPS` | `true` | Runs periodic debounce flushing, `FactQueue` reconciliation, and outbox replay inside `wattle-ward serve` lifespan. |
| `WATTLE_SERVE_BACKGROUND_INTERVAL_S` | `5.0` | Poll interval (seconds) for the `wattle-ward serve` background maintenance loop. |

---

## AuthN / AuthZ & OAuth2 / OIDC → System JWT Settings

Control-plane endpoints (including `/emergency/rollback/{vuln_id}` and `/emergency/rules/rollback/{pack_id}`) enforce **OAuth2/OIDC → short-lived EdDSA System JWT** AuthN and fine-grained RBAC AuthZ automatically when `WATTLE_ENV != dev` (or whenever `WATTLE_AUTH_ENABLED=true`).

| Environment Variable | Default | Description |
|---|---|---|
| `WATTLE_AUTH_ENABLED` | *(auto: `false` in `dev`, `true` in `staging`/`prod`)* | Explicitly enable or disable HTTP AuthN/AuthZ middleware. |
| `WATTLE_AUTH_BACKEND` | `local` | Adapter provider supplying `SystemTokenService` and `OAuthTokenVerifier`. |
| `WATTLE_JWT_ISSUER` | `wattle-ward` | Expected `iss` claim on minted and verified System JWTs. |
| `WATTLE_JWT_AUDIENCE` | `wattle-ward-api` | Expected `aud` claim on minted and verified System JWTs. |
| `WATTLE_JWT_ACCESS_TTL_SECONDS` | `900` | Short-lived EdDSA access JWT lifetime in seconds (60–3600; 15 min default). |
| `WATTLE_JWT_REFRESH_TTL_SECONDS` | `604800` | Rotatable single-use refresh token lifetime in seconds (7 days default). |
| `WATTLE_JWT_KEY_PATH` | *(ephemeral in-memory)* | Path to persist/load the Ed25519 PKCS#8 signing key (`0600`). |
| `WATTLE_OAUTH_PROVIDER` | `oidc` | Logical external IdP label (`okta`, `auth0`, `google`, `github`, `keycloak`, `oidc`). |
| `WATTLE_OAUTH_ISSUER` | *(unset)* | Expected external OIDC `iss` claim when verifying IdP JWTs via JWKS. |
| `WATTLE_OAUTH_AUDIENCE` | *(unset)* | Expected external OIDC `aud` claim when verifying IdP JWTs via JWKS. |
| `WATTLE_OAUTH_CLIENT_ID` | *(unset)* | OAuth2 client ID used for Authorization Code + PKCE and RFC 7662 introspection. |
| `WATTLE_OAUTH_CLIENT_SECRET` | *(unset)* | OAuth2 client secret (never commit or log). |
| `WATTLE_OAUTH_AUTHORIZE_URL` | *(unset)* | IdP authorization URL exposed via `GET /auth/oauth/authorize-url`. |
| `WATTLE_OAUTH_TOKEN_URL` | *(unset)* | IdP token URL for `grant_type=authorization_code` exchange. |
| `WATTLE_OAUTH_JWKS_URL` | *(unset)* | IdP JWKS URL (`RS256/384/512`, `ES256/384/512`, `EdDSA`; `none`/`HS*` rejected). |
| `WATTLE_OAUTH_USERINFO_URL` | *(unset)* | OAuth2 UserInfo endpoint for opaque access tokens. |
| `WATTLE_OAUTH_INTROSPECTION_URL` | *(unset)* | RFC 7662 token introspection endpoint for opaque access tokens. |
| `WATTLE_OAUTH_ALLOW_DEV_TOKENS` | `false` | Allows `dev-oauth:<sub_id>:<groups>` tokens **only** when `WATTLE_ENV=dev` (unconditionally disabled in `staging`/`prod`). |
| `WATTLE_OAUTH_DEFAULT_ROLE` | `viewer` | Fallback RBAC role when an authenticated IdP user matches no group mapping. |
| `WATTLE_OAUTH_ADMIN_GROUPS` | `wattle-admin,security-admins` | IdP groups mapped to `admin`. |
| `WATTLE_OAUTH_APPSEC_GROUPS` | `wattle-appsec,appsec` | IdP groups mapped to `appsec`. |
| `WATTLE_OAUTH_OPERATOR_GROUPS` | `wattle-operator,sre,ops` | IdP groups mapped to `operator`. |
| `WATTLE_OAUTH_RESPONDER_GROUPS` | `wattle-responder,soc,oncall` | IdP groups mapped to `responder`. |
| `WATTLE_OAUTH_AGENT_GROUPS` | `wattle-agent,automation-agents` | IdP groups mapped to `agent_worker`. |

### Durable Agent Task Queue & Workflow Status Settings

| Environment Variable | Default | Description |
|---|---|---|
| `WATTLE_AGENT_TASK_QUEUE_BACKEND` | `local` | Durable task queue & workflow run store (`local` SQLite, `aws` DynamoDB, `gcp` Firestore). |
| `WATTLE_WORKFLOW_EXECUTION_MODE` | `sync` | `sync` (inline tracked runs) or `async_queue` (non-blocking `AgentTaskQueue` dispatch). |
| `WATTLE_AGENT_TASK_LEASE_SECONDS` | `120.0` | Default lease duration for claimed agent tasks. |
| `WATTLE_AGENT_TASK_MAX_IN_FLIGHT_PER_GROUP` | `1` | Max concurrent in-flight agent tasks per `concurrency_group` (e.g. staging environment). |
| `WATTLE_AGENT_TASK_REAP_INTERVAL_S` | `15.0` | Scheduled `agent_task_reaper` interval for expired lease recovery. |

---

## Per-Port Backend Selection

Every infrastructure port can be swapped independently via environment variables. Available providers are discovered from installed `wattle_ward.adapters` entry points (`local`, `aws`, `gcp`, or custom packages):

| Environment Variable | Default | Supported Values |
|---|---|---|
| `WATTLE_GRAPH_BACKEND` | `local` | `local` (SQLite), `aws` (Neptune), `gcp` (Spanner), or custom |
| `WATTLE_LEDGER_BACKEND` | `local` | `local` (SQLite), `aws` (DynamoDB), `gcp` (Firestore), or custom |
| `WATTLE_ARTIFACTS_BACKEND` | `local` | `local` (Local CAS), `aws` (S3 Object Lock), `gcp` (GCS WORM), or custom |
| `WATTLE_GATE_STATE_BACKEND` | `local` | `local` (SQLite), `aws` (DynamoDB), `gcp` (Firestore), or custom |
| `WATTLE_BUS_BACKEND` | `local` | `local` (In-Memory Async), `aws` (EventBridge/MSK), `gcp` (Pub/Sub), or custom |
| `WATTLE_SANDBOX_BACKEND` | `local` | `local` (Subprocess), `aws` (Firecracker EC2), `gcp` (gVisor GCE), or custom (e.g., Docker / SaaS staging runner) |
| `WATTLE_KEY_VERIFIER_BACKEND` | `local` | `local` (Ed25519 Registry), `aws` (AWS KMS), `gcp` (Cloud KMS), or custom |
| `WATTLE_ENFORCER_BACKEND` | `local` | `local` (In-Memory), `aws` (AWS WAF/Envoy), `gcp` (Cloud Armor), or custom |
| `WATTLE_FACT_QUEUE_BACKEND` | `local` | `local` (`SQLiteFIFOFactQueue`), `aws` (`SQSFIFOFactQueue`), `gcp` (`PubSubOrderedFactQueue`), or custom |
| `WATTLE_RULES_BACKEND` | `local` | `local` (`FlatFileRuleSetProvider`), `aws` (`S3RuleSetProvider`), `gcp` (`GCSRuleSetProvider`), or custom |
| `WATTLE_RULES_DIR` | `<data_dir>/rules` | Flat filesystem directory for versioned rule packs, pointers, and proposals when `WATTLE_RULES_BACKEND=local` |
| `WATTLE_PRELOAD_DEFAULT_RULES` | `true` | Idempotently preloads `core-lifecycle-rules` v1 (15 default lifecycle rules covering every core workflow) into `RuleSetProvider` on first startup without overwriting existing operator pointers |
| `WATTLE_WATCHERS_AUTO_RECONCILE` | `true` | When `true` (default, local/single-container), watchers drain `FactReconciler` inline right after enqueuing onto `FactQueue`; set `false` in distributed API+Worker deployments so `wattle-ward worker --role reconciler` drains asynchronously |
| `WATTLE_SCHEDULER_LEASE_BACKEND` | `local` | Distributed fenced-lease backend for scaled workers: `local` (`SQLiteSchedulerLeaseStore`), `aws` (`DynamoDBSchedulerLeaseStore`), `gcp` (`FirestoreSchedulerLeaseStore`) |
| `WATTLE_WORKER_ROLES` | `all` | Comma-separated worker roles for scaled-out deployments: `all` or subset of `reconciler,pollers,maintenance` |
| `WATTLE_WORKER_ID` | *(auto UUID)* | Optional stable pod/instance identifier recorded on distributed scheduler leases |
| `WATTLE_K8S_API_SERVER` | *(unset)* | Read-only Kubernetes API server URL enabling the zero-touch `KubernetesHTTPPollingWatcher` |
| `WATTLE_K8S_CLUSTER_NAME` | `default` | Logical Kubernetes cluster name stamped onto discovered `EnvironmentNode`s |
| `WATTLE_K8S_BEARER_TOKEN` | *(unset)* | Read-only Kubernetes ServiceAccount token (never logged or committed) |
| `WATTLE_K8S_NAMESPACES` | *(all non-system)* | Optional comma-separated Kubernetes namespace allowlist |
| `WATTLE_K8S_POLL_INTERVAL_S` | `60.0` | Polling cadence (seconds) for the leased singleton K8s topology watcher |
| `WATTLE_REPO_POLL_INTERVAL_S` | `300.0` | Polling cadence (seconds) for the leased singleton out-of-band `CODEOWNERS`/OpenAPI/advisory repo poller |
| `WATTLE_CARTOGRAPHY_NEO4J_URL` | *(unset)* | Read-only Neo4j HTTP URL (e.g. `https://neo4j.internal:7474`) enabling `CartographyPollingWatcher` (`poll:cartography_topology`) and `cartography_cloud_context` enrichment |
| `WATTLE_CARTOGRAPHY_NEO4J_DATABASE` | `neo4j` | Target Neo4j database hosting Cartography's asset graph (strictly read-only; never mutated by Wattle Ward) |
| `WATTLE_CARTOGRAPHY_NEO4J_USER` | *(unset)* | Read-only Neo4j username for HTTP Basic auth (paired with `WATTLE_CARTOGRAPHY_NEO4J_PASSWORD`) |
| `WATTLE_CARTOGRAPHY_NEO4J_PASSWORD` | *(unset)* | Read-only Neo4j password (never logged or committed) |
| `WATTLE_CARTOGRAPHY_NEO4J_TOKEN` | *(unset)* | Optional Bearer token for Neo4j / proxy authentication (takes precedence over Basic auth when set) |
| `WATTLE_CARTOGRAPHY_POLL_INTERVAL_S` | `120.0` | Incremental polling cadence (seconds) for the leased singleton `CartographyPollingWatcher` |
| `WATTLE_CARTOGRAPHY_TIMEOUT_S` | `10.0` | HTTP query timeout (seconds) for read-only Cartography Cypher queries |

---

## Calibrated Decision Model (Jev) & Enrichment Providers

| Environment Variable | Default | Description |
|---|---|---|
| `WATTLE_DECISION_MODEL_PROVIDER` | `local` | Adapter package providing the decision model factory. |
| `WATTLE_DECISION_MODEL_BACKEND` | `local` | `local` (`DeterministicRuleDecisionModel`) or `jev` (`JevHTTPDecisionModel`). |
| `WATTLE_JEV_ENDPOINT` | `https://api.typesafe.ai/v1/systemone` | TypeSafe AI System One endpoint (or `https://api.us.typesafe.ai/v1/systemone` for US-only processing). |
| `WATTLE_JEV_MODEL_ID` | `jev-latest` | Jev model ID (`jev-latest` or pinned version e.g. `jev-1.16.0`). |
| `WATTLE_JEV_MODEL_VERSION` | `systemone` | Default model version label (overridden in logs by Jev's returned pinned version). |
| `WATTLE_JEV_API_KEY` | *(unset)* | TypeSafe AI API key sent via `Authorization: Bearer <key>`. |
| `WATTLE_JEV_TIMEOUT_MS` | `600` | Inference timeout (10–30000 ms; Jev typical hot-path latency is 70–500 ms). On timeout/error, `FeedDecisionGateEngine` fails safe to `fallback_action`. |
| `WATTLE_ENRICHMENT_PROVIDERS` | `cve_research,code_reachability,graph_context` | Comma-separated entry-point names from `wattle_ward.enrichment_providers` (add `osv_live` for live `api.osv.dev` queries). |
| `WATTLE_OSV_ENDPOINT` | `https://api.osv.dev` | Base URL for `OSVLiveEnrichmentProvider` (`/v1/vulns/{id}` and `/v1/query`). |
| `WATTLE_OSV_TIMEOUT_S` | `5.0` | HTTP timeout (seconds) for live OSV advisory lookups. |
| `WATTLE_REPO_ROOTS` | *(unset)* | Comma-separated local repository paths scanned by `LocalFilesystemRepoInspector` / `code_reachability` (e.g., `/repos/payments,/repos/checkout`). |
| `WATTLE_REPO_INSPECTOR_BACKEND` | `local` | Repository inspector backend: `local` (filesystem AST/manifests) or `github` (`GitHubRepoInspector` REST API without local clones). |
| `WATTLE_GITHUB_API_URL` | `https://api.github.com` | GitHub REST API base URL (supports GitHub Enterprise Server). |
| `WATTLE_GITHUB_TOKEN` | *(unset)* | GitHub PAT or GitHub App installation token for remote repo reachability & draft PR creation (`GitHubPRCreator`). |
| `WATTLE_GITHUB_ORG` | *(unset)* | GitHub organization scanned by `GitHubRepoInspector` when `WATTLE_GITHUB_REPOS` is empty. |
| `WATTLE_GITHUB_REPOS` | *(unset)* | Optional comma-separated explicit `owner/repo` list for `GitHubRepoInspector`. |
| `WATTLE_REPLAY_BACKEND` | `local` | Historical traffic replay backend: `local` (deterministic simulator) or `http` (`HTTPTrafficReplayEngine` replaying anonymized NDJSON/JSON corpora). |
| `WATTLE_REPLAY_TARGET_URL` | `http://127.0.0.1:8080` | Staging/shadow edge URL targeted by `HTTPTrafficReplayEngine`. |
| `WATTLE_REPLAY_CORPUS_DIR` | *(unset)* | Directory containing `<corpus_id>.ndjson` or `<corpus_id>.json` anonymized request corpora. |
| `WATTLE_SANDBOX_MODE` | `subprocess` | Local sandbox mode: `subprocess` (local temp dir), `saas_staging` (egress-allowlisted remote staging runner), or `saas_docker` (hardened read-only Docker probe container). |
| `WATTLE_STAGING_ALLOWED_HOSTS` | *(unset)* | Comma-separated exact or wildcard staging hostnames allowed by `SaaSStagingSandboxRunner` (e.g., `*.staging.acme.io,preview.acme.io`). Cloud metadata IPs and prod hosts are blocked by default. |
| `WATTLE_STAGING_DEFAULT_TARGET_URL` | *(unset)* | Optional fallback staging URL when `VulnerabilityNode.target_snapshot_id` is not a `target:https://...` URI. |
| `WATTLE_STAGING_ALLOW_PRIVATE_NETWORKS` | `false` | Keep `false` in production/SaaS to block RFC1918/loopback SSRF; cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) remain unconditionally blocked. |
| `WATTLE_STAGING_AUTH_HEADER_NAME` | *(unset)* | Scoped non-production auth header injected into ephemeral staging sandboxes (wiped on `destroy()`). |
| `WATTLE_STAGING_AUTH_TOKEN` | *(unset)* | Scoped non-production auth credential paired with `WATTLE_STAGING_AUTH_HEADER_NAME` (never committed or logged). |
| `WATTLE_STAGING_REGRESSION_HEALTH_PATH` | *(unset)* | Optional staging health path (e.g., `/healthz`) probed by `SaaSStagingSandboxRunner.run_regression_suite()`. |
| `WATTLE_AGENT_BACKEND` | `local` | Default neural-plane agent implementation: `local` (deterministic mocks) or `llm` (typed OpenAI-compatible structured JSON client for `SynthesisAgent`, `DefenseAgent`, `RemediationAgent`, and `llm_cve_research`). |
| `WATTLE_SYNTHESIS_BACKEND` | *(inherits `WATTLE_AGENT_BACKEND`)* | Optional per-role override for Stage 1 `SynthesisAgent`: `local`, `llm`, or `decepticon` (`DecepticonSynthesisAgent` sidecar). |
| `WATTLE_DEFENSE_BACKEND` | *(inherits `WATTLE_AGENT_BACKEND`)* | Optional per-role override for `DefenseAgent`: `local`, `llm`, or `autobot` (`AutoBotDefenseAgent` Blue-Cell sidecar). |
| `WATTLE_REMEDIATION_BACKEND` | *(inherits `WATTLE_AGENT_BACKEND`)* | Optional per-role override for `RemediationAgent`: `local`, `llm`, or `autobot` (`AutoBotRemediationAgent` Blue-Cell sidecar). |
| `WATTLE_DECEPTICON_ENDPOINT` | `http://127.0.0.1:8091/api/v1/repro` | HTTP or MCP Streamable-HTTP endpoint for a BitterSecurity/Decepticon Red-Cell sidecar. |
| `WATTLE_DECEPTICON_PROTOCOL` | `http` | Sidecar transport protocol for Decepticon: `http` (JSON POST) or `mcp` (JSON-RPC 2.0 `tools/call` against `decepticon mcp serve`). |
| `WATTLE_DECEPTICON_API_KEY` | *(unset)* | Optional Bearer token sent to `WATTLE_DECEPTICON_ENDPOINT` (never logged). |
| `WATTLE_DECEPTICON_TIMEOUT_S` | `120.0` | Execution timeout (seconds) for Decepticon Stage 1 exploit synthesis & `repro.sh` distillation. |
| `WATTLE_AUTOBOT_ENDPOINT` | `http://127.0.0.1:8092/api/v1/blue` | HTTP or MCP Streamable-HTTP endpoint for a BitterSecurity/AutoBot Blue-Cell sidecar. |
| `WATTLE_AUTOBOT_PROTOCOL` | `http` | Sidecar transport protocol for AutoBot: `http` or `mcp` (JSON-RPC 2.0 `tools/call`). |
| `WATTLE_AUTOBOT_API_KEY` | *(unset)* | Optional Bearer token sent to `WATTLE_AUTOBOT_ENDPOINT` (never logged). |
| `WATTLE_AUTOBOT_TIMEOUT_S` | `60.0` | Execution timeout (seconds) for AutoBot defense & remediation synthesis. |
| `WATTLE_PURPLE_TEAM_MAX_BYPASS_ROUNDS` | `0` | Bounded adversarial WAF/control bypass hardening rounds (`0` disabled, `1–5` enabled) inside `MitigationSynthesisWorkflow` before shadow deployment and HITL sign-off. |
| `WATTLE_LLM_ENDPOINT` | `https://api.openai.com/v1/chat/completions` | OpenAI-compatible Chat Completions endpoint (OpenAI, Gemini compat, LiteLLM/OpenRouter, Ollama/vLLM). |
| `WATTLE_LLM_MODEL` | `gpt-4.1-mini` | Model identifier used by typed LLM agents. |
| `WATTLE_LLM_API_KEY` | *(unset)* | Bearer API key for `WATTLE_LLM_ENDPOINT`. |
| `WATTLE_LLM_TIMEOUT_S` | `30.0` | HTTP request timeout (seconds) for LLM agent proposals. |
| `WATTLE_BOUNTY_DIGEST_BACKEND` | `local` | Bug bounty Step 1 safety classifier & Step 2 dual-pass extractor backend: `local` (deterministic offline) or `llm` (OpenAI-compatible nonce-isolated LLM pipeline). |
| `WATTLE_BOUNTY_PASS_B_MODEL` | *(inherits `WATTLE_LLM_MODEL`)* | Optional distinct model identifier for Step 2 Pass B skeptical cross-verifier (enables cross-model dual-pass digestion). |
| `WATTLE_BOUNTY_ARBITER_CONFIDENCE_FLOOR` | `0.75` | Minimum calibrated Jev confidence required to accept `select_pass_a`/`select_pass_b` discrepancy resolution before falling back to conservative intersection or fail-safe quarantine. |
| `WATTLE_METRICS_BACKEND` | `local` | Pluggable `MetricsProvider` entry-point name (`local` \| `prometheus` \| `otlp` \| `statsd` \| `aws_cloudwatch` \| `gcp_monitoring` \| custom). |
| `WATTLE_TELEMETRY_SERVICE_NAME` | `wattle-ward` | Logical service name stamped onto OTLP `resourceMetrics` (`service.name`) and structured JSON telemetry logs. |
| `WATTLE_STRUCTURED_LOGS` | `false` | Emit structured JSON telemetry logs with `trace_id`/`span_id` correlation and automatic secret redaction. |
| `WATTLE_OTLP_ENDPOINT` | `http://127.0.0.1:4318/v1/metrics` | OpenTelemetry OTLP/HTTP JSON metrics ingest endpoint (used when `WATTLE_METRICS_BACKEND=otlp`). |
| `WATTLE_OTLP_API_KEY` | *(unset)* | Optional Bearer token sent in `Authorization` header for OTLP collectors (Grafana Cloud, Honeycomb, Datadog, etc.). |
| `WATTLE_OTLP_TIMEOUT_S` | `3.0` | Non-blocking HTTP timeout (seconds) for OTLP metric exports (export errors never crash control-plane operations). |
| `WATTLE_STATSD_HOST` | `127.0.0.1` | Target StatsD / DogStatsD UDP host (used when `WATTLE_METRICS_BACKEND=statsd`). |
| `WATTLE_STATSD_PORT` | `8125` | Target StatsD / DogStatsD UDP port. |
| `WATTLE_STATSD_PREFIX` | `wattle_ward` | Metric name prefix for StatsD datagrams. |

---

## Per-Feed Gate Calibration (`FeedGateCalibration`)

Each ingestion feed (`cve_findings`, `github_pr`, `docs_as_code`, `jira_project`, `deployments`, `policy_controls`) is governed by a declarative `FeedGateCalibration` policy (`wattle_ward_core.domain.ingestion`):

```python
FeedGateCalibration(
    feed_id="github_pr",
    calibration_version="gh-v2",
    max_event_age_seconds=3600,       # Reject stale/replayed payloads
    dedup_ttl_seconds=300,            # Semantic payload hash dedup window
    debounce=DebouncePolicy(
        mode=DebounceMode.COALESCE,   # none | leading | trailing | coalesce
        window_ms=5000,               # Quiet window before flush
        max_wait_ms=15000,            # Hard upper bound on coalescing delay
    ),
    confidence_floor=0.75,            # Below this -> fail safe to fallback_action
    allow_drop_below=0.90,            # Never drop unless model confidence >= 0.90
    fallback_action=GateAction.ROUTE, # Fail-safe verdict on uncertainty/timeout
    default_route_targets=["watcher:github_pr"],
    required_payload_fields=["repo", "pr_number"],
    bypass_predicates={"status": ["merged"]},  # Immediately bypass debounce
)
```

> **Operational Asymmetry Rule**: Emergency rollback (`/emergency/rollback/{vuln_id}` and MCP `abort_mitigation_rollback`) requires **caller AuthN** (a valid, non-revoked OAuth-exchanged EdDSA System JWT — zero Ed25519 HITL approval) and **never** passes through `FeedDecisionGateEngine`, ensuring `<100ms` reversal even during feed storms or Jev outages.

---

## SaaS / Remote Staging Endpoint Target Configuration

When operating in a **SaaS or remote-target deployment** (where Wattle Ward cannot boot the customer's full microservice stack locally), target environments are modeled directly in the Symbolic Graph:

- **`EnvironmentNode`**: Declares the non-production environment (`env:staging-us-west`, `env:pr-preview-412`) with `tier`, `exposure_tier`, and `extensions` carrying endpoint routing metadata (e.g., `staging_base_url`, `egress_allowlist`, `auth_profile_ref`).
- **`EndpointNode`**: Declares the exact HTTP/RPC target route (`method`, `path`, `protocol`, `ingress`, `auth_scheme`).
- **`VulnerabilityNode.target_snapshot_id`**: References either an immutable container snapshot digest (`snap:payments:sha256-...`) for self-hosted microVM mode **or** a scoped staging/preview target URI (`target:https://staging.tenant.example/v2/webhooks`) for SaaS remote-target mode.
- **Agentic Sandbox Egress Policy**: The sandbox executing `repro.sh` in Stage 1 and Stage 2 allows outbound traffic **only** to the explicitly allowlisted staging/preview endpoint—blocking production CIDRs, internal cloud metadata (`169.254.169.254`), and arbitrary internet egress.

---

## Cloud Provider Configuration Models

### AWS Option A (`AWSAdapterConfig`)

```python
AWSAdapterConfig(
    region="us-west-2",
    neptune_endpoint="wss://neptune.internal:8182/gremlin",
    dynamodb_ledger_table="wattle-ward-ledger",
    dynamodb_gate_state_table="wattle-ward-gate-state",
    s3_worm_bucket="wattle-ward-artifacts-worm",
    eventbridge_bus_name="wattle-ward-events",
    msk_bootstrap_servers="",
    firecracker_asg_name="wattle-ward-baremetal-asg",
    step_functions_arn="",
    kms_key_id="alias/wattle-ward-hitl-verifier",
    waf_web_acl_arn="",
    cloudwatch_namespace="WattleWard",
)
```

### GCP Option B (`GCPAdapterConfig`)

```python
GCPAdapterConfig(
    project_id="wattle-ward-prod",
    region="us-central1",
    spanner_instance="wattle-ward-graph",
    spanner_database="symbolic-graph",
    firestore_database="(default)",
    gcs_worm_bucket="wattle-ward-proofs-worm",
    pubsub_topic="wattle-ward-orchestration",
    gce_sandbox_pool="wattle-ward-gvisor-pool",
    cloud_kms_keyring="wattle-ward-hitl-keyring",
    cloud_armor_policy="wattle-ward-edge-policy",
    monitoring_metric_prefix="custom.googleapis.com/wattle_ward",
)
```

---

## Example `.env` Profiles

### Local Development (Zero External Services)

```dotenv
WATTLE_ENV=dev
WATTLE_HOST=127.0.0.1
WATTLE_PORT=8000
WATTLE_DATA_DIR=./data
WATTLE_DECISION_MODEL_BACKEND=local
WATTLE_ENRICHMENT_PROVIDERS=cve_research,graph_context
WATTLE_MCP_MODE=full
```

### Production Container + Jev Calibrated Decision Model

```dotenv
WATTLE_ENV=prod
WATTLE_HOST=0.0.0.0
WATTLE_PORT=8000
WATTLE_DATA_DIR=/data
WATTLE_WEBHOOK_SECRET=<your-webhook-secret>
WATTLE_DECISION_MODEL_BACKEND=jev
WATTLE_JEV_ENDPOINT=https://api.typesafe.ai/v1/systemone
WATTLE_JEV_MODEL_ID=jev-latest
WATTLE_JEV_API_KEY=<your-typesafe-api-key>
WATTLE_JEV_TIMEOUT_MS=600
WATTLE_MCP_MODE=readonly
```
