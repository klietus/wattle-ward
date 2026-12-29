"""FastAPI ASGI application factory exposing calibrated feed webhooks, CI gate, and zero-auth rollback."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uuid6
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict
from wattle_ward_core.domain.agent_tasks import AgentCostTelemetry, AgentTaskReport
from wattle_ward_core.domain.auth import (
    AuthPrincipal,
    OAuthTokenExchangeRequest,
    RefreshTokenRequest,
    RevokeTokenRequest,
)
from wattle_ward_core.domain.bug_bounty import BugBountyPlatform
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    WorkflowRunStatus,
)
from wattle_ward_core.domain.errors import (
    AttestationVerificationError,
    AuthenticationError,
    AuthorizationError,
    NodeNotFoundError,
    UnauthorizedMutationError,
    WattleWardError,
    WebhookSignatureError,
)
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePromotionAttestationToken,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import ShadowTelemetryDigest

from wattle_ward_runtime.api.auth import (
    SECURITY_RESPONSE_HEADERS,
    extract_bearer_token,
    resolve_route_policy,
    verify_webhook_signature,
)
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.soc import (
    build_soc_snapshot,
    format_sse_frame,
    run_soc_live_simulation,
)

_UI_DIR = Path(__file__).resolve().parent.parent / "ui"
_ASSET_CONTENT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}


class EmergencyRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = "operator_emergency_override"


class RegressionGateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_id: str
    candidate_image_digest: str
    retire_stopgaps_on_pass: bool = False


class RuleDryRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    candidate_manifest: dict[str, Any]
    sample_facts: list[dict[str, Any]] | None = None
    target_node_ids: list[str] | None = None
    include_active_diff: bool = True


class RuleProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    manifest: dict[str, Any]
    proposed_by: str
    rationale: str = ""


class RuleValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sample_facts: list[dict[str, Any]] | None = None


class RuleShadowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = "appsec"


class RuleRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = "operator_emergency_rule_rollback"
    target_version: int | None = None


class ReconcileDrainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    consumer_id: str = "api-drain"
    max_batches: int = 50
    batch_size: int = 16


class SchedulerTickRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[str] | None = None
    force: bool = False


class SchedulerJobRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    force: bool = True
    release_on_complete: bool = False


class SOCSimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step_delay_ms: int = 200


class EvidenceBundleCompileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vuln_id: str
    observation_window_hours: int = 24
    evaluated_requests: int = 1_000_000
    simulated_drops: int = 0
    false_positive_probability: float = 0.0
    p99_latency_delta_ms: float = 0.05


class AgentTaskClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    task_kinds: list[AgentTaskKind] | None = None
    lease_seconds: float | None = None
    max_items: int = 1
    max_in_flight_per_group: int | None = None


class AgentTaskHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lease_id: str
    agent_id: str
    extend_lease_s: float = 60.0
    progress_message: str = ""
    progress_pct: float | None = None


class AgentTaskReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    lease_id: str | None = None
    model_version: str = ""
    status: str = "succeeded"
    payload: dict[str, Any] = {}
    error_message: str = ""
    cost: AgentCostTelemetry = AgentCostTelemetry()


class AgentTaskCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = "operator_cancelled"


def create_app(
    *,
    settings: WattleWardSettings | None = None,
    container: WattleWardContainer | None = None,
) -> FastAPI:
    """Build the Wattle Ward FastAPI ASGI application."""
    managed_container = container is None
    active_container = container or WattleWardContainer(settings=settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if managed_container:
            await active_container.start()
        bg_task: asyncio.Task[None] | None = None
        if managed_container and active_container.settings.serve_background_loops:

            async def _serve_maintenance_loop() -> None:
                interval = active_container.settings.serve_background_interval_s
                while True:
                    with contextlib.suppress(Exception):
                        await active_container.flush_debounced_feeds()
                        await active_container.fact_reconciler.drain_queue(
                            consumer_id="serve-bg-reconciler"
                        )
                        await active_container.agent_task_coordinator.reap_expired_tasks()
                        await active_container.graph_service.replay_unpublished_events()
                    await asyncio.sleep(interval)

            bg_task = asyncio.create_task(_serve_maintenance_loop())
        try:
            yield
        finally:
            if bg_task is not None:
                bg_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await bg_task
            if managed_container:
                await active_container.close()

    app = FastAPI(
        title="Wattle Ward Control Plane",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.container = active_container

    @app.middleware("http")
    async def auth_and_security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request.state.principal = None
        if active_container.settings.is_auth_enabled():
            policy = resolve_route_policy(request.method, request.url.path)
            if policy.mode in {"authn_only", "permission"}:
                try:
                    token = extract_bearer_token(request.headers.get("Authorization"))
                    principal = await active_container.auth_service.authenticate_bearer(token)
                except AuthenticationError as exc:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": str(exc)},
                        headers={
                            "WWW-Authenticate": 'Bearer realm="wattle-ward"',
                            **SECURITY_RESPONSE_HEADERS,
                        },
                    )
                request.state.principal = principal
                if policy.permission is not None:
                    try:
                        active_container.auth_service.authorize(principal, policy.permission)
                    except AuthorizationError as exc:
                        return JSONResponse(
                            status_code=403,
                            content={"detail": str(exc)},
                            headers=dict(SECURITY_RESPONSE_HEADERS),
                        )
            elif policy.mode == "agent_callback_or_jwt" and request.headers.get("Authorization"):
                try:
                    token = extract_bearer_token(request.headers.get("Authorization"))
                    principal = await active_container.auth_service.authenticate_bearer(token)
                    active_container.auth_service.authorize(principal, policy.permission)
                    request.state.principal = principal
                except AuthenticationError as exc:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": str(exc)},
                        headers={
                            "WWW-Authenticate": 'Bearer realm="wattle-ward"',
                            **SECURITY_RESPONSE_HEADERS,
                        },
                    )
                except AuthorizationError as exc:
                    return JSONResponse(
                        status_code=403,
                        content={"detail": str(exc)},
                        headers=dict(SECURITY_RESPONSE_HEADERS),
                    )

        response = await call_next(request)
        for header_name, header_val in SECURITY_RESPONSE_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        if request.url.path.startswith("/auth/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.middleware("http")
    async def telemetry_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        t0 = time.perf_counter()
        method = request.method
        raw_path = request.url.path
        with active_container.telemetry.start_span(
            "http.request",
            attributes={"http.method": method, "http.path": raw_path},
        ) as span:
            status_code = 500
            try:
                response = await call_next(request)
                status_code = response.status_code
                return response
            finally:
                duration_ms = (time.perf_counter() - t0) * 1000.0
                route = request.scope.get("route")
                route_path = getattr(route, "path", raw_path)
                span.set_attribute("http.route", route_path)
                span.set_attribute("http.status_code", status_code)
                active_container.telemetry.metrics.increment(
                    MetricNames.HTTP_REQUESTS_TOTAL,
                    tags={
                        "method": method,
                        "path": str(route_path),
                        "status_code": str(status_code),
                    },
                )
                active_container.telemetry.metrics.observe_histogram(
                    MetricNames.HTTP_REQUEST_DURATION_MS,
                    duration_ms,
                    tags={"method": method, "path": str(route_path)},
                )

    async def _ingest_webhook(
        request: Request,
        *,
        feed_id: str,
        default_entity_key: str,
    ) -> dict[str, Any]:
        raw_body = await request.body()
        sig = request.headers.get("X-Wattle-Signature-256") or request.headers.get(
            "X-Hub-Signature-256"
        )
        try:
            verify_webhook_signature(
                env=active_container.settings.env,
                secret=active_container.settings.webhook_secret,
                raw_body=raw_body,
                signature_header=sig,
            )
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook body must be a JSON object")

        delivery_id = (
            request.headers.get("X-Wattle-Delivery-Id")
            or request.headers.get("X-GitHub-Delivery")
            or str(payload.get("delivery_id") or uuid6.uuid7())
        )
        entity_key = str(
            payload.get("entity_key")
            or payload.get("cve_id")
            or payload.get("external_id")
            or payload.get("node_id")
            or payload.get("control_id")
            or default_entity_key
        )
        envelope = FeedEventEnvelope(
            feed_id=feed_id,
            external_delivery_id=delivery_id,
            entity_key=entity_key,
            payload=payload,
        )
        try:
            return await active_container.ingest_feed_event(envelope)
        except WattleWardError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        return {
            "status": "ready",
            "env": active_container.settings.env,
            "decision_model": active_container.decision_model.model_id,
            "metrics_backend": active_container.metrics_provider.provider_id,
            "enrichment_providers": [p.provider_id for p in active_container.enrichment_providers],
        }

    @app.get("/metrics")
    async def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=active_container.metrics_provider.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/telemetry/snapshot")
    async def telemetry_snapshot(limit: int = 50) -> dict[str, Any]:
        return active_container.get_telemetry_snapshot(span_limit=max(0, min(limit, 500)))

    @app.post("/webhooks/findings")
    async def webhook_findings(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="cve_findings", default_entity_key="finding")

    @app.post("/webhooks/github")
    async def webhook_github(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="github_pr", default_entity_key="pr")

    @app.post("/webhooks/docs-as-code")
    async def webhook_docs(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="docs_as_code", default_entity_key="doc")

    @app.post("/webhooks/jira")
    async def webhook_jira(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="jira_project", default_entity_key="jira")

    @app.post("/webhooks/deployments")
    async def webhook_deployments(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="deployments", default_entity_key="deploy")

    @app.post("/webhooks/controls")
    async def webhook_controls(request: Request) -> dict[str, Any]:
        return await _ingest_webhook(request, feed_id="policy_controls", default_entity_key="ctrl")

    @app.post("/webhooks/bug-bounty/{platform}")
    async def webhook_bug_bounty(platform: str, request: Request) -> dict[str, Any]:
        """Multi-platform Bug Bounty webhook: Step 1 Safety/Injection -> Step 2 Dual-Pass + Jev -> FactQueue."""
        raw_body = await request.body()
        sig = (
            request.headers.get("X-Wattle-Signature-256")
            or request.headers.get("X-H1-Signature")
            or request.headers.get("X-Bugcrowd-Signature")
            or request.headers.get("X-Intigriti-Signature")
            or request.headers.get("X-YesWeHack-Signature")
            or request.headers.get("X-Hub-Signature-256")
        )
        try:
            verify_webhook_signature(
                env=active_container.settings.env,
                secret=active_container.settings.webhook_secret,
                raw_body=raw_body,
                signature_header=sig,
            )
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        try:
            resolved_platform = BugBountyPlatform(platform.strip().lower())
        except ValueError as exc:
            supported = ", ".join(p.value for p in BugBountyPlatform)
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported bug bounty platform '{platform}'. Supported: {supported}",
            ) from exc

        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=400, detail="Bug bounty webhook body must be a JSON object"
            )

        delivery_id = (
            request.headers.get("X-Wattle-Delivery-Id")
            or request.headers.get("X-H1-Delivery")
            or request.headers.get("X-Bugcrowd-Delivery")
            or request.headers.get("X-Intigriti-Delivery")
            or request.headers.get("X-YesWeHack-Delivery")
            or str(uuid6.uuid7())
        )
        try:
            outcome = await active_container.bug_bounty_watcher.process_platform_webhook(
                platform=resolved_platform,
                payload=payload,
                external_delivery_id=delivery_id,
            )
        except WattleWardError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return outcome.model_dump(mode="json")

    @app.get("/gates/metrics")
    async def gate_metrics() -> list[dict[str, Any]]:
        snaps = await active_container.feed_gate.list_all_metrics()
        return [s.model_dump(mode="json") for s in snaps]

    @app.post("/gates/flush")
    async def flush_gates() -> list[dict[str, Any]]:
        return await active_container.flush_debounced_feeds()

    @app.get("/reachability/dependency")
    async def check_dependency_reachability(
        package: str,
        ecosystem: str | None = None,
        symbols: str | None = None,
    ) -> dict[str, Any]:
        symbol_list = [s.strip() for s in symbols.split(",") if s.strip()] if symbols else None
        return await active_container.check_dependency_reachability(
            package_name=package,
            ecosystem=ecosystem,
            symbols=symbol_list,
        )

    @app.get("/applications/{application_id}/environments")
    async def list_application_environments(application_id: str) -> dict[str, Any]:
        return await active_container.list_application_environments(application_id)

    @app.post("/ci/regression-gate")
    async def ci_regression_gate(body: RegressionGateRequest) -> dict[str, Any]:
        report = await active_container.regression_gate_workflow.evaluate_release_candidate(
            service_id=body.service_id,
            candidate_image_digest=body.candidate_image_digest,
            retire_stopgaps_on_pass=body.retire_stopgaps_on_pass,
        )
        return report.model_dump(mode="json")

    @app.post("/mitigations/{control_id}/evidence-bundle")
    async def compile_mitigation_evidence_bundle(
        control_id: str,
        body: EvidenceBundleCompileRequest,
    ) -> dict[str, Any]:
        telemetry = ShadowTelemetryDigest(
            observation_window_hours=body.observation_window_hours,
            evaluated_requests=body.evaluated_requests,
            simulated_drops=body.simulated_drops,
            false_positive_probability=body.false_positive_probability,
            p99_latency_delta_ms=body.p99_latency_delta_ms,
        )
        try:
            ctrl, bundle = await active_container.mitigation_workflow.compile_evidence_bundle(
                vuln_id=body.vuln_id,
                control_id=control_id,
                telemetry=telemetry,
            )
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WattleWardError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "control": ctrl.model_dump(mode="json"),
            "evidence_bundle": bundle.model_dump(mode="json"),
        }

    # ------------------------------------------------------------------
    # OAuth2/OIDC -> System JWT AuthN/AuthZ Endpoints
    # ------------------------------------------------------------------

    @app.get("/.well-known/jwks.json")
    async def jwks_document() -> dict[str, Any]:
        return active_container.auth_service.get_jwks().model_dump(mode="json")

    @app.get("/auth/oauth/authorize-url")
    async def oauth_authorize_url(
        redirect_uri: str,
        state: str | None = None,
        code_challenge: str | None = None,
        scope: str = "openid profile email",
    ) -> dict[str, str]:
        resolved_state = state or str(uuid6.uuid7())
        try:
            url = active_container.auth_service.build_authorize_url(
                redirect_uri=redirect_uri,
                state=resolved_state,
                code_challenge=code_challenge,
                scope=scope,
            )
            return {"authorize_url": url, "state": resolved_state}
        except AuthenticationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/auth/token/exchange")
    async def oauth_token_exchange(body: OAuthTokenExchangeRequest) -> dict[str, Any]:
        """Trade an external OAuth2/OIDC token or authorization code for a short-lived System JWT."""
        try:
            pair, identity = await active_container.auth_service.exchange_oauth_token(body)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return {
            **pair.model_dump(mode="json"),
            "subject": identity.subject,
            "email": identity.email,
            "provider": identity.provider,
        }

    @app.post("/auth/token/refresh")
    async def refresh_system_token(body: RefreshTokenRequest) -> dict[str, Any]:
        """Rotate a single-use refresh token into a fresh System JWT pair."""
        try:
            pair = await active_container.auth_service.refresh_system_token(body.refresh_token)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return pair.model_dump(mode="json")

    @app.post("/auth/token/revoke")
    async def revoke_system_token(
        request: Request,
        body: RevokeTokenRequest | None = None,
    ) -> dict[str, Any]:
        """Revoke the caller's current System JWT or an explicitly specified `jti`."""
        principal: AuthPrincipal | None = getattr(request.state, "principal", None)
        target_jti = (
            body.jti if (body is not None and body.jti) else (principal.jti if principal else None)
        )
        if not target_jti:
            raise HTTPException(status_code=400, detail="No jti provided or active token to revoke")
        reason = body.reason if body is not None else "user_logout"
        await active_container.auth_service.revoke_token(
            jti=target_jti,
            expires_at=principal.expires_at if principal else None,
            reason=reason,
        )
        return {"revoked": True, "jti": target_jti, "reason": reason}

    @app.get("/auth/me")
    async def auth_me(request: Request) -> dict[str, Any]:
        """Return the authenticated caller's AuthPrincipal claims and RBAC permissions."""
        principal: AuthPrincipal | None = getattr(request.state, "principal", None)
        if principal is None:
            try:
                token = extract_bearer_token(request.headers.get("Authorization"))
                principal = await active_container.auth_service.authenticate_bearer(token)
            except AuthenticationError as exc:
                raise HTTPException(status_code=401, detail=str(exc)) from exc
        return principal.model_dump(mode="json")

    @app.post("/auth/keys/rotate")
    async def rotate_jwt_keys() -> dict[str, Any]:
        """Rotate the active Ed25519 JWT signing key while keeping prior keys valid for verification."""
        new_kid = await active_container.system_token_service.rotate_signing_key()
        return {
            "active_kid": new_kid,
            "jwks": active_container.auth_service.get_jwks().model_dump(mode="json"),
        }

    # AUTHENTICATED EMERGENCY ROLLBACK: Behind AuthN (valid System JWT required);
    # bypasses Ed25519 HITL attestation, feed debounce gates, and FIFO queue (<100ms SLO).
    @app.post("/emergency/rollback/{vuln_id}")
    async def emergency_rollback(
        vuln_id: str,
        request: Request,
        body: EmergencyRollbackRequest | None = None,
    ) -> dict[str, Any]:
        reason = body.reason if body is not None else "operator_emergency_override"
        principal: AuthPrincipal | None = getattr(request.state, "principal", None)
        trigger_source = f"auth_http:{principal.sub}" if principal is not None else "manual_http"
        try:
            receipt = await active_container.rollback_engine.rollback_for_vulnerability(
                vuln_id,
                reason=reason,
                trigger_source=trigger_source,
            )
            return receipt.model_dump(mode="json")
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Symbolic Rules Engine, Designer, Dry-Run, Governance & FIFO Facts
    # ------------------------------------------------------------------

    @app.get("/rules/dsl")
    async def rules_dsl() -> dict[str, Any]:
        return active_container.rule_designer.describe_rule_dsl()

    @app.post("/rules/dry-run")
    async def rules_dry_run(body: RuleDryRunRequest) -> dict[str, Any]:
        try:
            manifest = RulePackManifest.model_validate(body.candidate_manifest)
            sample_facts = (
                [FactEnvelope.model_validate(f) for f in body.sample_facts]
                if body.sample_facts
                else None
            )
            report = await active_container.rule_dry_run_evaluator.dry_run_evaluate(
                candidate_manifest=manifest,
                sample_facts=sample_facts,
                target_node_ids=body.target_node_ids,
                include_active_diff=body.include_active_diff,
            )
            return report.model_dump(mode="json")
        except (ValueError, WattleWardError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/rules/packs")
    async def list_rule_packs() -> list[dict[str, Any]]:
        pointers = await active_container.rule_set_provider.list_packs()
        return [p.model_dump(mode="json") for p in pointers]

    @app.get("/rules/packs/{pack_id}/versions/{version}")
    async def get_rule_pack_version(pack_id: str, version: int) -> dict[str, Any]:
        manifest = await active_container.rule_set_provider.get_pack_version(pack_id, version)
        if manifest is None:
            raise HTTPException(
                status_code=404, detail=f"Rule pack '{pack_id}@v{version}' not found"
            )
        return manifest.model_dump(mode="json")

    @app.post("/rules/proposals")
    async def create_rule_proposal(body: RuleProposalRequest) -> dict[str, Any]:
        try:
            manifest = RulePackManifest.model_validate(body.manifest)
            proposal = await active_container.rule_governance.propose_pack(
                manifest,
                proposed_by=body.proposed_by,
                rationale=body.rationale,
            )
            return proposal.model_dump(mode="json")
        except (ValueError, WattleWardError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/rules/proposals/{proposal_id}/validate")
    async def validate_rule_proposal(
        proposal_id: str,
        body: RuleValidateRequest | None = None,
    ) -> dict[str, Any]:
        try:
            sample_facts = (
                [FactEnvelope.model_validate(f) for f in body.sample_facts]
                if body and body.sample_facts
                else None
            )
            proposal = await active_container.rule_governance.validate_proposal(
                proposal_id, sample_facts=sample_facts
            )
            return proposal.model_dump(mode="json")
        except WattleWardError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/rules/proposals/{proposal_id}/shadow")
    async def shadow_rule_proposal(
        proposal_id: str,
        body: RuleShadowRequest | None = None,
    ) -> dict[str, Any]:
        try:
            actor = body.actor if body is not None else "appsec"
            pointer = await active_container.rule_governance.deploy_shadow_pack(
                proposal_id, actor=actor
            )
            return pointer.model_dump(mode="json")
        except WattleWardError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/rules/proposals/{proposal_id}/challenge")
    async def challenge_rule_proposal(proposal_id: str) -> dict[str, Any]:
        try:
            challenge = await active_container.rule_governance.request_promotion_challenge(
                proposal_id
            )
            return challenge.model_dump(mode="json")
        except AttestationVerificationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/rules/proposals/{proposal_id}/promote")
    async def promote_rule_proposal(proposal_id: str, token: dict[str, Any]) -> dict[str, Any]:
        try:
            parsed = RulePromotionAttestationToken.model_validate(token)
            if parsed.subject.proposal_id != proposal_id:
                raise AttestationVerificationError(
                    f"Token proposal_id '{parsed.subject.proposal_id}' != path '{proposal_id}'"
                )
            pointer = await active_container.rule_governance.promote_rule_pack(parsed)
            return pointer.model_dump(mode="json")
        except AttestationVerificationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, WattleWardError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # AUTHENTICATED EMERGENCY RULE ROLLBACK: Behind AuthN (valid System JWT required);
    # <100ms atomic pointer rollback bypassing Ed25519 HITL and FIFO queue.
    @app.post("/emergency/rules/rollback/{pack_id}")
    async def emergency_rule_rollback(
        pack_id: str,
        request: Request,
        body: RuleRollbackRequest | None = None,
    ) -> dict[str, Any]:
        reason = body.reason if body is not None else "operator_emergency_rule_rollback"
        target_version = body.target_version if body is not None else None
        principal: AuthPrincipal | None = getattr(request.state, "principal", None)
        trigger_source = f"auth_http:{principal.sub}" if principal is not None else "manual_http"
        try:
            receipt = await active_container.rule_governance.rollback_rule_pack(
                pack_id,
                reason=reason,
                target_version=target_version,
                trigger_source=trigger_source,
            )
            return receipt.model_dump(mode="json")
        except WattleWardError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/facts/queue/stats")
    async def fact_queue_stats(limit: int = 20) -> dict[str, Any]:
        return await active_container.inspect_fact_queue_status(dlq_limit=max(0, min(limit, 200)))

    @app.post("/facts/reconcile/drain")
    async def fact_reconcile_drain(body: ReconcileDrainRequest | None = None) -> dict[str, Any]:
        req = body or ReconcileDrainRequest()
        outcomes = await active_container.fact_reconciler.drain_queue(
            consumer_id=req.consumer_id,
            max_batches=req.max_batches,
            batch_size=req.batch_size,
        )
        return {
            "reconciled_count": len(outcomes),
            "outcomes": [
                {
                    "fact_id": o.fact_id,
                    "subject_node_id": o.subject_node_id,
                    "rules_fired": [m.model_dump(mode="json") for m in o.rules_fired],
                    "mutated_node_ids": o.mutated_node_ids,
                    "workflows_dispatched": [
                        w.model_dump(mode="json") for w in o.workflows_dispatched
                    ],
                    "shadow_diffs": [s.model_dump(mode="json") for s in o.shadow_diffs],
                    "reasoning_trace_id": o.reasoning_trace_id,
                    "duration_ms": o.duration_ms,
                }
                for o in outcomes
            ],
        }

    # ------------------------------------------------------------------
    # Zero-Touch Org Webhooks & Cloud Scheduler Triggers
    # ------------------------------------------------------------------

    @app.post("/webhooks/github-org")
    async def webhook_github_org(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        sig = request.headers.get("X-Hub-Signature-256") or request.headers.get(
            "X-Wattle-Signature-256"
        )
        try:
            verify_webhook_signature(
                env=active_container.settings.env,
                secret=active_container.settings.webhook_secret,
                raw_body=raw_body,
                signature_header=sig,
            )
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook body must be a JSON object")

        event_type = request.headers.get("X-GitHub-Event", "pull_request")
        delivery_id = request.headers.get("X-GitHub-Delivery") or str(uuid6.uuid7())
        receipts = await active_container.github_org_watcher.ingest_webhook(
            event_type=event_type,
            delivery_id=delivery_id,
            payload=payload,
        )
        return {
            "event_type": event_type,
            "enqueued": [
                {
                    "fact_id": r.fact_id,
                    "sequence_number": r.sequence_number,
                    "ordering_key": r.ordering_key,
                    "deduplicated": r.deduplicated,
                }
                for r in receipts
            ],
        }

    # Alertmanager / edge gateway telemetry feeds CircuitBreakerMonitor directly (<100ms rollback!)
    @app.post("/webhooks/alertmanager")
    async def webhook_alertmanager(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        sig = request.headers.get("X-Wattle-Signature-256")
        try:
            verify_webhook_signature(
                env=active_container.settings.env,
                secret=active_container.settings.webhook_secret,
                raw_body=raw_body,
                signature_header=sig,
            )
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Alertmanager body must be a JSON object")

        delivery_id = request.headers.get("X-Wattle-Delivery-Id") or str(uuid6.uuid7())
        outcome = await active_container.edge_telemetry_watcher.ingest_alertmanager(
            delivery_id=delivery_id,
            payload=payload,
        )
        return {
            "enqueued_count": len(outcome.enqueued_receipts),
            "rollbacks_triggered": [r.model_dump(mode="json") for r in outcome.rollback_receipts],
        }

    # Zero-touch Cartography sync snapshot push -> FactQueue (keeps Neo4j strictly read-only)
    @app.post("/webhooks/cartography")
    async def webhook_cartography(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        sig = request.headers.get("X-Wattle-Signature-256")
        try:
            verify_webhook_signature(
                env=active_container.settings.env,
                secret=active_container.settings.webhook_secret,
                raw_body=raw_body,
                signature_header=sig,
            )
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=400, detail="Cartography snapshot must be a JSON object"
            )

        delivery_id = request.headers.get("X-Wattle-Delivery-Id") or str(uuid6.uuid7())
        receipts = await active_container.cartography_watcher.ingest_snapshot(
            payload, delivery_id=delivery_id
        )
        return {
            "enqueued_count": len(receipts),
            "enqueued": [
                {
                    "fact_id": r.fact_id,
                    "sequence_number": r.sequence_number,
                    "ordering_key": r.ordering_key,
                    "deduplicated": r.deduplicated,
                }
                for r in receipts
            ],
        }

    @app.get("/scheduler/status")
    async def scheduler_status() -> dict[str, Any]:
        return await active_container.worker_coordinator.get_status()

    @app.post("/scheduler/tick")
    async def scheduler_tick(body: SchedulerTickRequest | None = None) -> dict[str, Any]:
        req = body or SchedulerTickRequest()
        roles = set(req.roles) if req.roles else None
        results = await active_container.worker_coordinator.tick(roles=roles, force=req.force)
        return {
            "worker_id": active_container.worker_coordinator.worker_id,
            "results": [r.to_dict() for r in results],
        }

    @app.post("/scheduler/jobs/{job_id}/run")
    async def scheduler_run_job(
        job_id: str,
        body: SchedulerJobRunRequest | None = None,
    ) -> dict[str, Any]:
        req = body or SchedulerJobRunRequest()
        try:
            res = await active_container.worker_coordinator.run_job_once(
                job_id,
                force=req.force,
                release_on_complete=req.release_on_complete,
            )
            return res.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Live SOC Operations Console UI, Snapshot API & Real-Time SSE Stream
    # ------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    @app.get("/soc", response_class=HTMLResponse)
    async def soc_console_index() -> HTMLResponse:
        index_path = _UI_DIR / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail="SOC console UI assets not found")
        return HTMLResponse(content=index_path.read_text(encoding="utf-8"))

    @app.get("/soc/assets/{filename}")
    async def soc_console_asset(filename: str) -> Response:
        if "/" in filename or "\\" in filename or ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid asset path")
        asset_path = _UI_DIR / filename
        if not asset_path.is_file() or asset_path.suffix not in _ASSET_CONTENT_TYPES:
            raise HTTPException(status_code=404, detail=f"SOC asset '{filename}' not found")
        return Response(
            content=asset_path.read_bytes(),
            media_type=_ASSET_CONTENT_TYPES[asset_path.suffix],
        )

    @app.get("/api/soc/snapshot")
    async def soc_snapshot(stream_limit: int = 60, top_n: int = 10) -> dict[str, Any]:
        return await build_soc_snapshot(
            active_container,
            stream_limit=max(1, min(stream_limit, 200)),
            top_n=max(1, min(top_n, 50)),
        )

    @app.get("/api/soc/stream")
    async def soc_stream(
        request: Request,
        max_events: int | None = None,
    ) -> StreamingResponse:
        async def _event_generator() -> AsyncIterator[str]:
            sent = 0
            initial = await build_soc_snapshot(active_container)
            yield format_sse_frame("snapshot", initial)
            sent += 1
            if max_events is not None and sent >= max_events:
                return

            sub_iter = active_container.soc_hub.subscribe().__aiter__()
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        frame = await asyncio.wait_for(sub_iter.__anext__(), timeout=15.0)
                    except TimeoutError:
                        yield format_sse_frame("heartbeat", {"timestamp": time.time()})
                        continue
                    yield format_sse_frame(str(frame["event"]), dict(frame["data"]))
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        break
                    refreshed = await build_soc_snapshot(active_container)
                    yield format_sse_frame("snapshot", refreshed)
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        break
            finally:
                await sub_iter.aclose()  # type: ignore[attr-defined]

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/soc/simulate")
    async def soc_simulate(body: SOCSimulateRequest | None = None) -> dict[str, Any]:
        if active_container.settings.env != "dev":
            raise HTTPException(
                status_code=403,
                detail="Live SOC simulation endpoint is disabled outside WATTLE_ENV=dev",
            )
        req = body or SOCSimulateRequest()
        return await run_soc_live_simulation(active_container, step_delay_ms=req.step_delay_ms)

    # ------------------------------------------------------------------
    # Durable Agent Task Queue & Workflow Run Status Endpoints
    # ------------------------------------------------------------------

    @app.get("/agent-tasks")
    async def list_agent_tasks(
        status: str | None = None,
        task_kind: str | None = None,
        subject_node_id: str | None = None,
        run_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        try:
            parsed_status = AgentTaskStatus(status) if status else None
            parsed_kind = AgentTaskKind(task_kind) if task_kind else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        tasks = await active_container.agent_task_queue.list_tasks(
            status=parsed_status,
            task_kind=parsed_kind,
            subject_node_id=subject_node_id,
            run_id=run_id,
            limit=max(1, min(limit, 200)),
        )
        depth = await active_container.agent_task_queue.queue_depth()
        return {
            "depth": depth,
            "tasks": [t.model_dump(mode="json") for t in tasks],
        }

    @app.get("/agent-tasks/{task_id}")
    async def get_agent_task(task_id: str) -> dict[str, Any]:
        task = await active_container.agent_task_queue.get_task(task_id)
        if task is None:
            raise HTTPException(status_code=404, detail=f"Agent task '{task_id}' not found")
        return task.model_dump(mode="json")

    @app.post("/agent-tasks/claim")
    async def claim_agent_tasks(body: AgentTaskClaimRequest) -> dict[str, Any]:
        claimed = await active_container.agent_task_coordinator.claim_next(
            agent_id=body.agent_id,
            task_kinds=body.task_kinds,
            lease_seconds=(
                body.lease_seconds
                if body.lease_seconds is not None
                else active_container.settings.agent_task_lease_seconds
            ),
            max_items=max(1, min(body.max_items, 20)),
            max_in_flight_per_group=(
                body.max_in_flight_per_group
                if body.max_in_flight_per_group is not None
                else active_container.settings.agent_task_max_in_flight_per_group
            ),
        )
        return {"claimed": [t.model_dump(mode="json") for t in claimed]}

    @app.post("/agent-tasks/{task_id}/heartbeat")
    async def heartbeat_agent_task(
        task_id: str,
        body: AgentTaskHeartbeatRequest,
    ) -> dict[str, Any]:
        try:
            resp = await active_container.agent_task_coordinator.heartbeat(
                task_id=task_id,
                lease_id=body.lease_id,
                agent_id=body.agent_id,
                extend_lease_s=body.extend_lease_s,
                progress_message=body.progress_message,
                progress_pct=body.progress_pct,
            )
            return resp.model_dump(mode="json")
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WattleWardError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/agent-tasks/{task_id}/report")
    async def report_agent_task(
        task_id: str,
        request: Request,
        body: AgentTaskReportRequest,
    ) -> dict[str, Any]:
        callback_token = request.headers.get("X-Wattle-Callback-Token")
        try:
            parsed_report = AgentTaskReport.model_validate(
                {
                    "task_id": task_id,
                    "lease_id": body.lease_id,
                    "agent_id": body.agent_id,
                    "model_version": body.model_version,
                    "status": body.status,
                    "payload": body.payload,
                    "error_message": body.error_message,
                    "cost": body.cost.model_dump(mode="json"),
                }
            )
            task, fact = await active_container.agent_task_coordinator.submit_report(
                parsed_report,
                callback_token=callback_token,
                verify_token=True,
            )
        except UnauthorizedMutationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (WattleWardError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        reconciled_count = 0
        if active_container.settings.watchers_auto_reconcile:
            outcomes = await active_container.fact_reconciler.drain_queue(
                consumer_id="api-agent-report"
            )
            reconciled_count = len(outcomes)
        latest_task = await active_container.agent_task_queue.get_task(task.task_id) or task
        run = await active_container.agent_task_queue.get_workflow_run(latest_task.run_id)
        return {
            "task": latest_task.model_dump(mode="json"),
            "workflow_run": run.model_dump(mode="json") if run else None,
            "fact_id": fact.fact_id,
            "reconciled_count": reconciled_count,
        }

    @app.post("/agent-tasks/{task_id}/cancel")
    async def cancel_agent_task(
        task_id: str,
        body: AgentTaskCancelRequest | None = None,
    ) -> dict[str, Any]:
        reason = body.reason if body is not None else "operator_cancelled"
        try:
            task = await active_container.agent_task_coordinator.cancel_task(task_id, reason=reason)
            return task.model_dump(mode="json")
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/agent-tasks/reap")
    async def reap_agent_tasks() -> dict[str, Any]:
        reaped = await active_container.agent_task_coordinator.reap_expired_tasks()
        return {"reaped_count": len(reaped), "reaped": [t.model_dump(mode="json") for t in reaped]}

    @app.get("/workflows/runs")
    async def list_workflow_runs(
        subject_node_id: str | None = None,
        workflow_name: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        try:
            parsed_status = WorkflowRunStatus(status) if status else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        runs = await active_container.agent_task_queue.list_workflow_runs(
            subject_node_id=subject_node_id,
            workflow_name=workflow_name,
            status=parsed_status,
            limit=max(1, min(limit, 200)),
        )
        return {"runs": [r.model_dump(mode="json") for r in runs]}

    @app.get("/workflows/runs/{run_id}")
    async def get_workflow_run(run_id: str) -> dict[str, Any]:
        run = await active_container.agent_task_queue.get_workflow_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Workflow run '{run_id}' not found")
        tasks = await active_container.agent_task_queue.list_tasks(run_id=run_id, limit=50)
        return {
            "run": run.model_dump(mode="json"),
            "tasks": [t.model_dump(mode="json") for t in tasks],
        }

    return app
