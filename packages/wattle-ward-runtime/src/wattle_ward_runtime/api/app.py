"""FastAPI ASGI application factory exposing calibrated feed webhooks, CI gate, and zero-auth rollback."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import uuid6
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict
from wattle_ward_core.domain.errors import (
    NodeNotFoundError,
    WattleWardError,
    WebhookSignatureError,
)
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.telemetry import MetricNames

from wattle_ward_runtime.api.auth import verify_webhook_signature
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


class EmergencyRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = "operator_emergency_override"


class RegressionGateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_id: str
    candidate_image_digest: str
    retire_stopgaps_on_pass: bool = False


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
        try:
            yield
        finally:
            if managed_container:
                await active_container.close()

    app = FastAPI(
        title="Wattle Ward Control Plane",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.container = active_container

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

    # INTENTIONALLY ZERO-AUTH: Operational Asymmetry — bypasses HMAC and feed debounce gates.
    @app.post("/emergency/rollback/{vuln_id}")
    async def emergency_rollback(
        vuln_id: str,
        body: EmergencyRollbackRequest | None = None,
    ) -> dict[str, Any]:
        reason = body.reason if body is not None else "operator_emergency_override"
        try:
            receipt = await active_container.rollback_engine.rollback_for_vulnerability(
                vuln_id,
                reason=reason,
                trigger_source="manual_http",
            )
            return receipt.model_dump(mode="json")
        except NodeNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app
