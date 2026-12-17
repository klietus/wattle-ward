"""Comprehensive tests for telemetry, instrumentation, and pluggable MetricsProviders."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_core.domain.enums import (
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.governance import GatewayTelemetrySample
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_core.ports.telemetry import (
    MetricsProvider,
    NoopMetricsProvider,
    NoopTelemetryProvider,
    TelemetryProvider,
)
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_local.telemetry import (
    InMemoryMetricsProvider,
    OTLPConfig,
    OTLPHTTPMetricsProvider,
    PrometheusMetricsProvider,
    StatsDConfig,
    StatsDMetricsProvider,
    StructuredTelemetryProvider,
)
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.registry import ProviderRegistry


def test_noop_telemetry_and_metrics_providers() -> None:
    metrics = NoopMetricsProvider()
    assert isinstance(metrics, MetricsProvider)
    metrics.increment("x", 1.0, tags={"a": "b"})
    metrics.gauge("g", 2.0)
    metrics.observe_histogram("h", 3.0)
    assert metrics.snapshot().counters == []
    assert metrics.render_prometheus() == ""
    metrics.flush()
    metrics.close()

    tel = NoopTelemetryProvider()
    assert isinstance(tel, TelemetryProvider)
    with tel.start_span("op") as sp:
        sp.set_attribute("k", "v")
        sp.record_error(RuntimeError("e"))
    tel.emit_log("info", "evt", x=1)
    assert tel.recent_spans() == []
    tel.flush()
    tel.close()


def test_otlp_http_metrics_provider_export_and_failsafe() -> None:
    captured: list[tuple[str, dict[str, Any], str | None]] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            (
                str(request.url),
                json.loads(request.content.decode("utf-8")),
                request.headers.get("Authorization"),
            )
        )
        return httpx.Response(200, json={"partialSuccess": {}})

    provider = OTLPHTTPMetricsProvider(
        OTLPConfig(
            endpoint_url="https://otel.internal/v1/metrics",
            service_name="wattle-ward-prod",
            api_key="otlp-demo-key",  # pragma: allowlist secret
        ),
        transport=httpx.MockTransport(_ok_handler),
    )
    # Empty flush should not perform HTTP calls
    provider.flush()
    assert captured == []

    provider.increment(MetricNames.GATE_EVENTS_TOTAL, 2.0, tags={"feed_id": "cve_findings"})
    provider.gauge("wattle_ward.queue.depth", 4.0, tags={"queue": "default"})
    provider.observe_histogram(MetricNames.ROLLBACK_DURATION_MS, 12.5, tags={"trigger": "manual"})
    provider.flush()

    assert provider.exports_succeeded == 1
    assert provider.exports_failed == 0
    assert provider.last_export_error is None
    assert len(captured) == 1
    url, body, auth = captured[0]
    assert url == "https://otel.internal/v1/metrics"
    assert auth == "Bearer otlp-demo-key"
    rm = body["resourceMetrics"][0]
    assert rm["resource"]["attributes"][0]["value"]["stringValue"] == "wattle-ward-prod"
    metric_names = {m["name"] for m in rm["scopeMetrics"][0]["metrics"]}
    assert {
        MetricNames.GATE_EVENTS_TOTAL,
        "wattle_ward.queue.depth",
        MetricNames.ROLLBACK_DURATION_MS,
    } == metric_names
    provider.close()

    # Collector 503 failure must NEVER raise or block control-plane work
    failing = OTLPHTTPMetricsProvider(
        OTLPConfig(endpoint_url="https://otel.internal/v1/metrics"),
        transport=httpx.MockTransport(lambda _r: httpx.Response(503, text="unavailable")),
    )
    failing.increment("wattle_ward.test.fail", 1.0)
    failing.flush()
    assert failing.exports_failed == 1
    assert failing.last_export_error is not None
    failing.close()


def test_statsd_metrics_provider_datagrams_and_failsafe() -> None:
    sent: list[str] = []
    provider = StatsDMetricsProvider(
        StatsDConfig(host="127.0.0.1", port=8125, prefix="wattle_ward"),
        sender=lambda raw: sent.append(raw.decode("utf-8")),
    )
    provider.increment("wattle_ward.gate.events_total", 1.0, tags={"feed": "cve"})
    provider.gauge("queue.depth", 3.0, tags={"q": "main"})
    provider.observe_histogram("rollback.ms", 8.25, tags={"source": "circuit_breaker"})

    assert provider.datagrams_sent == 3
    assert provider.send_errors == 0
    assert sent[0] == "wattle_ward.gate.events_total:1|c|#feed:cve"
    assert sent[1] == "wattle_ward.queue.depth:3|g|#q:main"
    assert sent[2] == "wattle_ward.rollback.ms:8.25|ms|#source:circuit_breaker"
    provider.close()

    def _boom(_raw: bytes) -> None:
        raise OSError("udp send failed")

    broken = StatsDMetricsProvider(sender=_boom)
    broken.increment("test.counter", 1.0)
    assert broken.send_errors == 1
    broken.close()


def test_structured_telemetry_redacts_secrets_in_spans_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tel = StructuredTelemetryProvider(
        metrics=InMemoryMetricsProvider(),
        service_name="wattle-ward-test",
        emit_json_logs=True,
    )
    with (
        caplog.at_level(logging.INFO, logger="wattle_ward.telemetry"),
        tel.start_span(
            "secret.check",
            attributes={"api_key": "super-secret-value", "service": "payments"},
        ) as span,
    ):
        span.set_attribute("webhook_secret", "never-leak")
        tel.emit_log("info", "checked", token="abc123", safe_field="ok")

    spans = tel.recent_spans(limit=5)
    assert len(spans) == 1
    assert spans[0].attributes["api_key"] == "[REDACTED]"
    assert spans[0].attributes["webhook_secret"] == "[REDACTED]"
    assert spans[0].attributes["service"] == "payments"

    assert len(caplog.records) == 1
    log_payload = json.loads(caplog.records[0].getMessage())
    assert log_payload["token"] == "[REDACTED]"
    assert log_payload["safe_field"] == "ok"
    assert log_payload["trace_id"] == spans[0].trace_id
    assert log_payload["span_id"] == spans[0].span_id


def test_registry_discovers_all_metrics_providers_and_switches_backends() -> None:
    reg = ProviderRegistry()
    discovered = set(reg.list_metrics_providers())
    assert {
        "local",
        "prometheus",
        "otlp",
        "statsd",
        "aws_cloudwatch",
        "gcp_monitoring",
    }.issubset(discovered)

    assert reg.build_metrics_provider("local", {}).provider_id == "local"
    assert isinstance(reg.build_metrics_provider("prometheus", {}), PrometheusMetricsProvider)
    otlp = reg.build_metrics_provider("otlp", {"otlp_endpoint": "http://127.0.0.1:4318/v1/metrics"})
    assert otlp.provider_id == "otlp"
    otlp.close()
    statsd = reg.build_metrics_provider("statsd", {"statsd_port": 8125})
    assert statsd.provider_id == "statsd"
    statsd.close()
    assert reg.build_metrics_provider("aws_cloudwatch", {}).provider_id == "aws_cloudwatch"
    assert reg.build_metrics_provider("gcp_monitoring", {}).provider_id == "gcp_monitoring"

    reg.register_metrics_provider("custom_prom", PrometheusMetricsProvider)
    assert reg.build_metrics_provider("custom_prom", {}).provider_id == "prometheus"

    with pytest.raises(KeyError, match="Metrics provider 'nonexistent'"):
        reg.build_metrics_provider("nonexistent", {})


async def test_end_to_end_pipeline_emits_canonical_metrics_and_spans(tmp_path: Path) -> None:
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        metrics_backend="prometheus",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        assert container.metrics_provider.provider_id == "prometheus"

        # 1. Calibrated feed gate -> Intake
        env = FeedEventEnvelope(
            feed_id="cve_findings",
            external_delivery_id="tel-deliv-1",
            entity_key="CVE-2026-0812",
            payload={
                "node_id": "vuln:tel-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
            },
        )
        await container.ingest_feed_event(env)

        # 2. Enrichment -> Two-Stage Verification -> Shadow Mitigation -> HITL Enforcement
        await container.enrichment_workflow.enrich_vulnerability("vuln:tel-1")
        await container.verification_workflow.execute("vuln:tel-1")
        mit = await container.mitigation_workflow.synthesize_and_shadow(
            "vuln:tel-1",
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.04,
            ),
        )
        assert mit.evidence_bundle is not None
        kp = generate_ed25519_keypair("sec@infra.internal")
        container.key_verifier.register_key(kp.authorized_key)
        chal = await container.attestation_gate.request_enforcement_token(
            mit.evidence_bundle.bundle_id
        )
        await container.attestation_gate.submit_attestation(kp.sign_challenge(chal))

        # 3. Circuit breaker sustained breach -> Zero-Auth Rollback (<100ms SLO)
        t0 = datetime.now(UTC)
        assert (
            await container.circuit_breaker.observe(
                GatewayTelemetrySample(
                    control_id=mit.control.node_id,
                    error_5xx_delta_pct=0.2,
                    p99_latency_delta_ms=10.0,
                    timestamp=t0,
                )
            )
            is None
        )
        receipt = await container.circuit_breaker.observe(
            GatewayTelemetrySample(
                control_id=mit.control.node_id,
                error_5xx_delta_pct=0.25,
                p99_latency_delta_ms=12.0,
                timestamp=t0 + timedelta(seconds=35),
            )
        )
        assert receipt is not None
        assert receipt.within_slo is True

        # Verify canonical metrics snapshot & Prometheus rendering
        snap = container.metrics_provider.snapshot()
        counter_names = {c.name for c in snap.counters}
        hist_names = {h.name for h in snap.histograms}
        assert {
            MetricNames.GATE_EVENTS_TOTAL,
            MetricNames.GRAPH_MUTATIONS_TOTAL,
            MetricNames.ENRICHMENT_RUNS_TOTAL,
            MetricNames.VERIFICATION_RUNS_TOTAL,
            MetricNames.MITIGATION_SHADOW_TOTAL,
            MetricNames.MITIGATION_ENFORCED_TOTAL,
            MetricNames.HITL_ATTESTATIONS_TOTAL,
            MetricNames.CIRCUIT_BREAKER_SAMPLES_TOTAL,
            MetricNames.CIRCUIT_BREAKER_TRIPS_TOTAL,
            MetricNames.ROLLBACK_EXECUTIONS_TOTAL,
        }.issubset(counter_names)
        assert {
            MetricNames.GATE_DECISION_DURATION_MS,
            MetricNames.GRAPH_MUTATION_DURATION_MS,
            MetricNames.ENRICHMENT_DURATION_MS,
            MetricNames.VERIFICATION_DURATION_MS,
            MetricNames.ROLLBACK_DURATION_MS,
        }.issubset(hist_names)

        prom = container.metrics_provider.render_prometheus()
        assert "wattle_ward_rollback_duration_ms_count" in prom
        assert "wattle_ward_gate_events_total" in prom

        tel_snap = container.get_telemetry_snapshot(span_limit=100)
        span_names = {s["name"] for s in tel_snap["recent_spans"]}
        assert {
            "gate.ingest",
            "graph.commit_node",
            "enrichment.vulnerability",
            "enrichment.provider",
            "verification.two_stage",
            "governance.rollback_control",
        }.issubset(span_names)
