"""Reusable contract test suites for MetricsProvider and TelemetryProvider adapters."""

from __future__ import annotations

import pytest
from wattle_ward_core.ports.telemetry import MetricsProvider, TelemetryProvider


class MetricsProviderContractSuite:
    """Subclass and provide a `metrics_provider` fixture implementing MetricsProvider."""

    def test_metrics_provider_counters_gauges_histograms_and_prometheus(
        self, metrics_provider: MetricsProvider
    ) -> None:
        assert metrics_provider.provider_id

        # Counters accumulate per distinct tag set
        metrics_provider.increment("wattle_ward.test.events_total", 1.0, tags={"feed": "cve"})
        metrics_provider.increment("wattle_ward.test.events_total", 2.5, tags={"feed": "cve"})
        metrics_provider.increment("wattle_ward.test.events_total", 1.0, tags={"feed": "pr"})

        # Gauges overwrite latest value per distinct tag set
        metrics_provider.gauge("wattle_ward.test.queue_depth", 5.0, tags={"queue": "default"})
        metrics_provider.gauge("wattle_ward.test.queue_depth", 2.0, tags={"queue": "default"})

        # Histograms compute quantiles and aggregates
        for v in (10.0, 20.0, 30.0, 40.0, 100.0):
            metrics_provider.observe_histogram(
                "wattle_ward.test.latency_ms", v, tags={"op": "rollback"}
            )

        snap = metrics_provider.snapshot()
        assert snap.provider_id == metrics_provider.provider_id

        cve_counter = next(
            c
            for c in snap.counters
            if c.name == "wattle_ward.test.events_total" and c.tags.get("feed") == "cve"
        )
        assert cve_counter.value == pytest.approx(3.5)

        gauge_sample = next(
            g
            for g in snap.gauges
            if g.name == "wattle_ward.test.queue_depth" and g.tags.get("queue") == "default"
        )
        assert gauge_sample.value == pytest.approx(2.0)

        hist = next(
            h
            for h in snap.histograms
            if h.name == "wattle_ward.test.latency_ms" and h.tags.get("op") == "rollback"
        )
        assert hist.count == 5
        assert hist.min == pytest.approx(10.0)
        assert hist.max == pytest.approx(100.0)
        assert hist.sum == pytest.approx(200.0)
        assert hist.p50 <= hist.p95 <= hist.p99

        prom_text = metrics_provider.render_prometheus()
        assert "wattle_ward_test_events_total" in prom_text
        assert 'feed="cve"' in prom_text
        assert "wattle_ward_test_latency_ms_count" in prom_text

        metrics_provider.flush()
        metrics_provider.close()


class TelemetryProviderContractSuite:
    """Subclass and provide a `telemetry_provider` fixture implementing TelemetryProvider."""

    def test_telemetry_provider_spans_nesting_errors_and_logs(
        self, telemetry_provider: TelemetryProvider
    ) -> None:
        assert telemetry_provider.provider_id
        assert telemetry_provider.metrics.provider_id

        with telemetry_provider.start_span("outer.op", attributes={"service": "payments"}) as outer:
            outer.set_attribute("ring", "ring_0")
            with telemetry_provider.start_span("inner.op") as inner:
                assert inner.trace_id == outer.trace_id
                assert inner.span_id != outer.span_id
                telemetry_provider.emit_log("info", "inner_step_completed", step=1)

        with (
            pytest.raises(RuntimeError, match="boom"),
            telemetry_provider.start_span("failing.op") as err_span,
        ):
            err_span.set_attribute("attempt", 1)
            raise RuntimeError("boom")

        spans = telemetry_provider.recent_spans(limit=10)
        assert len(spans) >= 3
        names = {s.name for s in spans}
        assert {"outer.op", "inner.op", "failing.op"}.issubset(names)

        inner_rec = next(s for s in spans if s.name == "inner.op")
        outer_rec = next(s for s in spans if s.name == "outer.op")
        fail_rec = next(s for s in spans if s.name == "failing.op")

        assert inner_rec.parent_span_id == outer_rec.span_id
        assert inner_rec.trace_id == outer_rec.trace_id
        assert outer_rec.status == "ok"
        assert outer_rec.attributes.get("ring") == "ring_0"
        assert fail_rec.status == "error"
        assert fail_rec.error_type == "RuntimeError"
        assert fail_rec.duration_ms >= 0.0

        telemetry_provider.flush()
        telemetry_provider.close()
