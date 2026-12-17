"""CircuitBreakerMonitor — automated zero-auth rollback on sustained 5xx or p99 latency spikes."""

from __future__ import annotations

from datetime import datetime

from wattle_ward_core.domain.governance import GatewayTelemetrySample, RollbackReceipt
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.governance.rollback import ZeroAuthRollbackEngine
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

DEFAULT_5XX_DELTA_PCT: float = 0.05
DEFAULT_P99_LATENCY_DELTA_MS: float = 5.0
DEFAULT_SUSTAINED_SECONDS: float = 30.0


class CircuitBreakerMonitor:
    """Monitors gateway health telemetry and triggers instant zero-auth rollback on anomalies."""

    def __init__(
        self,
        rollback_engine: ZeroAuthRollbackEngine,
        *,
        error_5xx_threshold_pct: float = DEFAULT_5XX_DELTA_PCT,
        p99_latency_threshold_ms: float = DEFAULT_P99_LATENCY_DELTA_MS,
        sustained_seconds: float = DEFAULT_SUSTAINED_SECONDS,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._rollback = rollback_engine
        self._err_threshold = error_5xx_threshold_pct
        self._lat_threshold = p99_latency_threshold_ms
        self._sustained_seconds = sustained_seconds
        self._breach_started: dict[str, datetime] = {}
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def observe(self, sample: GatewayTelemetrySample) -> RollbackReceipt | None:
        """Evaluate a telemetry sample; trigger rollback if breach sustained >= 30s."""
        is_breach = (
            sample.error_5xx_delta_pct >= self._err_threshold
            or sample.p99_latency_delta_ms >= self._lat_threshold
        )
        self._telemetry.metrics.increment(
            MetricNames.CIRCUIT_BREAKER_SAMPLES_TOTAL,
            tags={"breach": str(is_breach).lower()},
        )
        if not is_breach:
            self._breach_started.pop(sample.control_id, None)
            return None

        start = self._breach_started.get(sample.control_id)
        if start is None:
            self._breach_started[sample.control_id] = sample.timestamp
            return None

        elapsed = (sample.timestamp - start).total_seconds()
        if elapsed < self._sustained_seconds:
            return None

        self._breach_started.pop(sample.control_id, None)
        self._telemetry.metrics.increment(
            MetricNames.CIRCUIT_BREAKER_TRIPS_TOTAL,
            tags={"control_id": sample.control_id},
        )
        reason = (
            f"circuit_breaker_sustained_{elapsed:.1f}s:"
            f"5xx_delta={sample.error_5xx_delta_pct:.3f}%,"
            f"p99_delta={sample.p99_latency_delta_ms:.2f}ms"
        )
        return await self._rollback.rollback_control(
            sample.control_id,
            reason=reason,
            trigger_source="circuit_breaker",
        )
