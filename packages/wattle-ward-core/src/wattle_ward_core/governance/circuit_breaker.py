"""CircuitBreakerMonitor — automated zero-auth rollback on sustained 5xx or p99 latency spikes."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.governance import GatewayTelemetrySample, RollbackReceipt
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.governance.rollback import ZeroAuthRollbackEngine
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

DEFAULT_5XX_DELTA_PCT: float = 0.05
DEFAULT_P99_LATENCY_DELTA_MS: float = 5.0
DEFAULT_SUSTAINED_SECONDS: float = 30.0


@runtime_checkable
class CircuitBreakerStateStore(Protocol):
    """Optional shared state store persisting breach-window timestamps across replicas."""

    async def get_breach_start(self, control_id: str) -> datetime | None: ...

    async def set_breach_start(self, control_id: str, started_at: datetime) -> None: ...

    async def clear_breach_start(self, control_id: str) -> None: ...


class CircuitBreakerMonitor:
    """Monitors gateway health telemetry and triggers instant zero-auth rollback on anomalies."""

    def __init__(
        self,
        rollback_engine: ZeroAuthRollbackEngine,
        *,
        error_5xx_threshold_pct: float = DEFAULT_5XX_DELTA_PCT,
        p99_latency_threshold_ms: float = DEFAULT_P99_LATENCY_DELTA_MS,
        sustained_seconds: float = DEFAULT_SUSTAINED_SECONDS,
        state_store: CircuitBreakerStateStore | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._rollback = rollback_engine
        self._err_threshold = error_5xx_threshold_pct
        self._lat_threshold = p99_latency_threshold_ms
        self._sustained_seconds = sustained_seconds
        self._state_store = state_store
        self._breach_started: dict[str, datetime] = {}
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def _get_start(self, control_id: str) -> datetime | None:
        if self._state_store is not None:
            return await self._state_store.get_breach_start(control_id)
        return self._breach_started.get(control_id)

    async def _set_start(self, control_id: str, ts: datetime) -> None:
        if self._state_store is not None:
            await self._state_store.set_breach_start(control_id, ts)
        else:
            self._breach_started[control_id] = ts

    async def _clear_start(self, control_id: str) -> None:
        if self._state_store is not None:
            await self._state_store.clear_breach_start(control_id)
        else:
            self._breach_started.pop(control_id, None)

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
            await self._clear_start(sample.control_id)
            return None

        start = await self._get_start(sample.control_id)
        if start is None:
            await self._set_start(sample.control_id, sample.timestamp)
            return None

        elapsed = (sample.timestamp - start).total_seconds()
        if elapsed < self._sustained_seconds:
            return None

        await self._clear_start(sample.control_id)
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
