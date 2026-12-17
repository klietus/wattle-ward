"""Telemetry, distributed tracing, and metrics provider Protocol ports (pure Python)."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.domain.telemetry import MetricsSnapshot, SpanRecord


@runtime_checkable
class SpanScope(Protocol):
    """Active span handle yielded by `TelemetryProvider.start_span(...)`."""

    @property
    def trace_id(self) -> str: ...

    @property
    def span_id(self) -> str: ...

    def set_attribute(self, key: str, value: Any) -> None: ...

    def record_error(self, exc: BaseException) -> None: ...


@runtime_checkable
class MetricsProvider(Protocol):
    """Pluggable metrics backend port (Local/Prometheus, OTLP, StatsD, CloudWatch, Cloud Monitoring)."""

    provider_id: str

    def increment(
        self,
        name: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None: ...

    def gauge(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "",
    ) -> None: ...

    def observe_histogram(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "ms",
    ) -> None: ...

    def snapshot(self) -> MetricsSnapshot: ...

    def render_prometheus(self) -> str: ...

    def flush(self) -> None: ...

    def close(self) -> None: ...


@runtime_checkable
class TelemetryProvider(Protocol):
    """Unified observability port combining structured metrics, spans, and structured event logs."""

    provider_id: str

    @property
    def metrics(self) -> MetricsProvider: ...

    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
    ) -> AbstractContextManager[SpanScope]: ...

    def emit_log(self, level: str, event: str, **fields: Any) -> None: ...

    def recent_spans(self, limit: int = 50) -> list[SpanRecord]: ...

    def flush(self) -> None: ...

    def close(self) -> None: ...


class _NoopSpanScope:
    """Zero-overhead span scope used when telemetry is unconfigured."""

    trace_id: str = "0" * 32
    span_id: str = "0" * 16

    def set_attribute(self, key: str, value: Any) -> None:
        return None

    def record_error(self, exc: BaseException) -> None:
        return None


class NoopMetricsProvider:
    """Default zero-overhead MetricsProvider when no concrete backend is injected."""

    provider_id: str = "noop"

    def increment(
        self,
        name: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None:
        return None

    def gauge(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "",
    ) -> None:
        return None

    def observe_histogram(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "ms",
    ) -> None:
        return None

    def snapshot(self) -> MetricsSnapshot:
        return MetricsSnapshot(provider_id=self.provider_id)

    def render_prometheus(self) -> str:
        return ""

    def flush(self) -> None:
        return None

    def close(self) -> None:
        return None


class NoopTelemetryProvider:
    """Default zero-overhead TelemetryProvider used by standalone core services and unit tests."""

    provider_id: str = "noop"

    def __init__(self, metrics: MetricsProvider | None = None) -> None:
        self._metrics: MetricsProvider = metrics or NoopMetricsProvider()

    @property
    def metrics(self) -> MetricsProvider:
        return self._metrics

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[SpanScope]:
        yield _NoopSpanScope()

    def emit_log(self, level: str, event: str, **fields: Any) -> None:
        return None

    def recent_spans(self, limit: int = 50) -> list[SpanRecord]:
        return []

    def flush(self) -> None:
        self._metrics.flush()

    def close(self) -> None:
        self._metrics.close()
