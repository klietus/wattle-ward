"""Local, Prometheus, OTLP/HTTP, StatsD metrics providers and StructuredTelemetryProvider."""

from __future__ import annotations

import contextvars
import json
import logging
import math
import re
import secrets
import socket
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.telemetry import (
    HistogramSummary,
    MetricKind,
    MetricSample,
    MetricsSnapshot,
    SpanRecord,
)
from wattle_ward_core.ports.telemetry import MetricsProvider, SpanScope

_CURRENT_SPAN_CTX: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "wattle_ward_current_span", default=None
)
_PROM_NAME_RE = re.compile(r"[^a-zA-Z0-9_:]")
_SENSITIVE_KEY_TOKENS = ("secret", "token", "api_key", "password", "private_key", "authorization")

_logger = logging.getLogger("wattle_ward.telemetry")


def _canonical_tags(tags: Mapping[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not tags:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in tags.items()))


def _prom_metric_name(name: str) -> str:
    sanitized = _PROM_NAME_RE.sub("_", name)
    if sanitized and sanitized[0].isdigit():
        return f"_{sanitized}"
    return sanitized


def _prom_escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _prom_labels(tags: Mapping[str, str]) -> str:
    if not tags:
        return ""
    parts = [f'{_prom_metric_name(k)}="{_prom_escape_label(v)}"' for k, v in sorted(tags.items())]
    return "{" + ",".join(parts) + "}"


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * q
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def _redact_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in fields.items():
        lowered = key.lower()
        if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
            out[key] = "[REDACTED]"
        else:
            out[key] = val
    return out


class InMemoryMetricsProvider:
    """Thread-safe in-memory metrics provider with native Prometheus/OpenMetrics exposition."""

    def __init__(
        self,
        *,
        provider_id: str = "local",
        max_histogram_samples: int = 4096,
    ) -> None:
        self.provider_id = provider_id
        self._max_samples = max_histogram_samples
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[float, str]] = {}
        self._histograms: dict[
            tuple[str, tuple[tuple[str, str], ...]], tuple[deque[float], str]
        ] = {}

    def increment(
        self,
        name: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None:
        key = (name, _canonical_tags(tags))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + float(value)

    def gauge(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "",
    ) -> None:
        key = (name, _canonical_tags(tags))
        with self._lock:
            self._gauges[key] = (float(value), unit)

    def observe_histogram(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "ms",
    ) -> None:
        key = (name, _canonical_tags(tags))
        with self._lock:
            bucket = self._histograms.get(key)
            if bucket is None:
                samples: deque[float] = deque(maxlen=self._max_samples)
                samples.append(float(value))
                self._histograms[key] = (samples, unit)
            else:
                bucket[0].append(float(value))

    def snapshot(self) -> MetricsSnapshot:
        now = datetime.now(UTC)
        with self._lock:
            counters = [
                MetricSample(
                    name=name,
                    kind=MetricKind.COUNTER,
                    value=val,
                    tags=dict(tags),
                    timestamp=now,
                )
                for (name, tags), val in sorted(self._counters.items())
            ]
            gauges = [
                MetricSample(
                    name=name,
                    kind=MetricKind.GAUGE,
                    value=val,
                    tags=dict(tags),
                    unit=unit,
                    timestamp=now,
                )
                for (name, tags), (val, unit) in sorted(self._gauges.items())
            ]
            histograms: list[HistogramSummary] = []
            for (name, tags), (samples_dq, unit) in sorted(self._histograms.items()):
                vals = sorted(samples_dq)
                if not vals:
                    continue
                histograms.append(
                    HistogramSummary(
                        name=name,
                        tags=dict(tags),
                        unit=unit,
                        count=len(vals),
                        sum=sum(vals),
                        min=vals[0],
                        max=vals[-1],
                        p50=_quantile(vals, 0.50),
                        p95=_quantile(vals, 0.95),
                        p99=_quantile(vals, 0.99),
                    )
                )
        return MetricsSnapshot(
            provider_id=self.provider_id,
            generated_at=now,
            counters=counters,
            gauges=gauges,
            histograms=histograms,
        )

    def render_prometheus(self) -> str:
        snap = self.snapshot()
        lines: list[str] = []
        emitted_types: set[str] = set()

        for c in snap.counters:
            prom_name = _prom_metric_name(c.name)
            if prom_name not in emitted_types:
                lines.append(f"# TYPE {prom_name} counter")
                emitted_types.add(prom_name)
            lines.append(f"{prom_name}{_prom_labels(c.tags)} {c.value:g}")

        for g in snap.gauges:
            prom_name = _prom_metric_name(g.name)
            if prom_name not in emitted_types:
                lines.append(f"# TYPE {prom_name} gauge")
                emitted_types.add(prom_name)
            lines.append(f"{prom_name}{_prom_labels(g.tags)} {g.value:g}")

        for h in snap.histograms:
            prom_name = _prom_metric_name(h.name)
            if prom_name not in emitted_types:
                lines.append(f"# TYPE {prom_name} summary")
                emitted_types.add(prom_name)
            for q_label, q_val in (("0.5", h.p50), ("0.95", h.p95), ("0.99", h.p99)):
                q_tags = {**h.tags, "quantile": q_label}
                lines.append(f"{prom_name}{_prom_labels(q_tags)} {q_val:g}")
            labels = _prom_labels(h.tags)
            lines.append(f"{prom_name}_sum{labels} {h.sum:g}")
            lines.append(f"{prom_name}_count{labels} {h.count}")

        return ("\n".join(lines) + "\n") if lines else ""

    def flush(self) -> None:
        return None

    def close(self) -> None:
        return None


class PrometheusMetricsProvider(InMemoryMetricsProvider):
    """Named Prometheus pull-endpoint provider (served on `GET /metrics`)."""

    def __init__(self) -> None:
        super().__init__(provider_id="prometheus")


class OTLPConfig(BaseModel):
    """Configuration for pushing metrics via OpenTelemetry OTLP/HTTP JSON."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint_url: str = "http://127.0.0.1:4318/v1/metrics"
    service_name: str = "wattle-ward"
    api_key: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_s: float = Field(default=3.0, ge=0.1, le=30.0)


class OTLPHTTPMetricsProvider(InMemoryMetricsProvider):
    """Metrics provider exporting standard OTLP/HTTP JSON `resourceMetrics` payloads on flush()."""

    def __init__(
        self,
        config: OTLPConfig | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(provider_id="otlp")
        self._config = config or OTLPConfig()
        headers = {"Content-Type": "application/json", **self._config.headers}
        if self._config.api_key:
            headers.setdefault("Authorization", f"Bearer {self._config.api_key}")
        self._client = httpx.Client(
            timeout=self._config.timeout_s,
            headers=headers,
            transport=transport,
        )
        self.exports_succeeded: int = 0
        self.exports_failed: int = 0
        self.last_export_error: str | None = None

    def build_otlp_payload(self) -> dict[str, Any]:
        """Serialize current metrics snapshot into an OTLP/HTTP JSON `resourceMetrics` document."""
        snap = self.snapshot()
        now_ns = str(int(snap.generated_at.timestamp() * 1_000_000_000))
        otlp_metrics: list[dict[str, Any]] = []

        def _attrs(tags: Mapping[str, str]) -> list[dict[str, Any]]:
            return [{"key": k, "value": {"stringValue": v}} for k, v in sorted(tags.items())]

        for c in snap.counters:
            otlp_metrics.append(
                {
                    "name": c.name,
                    "unit": c.unit or "1",
                    "sum": {
                        "aggregationTemporality": 2,  # CUMULATIVE
                        "isMonotonic": True,
                        "dataPoints": [
                            {
                                "asDouble": c.value,
                                "timeUnixNano": now_ns,
                                "attributes": _attrs(c.tags),
                            }
                        ],
                    },
                }
            )

        for g in snap.gauges:
            otlp_metrics.append(
                {
                    "name": g.name,
                    "unit": g.unit or "1",
                    "gauge": {
                        "dataPoints": [
                            {
                                "asDouble": g.value,
                                "timeUnixNano": now_ns,
                                "attributes": _attrs(g.tags),
                            }
                        ]
                    },
                }
            )

        for h in snap.histograms:
            otlp_metrics.append(
                {
                    "name": h.name,
                    "unit": h.unit or "ms",
                    "summary": {
                        "dataPoints": [
                            {
                                "count": str(h.count),
                                "sum": h.sum,
                                "timeUnixNano": now_ns,
                                "attributes": _attrs(h.tags),
                                "quantileValues": [
                                    {"quantile": 0.5, "value": h.p50},
                                    {"quantile": 0.95, "value": h.p95},
                                    {"quantile": 0.99, "value": h.p99},
                                ],
                            }
                        ]
                    },
                }
            )

        return {
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            {
                                "key": "service.name",
                                "value": {"stringValue": self._config.service_name},
                            }
                        ]
                    },
                    "scopeMetrics": [
                        {
                            "scope": {"name": "wattle-ward", "version": "0.1.0"},
                            "metrics": otlp_metrics,
                        }
                    ],
                }
            ]
        }

    def flush(self) -> None:
        payload = self.build_otlp_payload()
        scope_metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        if not scope_metrics:
            return
        try:
            resp = self._client.post(self._config.endpoint_url, json=payload)
            resp.raise_for_status()
            self.exports_succeeded += 1
            self.last_export_error = None
        except Exception as exc:
            # Telemetry export failures must NEVER crash or block security operations/rollbacks.
            self.exports_failed += 1
            self.last_export_error = str(exc)

    def close(self) -> None:
        self._client.close()


class StatsDConfig(BaseModel):
    """Configuration for DogStatsD / StatsD UDP metrics emission."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8125, ge=1, le=65535)
    prefix: str = "wattle_ward"


class StatsDMetricsProvider(InMemoryMetricsProvider):
    """Emits DogStatsD/StatsD datagrams while keeping local Prometheus/snapshot views."""

    def __init__(
        self,
        config: StatsDConfig | None = None,
        *,
        sender: Callable[[bytes], None] | None = None,
    ) -> None:
        super().__init__(provider_id="statsd")
        self._config = config or StatsDConfig()
        self._sender = sender
        self._socket: socket.socket | None = (
            None if sender is not None else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        )
        self.datagrams_sent: int = 0
        self.send_errors: int = 0

    def _format_datagram(
        self,
        name: str,
        value: float,
        metric_type: str,
        tags: Mapping[str, str] | None,
    ) -> bytes:
        full_name = (
            name
            if not self._config.prefix or name.startswith(f"{self._config.prefix}.")
            else f"{self._config.prefix}.{name}"
        )
        line = f"{full_name}:{value:g}|{metric_type}"
        if tags:
            tag_str = ",".join(f"{k}:{v}" for k, v in sorted(tags.items()))
            line = f"{line}|#{tag_str}"
        return line.encode("utf-8")

    def _send(self, datagram: bytes) -> None:
        try:
            if self._sender is not None:
                self._sender(datagram)
            elif self._socket is not None:
                self._socket.sendto(datagram, (self._config.host, self._config.port))
            self.datagrams_sent += 1
        except Exception:
            self.send_errors += 1

    def increment(
        self,
        name: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None:
        super().increment(name, value, tags=tags)
        self._send(self._format_datagram(name, value, "c", tags))

    def gauge(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "",
    ) -> None:
        super().gauge(name, value, tags=tags, unit=unit)
        self._send(self._format_datagram(name, value, "g", tags))

    def observe_histogram(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "ms",
    ) -> None:
        super().observe_histogram(name, value, tags=tags, unit=unit)
        self._send(self._format_datagram(name, value, "ms", tags))

    def close(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None


class _ActiveSpanScope:
    """Mutable scope handle for an in-flight span."""

    def __init__(
        self,
        *,
        trace_id: str,
        span_id: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        self._trace_id = trace_id
        self._span_id = span_id
        self.attributes: dict[str, Any] = _redact_fields(attributes or {})
        self.status: str = "ok"
        self.error_type: str | None = None
        self.error_message: str | None = None

    @property
    def trace_id(self) -> str:
        return self._trace_id

    @property
    def span_id(self) -> str:
        return self._span_id

    def set_attribute(self, key: str, value: Any) -> None:
        lowered = key.lower()
        if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
            self.attributes[key] = "[REDACTED]"
        else:
            self.attributes[key] = value

    def record_error(self, exc: BaseException) -> None:
        self.status = "error"
        self.error_type = type(exc).__name__
        self.error_message = str(exc)


class StructuredTelemetryProvider:
    """Unified telemetry provider combining pluggable MetricsProvider, nested spans, and JSON logs."""

    provider_id: str = "structured"

    def __init__(
        self,
        metrics: MetricsProvider | None = None,
        *,
        service_name: str = "wattle-ward",
        max_spans: int = 512,
        emit_json_logs: bool = False,
    ) -> None:
        self._metrics: MetricsProvider = metrics or InMemoryMetricsProvider()
        self._service_name = service_name
        self._emit_json_logs = emit_json_logs
        self._spans: deque[SpanRecord] = deque(maxlen=max_spans)
        self._lock = threading.Lock()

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
        parent = _CURRENT_SPAN_CTX.get()
        trace_id = parent[0] if parent is not None else secrets.token_hex(16)
        parent_span_id = parent[1] if parent is not None else None
        span_id = secrets.token_hex(8)

        scope = _ActiveSpanScope(
            trace_id=trace_id,
            span_id=span_id,
            attributes=attributes,
        )
        token = _CURRENT_SPAN_CTX.set((trace_id, span_id))
        started_at = datetime.now(UTC)
        t0 = time.perf_counter()
        try:
            yield scope
        except BaseException as exc:
            scope.record_error(exc)
            raise
        finally:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            ended_at = datetime.now(UTC)
            _CURRENT_SPAN_CTX.reset(token)
            record = SpanRecord(
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=parent_span_id,
                name=name,
                status=scope.status,
                duration_ms=duration_ms,
                attributes=scope.attributes,
                error_type=scope.error_type,
                error_message=scope.error_message,
                started_at=started_at,
                ended_at=ended_at,
            )
            with self._lock:
                self._spans.append(record)

    def emit_log(self, level: str, event: str, **fields: Any) -> None:
        if not self._emit_json_logs:
            return
        ctx = _CURRENT_SPAN_CTX.get()
        record: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "service": self._service_name,
            "level": level.lower(),
            "event": event,
            **_redact_fields(fields),
        }
        if ctx is not None:
            record["trace_id"] = ctx[0]
            record["span_id"] = ctx[1]
        log_level = getattr(logging, level.upper(), logging.INFO)
        _logger.log(log_level, json.dumps(record, default=str, sort_keys=True))

    def recent_spans(self, limit: int = 50) -> list[SpanRecord]:
        with self._lock:
            items = list(self._spans)
        return items[-limit:] if limit > 0 else []

    def flush(self) -> None:
        self._metrics.flush()

    def close(self) -> None:
        self._metrics.close()
