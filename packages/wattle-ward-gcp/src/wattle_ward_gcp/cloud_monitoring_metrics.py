"""GCP Cloud Monitoring MetricsProvider implementation (`google-cloud-monitoring`)."""

from __future__ import annotations

import math
import re
import threading
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from wattle_ward_core.domain.telemetry import (
    HistogramSummary,
    MetricKind,
    MetricSample,
    MetricsSnapshot,
)

from wattle_ward_gcp._sdk import require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig

_PROM_NAME_RE = re.compile(r"[^a-zA-Z0-9_:]")
_GCP_MAX_SERIES_PER_BATCH = 200


def _canonical_tags(tags: Mapping[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not tags:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in tags.items()))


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


class CloudMonitoringMetricsProvider:
    """GCP Cloud Monitoring MetricsProvider batching metrics to `CreateTimeSeries`."""

    provider_id: str = "gcp_monitoring"

    def __init__(
        self,
        config: GCPAdapterConfig | None = None,
        *,
        client: Any | None = None,
        max_histogram_samples: int = 2048,
    ) -> None:
        self.config = config or GCPAdapterConfig()
        self._client = client
        self._max_samples = max_histogram_samples
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[float, str]] = {}
        self._histograms: dict[
            tuple[str, tuple[tuple[str, str], ...]], tuple[deque[float], str]
        ] = {}
        self.batches_flushed: int = 0

    def _monitoring(self) -> Any:
        if self._client is None:
            monitoring = require_gcp_module(
                "google.cloud.monitoring_v3", adapter_name="CloudMonitoringMetricsProvider"
            )
            self._client = monitoring.MetricServiceClient()
        return self._client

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
                dq: deque[float] = deque(maxlen=self._max_samples)
                dq.append(float(value))
                self._histograms[key] = (dq, unit)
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
            for (name, tags), (dq, unit) in sorted(self._histograms.items()):
                vals = sorted(dq)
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
        for c in snap.counters:
            pname = _PROM_NAME_RE.sub("_", c.name)
            lbl = ",".join(f'{k}="{v}"' for k, v in sorted(c.tags.items()))
            lines.append(f"{pname}{{{lbl}}} {c.value:g}" if lbl else f"{pname} {c.value:g}")
        for g in snap.gauges:
            pname = _PROM_NAME_RE.sub("_", g.name)
            lbl = ",".join(f'{k}="{v}"' for k, v in sorted(g.tags.items()))
            lines.append(f"{pname}{{{lbl}}} {g.value:g}" if lbl else f"{pname} {g.value:g}")
        for h in snap.histograms:
            pname = _PROM_NAME_RE.sub("_", h.name)
            lbl = ",".join(f'{k}="{v}"' for k, v in sorted(h.tags.items()))
            suffix = f"{{{lbl}}}" if lbl else ""
            lines.append(f"{pname}_sum{suffix} {h.sum:g}")
            lines.append(f"{pname}_count{suffix} {h.count}")
        return ("\n".join(lines) + "\n") if lines else ""

    def flush(self) -> None:
        client = self._monitoring()
        snap = self.snapshot()
        end_sec = int(snap.generated_at.timestamp())
        project_name = f"projects/{self.config.project_id}"
        series: list[dict[str, Any]] = []

        def _metric_type(name: str) -> str:
            suffix = name.removeprefix("wattle_ward.").replace(".", "/")
            return f"{self.config.monitoring_metric_prefix}/{suffix}"

        for c in snap.counters:
            series.append(
                {
                    "metric": {"type": _metric_type(c.name), "labels": dict(c.tags)},
                    "resource": {
                        "type": "global",
                        "labels": {"project_id": self.config.project_id},
                    },
                    "points": [
                        {
                            "interval": {"end_time": {"seconds": end_sec}},
                            "value": {"double_value": c.value},
                        }
                    ],
                }
            )
        for g in snap.gauges:
            series.append(
                {
                    "metric": {"type": _metric_type(g.name), "labels": dict(g.tags)},
                    "resource": {
                        "type": "global",
                        "labels": {"project_id": self.config.project_id},
                    },
                    "points": [
                        {
                            "interval": {"end_time": {"seconds": end_sec}},
                            "value": {"double_value": g.value},
                        }
                    ],
                }
            )
        for h in snap.histograms:
            series.append(
                {
                    "metric": {"type": _metric_type(f"{h.name}.p99"), "labels": dict(h.tags)},
                    "resource": {
                        "type": "global",
                        "labels": {"project_id": self.config.project_id},
                    },
                    "points": [
                        {
                            "interval": {"end_time": {"seconds": end_sec}},
                            "value": {"double_value": h.p99},
                        }
                    ],
                }
            )

        for idx in range(0, len(series), _GCP_MAX_SERIES_PER_BATCH):
            batch = series[idx : idx + _GCP_MAX_SERIES_PER_BATCH]
            client.create_time_series(request={"name": project_name, "time_series": batch})
            self.batches_flushed += 1

    def close(self) -> None:
        return None
