"""AWS CloudWatch MetricsProvider implementation (`boto3` `cloudwatch.put_metric_data`)."""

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

from wattle_ward_aws._sdk import require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig

_PROM_NAME_RE = re.compile(r"[^a-zA-Z0-9_:]")
_CLOUDWATCH_MAX_BATCH = 20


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


class CloudWatchMetricsProvider:
    """AWS CloudWatch MetricsProvider batching counters, gauges, and summaries to `PutMetricData`."""

    provider_id: str = "aws_cloudwatch"

    def __init__(
        self,
        config: AWSAdapterConfig | None = None,
        *,
        client: Any | None = None,
        max_histogram_samples: int = 2048,
    ) -> None:
        self.config = config or AWSAdapterConfig()
        self._client = client
        self._max_samples = max_histogram_samples
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[float, str]] = {}
        self._histograms: dict[
            tuple[str, tuple[tuple[str, str], ...]], tuple[deque[float], str]
        ] = {}
        self.batches_flushed: int = 0

    def _cw(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "cloudwatch",
                region=self.config.region,
                adapter_name="CloudWatchMetricsProvider",
            )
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
        cw = self._cw()
        snap = self.snapshot()
        metric_data: list[dict[str, Any]] = []

        def _dims(tags: Mapping[str, str]) -> list[dict[str, str]]:
            return [{"Name": k, "Value": v} for k, v in sorted(tags.items())][:30]

        for c in snap.counters:
            metric_data.append(
                {
                    "MetricName": c.name,
                    "Dimensions": _dims(c.tags),
                    "Timestamp": snap.generated_at,
                    "Value": c.value,
                    "Unit": "Count",
                }
            )
        for g in snap.gauges:
            metric_data.append(
                {
                    "MetricName": g.name,
                    "Dimensions": _dims(g.tags),
                    "Timestamp": snap.generated_at,
                    "Value": g.value,
                    "Unit": "None",
                }
            )
        for h in snap.histograms:
            metric_data.append(
                {
                    "MetricName": h.name,
                    "Dimensions": _dims(h.tags),
                    "Timestamp": snap.generated_at,
                    "StatisticValues": {
                        "SampleCount": float(h.count),
                        "Sum": h.sum,
                        "Minimum": h.min,
                        "Maximum": h.max,
                    },
                    "Unit": "Milliseconds" if h.unit == "ms" else "None",
                }
            )

        for idx in range(0, len(metric_data), _CLOUDWATCH_MAX_BATCH):
            batch = metric_data[idx : idx + _CLOUDWATCH_MAX_BATCH]
            cw.put_metric_data(Namespace=self.config.cloudwatch_namespace, MetricData=batch)
            self.batches_flushed += 1

    def close(self) -> None:
        return None
