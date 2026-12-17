"""GCP Cloud Monitoring MetricsProvider adapter stub (Option B)."""

from __future__ import annotations

from collections.abc import Mapping

from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.telemetry import MetricsSnapshot

from wattle_ward_gcp.config import GCPAdapterConfig


class CloudMonitoringMetricsProvider:
    """Protocol-compliant GCP Cloud Monitoring MetricsProvider stub (`CreateTimeSeries`)."""

    provider_id: str = "gcp_monitoring"

    def __init__(self, config: GCPAdapterConfig | None = None) -> None:
        self.config = config or GCPAdapterConfig()

    def _err(self, method: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"CloudMonitoringMetricsProvider.{method} is a typed GCP Option B stub "
            f"(project={self.config.project_id}, prefix={self.config.monitoring_metric_prefix}). "
            "Install wattle-ward-gcp[sdk] and wire google-cloud-monitoring CreateTimeSeries."
        )

    def increment(
        self,
        name: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None:
        raise self._err("increment")

    def gauge(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "",
    ) -> None:
        raise self._err("gauge")

    def observe_histogram(
        self,
        name: str,
        value: float,
        *,
        tags: Mapping[str, str] | None = None,
        unit: str = "ms",
    ) -> None:
        raise self._err("observe_histogram")

    def snapshot(self) -> MetricsSnapshot:
        raise self._err("snapshot")

    def render_prometheus(self) -> str:
        raise self._err("render_prometheus")

    def flush(self) -> None:
        raise self._err("flush")

    def close(self) -> None:
        return None
