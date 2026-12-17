"""AWS CloudWatch MetricsProvider adapter stub (Option A)."""

from __future__ import annotations

from collections.abc import Mapping

from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.telemetry import MetricsSnapshot

from wattle_ward_aws.config import AWSAdapterConfig


class CloudWatchMetricsProvider:
    """Protocol-compliant AWS CloudWatch MetricsProvider stub (`PutMetricData`)."""

    provider_id: str = "aws_cloudwatch"

    def __init__(self, config: AWSAdapterConfig | None = None) -> None:
        self.config = config or AWSAdapterConfig()

    def _err(self, method: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"CloudWatchMetricsProvider.{method} is a typed AWS Option A stub "
            f"(namespace={self.config.cloudwatch_namespace}, region={self.config.region}). "
            "Install wattle-ward-aws[sdk] and wire boto3 CloudWatch PutMetricData."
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
