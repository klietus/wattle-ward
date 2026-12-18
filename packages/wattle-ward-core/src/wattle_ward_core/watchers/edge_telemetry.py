"""EdgeTelemetryAlertWatcher — zero-touch Prometheus Alertmanager & edge 5xx/p99 telemetry watcher."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.enums import FactType, NodeType
from wattle_ward_core.domain.facts import ControlTelemetryFactPayload, FactEnvelope
from wattle_ward_core.domain.governance import GatewayTelemetrySample, RollbackReceipt
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.governance.circuit_breaker import CircuitBreakerMonitor
from wattle_ward_core.ports.facts import EnqueueReceipt, FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider


@dataclass(frozen=True)
class EdgeTelemetryIngestOutcome:
    """Result of ingesting Alertmanager / edge gateway telemetry."""

    enqueued_receipts: list[EnqueueReceipt] = field(default_factory=list)
    rollback_receipts: list[RollbackReceipt] = field(default_factory=list)


def normalize_alertmanager_payload(
    *,
    delivery_id: str,
    payload: dict[str, Any],
) -> list[tuple[FactEnvelope, list[GatewayTelemetrySample]]]:
    """Parse Prometheus Alertmanager webhook JSON or single telemetry sample into facts + CB samples."""
    raw_items: list[dict[str, Any]] = []
    if isinstance(payload.get("alerts"), list):
        for alert in payload["alerts"]:
            if not isinstance(alert, dict):
                continue
            labels = alert.get("labels") or {}
            annotations = alert.get("annotations") or {}
            control_id = str(labels.get("control_id") or annotations.get("control_id") or "")
            if not control_id:
                continue
            status = str(alert.get("status") or "firing").lower()
            raw_items.append(
                {
                    "control_id": control_id,
                    "health_check_status": "degraded" if status == "firing" else "healthy",
                    "error_5xx_delta_pct": float(
                        annotations.get("error_5xx_delta_pct")
                        or labels.get("error_5xx_delta_pct")
                        or (0.1 if status == "firing" else 0.0)
                    ),
                    "p99_latency_delta_ms": float(
                        annotations.get("p99_latency_delta_ms")
                        or labels.get("p99_latency_delta_ms")
                        or 0.0
                    ),
                    "sustained_seconds": float(
                        annotations.get("sustained_seconds")
                        or labels.get("sustained_seconds")
                        or (35.0 if status == "firing" else 0.0)
                    ),
                    "fingerprint": str(alert.get("fingerprint") or ""),
                }
            )
    elif payload.get("control_id"):
        raw_items.append(dict(payload))

    now = datetime.now(UTC)
    pairs: list[tuple[FactEnvelope, list[GatewayTelemetrySample]]] = []
    for idx, item in enumerate(raw_items):
        control_id = str(item["control_id"])
        err_5xx = float(item.get("error_5xx_delta_pct", 0.0))
        p99 = float(item.get("p99_latency_delta_ms", 0.0))
        sustained = float(item.get("sustained_seconds", 0.0))
        health = str(item.get("health_check_status", "healthy"))
        fp = str(item.get("fingerprint") or idx)

        fact = FactEnvelope(
            fact_type=FactType.CONTROL_TELEMETRY_OBSERVED,
            source_watcher="edge_telemetry",
            external_delivery_id=f"{delivery_id}:{control_id}:{fp}",
            ordering_key=control_id,
            subject_node_id=control_id,
            subject_node_type=NodeType.CONTROL,
            payload=ControlTelemetryFactPayload(
                control_id=control_id,
                health_check_status=health,
                error_5xx_delta_pct=err_5xx,
                p99_latency_delta_ms=p99,
            ),
        ).with_computed_hash()
        samples: list[GatewayTelemetrySample] = []
        if sustained > 0.0:
            samples.append(
                GatewayTelemetrySample(
                    control_id=control_id,
                    timestamp=now - timedelta(seconds=sustained),
                    error_5xx_delta_pct=err_5xx,
                    p99_latency_delta_ms=p99,
                )
            )
        samples.append(
            GatewayTelemetrySample(
                control_id=control_id,
                timestamp=now,
                error_5xx_delta_pct=err_5xx,
                p99_latency_delta_ms=p99,
            )
        )
        pairs.append((fact, samples))
    return pairs


class EdgeTelemetryAlertWatcher:
    """Zero-touch Alertmanager / gateway telemetry watcher preserving Operational Asymmetry.

    CRITICAL: Circuit-breaker rollback evaluation runs DIRECTLY on every sample, bypassing
    the FIFO FactQueue so a 5xx or latency spike reverts in <100ms regardless of queue depth.
    """

    def __init__(
        self,
        *,
        fact_queue: FactQueue,
        circuit_breaker: CircuitBreakerMonitor,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._queue = fact_queue
        self._circuit_breaker = circuit_breaker
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def ingest_alertmanager(
        self,
        *,
        delivery_id: str,
        payload: dict[str, Any],
    ) -> EdgeTelemetryIngestOutcome:
        pairs = normalize_alertmanager_payload(delivery_id=delivery_id, payload=payload)
        receipts: list[EnqueueReceipt] = []
        rollbacks: list[RollbackReceipt] = []

        for fact, samples in pairs:
            # 1. Operational Asymmetry: bypass FIFO queue for immediate <100ms circuit-breaker check!
            for sample in samples:
                rb = await self._circuit_breaker.observe(sample)
                if rb is not None:
                    rollbacks.append(rb)
                    break

            # 2. Enqueue telemetry fact for symbolic graph history & rules
            enq = await self._queue.enqueue(fact)
            receipts.append(enq)
            if not enq.deduplicated:
                self._telemetry.metrics.increment(
                    MetricNames.WATCHER_FACTS_EMITTED_TOTAL,
                    tags={"watcher_id": "edge_telemetry", "fact_type": fact.fact_type.value},
                )

        return EdgeTelemetryIngestOutcome(
            enqueued_receipts=receipts,
            rollback_receipts=rollbacks,
        )
