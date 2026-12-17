"""Calibrated event-driven feed decision gate engine (Validate -> Dedup -> Debounce -> Route)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import DebounceMode, GateAction
from wattle_ward_core.domain.errors import DecisionModelError
from wattle_ward_core.domain.ingestion import (
    DebounceBucket,
    DecisionModelOutput,
    DecisionModelRequest,
    FeedEventEnvelope,
    FeedGateCalibration,
    GateDecision,
    GateMetricsSnapshot,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider


class FeedDecisionGateEngine:
    """Deterministic per-feed ingestion gate integrating a CalibratedDecisionModel (e.g. Jev)."""

    def __init__(
        self,
        *,
        gate_state: GateStateStore,
        ledger: LedgerStore,
        decision_model: CalibratedDecisionModel,
        calibrations: dict[str, FeedGateCalibration] | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._gate_state = gate_state
        self._ledger = ledger
        self._decision_model = decision_model
        self._calibrations: dict[str, FeedGateCalibration] = dict(calibrations or {})
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    def register_calibration(self, calibration: FeedGateCalibration) -> None:
        self._calibrations[calibration.feed_id] = calibration

    def get_calibration(self, feed_id: str) -> FeedGateCalibration:
        if feed_id in self._calibrations:
            return self._calibrations[feed_id]
        return FeedGateCalibration(feed_id=feed_id, default_route_targets=[f"watcher:{feed_id}"])

    async def ingest(
        self,
        envelope: FeedEventEnvelope,
        *,
        now: datetime | None = None,
    ) -> GateDecision:
        """Evaluate an incoming feed event through Validation, Dedup, Debounce, and Calibrated Routing."""
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "gate.ingest",
            attributes={
                "feed_id": envelope.feed_id,
                "entity_key": envelope.entity_key,
            },
        ) as span:
            decision = await self._ingest_inner(envelope, now=now)
            duration_ms = (time.perf_counter() - t0) * 1000.0
            span.set_attribute("action", decision.action.value)
            self._telemetry.metrics.increment(
                MetricNames.GATE_EVENTS_TOTAL,
                tags={"feed_id": decision.feed_id, "action": decision.action.value},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.GATE_DECISION_DURATION_MS,
                duration_ms,
                tags={"feed_id": decision.feed_id, "action": decision.action.value},
            )
            return decision

    async def _ingest_inner(
        self,
        envelope: FeedEventEnvelope,
        *,
        now: datetime | None = None,
    ) -> GateDecision:
        current_time = now or datetime.now(UTC)
        cal = self.get_calibration(envelope.feed_id)
        await self._gate_state.increment_metric(cal.feed_id, "total")

        # Stage 1: Deterministic schema & freshness validation
        validation_errors = self._validate_envelope(envelope, cal, current_time)
        if validation_errors:
            decision = GateDecision(
                feed_id=cal.feed_id,
                external_delivery_id=envelope.external_delivery_id,
                entity_key=envelope.entity_key,
                action=GateAction.REJECT,
                route_targets=[f"dlq:{cal.feed_id}"],
                calibration_version=cal.calibration_version,
                validation_errors=validation_errors,
                coalesced_payload=envelope.payload,
                decided_at=current_time,
            )
            await self._gate_state.increment_metric(cal.feed_id, "rejected")
            await self._ledger.append_gate_decision(decision)
            return decision

        # Stage 2: Two-tier deduplication (exact delivery_id + semantic payload hash TTL)
        is_new_delivery = await self._ledger.record_webhook_delivery(
            cal.feed_id, envelope.external_delivery_id
        )
        if not is_new_delivery:
            return await self._record_duplicate(envelope, cal, current_time, "exact_delivery_dedup")

        if cal.dedup_ttl_seconds > 0:
            payload_hash = sha256_canonical(envelope.payload)
            is_novel_semantic = await self._gate_state.check_and_record_semantic_dedup(
                feed_id=cal.feed_id,
                entity_key=envelope.entity_key,
                payload_hash=payload_hash,
                now=current_time,
                ttl_seconds=cal.dedup_ttl_seconds,
            )
            if not is_novel_semantic:
                return await self._record_duplicate(
                    envelope, cal, current_time, "semantic_payload_dedup"
                )

        # Safety-critical bypass check (Ring-0 / active exploitation / emergency signals never wait)
        bypass_matched = self._matches_bypass(envelope.payload, cal)
        if bypass_matched:
            await self._gate_state.increment_metric(cal.feed_id, "bypassed")
            return await self._route_with_calibrated_model(
                feed_id=cal.feed_id,
                delivery_id=envelope.external_delivery_id,
                entity_key=envelope.entity_key,
                payload=envelope.payload,
                coalesced_count=1,
                cal=cal,
                now=current_time,
                safety_bypass=True,
            )

        # Stage 3: Event-based debouncing / coalescing
        if (
            cal.debounce.mode in {DebounceMode.TRAILING, DebounceMode.COALESCE}
            and cal.debounce.window_ms > 0
        ):
            bucket = await self._gate_state.upsert_debounce_bucket(
                feed_id=cal.feed_id,
                entity_key=envelope.entity_key,
                delivery_id=envelope.external_delivery_id,
                payload=envelope.payload,
                now=current_time,
                window_ms=cal.debounce.window_ms,
                max_wait_ms=max(cal.debounce.max_wait_ms, cal.debounce.window_ms),
            )
            decision = GateDecision(
                feed_id=cal.feed_id,
                external_delivery_id=envelope.external_delivery_id,
                entity_key=envelope.entity_key,
                action=GateAction.COALESCE,
                route_targets=[],
                coalesced_count=bucket.event_count,
                calibration_version=cal.calibration_version,
                override_reason="debounced_in_window",
                coalesced_payload=bucket.merged_payload,
                decided_at=current_time,
            )
            await self._gate_state.increment_metric(cal.feed_id, "coalesced")
            await self._ledger.append_gate_decision(decision)
            return decision

        # Stage 4: Calibrated Decision Model & Deterministic Fail-Safe Routing
        return await self._route_with_calibrated_model(
            feed_id=cal.feed_id,
            delivery_id=envelope.external_delivery_id,
            entity_key=envelope.entity_key,
            payload=envelope.payload,
            coalesced_count=1,
            cal=cal,
            now=current_time,
            safety_bypass=False,
        )

    async def flush_due_debounces(
        self,
        *,
        now: datetime | None = None,
        feed_id: str | None = None,
    ) -> list[GateDecision]:
        """Flush all settled debounce buckets and evaluate each through the calibrated model."""
        current_time = now or datetime.now(UTC)
        buckets: list[DebounceBucket] = await self._gate_state.pop_due_debounce_buckets(
            now=current_time,
            feed_id=feed_id,
        )
        decisions: list[GateDecision] = []
        for bucket in buckets:
            cal = self.get_calibration(bucket.feed_id)
            decision = await self._route_with_calibrated_model(
                feed_id=bucket.feed_id,
                delivery_id=bucket.latest_delivery_id,
                entity_key=bucket.entity_key,
                payload=bucket.merged_payload,
                coalesced_count=bucket.event_count,
                cal=cal,
                now=current_time,
                safety_bypass=False,
            )
            decisions.append(decision)
        return decisions

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot:
        return await self._gate_state.get_metrics(feed_id)

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]:
        return await self._gate_state.list_all_metrics()

    def _validate_envelope(
        self,
        envelope: FeedEventEnvelope,
        cal: FeedGateCalibration,
        now: datetime,
    ) -> list[str]:
        errors: list[str] = []
        if not envelope.external_delivery_id.strip():
            errors.append("external_delivery_id must be non-empty")
        if not envelope.entity_key.strip():
            errors.append("entity_key must be non-empty")
        for req_field in cal.required_payload_fields:
            if req_field not in envelope.payload or envelope.payload[req_field] in (None, ""):
                errors.append(f"missing required payload field '{req_field}'")
        if cal.max_event_age_seconds > 0:
            evt_time = (
                envelope.event_time.astimezone(UTC)
                if envelope.event_time.tzinfo is not None
                else envelope.event_time.replace(tzinfo=UTC)
            )
            age = now - evt_time
            if age > timedelta(seconds=cal.max_event_age_seconds):
                errors.append(
                    f"event stale: age {int(age.total_seconds())}s exceeds max {cal.max_event_age_seconds}s"
                )
        return errors

    def _matches_bypass(self, payload: dict[str, Any], cal: FeedGateCalibration) -> bool:
        for field_name, allowed_values in cal.bypass_predicates.items():
            if field_name in payload and payload[field_name] in allowed_values:
                return True
        return False

    async def _record_duplicate(
        self,
        envelope: FeedEventEnvelope,
        cal: FeedGateCalibration,
        now: datetime,
        reason: str,
    ) -> GateDecision:
        decision = GateDecision(
            feed_id=cal.feed_id,
            external_delivery_id=envelope.external_delivery_id,
            entity_key=envelope.entity_key,
            action=GateAction.DROP_DUPLICATE,
            route_targets=[],
            calibration_version=cal.calibration_version,
            override_reason=reason,
            coalesced_payload=envelope.payload,
            decided_at=now,
        )
        await self._gate_state.increment_metric(cal.feed_id, "dropped_duplicate")
        await self._ledger.append_gate_decision(decision)
        return decision

    async def _route_with_calibrated_model(
        self,
        *,
        feed_id: str,
        delivery_id: str,
        entity_key: str,
        payload: dict[str, Any],
        coalesced_count: int,
        cal: FeedGateCalibration,
        now: datetime,
        safety_bypass: bool,
    ) -> GateDecision:
        request = DecisionModelRequest(
            feed_id=feed_id,
            entity_key=entity_key,
            calibration_version=cal.calibration_version,
            event_payload=payload,
            coalesced_count=coalesced_count,
            candidate_routes=list(cal.default_route_targets),
            context={"safety_bypass": safety_bypass},
        )
        model_output: DecisionModelOutput | None = None
        override_reason: str | None = None

        try:
            model_output = await self._decision_model.decide(request)
        except (DecisionModelError, TimeoutError, Exception) as exc:
            await self._gate_state.increment_metric(feed_id, "model_fallback_count")
            self._telemetry.metrics.increment(
                MetricNames.GATE_MODEL_FALLBACK_TOTAL,
                tags={"feed_id": feed_id, "reason": "model_error"},
            )
            action = GateAction.ESCALATE if safety_bypass else cal.fallback_action
            routes = list(cal.default_route_targets)
            override_reason = f"model_error_failsafe:{type(exc).__name__}"
        else:
            action = model_output.action
            routes = list(model_output.route_targets) or list(cal.default_route_targets)

            # Deterministic Neuro-Symbolic safety overrides over probabilistic model output:
            if safety_bypass and action in {
                GateAction.DROP_CALIBRATED,
                GateAction.DEFER,
                GateAction.DROP_DUPLICATE,
            }:
                action = GateAction.ESCALATE
                routes = list(cal.default_route_targets)
                override_reason = "safety_bypass_override"
            elif (
                action == GateAction.DROP_CALIBRATED
                and model_output.confidence < cal.allow_drop_below
            ):
                action = cal.fallback_action
                routes = list(cal.default_route_targets)
                override_reason = f"drop_blocked_confidence_{model_output.confidence:.3f}_below_{cal.allow_drop_below:.3f}"
            elif model_output.confidence < cal.confidence_floor:
                await self._gate_state.increment_metric(feed_id, "model_fallback_count")
                self._telemetry.metrics.increment(
                    MetricNames.GATE_MODEL_FALLBACK_TOTAL,
                    tags={"feed_id": feed_id, "reason": "low_confidence"},
                )
                action = GateAction.ESCALATE if safety_bypass else cal.fallback_action
                routes = list(cal.default_route_targets)
                override_reason = f"low_confidence_failsafe_{model_output.confidence:.3f}_below_{cal.confidence_floor:.3f}"
            elif safety_bypass:
                override_reason = "safety_bypass_immediate"

        metric_map = {
            GateAction.ROUTE: "routed",
            GateAction.ESCALATE: "escalated",
            GateAction.DROP_CALIBRATED: "dropped_calibrated",
            GateAction.DEFER: "deferred",
            GateAction.REJECT: "rejected",
            GateAction.DROP_DUPLICATE: "dropped_duplicate",
            GateAction.COALESCE: "coalesced",
        }
        await self._gate_state.increment_metric(feed_id, metric_map[action])

        decision = GateDecision(
            feed_id=feed_id,
            external_delivery_id=delivery_id,
            entity_key=entity_key,
            action=action,
            route_targets=routes,
            coalesced_count=coalesced_count,
            calibration_version=cal.calibration_version,
            model_output=model_output,
            override_reason=override_reason,
            coalesced_payload=payload,
            decided_at=now,
        )
        await self._ledger.append_gate_decision(decision)
        return decision
