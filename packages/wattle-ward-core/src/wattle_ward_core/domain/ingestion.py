"""Calibrated event-driven feed decision gate and CalibratedDecisionModel (Jev) contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import uuid6
from pydantic import BaseModel, ConfigDict, Field, field_validator

from wattle_ward_core.domain.enums import DebounceMode, GateAction


class FeedEventEnvelope(BaseModel):
    """Normalized incoming event envelope presented to a per-feed decision gate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    feed_id: str
    external_delivery_id: str
    entity_key: str
    event_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: dict[str, Any] = Field(default_factory=dict)
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    priority_hint: str | None = None


class DebouncePolicy(BaseModel):
    """Event-based debouncing and coalescing configuration for a feed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: DebounceMode = DebounceMode.NONE
    window_ms: int = Field(default=0, ge=0)
    max_wait_ms: int = Field(default=0, ge=0)


class FeedGateCalibration(BaseModel):
    """Declarative per-feed calibration settings for validation, dedup, debounce, and routing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    feed_id: str
    calibration_version: str = "v1"
    max_event_age_seconds: int = Field(default=3600, ge=0)
    dedup_ttl_seconds: int = Field(default=300, ge=0)
    debounce: DebouncePolicy = Field(default_factory=DebouncePolicy)
    confidence_floor: float = Field(default=0.75, ge=0.0, le=1.0)
    allow_drop_below: float = Field(default=0.90, ge=0.0, le=1.0)
    fallback_action: GateAction = GateAction.ROUTE
    default_route_targets: list[str] = Field(default_factory=list)
    required_payload_fields: list[str] = Field(default_factory=list)
    bypass_predicates: dict[str, list[Any]] = Field(default_factory=dict)


class DecisionModelRequest(BaseModel):
    """Typed request payload sent to a CalibratedDecisionModel (e.g., Jev)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    feed_id: str
    entity_key: str
    calibration_version: str
    event_payload: dict[str, Any]
    coalesced_count: int = 1
    candidate_routes: list[str] = Field(default_factory=list)
    context: dict[str, Any] = Field(default_factory=dict)


class DecisionModelOutput(BaseModel):
    """Calibrated probability output from a CalibratedDecisionModel adapter."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: GateAction
    route_targets: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    calibrated_probabilities: dict[str, float] = Field(default_factory=dict)
    model_id: str
    model_version: str
    latency_ms: float = Field(ge=0.0)
    rationale: str = ""

    @field_validator("calibrated_probabilities")
    @classmethod
    def _validate_probabilities(cls, value: dict[str, float]) -> dict[str, float]:
        for label, prob in value.items():
            if not (0.0 <= prob <= 1.0):
                raise ValueError(f"Probability for '{label}' out of [0.0, 1.0] bounds: {prob}")
        return value


class GateDecision(BaseModel):
    """Auditable verdict emitted by FeedDecisionGateEngine for every evaluated feed event."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: str = Field(default_factory=lambda: f"gate-{uuid6.uuid7().hex[:12]}")
    feed_id: str
    external_delivery_id: str
    entity_key: str
    action: GateAction
    route_targets: list[str] = Field(default_factory=list)
    coalesced_count: int = 1
    calibration_version: str
    model_output: DecisionModelOutput | None = None
    override_reason: str | None = None
    validation_errors: list[str] = Field(default_factory=list)
    coalesced_payload: dict[str, Any] = Field(default_factory=dict)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DebounceBucket(BaseModel):
    """Persisted debounce/coalescing buffer entry managed by GateStateStore."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    feed_id: str
    entity_key: str
    first_seen_at: datetime
    last_seen_at: datetime
    due_at: datetime
    event_count: int
    latest_delivery_id: str
    merged_payload: dict[str, Any]


class GateMetricsSnapshot(BaseModel):
    """Per-feed gate counters supporting observability and recalibration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    feed_id: str
    total: int = 0
    routed: int = 0
    coalesced: int = 0
    dropped_duplicate: int = 0
    dropped_calibrated: int = 0
    deferred: int = 0
    rejected: int = 0
    escalated: int = 0
    bypassed: int = 0
    model_fallback_count: int = 0
