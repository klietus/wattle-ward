"""CalibratedDecisionModel adapters: DeterministicRuleDecisionModel & JevHTTPDecisionModel."""

from __future__ import annotations

import time
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.enums import GateAction
from wattle_ward_core.domain.errors import DecisionModelError
from wattle_ward_core.domain.ingestion import DecisionModelOutput, DecisionModelRequest


class DeterministicRuleDecisionModel:
    """Ultra-fast deterministic local calibrated decision model for offline dev, CI, and tests."""

    def __init__(
        self,
        *,
        model_id: str = "local-calibrated-rules",
        model_version: str = "1.0.0",
    ) -> None:
        self._model_id = model_id
        self._model_version = model_version

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def model_version(self) -> str:
        return self._model_version

    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput:
        t0 = time.perf_counter()
        payload = request.event_payload
        severity = float(payload.get("cwe_severity", payload.get("cvss_score", 5.0)) or 5.0)
        is_noise = bool(payload.get("noise_signal", False))
        trust_ring = str(payload.get("trust_ring", "")).lower()

        if is_noise and trust_ring != "ring_0":
            action = GateAction.DROP_CALIBRATED
            confidence = 0.96
            probs = {
                GateAction.DROP_CALIBRATED.value: 0.96,
                GateAction.ROUTE.value: 0.03,
                GateAction.ESCALATE.value: 0.01,
            }
            routes: list[str] = []
            rationale = "calibrated_low_signal_noise"
        elif (
            trust_ring == "ring_0" or severity >= 9.0 or bool(payload.get("active_exploit", False))
        ):
            action = GateAction.ESCALATE
            confidence = 0.97
            probs = {
                GateAction.ESCALATE.value: 0.97,
                GateAction.ROUTE.value: 0.025,
                GateAction.DROP_CALIBRATED.value: 0.005,
            }
            routes = list(request.candidate_routes) or [f"watcher:{request.feed_id}"]
            rationale = "high_consequence_ring0_or_critical"
        else:
            action = GateAction.ROUTE
            confidence = 0.91
            probs = {
                GateAction.ROUTE.value: 0.91,
                GateAction.ESCALATE.value: 0.05,
                GateAction.DROP_CALIBRATED.value: 0.04,
            }
            routes = list(request.candidate_routes) or [f"watcher:{request.feed_id}"]
            rationale = "standard_signal_routed"

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return DecisionModelOutput(
            action=action,
            route_targets=routes,
            confidence=confidence,
            calibrated_probabilities=probs,
            model_id=self._model_id,
            model_version=self._model_version,
            latency_ms=round(latency_ms, 4),
            rationale=rationale,
        )


class JevDecisionModelConfig(BaseModel):
    """Typed configuration for connecting to a Jev calibrated decision model endpoint."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint_url: str = "http://localhost:8081/v1/decide"
    model_id: str = "jev-calibrated-v1"
    model_version: str = "1.0"
    api_key: str | None = None
    timeout_ms: int = Field(default=250, ge=10, le=30000)


class JevHTTPDecisionModel:
    """Ultra-fast HTTP adapter integrating a Jev calibrated decision model into FeedDecisionGate."""

    def __init__(
        self,
        config: JevDecisionModelConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    @property
    def model_id(self) -> str:
        return self._config.model_id

    @property
    def model_version(self) -> str:
        return self._config.model_version

    @property
    def config(self) -> JevDecisionModelConfig:
        return self._config

    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"

        body: dict[str, Any] = {
            "model": self._config.model_id,
            "feed_id": request.feed_id,
            "entity_key": request.entity_key,
            "calibration_version": request.calibration_version,
            "coalesced_count": request.coalesced_count,
            "candidate_routes": request.candidate_routes,
            "features": request.event_payload,
            "context": request.context,
        }

        t0 = time.perf_counter()
        timeout = httpx.Timeout(self._config.timeout_ms / 1000.0)
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                transport=self._transport,
            ) as client:
                response = await client.post(
                    self._config.endpoint_url,
                    json=body,
                    headers=headers,
                )
        except httpx.TimeoutException as exc:
            raise DecisionModelError(
                f"Jev decision model timed out after {self._config.timeout_ms}ms"
            ) from exc
        except httpx.HTTPError as exc:
            raise DecisionModelError(f"Jev decision model transport error: {exc}") from exc

        if response.status_code != 200:
            raise DecisionModelError(
                f"Jev decision model returned HTTP {response.status_code}: {response.text[:200]}"
            )

        try:
            data = response.json()
            action = GateAction(data["action"])
            probs: dict[str, float] = {
                str(k): float(v) for k, v in data.get("calibrated_probabilities", {}).items()
            }
            confidence = float(data["confidence"])
            routes = [str(r) for r in data.get("route_targets", request.candidate_routes)]
            latency_ms = float(data.get("latency_ms", (time.perf_counter() - t0) * 1000.0))
            return DecisionModelOutput(
                action=action,
                route_targets=routes,
                confidence=confidence,
                calibrated_probabilities=probs,
                model_id=str(data.get("model_id", self._config.model_id)),
                model_version=str(data.get("model_version", self._config.model_version)),
                latency_ms=round(latency_ms, 4),
                rationale=str(data.get("rationale", "jev_calibrated_decision")),
            )
        except Exception as exc:
            raise DecisionModelError(f"Invalid Jev decision response payload: {exc}") from exc
