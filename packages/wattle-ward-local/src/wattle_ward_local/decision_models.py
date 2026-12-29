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

    def _decide_bug_bounty_arbiter(
        self, request: DecisionModelRequest, t0: float
    ) -> DecisionModelOutput:
        """Deterministic calibrated adjudication of Pass A vs. Pass B bug bounty discrepancies."""
        payload = request.event_payload
        raw_a = payload.get("pass_a")
        raw_b = payload.get("pass_b")
        pass_a: dict[str, Any] = raw_a if isinstance(raw_a, dict) else {}
        pass_b: dict[str, Any] = raw_b if isinstance(raw_b, dict) else {}
        raw_discs = payload.get("discrepancies")
        discrepancy_fields = {
            str(d.get("field_name", ""))
            for d in (raw_discs if isinstance(raw_discs, list) else [])
            if isinstance(d, dict)
        }
        cwe_hint = str(payload.get("cwe_hint") or "").strip().upper()
        cve_hint = str(payload.get("cve_hint") or "").strip().upper()
        asset_hint = str(payload.get("asset_identifier") or "").strip().lower()
        sev_hint = payload.get("severity_hint")

        def _score_candidate(cand: dict[str, Any]) -> float:
            score = float(cand.get("confidence", 0.5) or 0.5)
            cand_cwe = str(cand.get("cwe_id") or "").strip().upper()
            cand_cve = str(cand.get("cve_id") or "").strip().upper()
            cand_svc = str(cand.get("affected_service") or "").strip().lower()
            if cwe_hint and cand_cwe == cwe_hint:
                score += 0.18
            if cve_hint and cand_cve == cve_hint:
                score += 0.15
            if asset_hint and cand_svc:
                svc_core = cand_svc.removeprefix("svc-")
                if svc_core and (svc_core in asset_hint or asset_hint in cand_svc):
                    score += 0.18
            if isinstance(sev_hint, (int, float)):
                cand_sev = float(cand.get("cwe_severity", 5.0) or 5.0)
                if abs(cand_sev - float(sev_hint)) <= 1.0:
                    score += 0.12
            return score

        score_a = _score_candidate(pass_a)
        score_b = _score_candidate(pass_b)
        gap = abs(score_a - score_b)

        if gap >= 0.08:
            chosen = "select_pass_a" if score_a > score_b else "select_pass_b"
            other = "select_pass_b" if chosen == "select_pass_a" else "select_pass_a"
            confidence = round(min(0.96, 0.80 + gap * 0.5), 4)
            rem = round(max(0.0, 1.0 - confidence), 4)
            probs = {
                chosen: confidence,
                other: round(rem * 0.4, 4),
                "merge_conservative": round(rem * 0.4, 4),
                "quarantine_for_review": round(rem * 0.2, 4),
            }
            action = GateAction.ROUTE
            rationale = (
                f"bug_bounty_arbiter_{chosen}_higher_alignment"
                f"(score_a={score_a:.2f},score_b={score_b:.2f})"
            )
        elif "affected_service" in discrepancy_fields:
            chosen = "quarantine_for_review"
            confidence = 0.91
            probs = {
                "quarantine_for_review": 0.91,
                "merge_conservative": 0.05,
                "select_pass_a": 0.02,
                "select_pass_b": 0.02,
            }
            action = GateAction.DEFER
            rationale = "bug_bounty_arbiter_ambiguous_affected_service_quarantined"
        else:
            chosen = "merge_conservative"
            confidence = 0.86
            probs = {
                "merge_conservative": 0.86,
                "select_pass_a": 0.06,
                "select_pass_b": 0.06,
                "quarantine_for_review": 0.02,
            }
            action = GateAction.ROUTE
            rationale = "bug_bounty_arbiter_conservative_merge_on_secondary_discrepancy"

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return DecisionModelOutput(
            action=action,
            route_targets=[chosen],
            confidence=confidence,
            calibrated_probabilities=probs,
            model_id=self._model_id,
            model_version=self._model_version,
            latency_ms=round(latency_ms, 4),
            rationale=rationale,
        )

    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput:
        t0 = time.perf_counter()
        if request.feed_id == "bug_bounty_arbiter":
            return self._decide_bug_bounty_arbiter(request, t0)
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
    """Typed configuration for TypeSafe AI's Jev System One API (https://docs.typesafe.ai)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint_url: str = "https://api.typesafe.ai/v1/systemone"
    model_id: str = "jev-latest"
    model_version: str = "systemone"
    api_key: str | None = None
    timeout_ms: int = Field(default=600, ge=10, le=30000)


class JevHTTPDecisionModel:
    """Adapter for TypeSafe AI's Jev non-autoregressive calibrated decision model (`/v1/systemone`).

    Submits event state alongside typed `Choice`, `Noul`, and `Score` question primitives
    evaluated in a single parallel forward pass, returning RLCD-calibrated probabilities.
    """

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

    def _build_system_one_payload(self, request: DecisionModelRequest) -> dict[str, Any]:
        questions: dict[str, Any] = {
            "gate_action": {
                "type": "choice",
                "instructions": (
                    "Select the calibrated ingestion gate action for this security or "
                    "infrastructure feed event."
                ),
                "criteria": {
                    GateAction.ESCALATE.value: (
                        "High-consequence Ring-0, active exploitation, or critical vulnerability "
                        "requiring immediate escalation"
                    ),
                    GateAction.ROUTE.value: (
                        "Valid security, PR, deployment, or control event to route to its "
                        "downstream watcher or enrichment workflow"
                    ),
                    GateAction.DEFER.value: (
                        "Ambiguous or incomplete non-urgent event that can be deferred"
                    ),
                    GateAction.DROP_CALIBRATED.value: (
                        "Confirmed low-signal noise, benign chatter, or non-actionable alert"
                    ),
                },
            },
            "is_valid_signal": {
                "type": "noul",
                "instructions": (
                    "Is this event a valid, actionable security or infrastructure state change?"
                ),
            },
            "consequence_score": {
                "type": "score",
                "instructions": "Rate the operational security consequence of this feed event.",
                "criteria": [
                    "Low consequence",
                    "Medium consequence",
                    "High or critical consequence",
                ],
            },
        }
        if len(request.candidate_routes) > 1:
            questions["route_target"] = {
                "type": "choice",
                "instructions": "Select the best downstream target route for this event.",
                "criteria": {
                    route: f"Route event to {route}" for route in request.candidate_routes
                },
            }

        return {
            "model": self._config.model_id,
            "state": {
                "feed_id": request.feed_id,
                "entity_key": request.entity_key,
                "calibration_version": request.calibration_version,
                "coalesced_count": request.coalesced_count,
                "payload": request.event_payload,
                "context": request.context,
            },
            "questions": questions,
        }

    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"

        body = self._build_system_one_payload(request)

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
                f"Jev System One timed out after {self._config.timeout_ms}ms"
            ) from exc
        except httpx.HTTPError as exc:
            raise DecisionModelError(f"Jev System One transport error: {exc}") from exc

        if response.status_code != 200:
            raise DecisionModelError(
                f"Jev System One returned HTTP {response.status_code}: {response.text[:200]}"
            )

        try:
            data = response.json()
            answers = data["answers"]
            gate_ans = answers["gate_action"]
            action = GateAction(gate_ans["choice"])
            confidence = float(gate_ans["confidence"])
            probs: dict[str, float] = {
                str(k): float(v) for k, v in gate_ans.get("probabilities", {}).items()
            }

            if "route_target" in answers and isinstance(answers["route_target"], dict):
                routes = [str(answers["route_target"]["choice"])]
            elif action == GateAction.DROP_CALIBRATED:
                routes = []
            else:
                routes = list(request.candidate_routes)

            noul_val = answers.get("is_valid_signal", {}).get("noul")
            score_val = answers.get("consequence_score", {}).get("score")
            usage = data.get("usage", {})
            resolved_model = str(data.get("model", self._config.model_id))
            latency_ms = (time.perf_counter() - t0) * 1000.0

            rationale_parts = [f"jev_systemone({resolved_model})"]
            if noul_val is not None:
                rationale_parts.append(f"valid_noul={float(noul_val):.3f}")
            if score_val is not None:
                rationale_parts.append(f"consequence={float(score_val):.2f}")
            if "input_tokens" in usage:
                rationale_parts.append(f"in_tok={int(usage['input_tokens'])}")

            return DecisionModelOutput(
                action=action,
                route_targets=routes,
                confidence=confidence,
                calibrated_probabilities=probs,
                model_id=self._config.model_id,
                model_version=resolved_model,
                latency_ms=round(latency_ms, 4),
                rationale="; ".join(rationale_parts),
            )
        except Exception as exc:
            raise DecisionModelError(f"Invalid Jev System One response payload: {exc}") from exc
