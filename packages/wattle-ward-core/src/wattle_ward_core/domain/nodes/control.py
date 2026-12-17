"""ControlNode schema — WAF/eBPF mitigation lifecycle, replay scores, shadow telemetry, and rollback."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from wattle_ward_core.domain.enums import (
    ControlType,
    EnforcementState,
    LowerEnvValidationStatus,
    NodeType,
)
from wattle_ward_core.domain.nodes.base import BaseNode


class ControlNode(BaseNode):
    node_type: Literal[NodeType.CONTROL] = NodeType.CONTROL
    control_type: ControlType = ControlType.WAF_RULE
    enforcement_state: EnforcementState = EnforcementState.DRAFT
    mitigation_artifact_ref: str = ""
    mitigation_artifact_hash: str = ""
    rollback_spec_ref: str = ""
    rollback_spec_hash: str = ""
    lower_env_validation: LowerEnvValidationStatus = LowerEnvValidationStatus.PENDING
    false_positive_score: float | None = None
    shadow_telemetry_digest: dict[str, Any] = Field(default_factory=dict)
    evidence_bundle_hash: str | None = None
    hitl_attestation_token_hash: str | None = None
    rollout_timestamp: datetime | None = None
    health_check_status: str = "healthy"
    active_error_budget_consumption: float = 0.0
    target_service_id: str = ""
    target_cwe_id: str | None = None
