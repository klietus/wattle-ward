"""EnvironmentNode schema — per-application environment lifecycle, blast-radius ring, and staging coordinates."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from wattle_ward_core.domain.enums import EnvironmentKind, ExposureTier, NodeType, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class EnvironmentNode(BaseNode):
    node_type: Literal[NodeType.ENVIRONMENT] = NodeType.ENVIRONMENT
    name: str
    environment_kind: EnvironmentKind = EnvironmentKind.PRODUCTION
    application_id: str | None = None
    tier: TrustRing = TrustRing.RING_2
    exposure_tier: ExposureTier = ExposureTier.INTERNAL_VPC
    compliance_domains: list[str] = Field(default_factory=list)
    active_status: bool = True
    cloud_account_ref: str | None = None
    base_url: str | None = None
    egress_allowlist: list[str] = Field(default_factory=list)
    auth_profile_ref: str | None = None
    regression_health_path: str | None = None
    repro_target_eligible: bool = False

    @model_validator(mode="after")
    def _forbid_production_repro_target(self) -> EnvironmentNode:
        if self.environment_kind == EnvironmentKind.PRODUCTION and self.repro_target_eligible:
            raise ValueError("Production EnvironmentNode can NEVER have repro_target_eligible=True")
        return self
