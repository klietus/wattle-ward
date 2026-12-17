"""Deterministic Reasoning Traces ('Check My Work') models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import uuid6
from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import NodeType


class SymbolTraceEntry(BaseModel):
    """Exact symbol and edge attributes observed during a deterministic evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_type: NodeType
    node_id: str
    edge_via: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class ReasoningTrace(BaseModel):
    """Auditable, cryptographically hashed reasoning trace for automated decisions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: str = Field(default_factory=lambda: f"dec-{uuid6.uuid7().hex[:12]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    verdict: str
    subject_node_id: str
    symbol_trace: list[SymbolTraceEntry] = Field(default_factory=list)
    triggering_event_hash: str | None = None
    rationale: dict[str, Any] = Field(default_factory=dict)
    deterministic_proof_ref: str = ""

    def with_computed_proof(self) -> ReasoningTrace:
        payload = self.model_dump(mode="python", exclude={"deterministic_proof_ref"})
        return self.model_copy(update={"deterministic_proof_ref": sha256_canonical(payload)})
