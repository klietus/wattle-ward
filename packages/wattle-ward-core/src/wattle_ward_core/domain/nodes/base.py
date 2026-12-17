"""Base immutable node envelope for all Symbolic Graph node types."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import VOLATILE_NODE_FIELDS, sha256_canonical
from wattle_ward_core.domain.enums import NodeType


class BaseNode(BaseModel):
    """Shared envelope inherited by all 12 domain node schemas."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: str
    node_type: NodeType
    schema_version: int = 1
    version: int = 1
    state_version_hash: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    extensions: dict[str, Any] = Field(default_factory=dict)

    def with_computed_hash(self) -> BaseNode:
        """Return a copy with deterministic `state_version_hash` populated."""
        digest = compute_state_version_hash(self)
        return self.model_copy(update={"state_version_hash": digest})


def compute_state_version_hash(node: BaseNode) -> str:
    """Compute a deterministic SHA-256 hash over semantic node fields only."""
    payload = node.model_dump(mode="python", exclude=set(VOLATILE_NODE_FIELDS))
    return sha256_canonical(payload)
