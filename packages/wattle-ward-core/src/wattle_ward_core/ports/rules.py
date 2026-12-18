"""RuleSetProvider port interface — flat-storage versioned, proposable, promotable, rollbackable rule packs."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.enums import RulePackState
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePackPointer,
    RulePackProposal,
)


@runtime_checkable
class RuleSetProvider(Protocol):
    """Flat-storage rule set provider port (Local flat JSON/YAML, AWS S3, GCP GCS)."""

    provider_id: str

    async def list_packs(self) -> list[RulePackPointer]: ...

    async def get_pointer(self, pack_id: str) -> RulePackPointer | None: ...

    async def get_pack_version(self, pack_id: str, version: int) -> RulePackManifest | None: ...

    async def get_active_packs(self) -> list[RulePackManifest]: ...

    async def get_shadow_packs(self) -> list[RulePackManifest]: ...

    async def save_pack_version(self, manifest: RulePackManifest) -> RulePackManifest: ...

    async def save_proposal(self, proposal: RulePackProposal) -> RulePackProposal: ...

    async def update_proposal(self, proposal: RulePackProposal) -> RulePackProposal: ...

    async def get_proposal(self, proposal_id: str) -> RulePackProposal | None: ...

    async def list_proposals(
        self,
        *,
        pack_id: str | None = None,
        state: RulePackState | None = None,
    ) -> list[RulePackProposal]: ...

    async def commit_pointer(
        self,
        pointer: RulePackPointer,
        *,
        expected_etag: str | None = None,
    ) -> RulePackPointer: ...
