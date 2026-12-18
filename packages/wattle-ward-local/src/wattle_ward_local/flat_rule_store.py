"""FlatFileRuleSetProvider — flat-directory JSON RuleSetProvider with atomic pointer swaps."""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_bytes
from wattle_ward_core.domain.enums import RulePackState
from wattle_ward_core.domain.errors import ArtifactIntegrityError, ConcurrencyConflictError
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePackPointer,
    RulePackProposal,
)


def _safe_segment(raw: str) -> str:
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        raise ValueError(f"Unsafe flat-storage identifier '{raw}'")
    return raw


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _pointer_etag(pointer: RulePackPointer) -> str:
    payload = pointer.model_dump(mode="json")
    payload.pop("etag", None)
    return sha256_bytes(canonical_json_bytes(payload))


class FlatFileRuleSetProvider:
    """Flat-storage RuleSetProvider storing versioned packs, proposals, and pointers as JSON.

    Directory layout:
    - `<base_dir>/packs/<pack_id>/v<version>.json`  (immutable versioned manifests)
    - `<base_dir>/pointers/<pack_id>.json`          (atomic active/shadow pointer)
    - `<base_dir>/proposals/<proposal_id>.json`     (proposal metadata + validation reports)
    """

    provider_id: str = "local_flat"

    def __init__(self, base_dir: str | Path) -> None:
        self._root = Path(base_dir)
        self._packs_dir = self._root / "packs"
        self._pointers_dir = self._root / "pointers"
        self._proposals_dir = self._root / "proposals"
        self._lock = asyncio.Lock()

    def _pack_path(self, pack_id: str, version: int) -> Path:
        return self._packs_dir / _safe_segment(pack_id) / f"v{version}.json"

    def _pointer_path(self, pack_id: str) -> Path:
        return self._pointers_dir / f"{_safe_segment(pack_id)}.json"

    def _proposal_path(self, proposal_id: str) -> Path:
        return self._proposals_dir / f"{_safe_segment(proposal_id)}.json"

    def _read_pack_sync(self, pack_id: str, version: int) -> RulePackManifest | None:
        path = self._pack_path(pack_id, version)
        if not path.exists():
            return None
        manifest = RulePackManifest.model_validate_json(path.read_bytes())
        expected_hash = manifest.compute_content_hash()
        if manifest.content_hash and manifest.content_hash != expected_hash:
            raise ArtifactIntegrityError(
                f"Rule pack '{pack_id}@v{version}' integrity mismatch: "
                f"expected '{manifest.content_hash}', got '{expected_hash}'"
            )
        return manifest

    def _read_pointer_sync(self, pack_id: str) -> RulePackPointer | None:
        path = self._pointer_path(pack_id)
        if not path.exists():
            return None
        return RulePackPointer.model_validate_json(path.read_bytes())

    async def list_packs(self) -> list[RulePackPointer]:
        def _scan() -> list[RulePackPointer]:
            if not self._pointers_dir.exists():
                return []
            pointers: list[RulePackPointer] = []
            for path in sorted(self._pointers_dir.glob("*.json")):
                pointers.append(RulePackPointer.model_validate_json(path.read_bytes()))
            return pointers

        return await asyncio.to_thread(_scan)

    async def get_pointer(self, pack_id: str) -> RulePackPointer | None:
        return await asyncio.to_thread(self._read_pointer_sync, pack_id)

    async def get_pack_version(self, pack_id: str, version: int) -> RulePackManifest | None:
        return await asyncio.to_thread(self._read_pack_sync, pack_id, version)

    async def get_active_packs(self) -> list[RulePackManifest]:
        pointers = await self.list_packs()
        manifests: list[RulePackManifest] = []
        for ptr in pointers:
            if ptr.active_version is not None:
                manifest = await self.get_pack_version(ptr.pack_id, ptr.active_version)
                if manifest is not None:
                    manifests.append(manifest)
        return manifests

    async def get_shadow_packs(self) -> list[RulePackManifest]:
        pointers = await self.list_packs()
        manifests: list[RulePackManifest] = []
        for ptr in pointers:
            if ptr.shadow_version is not None:
                manifest = await self.get_pack_version(ptr.pack_id, ptr.shadow_version)
                if manifest is not None:
                    manifests.append(manifest)
        return manifests

    async def save_pack_version(self, manifest: RulePackManifest) -> RulePackManifest:
        stamped = manifest if manifest.content_hash else manifest.with_computed_hash()
        path = self._pack_path(stamped.pack_id, stamped.version)

        async with self._lock:

            def _write() -> RulePackManifest:
                if path.exists():
                    existing = self._read_pack_sync(stamped.pack_id, stamped.version)
                    if existing is not None and existing.content_hash == stamped.content_hash:
                        return existing
                    raise ConcurrencyConflictError(
                        f"Immutable rule pack version '{stamped.pack_id}@v{stamped.version}' "
                        f"already exists with different content hash"
                    )
                data = canonical_json_bytes(stamped.model_dump(mode="json"))
                _atomic_write_bytes(path, data)
                return stamped

            return await asyncio.to_thread(_write)

    async def save_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        path = self._proposal_path(proposal.proposal_id)

        async with self._lock:

            def _write() -> RulePackProposal:
                data = canonical_json_bytes(proposal.model_dump(mode="json"))
                _atomic_write_bytes(path, data)
                return proposal

            return await asyncio.to_thread(_write)

    async def update_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        return await self.save_proposal(proposal)

    async def get_proposal(self, proposal_id: str) -> RulePackProposal | None:
        path = self._proposal_path(proposal_id)

        def _read() -> RulePackProposal | None:
            if not path.exists():
                return None
            return RulePackProposal.model_validate_json(path.read_bytes())

        return await asyncio.to_thread(_read)

    async def list_proposals(
        self,
        *,
        pack_id: str | None = None,
        state: RulePackState | None = None,
    ) -> list[RulePackProposal]:
        def _scan() -> list[RulePackProposal]:
            if not self._proposals_dir.exists():
                return []
            results: list[RulePackProposal] = []
            for path in sorted(self._proposals_dir.glob("*.json")):
                prop = RulePackProposal.model_validate_json(path.read_bytes())
                if pack_id is not None and prop.pack_id != pack_id:
                    continue
                if state is not None and prop.state != state:
                    continue
                results.append(prop)
            results.sort(key=lambda item: item.created_at, reverse=True)
            return results

        return await asyncio.to_thread(_scan)

    async def commit_pointer(
        self,
        pointer: RulePackPointer,
        *,
        expected_etag: str | None = None,
    ) -> RulePackPointer:
        path = self._pointer_path(pointer.pack_id)

        async with self._lock:

            def _swap() -> RulePackPointer:
                existing = self._read_pointer_sync(pointer.pack_id)
                if expected_etag is None:
                    if existing is not None:
                        raise ConcurrencyConflictError(
                            f"Rule pack pointer '{pointer.pack_id}' already exists "
                            f"(etag={existing.etag})"
                        )
                else:
                    if existing is None or existing.etag != expected_etag:
                        raise ConcurrencyConflictError(
                            f"Rule pack pointer '{pointer.pack_id}' etag mismatch: "
                            f"expected '{expected_etag}', actual '{existing.etag if existing else None}'"
                        )

                new_etag = _pointer_etag(pointer)
                committed = pointer.model_copy(update={"etag": new_etag})
                data = canonical_json_bytes(committed.model_dump(mode="json"))
                _atomic_write_bytes(path, data)
                return committed

            return await asyncio.to_thread(_swap)
