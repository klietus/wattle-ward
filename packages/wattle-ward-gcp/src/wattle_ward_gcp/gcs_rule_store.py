"""GCSRuleSetProvider — flat-blob versioned RuleSetProvider backed by Google Cloud Storage."""

from __future__ import annotations

import asyncio
from typing import Any

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_bytes
from wattle_ward_core.domain.enums import RulePackState
from wattle_ward_core.domain.errors import ArtifactIntegrityError, ConcurrencyConflictError
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePackPointer,
    RulePackProposal,
)

from wattle_ward_gcp._sdk import is_gcp_error_name, require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


def _pointer_etag(pointer: RulePackPointer) -> str:
    payload = pointer.model_dump(mode="json")
    payload.pop("etag", None)
    return sha256_bytes(canonical_json_bytes(payload))


class GCSRuleSetProvider:
    """Flat-storage RuleSetProvider backed by Google Cloud Storage flat blobs."""

    provider_id: str = "gcp_gcs"

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        bucket: Any | None = None,
    ) -> None:
        self._config = config
        self._bucket = bucket

    def _bkt(self) -> Any:
        if self._bucket is None:
            storage = require_gcp_module("google.cloud.storage", adapter_name="GCSRuleSetProvider")
            client = storage.Client(project=self._config.project_id)
            self._bucket = client.bucket(self._config.gcs_worm_bucket)
        return self._bucket

    def _prefix(self) -> str:
        return self._config.gcs_rules_prefix.strip("/")

    def _pack_blob_name(self, pack_id: str, version: int) -> str:
        return f"{self._prefix()}/packs/{pack_id}/v{version}.json"

    def _pointer_blob_name(self, pack_id: str) -> str:
        return f"{self._prefix()}/pointers/{pack_id}.json"

    def _proposal_blob_name(self, proposal_id: str) -> str:
        return f"{self._prefix()}/proposals/{proposal_id}.json"

    def _download_sync(self, blob_name: str) -> bytes | None:
        blob = self._bkt().blob(blob_name)
        try:
            return bytes(blob.download_as_bytes())
        except Exception as exc:
            if is_gcp_error_name(exc, "NotFound", "KeyError"):
                return None
            raise

    def _list_blobs_sync(self, prefix: str) -> list[Any]:
        return sorted(self._bkt().list_blobs(prefix=prefix), key=lambda b: str(b.name))

    def _list_packs_sync(self) -> list[RulePackPointer]:
        pointers: list[RulePackPointer] = []
        for blob in self._list_blobs_sync(f"{self._prefix()}/pointers/"):
            if not str(blob.name).endswith(".json"):
                continue
            raw = bytes(blob.download_as_bytes())
            pointers.append(RulePackPointer.model_validate_json(raw))
        return pointers

    async def list_packs(self) -> list[RulePackPointer]:
        return await asyncio.to_thread(self._list_packs_sync)

    def _get_pointer_sync(self, pack_id: str) -> RulePackPointer | None:
        raw = self._download_sync(self._pointer_blob_name(pack_id))
        if raw is None:
            return None
        return RulePackPointer.model_validate_json(raw)

    async def get_pointer(self, pack_id: str) -> RulePackPointer | None:
        return await asyncio.to_thread(self._get_pointer_sync, pack_id)

    def _get_pack_version_sync(self, pack_id: str, version: int) -> RulePackManifest | None:
        raw = self._download_sync(self._pack_blob_name(pack_id, version))
        if raw is None:
            return None
        manifest = RulePackManifest.model_validate_json(raw)
        expected = manifest.compute_content_hash()
        if manifest.content_hash and manifest.content_hash != expected:
            raise ArtifactIntegrityError(
                f"GCS rule pack '{pack_id}@v{version}' integrity mismatch: "
                f"expected '{manifest.content_hash}', got '{expected}'"
            )
        return manifest

    async def get_pack_version(self, pack_id: str, version: int) -> RulePackManifest | None:
        return await asyncio.to_thread(self._get_pack_version_sync, pack_id, version)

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

    def _save_pack_version_sync(self, manifest: RulePackManifest) -> RulePackManifest:
        stamped = manifest if manifest.content_hash else manifest.with_computed_hash()
        blob_name = self._pack_blob_name(stamped.pack_id, stamped.version)
        existing_raw = self._download_sync(blob_name)
        if existing_raw is not None:
            existing = RulePackManifest.model_validate_json(existing_raw)
            if existing.content_hash == stamped.content_hash:
                return existing
            raise ConcurrencyConflictError(
                f"GCS rule pack '{stamped.pack_id}@v{stamped.version}' already exists "
                f"with different content hash"
            )
        data = canonical_json_bytes(stamped.model_dump(mode="json"))
        blob = self._bkt().blob(blob_name)
        blob.upload_from_string(data, content_type="application/json")
        return stamped

    async def save_pack_version(self, manifest: RulePackManifest) -> RulePackManifest:
        return await asyncio.to_thread(self._save_pack_version_sync, manifest)

    def _save_proposal_sync(self, proposal: RulePackProposal) -> RulePackProposal:
        data = canonical_json_bytes(proposal.model_dump(mode="json"))
        blob = self._bkt().blob(self._proposal_blob_name(proposal.proposal_id))
        blob.upload_from_string(data, content_type="application/json")
        return proposal

    async def save_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        return await asyncio.to_thread(self._save_proposal_sync, proposal)

    async def update_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        return await self.save_proposal(proposal)

    def _get_proposal_sync(self, proposal_id: str) -> RulePackProposal | None:
        raw = self._download_sync(self._proposal_blob_name(proposal_id))
        if raw is None:
            return None
        return RulePackProposal.model_validate_json(raw)

    async def get_proposal(self, proposal_id: str) -> RulePackProposal | None:
        return await asyncio.to_thread(self._get_proposal_sync, proposal_id)

    def _list_proposals_sync(
        self, *, pack_id: str | None, state: RulePackState | None
    ) -> list[RulePackProposal]:
        results: list[RulePackProposal] = []
        for blob in self._list_blobs_sync(f"{self._prefix()}/proposals/"):
            if not str(blob.name).endswith(".json"):
                continue
            prop = RulePackProposal.model_validate_json(bytes(blob.download_as_bytes()))
            if pack_id is not None and prop.pack_id != pack_id:
                continue
            if state is not None and prop.state != state:
                continue
            results.append(prop)
        results.sort(key=lambda item: item.created_at, reverse=True)
        return results

    async def list_proposals(
        self,
        *,
        pack_id: str | None = None,
        state: RulePackState | None = None,
    ) -> list[RulePackProposal]:
        return await asyncio.to_thread(self._list_proposals_sync, pack_id=pack_id, state=state)

    def _commit_pointer_sync(
        self, pointer: RulePackPointer, *, expected_etag: str | None
    ) -> RulePackPointer:
        existing = self._get_pointer_sync(pointer.pack_id)
        if expected_etag is None:
            if existing is not None:
                raise ConcurrencyConflictError(
                    f"GCS rule pack pointer '{pointer.pack_id}' already exists"
                )
        else:
            if existing is None or existing.etag != expected_etag:
                raise ConcurrencyConflictError(
                    f"GCS rule pack pointer '{pointer.pack_id}' etag mismatch: "
                    f"expected '{expected_etag}', actual '{existing.etag if existing else None}'"
                )

        new_etag = _pointer_etag(pointer)
        committed = pointer.model_copy(update={"etag": new_etag})
        data = canonical_json_bytes(committed.model_dump(mode="json"))
        blob = self._bkt().blob(self._pointer_blob_name(pointer.pack_id))
        try:
            blob.upload_from_string(data, content_type="application/json")
        except Exception as exc:
            if is_gcp_error_name(exc, "PreconditionFailed", "Conflict"):
                raise ConcurrencyConflictError(
                    f"GCS conditional write failed for pointer '{pointer.pack_id}'"
                ) from exc
            raise
        return committed

    async def commit_pointer(
        self,
        pointer: RulePackPointer,
        *,
        expected_etag: str | None = None,
    ) -> RulePackPointer:
        return await asyncio.to_thread(
            self._commit_pointer_sync, pointer, expected_etag=expected_etag
        )
