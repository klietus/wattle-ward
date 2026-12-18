"""S3RuleSetProvider — flat-key versioned RuleSetProvider backed by Amazon S3 (`boto3`)."""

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

from wattle_ward_aws._sdk import is_aws_error_code, require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


def _pointer_etag(pointer: RulePackPointer) -> str:
    payload = pointer.model_dump(mode="json")
    payload.pop("etag", None)
    return sha256_bytes(canonical_json_bytes(payload))


def _read_body(resp: dict[str, Any]) -> bytes:
    body = resp["Body"]
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    return bytes(body.read())


class S3RuleSetProvider:
    """Flat-storage RuleSetProvider backed by Amazon S3 flat keys with ETag optimistic locks."""

    provider_id: str = "aws_s3"

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    def _s3(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "s3",
                region=self._config.region,
                adapter_name="S3RuleSetProvider",
            )
        return self._client

    def _prefix(self) -> str:
        return self._config.s3_rules_prefix.strip("/")

    def _pack_key(self, pack_id: str, version: int) -> str:
        return f"{self._prefix()}/packs/{pack_id}/v{version}.json"

    def _pointer_key(self, pack_id: str) -> str:
        return f"{self._prefix()}/pointers/{pack_id}.json"

    def _proposal_key(self, proposal_id: str) -> str:
        return f"{self._prefix()}/proposals/{proposal_id}.json"

    def _get_object_bytes_sync(self, key: str) -> bytes | None:
        try:
            resp = self._s3().get_object(Bucket=self._config.s3_worm_bucket, Key=key)
            return _read_body(resp)
        except Exception as exc:
            if is_aws_error_code(exc, "404", "NoSuchKey", "NotFound"):
                return None
            raise

    def _list_keys_sync(self, prefix: str) -> list[str]:
        resp: dict[str, Any] = self._s3().list_objects_v2(
            Bucket=self._config.s3_worm_bucket, Prefix=prefix
        )
        return sorted(str(item["Key"]) for item in resp.get("Contents", []) if item.get("Key"))

    def _list_packs_sync(self) -> list[RulePackPointer]:
        keys = self._list_keys_sync(f"{self._prefix()}/pointers/")
        pointers: list[RulePackPointer] = []
        for key in keys:
            if not key.endswith(".json"):
                continue
            raw = self._get_object_bytes_sync(key)
            if raw is not None:
                pointers.append(RulePackPointer.model_validate_json(raw))
        return pointers

    async def list_packs(self) -> list[RulePackPointer]:
        return await asyncio.to_thread(self._list_packs_sync)

    def _get_pointer_sync(self, pack_id: str) -> RulePackPointer | None:
        raw = self._get_object_bytes_sync(self._pointer_key(pack_id))
        if raw is None:
            return None
        return RulePackPointer.model_validate_json(raw)

    async def get_pointer(self, pack_id: str) -> RulePackPointer | None:
        return await asyncio.to_thread(self._get_pointer_sync, pack_id)

    def _get_pack_version_sync(self, pack_id: str, version: int) -> RulePackManifest | None:
        raw = self._get_object_bytes_sync(self._pack_key(pack_id, version))
        if raw is None:
            return None
        manifest = RulePackManifest.model_validate_json(raw)
        expected = manifest.compute_content_hash()
        if manifest.content_hash and manifest.content_hash != expected:
            raise ArtifactIntegrityError(
                f"S3 rule pack '{pack_id}@v{version}' integrity mismatch: "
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
        key = self._pack_key(stamped.pack_id, stamped.version)
        existing_raw = self._get_object_bytes_sync(key)
        if existing_raw is not None:
            existing = RulePackManifest.model_validate_json(existing_raw)
            if existing.content_hash == stamped.content_hash:
                return existing
            raise ConcurrencyConflictError(
                f"S3 rule pack '{stamped.pack_id}@v{stamped.version}' already exists "
                f"with different content hash"
            )
        data = canonical_json_bytes(stamped.model_dump(mode="json"))
        self._s3().put_object(
            Bucket=self._config.s3_worm_bucket,
            Key=key,
            Body=data,
            ContentType="application/json",
        )
        return stamped

    async def save_pack_version(self, manifest: RulePackManifest) -> RulePackManifest:
        return await asyncio.to_thread(self._save_pack_version_sync, manifest)

    def _save_proposal_sync(self, proposal: RulePackProposal) -> RulePackProposal:
        data = canonical_json_bytes(proposal.model_dump(mode="json"))
        self._s3().put_object(
            Bucket=self._config.s3_worm_bucket,
            Key=self._proposal_key(proposal.proposal_id),
            Body=data,
            ContentType="application/json",
        )
        return proposal

    async def save_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        return await asyncio.to_thread(self._save_proposal_sync, proposal)

    async def update_proposal(self, proposal: RulePackProposal) -> RulePackProposal:
        return await self.save_proposal(proposal)

    def _get_proposal_sync(self, proposal_id: str) -> RulePackProposal | None:
        raw = self._get_object_bytes_sync(self._proposal_key(proposal_id))
        if raw is None:
            return None
        return RulePackProposal.model_validate_json(raw)

    async def get_proposal(self, proposal_id: str) -> RulePackProposal | None:
        return await asyncio.to_thread(self._get_proposal_sync, proposal_id)

    def _list_proposals_sync(
        self, *, pack_id: str | None, state: RulePackState | None
    ) -> list[RulePackProposal]:
        keys = self._list_keys_sync(f"{self._prefix()}/proposals/")
        results: list[RulePackProposal] = []
        for key in keys:
            if not key.endswith(".json"):
                continue
            raw = self._get_object_bytes_sync(key)
            if raw is None:
                continue
            prop = RulePackProposal.model_validate_json(raw)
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
                    f"S3 rule pack pointer '{pointer.pack_id}' already exists"
                )
        else:
            if existing is None or existing.etag != expected_etag:
                raise ConcurrencyConflictError(
                    f"S3 rule pack pointer '{pointer.pack_id}' etag mismatch: "
                    f"expected '{expected_etag}', actual '{existing.etag if existing else None}'"
                )

        new_etag = _pointer_etag(pointer)
        committed = pointer.model_copy(update={"etag": new_etag})
        data = canonical_json_bytes(committed.model_dump(mode="json"))
        try:
            self._s3().put_object(
                Bucket=self._config.s3_worm_bucket,
                Key=self._pointer_key(pointer.pack_id),
                Body=data,
                ContentType="application/json",
            )
        except Exception as exc:
            if is_aws_error_code(exc, "412", "PreconditionFailed", "ConditionalRequestConflict"):
                raise ConcurrencyConflictError(
                    f"S3 conditional write failed for pointer '{pointer.pack_id}'"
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
