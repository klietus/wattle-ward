"""Google Cloud Storage WORM ArtifactStore implementation (`google-cloud-storage`)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_bytes
from wattle_ward_core.domain.errors import ArtifactIntegrityError

from wattle_ward_gcp._sdk import is_gcp_error_name, require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


def _ref_to_blob_name(ref: str, prefix: str = "cas") -> str:
    if not ref.startswith("sha256:"):
        raise ArtifactIntegrityError(f"Invalid content-addressed ref '{ref}'")
    digest = ref.removeprefix("sha256:")
    if len(digest) != 64:
        raise ArtifactIntegrityError(f"Invalid SHA-256 digest length in '{ref}'")
    return f"{prefix}/{digest[:2]}/{digest}"


class GCSWormArtifactStore:
    """WORM Content-Addressed ArtifactStore backed by Google Cloud Storage (`Bucket Lock`)."""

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
            storage = require_gcp_module(
                "google.cloud.storage", adapter_name="GCSWormArtifactStore"
            )
            client = storage.Client(project=self._config.project_id)
            self._bucket = client.bucket(self._config.gcs_worm_bucket)
        return self._bucket

    def _put_bytes_sync(self, data: bytes) -> str:
        ref = sha256_bytes(data)
        blob = self._bkt().blob(_ref_to_blob_name(ref))
        if blob.exists():
            return ref
        try:
            blob.upload_from_string(
                data,
                content_type="application/octet-stream",
                if_generation_match=0,
            )
        except Exception as exc:
            # Concurrent idempotent write to same immutable SHA-256 key succeeded elsewhere
            if is_gcp_error_name(exc, "PreconditionFailed", "Conflict"):
                return ref
            raise
        return ref

    def _get_bytes_sync(self, ref: str) -> bytes:
        blob = self._bkt().blob(_ref_to_blob_name(ref))
        try:
            raw: bytes = bytes(blob.download_as_bytes())
        except Exception as exc:
            if is_gcp_error_name(exc, "NotFound", "KeyError"):
                raise ArtifactIntegrityError(f"GCS artifact '{ref}' not found") from exc
            raise
        actual = sha256_bytes(raw)
        if actual != ref:
            raise ArtifactIntegrityError(
                f"GCS artifact integrity mismatch for '{ref}': got '{actual}'"
            )
        return raw

    def _exists_sync(self, ref: str) -> bool:
        try:
            blob_name = _ref_to_blob_name(ref)
        except ArtifactIntegrityError:
            return False
        return bool(self._bkt().blob(blob_name).exists())

    async def put_bytes(self, data: bytes) -> str:
        return await asyncio.to_thread(self._put_bytes_sync, data)

    async def put_json(self, data: Any) -> str:
        return await self.put_bytes(canonical_json_bytes(data))

    async def get_bytes(self, ref: str) -> bytes:
        return await asyncio.to_thread(self._get_bytes_sync, ref)

    async def get_json(self, ref: str) -> Any:
        raw = await self.get_bytes(ref)
        return json.loads(raw.decode("utf-8"))

    async def exists(self, ref: str) -> bool:
        return await asyncio.to_thread(self._exists_sync, ref)

    async def verify(self, ref: str) -> bool:
        try:
            await self.get_bytes(ref)
            return True
        except ArtifactIntegrityError:
            return False
