"""Amazon S3 + Object Lock WORM ArtifactStore implementation."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_bytes
from wattle_ward_core.domain.errors import ArtifactIntegrityError

from wattle_ward_aws._sdk import is_aws_error_code, require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


def _ref_to_key(ref: str, prefix: str = "cas") -> tuple[str, str]:
    if not ref.startswith("sha256:"):
        raise ArtifactIntegrityError(f"Invalid content-addressed ref '{ref}'")
    digest = ref.removeprefix("sha256:")
    if len(digest) != 64:
        raise ArtifactIntegrityError(f"Invalid SHA-256 digest length in '{ref}'")
    return digest, f"{prefix}/{digest[:2]}/{digest}"


class S3ObjectLockArtifactStore:
    """WORM Content-Addressed ArtifactStore backed by Amazon S3 + Object Lock (`boto3`)."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
        object_lock_retention_days: int = 0,
    ) -> None:
        self._config = config
        self._client = client
        self._retention_days = object_lock_retention_days

    def _s3(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "s3",
                region=self._config.region,
                adapter_name="S3ObjectLockArtifactStore",
            )
        return self._client

    def _object_exists_sync(self, key: str) -> bool:
        try:
            self._s3().head_object(Bucket=self._config.s3_worm_bucket, Key=key)
            return True
        except Exception as exc:
            if is_aws_error_code(exc, "404", "NoSuchKey", "NotFound"):
                return False
            raise

    def _put_bytes_sync(self, data: bytes) -> str:
        ref = sha256_bytes(data)
        _, key = _ref_to_key(ref)
        if self._object_exists_sync(key):
            return ref

        checksum_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
        kwargs: dict[str, Any] = {
            "Bucket": self._config.s3_worm_bucket,
            "Key": key,
            "Body": data,
            "ChecksumSHA256": checksum_b64,
            "ContentType": "application/octet-stream",
        }
        if self._retention_days > 0:
            kwargs["ObjectLockMode"] = "COMPLIANCE"
            kwargs["ObjectLockRetainUntilDate"] = datetime.now(UTC) + timedelta(
                days=self._retention_days
            )
        self._s3().put_object(**kwargs)
        return ref

    def _get_bytes_sync(self, ref: str) -> bytes:
        _, key = _ref_to_key(ref)
        try:
            resp = self._s3().get_object(Bucket=self._config.s3_worm_bucket, Key=key)
        except Exception as exc:
            if is_aws_error_code(exc, "404", "NoSuchKey", "NotFound"):
                raise ArtifactIntegrityError(f"S3 artifact '{ref}' not found") from exc
            raise
        body = resp["Body"]
        raw: bytes = body.read() if hasattr(body, "read") else bytes(body)
        actual = sha256_bytes(raw)
        if actual != ref:
            raise ArtifactIntegrityError(
                f"S3 artifact integrity mismatch for '{ref}': got '{actual}'"
            )
        return raw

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
        try:
            _, key = _ref_to_key(ref)
        except ArtifactIntegrityError:
            return False
        return await asyncio.to_thread(self._object_exists_sync, key)

    async def verify(self, ref: str) -> bool:
        try:
            await self.get_bytes(ref)
            return True
        except ArtifactIntegrityError:
            return False
