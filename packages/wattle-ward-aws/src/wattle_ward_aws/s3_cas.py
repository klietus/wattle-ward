"""Amazon S3 Object Lock ArtifactStore adapter stub."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.errors import AdapterNotConfiguredError

from wattle_ward_aws.config import AWSAdapterConfig


class S3ObjectLockArtifactStore:
    """Protocol-compliant Amazon S3 + Object Lock WORM ArtifactStore stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"S3ObjectLockArtifactStore.{op} requires boto3 wiring for bucket '{self._config.s3_worm_bucket}'."
        )

    async def put_bytes(self, data: bytes) -> str:
        raise self._err("put_bytes")

    async def put_json(self, data: Any) -> str:
        raise self._err("put_json")

    async def get_bytes(self, ref: str) -> bytes:
        raise self._err("get_bytes")

    async def get_json(self, ref: str) -> Any:
        raise self._err("get_json")

    async def exists(self, ref: str) -> bool:
        raise self._err("exists")

    async def verify(self, ref: str) -> bool:
        raise self._err("verify")
