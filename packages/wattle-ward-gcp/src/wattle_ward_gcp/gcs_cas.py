"""Google Cloud Storage WORM ArtifactStore adapter stub."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.errors import AdapterNotConfiguredError

from wattle_ward_gcp.config import GCPAdapterConfig


class GCSWormArtifactStore:
    """Protocol-compliant Cloud Storage WORM bucket ArtifactStore stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"GCSWormArtifactStore.{op} requires google-cloud-storage wiring for bucket '{self._config.gcs_worm_bucket}'."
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
