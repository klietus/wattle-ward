"""ArtifactStore port interface — WORM Content-Addressed Storage (`sha256:...`)."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class ArtifactStore(Protocol):
    """WORM content-addressed blob storage port (Local CAS, S3 Object Lock, GCS WORM)."""

    async def put_bytes(self, data: bytes) -> str:
        """Persist bytes immutably and return `sha256:<digest>` reference."""
        ...

    async def put_json(self, data: Any) -> str:
        """Serialize via canonical JSON, persist immutably, and return `sha256:<digest>`."""
        ...

    async def get_bytes(self, ref: str) -> bytes:
        """Fetch bytes and verify SHA-256 integrity, raising ArtifactIntegrityError on mismatch."""
        ...

    async def get_json(self, ref: str) -> Any:
        """Fetch JSON artifact with SHA-256 verification."""
        ...

    async def exists(self, ref: str) -> bool: ...

    async def verify(self, ref: str) -> bool: ...
