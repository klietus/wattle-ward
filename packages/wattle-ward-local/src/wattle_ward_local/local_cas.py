"""LocalCASArtifactStore — immutable WORM filesystem Content-Addressed Storage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_bytes
from wattle_ward_core.domain.errors import ArtifactIntegrityError


class LocalCASArtifactStore:
    """Stores immutable blobs under `<root>/sha256/<prefix>/<digest>` with read verification."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir)
        self._root.mkdir(parents=True, exist_ok=True)

    def _path_for_ref(self, ref: str) -> tuple[str, Path]:
        if not ref.startswith("sha256:") or len(ref) != 71:
            raise ArtifactIntegrityError(f"Invalid CAS reference format: '{ref}'")
        hex_digest = ref.split(":", 1)[1]
        return hex_digest, self._root / "sha256" / hex_digest[:2] / hex_digest

    async def put_bytes(self, data: bytes) -> str:
        ref = sha256_bytes(data)
        _, path = self._path_for_ref(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            existing = path.read_bytes()
            if existing != data:
                raise ArtifactIntegrityError(f"Hash collision or tamper detected for {ref}")
            return ref
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(path)
        return ref

    async def put_json(self, data: Any) -> str:
        return await self.put_bytes(canonical_json_bytes(data))

    async def get_bytes(self, ref: str) -> bytes:
        _, path = self._path_for_ref(ref)
        if not path.exists():
            raise ArtifactIntegrityError(f"Artifact '{ref}' not found in CAS")
        data = path.read_bytes()
        actual = sha256_bytes(data)
        if actual != ref:
            raise ArtifactIntegrityError(
                f"Artifact integrity check failed for '{ref}' (computed '{actual}')"
            )
        return data

    async def get_json(self, ref: str) -> Any:
        data = await self.get_bytes(ref)
        return json.loads(data.decode("utf-8"))

    async def exists(self, ref: str) -> bool:
        try:
            _, path = self._path_for_ref(ref)
        except ArtifactIntegrityError:
            return False
        return path.exists()

    async def verify(self, ref: str) -> bool:
        try:
            await self.get_bytes(ref)
            return True
        except ArtifactIntegrityError:
            return False
