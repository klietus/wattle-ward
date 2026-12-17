"""Reusable contract test suite for ArtifactStore (WORM CAS) adapters."""

from __future__ import annotations

import pytest
from wattle_ward_core.domain.errors import ArtifactIntegrityError
from wattle_ward_core.ports.artifacts import ArtifactStore


class ArtifactStoreContractSuite:
    """Subclass and provide an `artifact_store` pytest fixture implementing ArtifactStore."""

    async def test_put_get_verify_and_idempotency(self, artifact_store: ArtifactStore) -> None:
        raw = b"#!/bin/sh\necho EXPLOIT_OK\n"
        ref1 = await artifact_store.put_bytes(raw)
        ref2 = await artifact_store.put_bytes(raw)
        assert ref1.startswith("sha256:")
        assert ref1 == ref2
        assert await artifact_store.exists(ref1) is True
        assert await artifact_store.verify(ref1) is True
        assert await artifact_store.get_bytes(ref1) == raw

        jref = await artifact_store.put_json({"b": 2, "a": 1})
        assert await artifact_store.get_json(jref) == {"a": 1, "b": 2}

        with pytest.raises(ArtifactIntegrityError):
            await artifact_store.get_bytes("sha256:" + "0" * 64)
