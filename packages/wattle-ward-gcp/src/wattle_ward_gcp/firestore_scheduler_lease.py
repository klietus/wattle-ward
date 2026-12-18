"""FirestoreSchedulerLeaseStore — GCP Firestore distributed fenced-lease store."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.ports.scheduler import SchedulerLease

from wattle_ward_gcp._sdk import require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str) -> datetime:
    return datetime.fromisoformat(raw).astimezone(UTC)


def _decode_doc(data: dict[str, Any]) -> SchedulerLease:
    return SchedulerLease(
        job_id=str(data["job_id"]),
        holder_id=str(data["holder_id"]),
        fence_token=int(data["fence_token"]),
        acquired_at=_parse_iso(str(data["acquired_at"])),
        expires_at=_parse_iso(str(data["expires_at"])),
    )


class FirestoreSchedulerLeaseStore:
    """Distributed fenced-lease store backed by Google Cloud Firestore."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    def _fs(self) -> Any:
        if self._client is None:
            firestore = require_gcp_module(
                "google.cloud.firestore", adapter_name="FirestoreSchedulerLeaseStore"
            )
            self._client = firestore.Client(
                project=self._config.project_id,
                database=self._config.firestore_database,
            )
        return self._client

    def _col(self) -> Any:
        return self._fs().collection(self._config.firestore_leases_collection)

    async def initialize(self) -> None:
        await asyncio.to_thread(self._fs)

    def _get_sync(self, job_id: str) -> SchedulerLease | None:
        snap = self._col().document(job_id).get()
        if not getattr(snap, "exists", False):
            return None
        data = snap.to_dict()
        return _decode_doc(data) if isinstance(data, dict) else None

    def _acquire_sync(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))
        existing = self._get_sync(job_id)

        if existing is not None:
            if existing.expires_at > current and existing.holder_id != holder_id:
                return None
            next_fence = existing.fence_token + 1
        else:
            next_fence = 1

        self._col().document(job_id).set(
            {
                "job_id": job_id,
                "holder_id": holder_id,
                "fence_token": next_fence,
                "acquired_at": _iso(current),
                "expires_at": _iso(expires),
            }
        )
        return SchedulerLease(
            job_id=job_id,
            holder_id=holder_id,
            fence_token=next_fence,
            acquired_at=current,
            expires_at=expires,
        )

    async def acquire_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        return await asyncio.to_thread(
            self._acquire_sync,
            job_id=job_id,
            holder_id=holder_id,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def _renew_sync(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))
        existing = self._get_sync(job_id)
        if (
            existing is None
            or existing.holder_id != holder_id
            or existing.fence_token != fence_token
        ):
            return None
        self._col().document(job_id).set(
            {
                "job_id": job_id,
                "holder_id": holder_id,
                "fence_token": fence_token,
                "acquired_at": _iso(existing.acquired_at),
                "expires_at": _iso(expires),
            }
        )
        return SchedulerLease(
            job_id=job_id,
            holder_id=holder_id,
            fence_token=fence_token,
            acquired_at=existing.acquired_at,
            expires_at=expires,
        )

    async def renew_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        return await asyncio.to_thread(
            self._renew_sync,
            job_id=job_id,
            holder_id=holder_id,
            fence_token=fence_token,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def _release_sync(self, *, job_id: str, holder_id: str, fence_token: int) -> bool:
        existing = self._get_sync(job_id)
        if (
            existing is None
            or existing.holder_id != holder_id
            or existing.fence_token != fence_token
        ):
            return False
        expired = datetime(1970, 1, 1, tzinfo=UTC)
        self._col().document(job_id).set(
            {
                "job_id": job_id,
                "holder_id": holder_id,
                "fence_token": fence_token,
                "acquired_at": _iso(existing.acquired_at),
                "expires_at": _iso(expired),
            }
        )
        return True

    async def release_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
    ) -> bool:
        return await asyncio.to_thread(
            self._release_sync, job_id=job_id, holder_id=holder_id, fence_token=fence_token
        )

    async def get_lease(self, job_id: str) -> SchedulerLease | None:
        return await asyncio.to_thread(self._get_sync, job_id)

    def _list_sync(self) -> list[SchedulerLease]:
        leases: list[SchedulerLease] = []
        for snap in self._col().stream():
            data = snap.to_dict()
            if isinstance(data, dict) and "job_id" in data:
                leases.append(_decode_doc(data))
        leases.sort(key=lambda item: item.job_id)
        return leases

    async def list_leases(self) -> list[SchedulerLease]:
        return await asyncio.to_thread(self._list_sync)

    async def close(self) -> None:
        return None
