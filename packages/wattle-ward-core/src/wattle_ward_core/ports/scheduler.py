"""Scheduler & PollingWatcher ports — distributed fenced leases for scaled-out cloud workers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.facts import FactEnvelope


@dataclass(frozen=True)
class SchedulerLease:
    """Distributed exclusive lease for a scheduled job with monotonic fencing token."""

    job_id: str
    holder_id: str
    fence_token: int
    acquired_at: datetime
    expires_at: datetime


@runtime_checkable
class SchedulerLeaseStore(Protocol):
    """Distributed fenced-lease port preventing duplicate polling storms across scaled workers.

    Implemented by SQLite (local), DynamoDB conditional writes (AWS), and Firestore transactions (GCP).
    """

    async def initialize(self) -> None: ...

    async def acquire_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None: ...

    async def renew_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None: ...

    async def release_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
    ) -> bool: ...

    async def get_lease(self, job_id: str) -> SchedulerLease | None: ...

    async def list_leases(self) -> list[SchedulerLease]: ...

    async def close(self) -> None: ...


@runtime_checkable
class PollingWatcher(Protocol):
    """Zero-touch out-of-band polling watcher that emits immutable FactEnvelopes."""

    @property
    def watcher_id(self) -> str: ...

    @property
    def default_interval_seconds(self) -> float: ...

    async def poll(self) -> list[FactEnvelope]: ...
