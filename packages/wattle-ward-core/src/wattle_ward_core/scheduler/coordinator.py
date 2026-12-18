"""DistributedWorkerCoordinator — fenced-lease scheduler & role-based scaled worker runner."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import uuid6

from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.scheduler import PollingWatcher, SchedulerLeaseStore
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

WorkerRole = Literal["reconciler", "pollers", "maintenance"]
JobHandler = Callable[[], Awaitable[int]]


@dataclass(frozen=True)
class ScheduledJobSpec:
    """Declarative schedule specification for a background worker job."""

    job_id: str
    role: WorkerRole
    interval_seconds: float = 30.0
    lease_ttl_seconds: float = 60.0
    singleton: bool = True
    description: str = ""


@dataclass(frozen=True)
class JobRunResult:
    """Structured outcome of a single scheduled job execution attempt."""

    job_id: str
    worker_id: str
    status: Literal["executed", "skipped_lease_held", "skipped_not_due", "error"]
    fence_token: int | None = None
    items_processed: int = 0
    duration_ms: float = 0.0
    error: str | None = None
    executed_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "worker_id": self.worker_id,
            "status": self.status,
            "fence_token": self.fence_token,
            "items_processed": self.items_processed,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "executed_at": self.executed_at.isoformat(),
        }


class DistributedWorkerCoordinator:
    """Coordinates periodic polling, maintenance, and horizontal FIFO reconciliation across N workers.

    - Singleton jobs (`singleton=True`, e.g., `k8s_topology_poll`, `repo_advisory_poll`,
      `debounce_flusher`, `outbox_replay`) acquire a fenced lease in `SchedulerLeaseStore`
      so exactly one worker replica runs them at a time with automatic failover on crash.
    - Horizontal jobs (`singleton=False`, e.g., `fact_reconciler_drain`) run concurrently on
      every worker replica in that role, letting `FactQueue` distribute `ordering_key` partitions.
    """

    def __init__(
        self,
        *,
        lease_store: SchedulerLeaseStore,
        fact_queue: FactQueue,
        worker_id: str | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._leases = lease_store
        self._fact_queue = fact_queue
        self._worker_id = worker_id or f"worker-{uuid6.uuid7().hex[:12]}"
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()
        self._jobs: dict[str, tuple[ScheduledJobSpec, JobHandler]] = {}
        self._last_run_at: dict[str, datetime] = {}

    @property
    def worker_id(self) -> str:
        return self._worker_id

    def register_job(self, spec: ScheduledJobSpec, handler: JobHandler) -> None:
        self._jobs[spec.job_id] = (spec, handler)

    def register_polling_watcher(
        self,
        watcher: PollingWatcher,
        *,
        interval_seconds: float | None = None,
        lease_ttl_seconds: float | None = None,
    ) -> ScheduledJobSpec:
        """Wrap any zero-touch PollingWatcher into a singleton leased job emitting to FactQueue."""
        interval = (
            interval_seconds if interval_seconds is not None else watcher.default_interval_seconds
        )
        ttl = lease_ttl_seconds if lease_ttl_seconds is not None else max(interval * 1.5, 30.0)
        spec = ScheduledJobSpec(
            job_id=f"poll:{watcher.watcher_id}",
            role="pollers",
            interval_seconds=interval,
            lease_ttl_seconds=ttl,
            singleton=True,
            description=f"Zero-touch out-of-band polling watcher '{watcher.watcher_id}'",
        )

        async def _poll_and_enqueue() -> int:
            facts = await watcher.poll()
            enqueued = 0
            for fact in facts:
                stamped = fact if fact.fact_hash else fact.with_computed_hash()
                receipt = await self._fact_queue.enqueue(stamped)
                if not receipt.deduplicated:
                    enqueued += 1
                    self._telemetry.metrics.increment(
                        MetricNames.WATCHER_FACTS_EMITTED_TOTAL,
                        tags={
                            "watcher_id": watcher.watcher_id,
                            "fact_type": stamped.fact_type.value,
                        },
                    )
            return enqueued

        self.register_job(spec, _poll_and_enqueue)
        return spec

    def list_jobs(self) -> list[ScheduledJobSpec]:
        return [spec for spec, _ in self._jobs.values()]

    async def run_job_once(
        self,
        job_id: str,
        *,
        force: bool = False,
        now: datetime | None = None,
        release_on_complete: bool = False,
    ) -> JobRunResult:
        """Execute a single registered job respecting its interval and distributed lease."""
        if job_id not in self._jobs:
            raise KeyError(f"Scheduled job '{job_id}' is not registered")

        spec, handler = self._jobs[job_id]
        current = now or datetime.now(UTC)

        if not force:
            last = self._last_run_at.get(job_id)
            if last is not None and (current - last).total_seconds() < spec.interval_seconds:
                return JobRunResult(
                    job_id=job_id,
                    worker_id=self._worker_id,
                    status="skipped_not_due",
                    executed_at=current,
                )

        fence_token: int | None = None
        if spec.singleton:
            lease = await self._leases.acquire_lease(
                job_id=job_id,
                holder_id=self._worker_id,
                ttl_seconds=spec.lease_ttl_seconds,
                now=current,
            )
            if lease is None:
                self._telemetry.metrics.increment(
                    MetricNames.SCHEDULER_LEASE_SKIPPED_TOTAL,
                    tags={"job_id": job_id},
                )
                return JobRunResult(
                    job_id=job_id,
                    worker_id=self._worker_id,
                    status="skipped_lease_held",
                    executed_at=current,
                )
            fence_token = lease.fence_token
            self._telemetry.metrics.increment(
                MetricNames.SCHEDULER_LEASE_ACQUIRED_TOTAL,
                tags={"job_id": job_id},
            )

        t0 = time.perf_counter()
        outcome = "ok"
        try:
            with self._telemetry.start_span(
                "scheduler.job",
                attributes={"job_id": job_id, "worker_id": self._worker_id, "role": spec.role},
            ):
                processed = await handler()
            self._last_run_at[job_id] = current
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self._telemetry.metrics.increment(
                MetricNames.SCHEDULER_RUNS_TOTAL,
                tags={"job_id": job_id, "outcome": outcome},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.SCHEDULER_JOB_DURATION_MS,
                duration_ms,
                tags={"job_id": job_id},
            )
            return JobRunResult(
                job_id=job_id,
                worker_id=self._worker_id,
                status="executed",
                fence_token=fence_token,
                items_processed=processed,
                duration_ms=duration_ms,
                executed_at=current,
            )
        except Exception as exc:
            outcome = "error"
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self._telemetry.metrics.increment(
                MetricNames.SCHEDULER_RUNS_TOTAL,
                tags={"job_id": job_id, "outcome": outcome},
            )
            return JobRunResult(
                job_id=job_id,
                worker_id=self._worker_id,
                status="error",
                fence_token=fence_token,
                duration_ms=duration_ms,
                error=f"{type(exc).__name__}: {exc}",
                executed_at=current,
            )
        finally:
            if spec.singleton and release_on_complete and fence_token is not None:
                await self._leases.release_lease(
                    job_id=job_id,
                    holder_id=self._worker_id,
                    fence_token=fence_token,
                )

    async def tick(
        self,
        *,
        roles: set[str] | None = None,
        force: bool = False,
        now: datetime | None = None,
    ) -> list[JobRunResult]:
        """Run one scheduler pass across all jobs enabled for `roles` (None or {'all'} runs all)."""
        active_roles = None if not roles or "all" in roles else roles
        current = now or datetime.now(UTC)
        results: list[JobRunResult] = []
        for job_id, (spec, _) in list(self._jobs.items()):
            if active_roles is not None and spec.role not in active_roles:
                continue
            res = await self.run_job_once(job_id, force=force, now=current)
            results.append(res)
        return results

    async def get_status(self) -> dict[str, Any]:
        """Return registered jobs, local last-run timestamps, and distributed leases."""
        leases = await self._leases.list_leases()
        return {
            "worker_id": self._worker_id,
            "jobs": [
                {
                    "job_id": spec.job_id,
                    "role": spec.role,
                    "interval_seconds": spec.interval_seconds,
                    "lease_ttl_seconds": spec.lease_ttl_seconds,
                    "singleton": spec.singleton,
                    "description": spec.description,
                    "last_run_at": (
                        self._last_run_at[spec.job_id].isoformat()
                        if spec.job_id in self._last_run_at
                        else None
                    ),
                }
                for spec, _ in self._jobs.values()
            ],
            "active_leases": [
                {
                    "job_id": lease.job_id,
                    "holder_id": lease.holder_id,
                    "fence_token": lease.fence_token,
                    "acquired_at": lease.acquired_at.isoformat(),
                    "expires_at": lease.expires_at.isoformat(),
                }
                for lease in leases
            ],
        }
