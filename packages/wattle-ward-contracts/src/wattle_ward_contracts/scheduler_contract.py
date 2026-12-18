"""Reusable contract test suite for SchedulerLeaseStore distributed fenced-lease adapters."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from wattle_ward_core.ports.scheduler import SchedulerLeaseStore


class SchedulerLeaseStoreContractSuite:
    """Subclass and provide a `lease_store` fixture implementing SchedulerLeaseStore."""

    async def test_exclusive_lease_fencing_renewal_expiry_and_release(
        self, lease_store: SchedulerLeaseStore
    ) -> None:
        t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)

        # Worker A acquires lease with fence_token >= 1
        lease_a = await lease_store.acquire_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-a",
            ttl_seconds=30.0,
            now=t0,
        )
        assert lease_a is not None
        assert lease_a.holder_id == "worker-a"
        assert lease_a.fence_token >= 1

        # Competing Worker B MUST NOT acquire while lease is live
        blocked_b = await lease_store.acquire_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-b",
            ttl_seconds=30.0,
            now=t0 + timedelta(seconds=10),
        )
        assert blocked_b is None

        # Worker A renews lease with matching fence_token
        renewed_a = await lease_store.renew_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-a",
            fence_token=lease_a.fence_token,
            ttl_seconds=30.0,
            now=t0 + timedelta(seconds=15),
        )
        assert renewed_a is not None
        assert renewed_a.fence_token == lease_a.fence_token
        assert renewed_a.expires_at > lease_a.expires_at

        # Stale fence token cannot renew or release
        assert (
            await lease_store.renew_lease(
                job_id="k8s_topology_poll",
                holder_id="worker-a",
                fence_token=lease_a.fence_token + 99,
                ttl_seconds=30.0,
                now=t0 + timedelta(seconds=20),
            )
            is None
        )
        assert (
            await lease_store.release_lease(
                job_id="k8s_topology_poll",
                holder_id="worker-b",
                fence_token=lease_a.fence_token,
            )
            is False
        )

        # After lease expires, Worker B takes over with strictly incremented fence_token
        t_expired = renewed_a.expires_at + timedelta(seconds=1)
        lease_b = await lease_store.acquire_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-b",
            ttl_seconds=30.0,
            now=t_expired,
        )
        assert lease_b is not None
        assert lease_b.holder_id == "worker-b"
        assert lease_b.fence_token > lease_a.fence_token

        # Listing and inspecting active leases works
        fetched = await lease_store.get_lease("k8s_topology_poll")
        assert fetched is not None and fetched.holder_id == "worker-b"
        assert len(await lease_store.list_leases()) >= 1

        # Clean release allows immediate re-acquisition by Worker A
        released = await lease_store.release_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-b",
            fence_token=lease_b.fence_token,
        )
        assert released is True
        lease_a2 = await lease_store.acquire_lease(
            job_id="k8s_topology_poll",
            holder_id="worker-a",
            ttl_seconds=30.0,
            now=t_expired + timedelta(seconds=2),
        )
        assert lease_a2 is not None
        assert lease_a2.holder_id == "worker-a"
        assert lease_a2.fence_token > lease_b.fence_token
