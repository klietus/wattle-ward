"""Reusable contract test suite for FactQueue (partitioned causal FIFO queue) adapters."""

from __future__ import annotations

from wattle_ward_core.domain.enums import FactType, NodeType, RolloutState
from wattle_ward_core.domain.facts import DeploymentFactPayload, FactEnvelope
from wattle_ward_core.ports.facts import FactQueue


class FactQueueContractSuite:
    """Subclass and provide a `fact_queue` fixture implementing FactQueue."""

    async def test_fifo_ordering_exclusivity_dedup_and_dlq(self, fact_queue: FactQueue) -> None:
        f1 = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="d-1",
            ordering_key="app:checkout",
            subject_node_id="dep:1",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:checkout",
                environment_id="env:stg",
                rollout_state=RolloutState.CANARY,
            ),
        ).with_computed_hash()
        f2 = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="d-2",
            ordering_key="app:checkout",
            subject_node_id="dep:1",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:checkout",
                environment_id="env:prod",
                rollout_state=RolloutState.PROD_100,
            ),
        ).with_computed_hash()
        f3_other_app = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="d-3",
            ordering_key="app:billing",
            subject_node_id="dep:2",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:billing",
                environment_id="env:billing-prod",
                rollout_state=RolloutState.PROD_100,
            ),
        ).with_computed_hash()

        r1 = await fact_queue.enqueue(f1)
        assert r1.deduplicated is False
        # Exact duplicate delivery_id is deduplicated
        r1_dup = await fact_queue.enqueue(f1)
        assert r1_dup.deduplicated is True

        await fact_queue.enqueue(f2)
        await fact_queue.enqueue(f3_other_app)

        # Leasing up to 5 items returns at most 1 per ordering_key: f1 (checkout) & f3 (billing), NEVER f2 before f1 ack!
        batch1 = await fact_queue.lease_next(consumer_id="worker-1", max_items=5)
        leased_ids = {item.fact.fact_id for item in batch1}
        assert leased_ids == {f1.fact_id, f3_other_app.fact_id}
        assert f2.fact_id not in leased_ids

        # Ack f1 -> now f2 becomes eligible in strict FIFO order
        lease_f1 = next(x for x in batch1 if x.fact.fact_id == f1.fact_id)
        lease_f3 = next(x for x in batch1 if x.fact.fact_id == f3_other_app.fact_id)
        await fact_queue.ack(lease_f1.lease_id)

        # Nack f3 to DLQ
        await fact_queue.nack(lease_f3.lease_id, reason="poison_payload", dead_letter=True)
        dlq = await fact_queue.list_dead_letters()
        assert len(dlq) == 1
        assert dlq[0].fact.fact_id == f3_other_app.fact_id

        # Next lease gets f2
        batch2 = await fact_queue.lease_next(consumer_id="worker-1", max_items=5)
        assert len(batch2) == 1
        assert batch2[0].fact.fact_id == f2.fact_id
        await fact_queue.ack(batch2[0].lease_id)

        depth = await fact_queue.depth()
        assert depth["pending"] == 0
        assert depth["in_flight"] == 0
        assert depth["dead_lettered"] == 1
