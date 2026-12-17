"""Reusable contract test suites for GateStateStore and CalibratedDecisionModel (Jev)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from wattle_ward_core.domain.ingestion import DecisionModelRequest
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore


class GateStateStoreContractSuite:
    """Subclass and provide a `gate_state_store` fixture implementing GateStateStore."""

    async def test_semantic_dedup_ttl(self, gate_state_store: GateStateStore) -> None:
        t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
        assert (
            await gate_state_store.check_and_record_semantic_dedup(
                feed_id="cve",
                entity_key="CVE-2026-1",
                payload_hash="sha256:111",
                now=t0,
                ttl_seconds=60,
            )
            is True
        )
        assert (
            await gate_state_store.check_and_record_semantic_dedup(
                feed_id="cve",
                entity_key="CVE-2026-1",
                payload_hash="sha256:111",
                now=t0 + timedelta(seconds=30),
                ttl_seconds=60,
            )
            is False
        )
        # After TTL expiry, same payload is accepted again
        assert (
            await gate_state_store.check_and_record_semantic_dedup(
                feed_id="cve",
                entity_key="CVE-2026-1",
                payload_hash="sha256:111",
                now=t0 + timedelta(seconds=61),
                ttl_seconds=60,
            )
            is True
        )

    async def test_debounce_coalesce_and_metrics(self, gate_state_store: GateStateStore) -> None:
        t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
        b1 = await gate_state_store.upsert_debounce_bucket(
            feed_id="github_pr",
            entity_key="repo#42",
            delivery_id="d1",
            payload={"commit_sha": "aaa"},
            now=t0,
            window_ms=5000,
            max_wait_ms=10000,
        )
        assert b1.event_count == 1

        b2 = await gate_state_store.upsert_debounce_bucket(
            feed_id="github_pr",
            entity_key="repo#42",
            delivery_id="d2",
            payload={"commit_sha": "bbb"},
            now=t0 + timedelta(seconds=2),
            window_ms=5000,
            max_wait_ms=10000,
        )
        assert b2.event_count == 2
        assert b2.merged_payload["commit_sha"] == "bbb"

        assert await gate_state_store.pop_due_debounce_buckets(now=t0 + timedelta(seconds=3)) == []
        flushed = await gate_state_store.pop_due_debounce_buckets(now=t0 + timedelta(seconds=8))
        assert len(flushed) == 1
        assert flushed[0].event_count == 2

        await gate_state_store.increment_metric("github_pr", "total", 2)
        await gate_state_store.increment_metric("github_pr", "coalesced", 1)
        snap = await gate_state_store.get_metrics("github_pr")
        assert snap.total == 2
        assert snap.coalesced == 1


class CalibratedDecisionModelContractSuite:
    """Subclass and provide a `decision_model` fixture implementing CalibratedDecisionModel."""

    async def test_calibrated_decision_output_invariants(
        self, decision_model: CalibratedDecisionModel
    ) -> None:
        req = DecisionModelRequest(
            feed_id="cve_findings",
            entity_key="CVE-2026-9999",
            calibration_version="v1",
            event_payload={"cve_id": "CVE-2026-9999", "cwe_severity": 9.1},
            candidate_routes=["workflow:enrichment"],
        )
        out = await decision_model.decide(req)
        assert out.model_id == decision_model.model_id
        assert out.model_version == decision_model.model_version
        assert 0.0 <= out.confidence <= 1.0
        assert out.latency_ms >= 0.0
        if out.calibrated_probabilities:
            total = sum(out.calibrated_probabilities.values())
            assert abs(total - 1.0) < 0.05
