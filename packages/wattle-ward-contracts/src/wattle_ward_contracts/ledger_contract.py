"""Reusable contract test suite for LedgerStore adapters."""

from __future__ import annotations

from wattle_ward_core.domain.enums import GateAction, MutatorPrincipal, NodeType
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import (
    AttestationChallenge,
    AttestationSubject,
    RollbackReceipt,
)
from wattle_ward_core.domain.ingestion import GateDecision
from wattle_ward_core.domain.traces import ReasoningTrace
from wattle_ward_core.ports.ledger import LedgerStore


class LedgerStoreContractSuite:
    """Subclass and provide a `ledger_store` pytest fixture implementing LedgerStore."""

    async def test_event_outbox_and_replay_tracking(self, ledger_store: LedgerStore) -> None:
        event = StateChangeEvent(
            node_id="vuln:1",
            node_type=NodeType.VULNERABILITY,
            mutator=MutatorPrincipal.INTAKE_AGENT,
            operation="create",
            changed_fields=["repro_status"],
            state_version_hash="sha256:abc",
            published=False,
        )
        await ledger_store.append_event(event)
        unpublished = await ledger_store.list_unpublished_events()
        assert any(e.event_id == event.event_id for e in unpublished)

        await ledger_store.mark_event_published(event.event_id)
        unpublished_after = await ledger_store.list_unpublished_events()
        assert all(e.event_id != event.event_id for e in unpublished_after)
        assert len(await ledger_store.list_events(node_id="vuln:1")) == 1

    async def test_traces_idempotency_nonces_and_audits(self, ledger_store: LedgerStore) -> None:
        trace = ReasoningTrace(verdict="P1_HIGH", subject_node_id="vuln:1").with_computed_proof()
        await ledger_store.append_trace(trace)
        loaded = await ledger_store.get_trace(trace.decision_id)
        assert loaded is not None
        assert loaded.deterministic_proof_ref == trace.deterministic_proof_ref

        assert await ledger_store.record_webhook_delivery("github", "del-1") is True
        assert await ledger_store.record_webhook_delivery("github", "del-1") is False

        assert await ledger_store.record_workflow_dispatch("n1", "h1", "sub1") is True
        assert await ledger_store.record_workflow_dispatch("n1", "h1", "sub1") is False

        challenge = AttestationChallenge(
            challenge_nonce="nonce-123",
            subject=AttestationSubject(
                vuln_id="v1",
                control_id="c1",
                bundle_hash="sha256:b",
                mitigation_artifact_hash="sha256:m",
                rollback_spec_hash="sha256:r",
                control_state_version_hash="sha256:s",
                challenge_nonce="nonce-123",
            ),
            issued_at=100,
            expires_at=200,
            signing_payload_b64="abc",
        )
        await ledger_store.store_challenge(challenge)
        first = await ledger_store.consume_challenge("nonce-123")
        second = await ledger_store.consume_challenge("nonce-123")
        assert first is not None and first.challenge_nonce == "nonce-123"
        assert second is None

        receipt = RollbackReceipt(
            control_id="c1",
            rollback_spec_hash="sha256:r",
            reason="spike",
            trigger_source="circuit_breaker",
            duration_ms=4.2,
            within_slo=True,
        )
        await ledger_store.append_rollback_audit(receipt)
        assert len(await ledger_store.list_rollback_audits(control_id="c1")) == 1

        gate_dec = GateDecision(
            feed_id="cve_findings",
            external_delivery_id="d1",
            entity_key="CVE-2026-0001",
            action=GateAction.ROUTE,
            calibration_version="v1",
        )
        await ledger_store.append_gate_decision(gate_dec)
        assert len(await ledger_store.list_gate_decisions(feed_id="cve_findings")) == 1
