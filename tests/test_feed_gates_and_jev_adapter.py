"""Calibrated Feed Decision Gate & JevHTTPDecisionModel adapter tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from wattle_ward_core.domain.enums import DebounceMode, GateAction
from wattle_ward_core.domain.ingestion import (
    DebouncePolicy,
    FeedEventEnvelope,
    FeedGateCalibration,
)
from wattle_ward_core.ingestion.gate import FeedDecisionGateEngine
from wattle_ward_local.decision_models import (
    DeterministicRuleDecisionModel,
    JevDecisionModelConfig,
    JevHTTPDecisionModel,
)
from wattle_ward_local.sqlite_gate_state import SQLiteGateStateStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


async def test_feed_gate_validate_dedup_debounce_and_safety_bypass(tmp_path: Path) -> None:
    db = SharedSQLiteDatabase(tmp_path / "gate.db")
    ledger = SQLiteLedgerStore(db)
    gate_state = SQLiteGateStateStore(db)
    await ledger.initialize()
    await gate_state.initialize()

    cal = FeedGateCalibration(
        feed_id="github_pr",
        calibration_version="gh-v2",
        max_event_age_seconds=300,
        dedup_ttl_seconds=120,
        debounce=DebouncePolicy(mode=DebounceMode.COALESCE, window_ms=5000, max_wait_ms=10000),
        default_route_targets=["watcher:github_pr"],
        required_payload_fields=["repo", "pr_number"],
        bypass_predicates={"trust_ring": ["ring_0"], "status": ["merged"]},
    )
    gate = FeedDecisionGateEngine(
        gate_state=gate_state,
        ledger=ledger,
        decision_model=DeterministicRuleDecisionModel(),
        calibrations={"github_pr": cal},
    )

    t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    try:
        # 1. Validation failure (missing required field + stale timestamp)
        bad = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-bad",
                entity_key="org/repo#1",
                event_time=t0 - timedelta(seconds=600),
                payload={"repo": "org/repo"},
            ),
            now=t0,
        )
        assert bad.action == GateAction.REJECT
        assert len(bad.validation_errors) == 2

        # 2. Rapid commits coalesce inside debounce window
        d1 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-1",
                entity_key="org/repo#42",
                event_time=t0,
                payload={"repo": "org/repo", "pr_number": 42, "commit_sha": "aaa"},
            ),
            now=t0,
        )
        assert d1.action == GateAction.COALESCE
        assert d1.coalesced_count == 1

        # Exact delivery duplicate rejected
        d1_dup = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-1",
                entity_key="org/repo#42",
                event_time=t0,
                payload={"repo": "org/repo", "pr_number": 42, "commit_sha": "aaa"},
            ),
            now=t0 + timedelta(seconds=1),
        )
        assert d1_dup.action == GateAction.DROP_DUPLICATE
        assert d1_dup.override_reason == "exact_delivery_dedup"

        # Semantic duplicate with new delivery ID rejected within TTL
        d1_sem = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-1-sem",
                entity_key="org/repo#42",
                event_time=t0,
                payload={"repo": "org/repo", "pr_number": 42, "commit_sha": "aaa"},
            ),
            now=t0 + timedelta(seconds=1),
        )
        assert d1_sem.action == GateAction.DROP_DUPLICATE
        assert d1_sem.override_reason == "semantic_payload_dedup"

        # New commit on same PR coalesces into same bucket
        d2 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-2",
                entity_key="org/repo#42",
                event_time=t0 + timedelta(seconds=2),
                payload={"repo": "org/repo", "pr_number": 42, "commit_sha": "bbb"},
            ),
            now=t0 + timedelta(seconds=2),
        )
        assert d2.action == GateAction.COALESCE
        assert d2.coalesced_count == 2
        assert d2.coalesced_payload["commit_sha"] == "bbb"

        # Safety-critical bypass (merged PR) skips debounce immediately!
        merged = await gate.ingest(
            FeedEventEnvelope(
                feed_id="github_pr",
                external_delivery_id="d-merged",
                entity_key="org/repo#99",
                event_time=t0 + timedelta(seconds=3),
                payload={"repo": "org/repo", "pr_number": 99, "status": "merged"},
            ),
            now=t0 + timedelta(seconds=3),
        )
        assert merged.action in {GateAction.ROUTE, GateAction.ESCALATE}
        assert merged.override_reason == "safety_bypass_immediate"

        # Flush settled debounce bucket after quiet window
        flushed = await gate.flush_due_debounces(now=t0 + timedelta(seconds=8))
        assert len(flushed) == 1
        assert flushed[0].action == GateAction.ROUTE
        assert flushed[0].coalesced_count == 2
        assert flushed[0].coalesced_payload["commit_sha"] == "bbb"

        metrics = await gate.get_metrics("github_pr")
        assert metrics.rejected == 1
        assert metrics.dropped_duplicate == 2
        assert metrics.coalesced == 2
        assert metrics.bypassed == 1
        assert metrics.routed == 2
    finally:
        await db.close()


async def test_jev_http_adapter_failsafe_and_confidence_overrides(tmp_path: Path) -> None:
    db = SharedSQLiteDatabase(tmp_path / "jev.db")
    ledger = SQLiteLedgerStore(db)
    gate_state = SQLiteGateStateStore(db)
    await ledger.initialize()
    await gate_state.initialize()

    responses: list[httpx.Response | Exception] = [
        # 1. Low-confidence DROP from Jev System One should be overridden to fallback ROUTE
        httpx.Response(
            200,
            json={
                "model": "jev-1.16.0",
                "answers": {
                    "gate_action": {
                        "type": "choice",
                        "choice": "drop_calibrated",
                        "confidence": 0.62,
                        "probabilities": {"drop_calibrated": 0.62, "route": 0.38},
                    },
                    "is_valid_signal": {"type": "noul", "noul": 0.41},
                    "consequence_score": {"type": "score", "score": 0.55, "confidence": 0.70},
                },
                "usage": {"input_tokens": 96, "output_tokens": 18},
            },
        ),
        # 2. High-confidence DROP on Ring-0 bypass MUST be overridden to ESCALATE
        httpx.Response(
            200,
            json={
                "model": "jev-1.16.0",
                "answers": {
                    "gate_action": {
                        "type": "choice",
                        "choice": "drop_calibrated",
                        "confidence": 0.99,
                        "probabilities": {"drop_calibrated": 0.99, "route": 0.01},
                    },
                    "is_valid_signal": {"type": "noul", "noul": 0.02},
                },
            },
        ),
        # 3. Model timeout MUST fail safe to ROUTE (never silently drop!)
        httpx.ReadTimeout("timeout"),
        # 4. HTTP 503 MUST fail safe
        httpx.Response(503, text="overloaded"),
    ]

    def _mock_transport(_req: httpx.Request) -> httpx.Response:
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    jev_model = JevHTTPDecisionModel(
        JevDecisionModelConfig(
            endpoint_url="https://api.typesafe.ai/v1/systemone",
            api_key="test-key",
            timeout_ms=100,
        ),
        transport=httpx.MockTransport(_mock_transport),
    )

    cal = FeedGateCalibration(
        feed_id="cve_findings",
        confidence_floor=0.75,
        allow_drop_below=0.90,
        fallback_action=GateAction.ROUTE,
        default_route_targets=["service:intake"],
        bypass_predicates={"trust_ring": ["ring_0"]},
    )
    gate = FeedDecisionGateEngine(
        gate_state=gate_state,
        ledger=ledger,
        decision_model=jev_model,
        calibrations={"cve_findings": cal},
    )

    try:
        # Case 1: Low-confidence drop blocked by deterministic allow_drop_below floor
        r1 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="j1",
                entity_key="CVE-1",
                payload={"cve_id": "CVE-1"},
            )
        )
        assert r1.action == GateAction.ROUTE
        assert r1.override_reason is not None and "drop_blocked" in r1.override_reason

        # Case 2: Ring-0 safety bypass overrides Jev drop to ESCALATE
        r2 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="j2",
                entity_key="CVE-2",
                payload={"cve_id": "CVE-2", "trust_ring": "ring_0"},
            )
        )
        assert r2.action == GateAction.ESCALATE
        assert r2.override_reason == "safety_bypass_override"

        # Case 3: Timeout fails safe
        r3 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="j3",
                entity_key="CVE-3",
                payload={"cve_id": "CVE-3"},
            )
        )
        assert r3.action == GateAction.ROUTE
        assert r3.override_reason is not None and "model_error_failsafe" in r3.override_reason

        # Case 4: HTTP 503 fails safe
        r4 = await gate.ingest(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="j4",
                entity_key="CVE-4",
                payload={"cve_id": "CVE-4"},
            )
        )
        assert r4.action == GateAction.ROUTE
        metrics = await gate.get_metrics("cve_findings")
        assert metrics.model_fallback_count == 2
        assert len(await ledger.list_gate_decisions(feed_id="cve_findings")) == 4
    finally:
        await db.close()
