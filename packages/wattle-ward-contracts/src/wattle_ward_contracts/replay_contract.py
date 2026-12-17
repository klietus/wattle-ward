"""Reusable contract test suite for TrafficReplayEngine adapters."""

from __future__ import annotations

from wattle_ward_core.ports.execution import TrafficReplayEngine


class TrafficReplayEngineContractSuite:
    """Subclass and provide a `replay_engine` fixture implementing TrafficReplayEngine."""

    async def test_replay_engine_evaluates_fp_rate_and_latency(
        self, replay_engine: TrafficReplayEngine
    ) -> None:
        result = await replay_engine.evaluate(
            mitigation_artifact='SecRule REQUEST_URI "@rx /evil" "id:1,deny,status:403"',
            corpus_id="default-corpus",
        )
        assert result.corpus_id == "default-corpus"
        assert result.evaluated_requests >= 1
        assert result.false_positives >= 0
        assert 0.0 <= result.false_positive_rate <= 1.0
        assert result.p99_latency_delta_ms >= 0.0
