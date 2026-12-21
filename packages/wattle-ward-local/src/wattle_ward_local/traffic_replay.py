"""HTTPTrafficReplayEngine — real anonymized HTTP/NDJSON corpus replay for FP & latency gating."""

from __future__ import annotations

import asyncio
import json
import math
import time
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.canonical import sha256_bytes
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.verification import ReplayResult


class ReplayCorpusRequest(BaseModel):
    """Single anonymized historical production HTTP request entry for replay validation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str = "GET"
    path: str = "/healthz"
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    expected_status: int = 200
    baseline_latency_ms: float = Field(default=1.0, ge=0.0)


class HTTPTrafficReplayConfig(BaseModel):
    """Configuration for live HTTP corpus replay against a staging/shadow edge target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_base_url: str = "http://127.0.0.1:8080"
    corpus_dir: str | None = None
    timeout_s: float = Field(default=5.0, ge=0.1, le=60.0)
    concurrency: int = Field(default=16, ge=1, le=256)
    mitigation_header_name: str = "X-Wattle-Candidate-Rule-Hash"
    blocked_status_codes: tuple[int, ...] = (403, 406, 429)
    allow_default_healthz_fallback: bool = False


def _p99(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    idx = (len(ordered) - 1) * 0.99
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo)


class HTTPTrafficReplayEngine:
    """Replays anonymized HTTP/NDJSON request corpora against a shadow/staging edge target.

    Computes empirical:
    - `false_positives` (benign corpus requests unexpectedly blocked or errored)
    - `false_positive_rate` (evaluated against the `<= 0.0001%` mitigation promotion gate)
    - `p99_latency_delta_ms` relative to recorded baseline p99 latency
    """

    def __init__(
        self,
        config: HTTPTrafficReplayConfig | None = None,
        *,
        inline_corpus: list[ReplayCorpusRequest] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or HTTPTrafficReplayConfig()
        self._inline_corpus = list(inline_corpus) if inline_corpus is not None else None
        self._transport = transport

    def _load_corpus(self, corpus_id: str) -> list[ReplayCorpusRequest]:
        if self._inline_corpus is not None:
            if not self._inline_corpus:
                raise WattleWardError(f"Inline replay corpus '{corpus_id}' is empty")
            return list(self._inline_corpus)

        if self._config.corpus_dir:
            base = Path(self._config.corpus_dir)
            ndjson_path = base / f"{corpus_id}.ndjson"
            json_path = base / f"{corpus_id}.json"
            if ndjson_path.is_file():
                items: list[ReplayCorpusRequest] = []
                for line in ndjson_path.read_text(encoding="utf-8").splitlines():
                    stripped = line.strip()
                    if stripped:
                        items.append(ReplayCorpusRequest.model_validate_json(stripped))
                if items:
                    return items
            if json_path.is_file():
                raw: Any = json.loads(json_path.read_text(encoding="utf-8"))
                if isinstance(raw, list) and raw:
                    return [ReplayCorpusRequest.model_validate(entry) for entry in raw]
            raise WattleWardError(
                f"Replay corpus '{corpus_id}' not found or empty in '{self._config.corpus_dir}'; "
                "refusing to fail open on missing historical traffic corpus"
            )

        if self._config.allow_default_healthz_fallback:
            return [ReplayCorpusRequest(method="GET", path="/healthz", expected_status=200)]

        raise WattleWardError(
            f"No replay corpus configured for '{corpus_id}' (set corpus_dir or inline_corpus); "
            "refusing to fail open"
        )

    async def evaluate(
        self,
        *,
        mitigation_artifact: str,
        corpus_id: str,
    ) -> ReplayResult:
        corpus = self._load_corpus(corpus_id)
        rule_hash = sha256_bytes(mitigation_artifact.encode("utf-8"))
        base_url = self._config.target_base_url.rstrip("/")
        blocked_codes = set(self._config.blocked_status_codes)
        sem = asyncio.Semaphore(self._config.concurrency)

        async with httpx.AsyncClient(
            timeout=self._config.timeout_s,
            transport=self._transport,
        ) as client:

            async def _replay_one(req: ReplayCorpusRequest) -> tuple[bool, float, float]:
                url = f"{base_url}/{req.path.lstrip('/')}"
                headers = dict(req.headers)
                headers[self._config.mitigation_header_name] = rule_hash
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        resp = await client.request(
                            req.method.upper(),
                            url,
                            headers=headers,
                            content=req.body.encode("utf-8") if req.body is not None else None,
                        )
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        was_benign = req.expected_status not in blocked_codes
                        unexpectedly_blocked = was_benign and (
                            resp.status_code in blocked_codes or resp.status_code >= 500
                        )
                        return unexpectedly_blocked, latency_ms, req.baseline_latency_ms
                    except Exception:
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        return True, latency_ms, req.baseline_latency_ms

            outcomes = await asyncio.gather(*(_replay_one(r) for r in corpus))

        evaluated = len(outcomes)
        false_positives = sum(1 for is_fp, _, _ in outcomes if is_fp)
        observed_latencies = [lat for _, lat, _ in outcomes]
        baseline_latencies = [base_lat for _, _, base_lat in outcomes]
        p99_delta = max(0.0, _p99(observed_latencies) - _p99(baseline_latencies))

        return ReplayResult(
            corpus_id=corpus_id,
            evaluated_requests=evaluated,
            false_positives=false_positives,
            false_positive_rate=false_positives / evaluated,
            p99_latency_delta_ms=round(p99_delta, 3),
        )
