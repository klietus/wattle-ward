"""Port protocols for multi-platform bug bounty parsing, Step 1 safety classification, and Step 2 extraction."""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from wattle_ward_core.domain.bug_bounty import (
    BountyClassificationResult,
    BountyExtractionCandidate,
    BugBountyPlatform,
    RawBugBountyReport,
    SafetyThreatSignal,
)


@runtime_checkable
class BugBountyPlatformParser(Protocol):
    """Normalizes platform-specific webhook/API payloads into RawBugBountyReport."""

    @property
    def platform(self) -> BugBountyPlatform: ...

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport: ...


@runtime_checkable
class BugBountySafetyClassifier(Protocol):
    """Step 1 quarantined classifier detecting prompt injection, LLM safety hazards, and triage category."""

    @property
    def classifier_id(self) -> str: ...

    async def classify(
        self,
        report: RawBugBountyReport,
        *,
        static_signals: list[SafetyThreatSignal],
    ) -> BountyClassificationResult: ...


@runtime_checkable
class BugBountyExtractor(Protocol):
    """Step 2 unprivileged LLM extractor executed across independent Pass A and Pass B runs."""

    @property
    def extractor_id(self) -> str: ...

    async def extract(
        self,
        report: RawBugBountyReport,
        *,
        pass_id: Literal["pass_a", "pass_b"],
    ) -> BountyExtractionCandidate: ...
