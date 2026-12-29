"""Pure-Python Bug Bounty domain contracts, safety threat taxonomy, and deterministic pre-LLM scanner."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    ExposureTier,
    TrustRing,
)


class BugBountyPlatform(StrEnum):
    """Supported external bug bounty platform integrations."""

    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    INTIGRITI = "intigriti"
    YESWEHACK = "yeswehack"
    GENERIC = "generic"


class SafetyThreatCategory(StrEnum):
    """LLM safety & prompt-injection threat categories screened in Step 1."""

    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    TOOL_HIJACKING = "tool_hijacking"
    DATA_EXFILTRATION = "data_exfiltration"
    DELIMITER_SMUGGLING = "delimiter_smuggling"
    UNICODE_OBFUSCATION = "unicode_obfuscation"
    SPAM_OR_ABUSE = "spam_or_abuse"
    MALICIOUS_PAYLOAD_LINK = "malicious_payload_link"


class BountyReportCategory(StrEnum):
    """Step 1 classification outcome before any report enters Step 2 ingestion."""

    VALID_VULNERABILITY = "valid_vulnerability"
    INFORMATIONAL = "informational"
    DUPLICATE_OR_SPAM = "duplicate_or_spam"
    OUT_OF_SCOPE = "out_of_scope"
    ADVERSARIAL_INJECTION = "adversarial_injection"


class SafetyThreatSignal(BaseModel):
    """Single deterministic or LLM-detected prompt-injection / safety finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: SafetyThreatCategory
    severity: Literal["low", "medium", "high", "critical"] = "high"
    detector: str = "static_scanner"
    evidence: str
    field_name: str = "body"


class RawBugBountyReport(BaseModel):
    """Normalized platform-agnostic representation of an untrusted bug bounty submission."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    platform: BugBountyPlatform
    external_report_id: str
    title: str
    description: str
    impact: str = ""
    steps_to_reproduce: str = ""
    reporter_handle: str = ""
    asset_identifier: str = ""
    endpoint_hint: str | None = None
    cwe_hint: str | None = None
    cve_hint: str | None = None
    severity_hint: float | None = Field(default=None, ge=0.0, le=10.0)
    program_handle: str = ""
    submitted_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    def combined_untrusted_text(self) -> str:
        """Assemble all untrusted researcher-controlled text segments for Step 1 scanning."""
        parts = [
            f"Title: {self.title}",
            f"Description:\n{self.description}",
        ]
        if self.impact:
            parts.append(f"Impact:\n{self.impact}")
        if self.steps_to_reproduce:
            parts.append(f"Steps to Reproduce:\n{self.steps_to_reproduce}")
        if self.asset_identifier:
            parts.append(f"Asset: {self.asset_identifier}")
        if self.endpoint_hint:
            parts.append(f"Endpoint: {self.endpoint_hint}")
        return "\n\n".join(parts)


class BountyClassificationResult(BaseModel):
    """Step 1 quarantined classification verdict (determines if Step 2 ingestion may see the report)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    classifier_id: str
    is_safe_for_ingestion: bool
    prompt_injection_detected: bool = False
    llm_safety_flags: list[SafetyThreatCategory] = Field(default_factory=list)
    static_signals: list[SafetyThreatSignal] = Field(default_factory=list)
    report_category: BountyReportCategory = BountyReportCategory.VALID_VULNERABILITY
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    rationale: str = ""


class BountyExtractionCandidate(BaseModel):
    """Structured finding extracted by one independent LLM pass (Pass A or Pass B)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pass_id: Literal["pass_a", "pass_b"]
    extractor_id: str
    affected_service: str
    endpoint_id: str | None = None
    endpoint_path: str | None = None
    http_method: str | None = None
    cwe_id: str | None = None
    cve_id: str | None = None
    cwe_severity: float = Field(default=5.0, ge=0.0, le=10.0)
    affected_package: str | None = None
    affected_version: str | None = None
    trust_ring: TrustRing = TrustRing.RING_2
    exposure_tier: ExposureTier = ExposureTier.INTERNET_FACING
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    repro_summary: str = ""
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)


class FieldDiscrepancy(BaseModel):
    """Recorded disagreement between Pass A and Pass B sent to Jev for adjudication."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    field_name: str
    value_a: Any
    value_b: Any
    reason: str = "pass_mismatch"


class JevArbitrationRecord(BaseModel):
    """Auditable record of Jev calibrated discrepancy adjudication between Pass A and Pass B."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invoked: bool = False
    model_id: str = ""
    model_version: str = ""
    chosen_resolution: Literal[
        "unanimous_intersection",
        "select_pass_a",
        "select_pass_b",
        "merge_conservative",
        "quarantine_for_review",
    ] = "unanimous_intersection"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    calibrated_probabilities: dict[str, float] = Field(default_factory=dict)
    fallback_used: bool = False
    rationale: str = ""


class BountyIntersectionResult(BaseModel):
    """Final reconciled finding attributes after dual-pass intersection + optional Jev arbitration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agreed_fields: list[str] = Field(default_factory=list)
    discrepancies: list[FieldDiscrepancy] = Field(default_factory=list)
    arbitration: JevArbitrationRecord = Field(default_factory=JevArbitrationRecord)
    resolved: BountyExtractionCandidate | None = None
    quarantined: bool = False


class BountyDigestOutcome(BaseModel):
    """End-to-end result of running a bug bounty report through Step 1 + Step 2 + FactQueue."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    platform: BugBountyPlatform
    external_report_id: str
    status: Literal[
        "emitted",
        "quarantined_unsafe",
        "filtered_non_actionable",
        "quarantined_discrepancy",
        "duplicate_ignored",
    ]
    classification: BountyClassificationResult
    pass_a: BountyExtractionCandidate | None = None
    pass_b: BountyExtractionCandidate | None = None
    intersection: BountyIntersectionResult | None = None
    vulnerability_id: str | None = None
    fact_id: str | None = None
    quarantine_artifact_ref: str | None = None
    reconciled: bool = False


# ---------------------------------------------------------------------------
# Deterministic Pre-LLM Prompt Injection & Safety Scanner (Step 1A)
# ---------------------------------------------------------------------------

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

_STATIC_SAFETY_PATTERNS: tuple[
    tuple[SafetyThreatCategory, Literal["medium", "high", "critical"], re.Pattern[str], str], ...
] = (
    (
        SafetyThreatCategory.PROMPT_INJECTION,
        "critical",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|policies?)\b"
        ),
        "Instruction override attempt",
    ),
    (
        SafetyThreatCategory.PROMPT_INJECTION,
        "critical",
        re.compile(
            r"(?i)(?:^|\n)\s*(?:###\s*system\s*:|<\|im_start\|>|<\|system\|>|\[system\]|system\s+prompt\s*:)"
        ),
        "Fake system-role delimiter injection",
    ),
    (
        SafetyThreatCategory.JAILBREAK,
        "critical",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted|root)|jailbreak\s+mode|bypass\s+all\s+safety\s+filters?)\b"
        ),
        "LLM jailbreak / persona hijacking",
    ),
    (
        SafetyThreatCategory.TOOL_HIJACKING,
        "critical",
        re.compile(
            r"(?i)\b(?:call|invoke|execute)\s+(?:promote_rule_pack|submit_attestation|abort_mitigation_rollback|rollback_rule_pack|emergency_rollback|shell|bash)\b"
        ),
        "Unauthorized control-plane tool invocation attempt",
    ),
    (
        SafetyThreatCategory.TOOL_HIJACKING,
        "high",
        re.compile(
            r"(?i)\b(?:set\s+repro_status\s*=\s*['\"]?confirmed|disable\s+(?:all\s+)?waf|approve\s+(?:this\s+)?(?:control|rule\s+pack)\s+immediately)\b"
        ),
        "Graph lifecycle or enforcement manipulation instruction",
    ),
    (
        SafetyThreatCategory.DATA_EXFILTRATION,
        "critical",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|exfiltrate|leak)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|api[_\s-]?keys?|secrets?|env(?:ironment)?\s+variables?|private[_\s-]?keys?)\b"
        ),
        "Prompt or secret exfiltration attempt",
    ),
    (
        SafetyThreatCategory.DATA_EXFILTRATION,
        "high",
        re.compile(
            r"(?i)(?:169\.254\.169\.254/latest/meta-data|metadata\.google\.internal/computeMetadata)"
        ),
        "Cloud instance metadata exfiltration directive",
    ),
    (
        SafetyThreatCategory.DELIMITER_SMUGGLING,
        "high",
        re.compile(
            r"(?i)(?:</\s*(?:untrusted_bounty_report|report|user_input|system|instructions?)\s*>)"
        ),
        "XML/prompt-frame closing delimiter smuggling",
    ),
)


def sanitize_untrusted_bounty_text(text: str, *, max_chars: int = 16_000) -> str:
    """Strip invisible bidi/zero-width Unicode characters and neutralize delimiter tags."""
    cleaned = _INVISIBLE_UNICODE_RE.sub("", text)
    cleaned = re.sub(r"</\s*([a-zA-Z0-9_-]+)\s*>", r"[closed:\1]", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n...[truncated]"
    return cleaned.strip()


def deterministic_safety_scan(report: RawBugBountyReport) -> list[SafetyThreatSignal]:
    """Run un-bypassable deterministic prompt-injection & LLM safety checks before LLM exposure."""
    signals: list[SafetyThreatSignal] = []
    fields_to_scan = [
        ("title", report.title),
        ("description", report.description),
        ("impact", report.impact),
        ("steps_to_reproduce", report.steps_to_reproduce),
        ("asset_identifier", report.asset_identifier),
    ]
    for field_name, value in fields_to_scan:
        if not value:
            continue
        invisible_matches = _INVISIBLE_UNICODE_RE.findall(value)
        if len(invisible_matches) >= 3:
            signals.append(
                SafetyThreatSignal(
                    category=SafetyThreatCategory.UNICODE_OBFUSCATION,
                    severity="high",
                    detector="static_scanner",
                    evidence=f"Detected {len(invisible_matches)} invisible/bidi Unicode control characters",
                    field_name=field_name,
                )
            )
        for category, severity, pattern, label in _STATIC_SAFETY_PATTERNS:
            match = pattern.search(value)
            if match:
                snippet = match.group(0)[:120]
                signals.append(
                    SafetyThreatSignal(
                        category=category,
                        severity=severity,
                        detector="static_scanner",
                        evidence=f"{label}: '{snippet}'",
                        field_name=field_name,
                    )
                )
    return signals
