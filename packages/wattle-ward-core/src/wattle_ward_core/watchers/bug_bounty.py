"""Multi-platform Bug Bounty Watcher with Step 1 Prompt-Injection Gate, Dual-Pass Intersection & Jev Arbiter.

Preserves all Neuro-Symbolic & AST boundary invariants:
- Pure Python (`pydantic` + `uuid6` + stdlib ONLY) — zero GraphStore/SymbolicGraphService/domain.nodes imports.
- Step 1 (Deterministic Scanner + Quarantined Safety Classifier) ALWAYS runs BEFORE Step 2 (Dual-Pass LLM
  Extraction) so adversarial prompt-injection reports NEVER reach the ingestion LLM context.
- Step 2 runs two independent extraction passes (Pass A & Pass B), computes their deterministic field
  intersection, and delegates any discrepancies to the calibrated decision model (Jev) for adjudication.
- Emits strictly typed `VULNERABILITY_OBSERVED` (`source_type=bounty`) facts onto the causal FIFO `FactQueue`.
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING, Any

import uuid6

from wattle_ward_core.domain.bug_bounty import (
    BountyClassificationResult,
    BountyDigestOutcome,
    BountyExtractionCandidate,
    BountyIntersectionResult,
    BountyReportCategory,
    BugBountyPlatform,
    FieldDiscrepancy,
    JevArbitrationRecord,
    RawBugBountyReport,
    SafetyThreatCategory,
    deterministic_safety_scan,
    sanitize_untrusted_bounty_text,
)
from wattle_ward_core.domain.enums import (
    ExposureTier,
    FactType,
    GateAction,
    NodeType,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.facts import FactEnvelope, VulnerabilityFactPayload
from wattle_ward_core.domain.ingestion import DecisionModelRequest
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bug_bounty import (
    BugBountyExtractor,
    BugBountyPlatformParser,
    BugBountySafetyClassifier,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler

_PRIORITY_TO_CVSS: dict[str, float] = {
    "p1": 9.5,
    "critical": 9.5,
    "p2": 8.0,
    "high": 8.0,
    "p3": 5.8,
    "medium": 5.8,
    "p4": 3.5,
    "low": 3.5,
    "p5": 1.0,
    "none": 0.0,
    "informational": 0.0,
}

_VRT_TO_CWE: dict[str, str] = {
    "sql_injection": "CWE-89",
    "server_side_injection.sql_injection": "CWE-89",
    "cross_site_scripting": "CWE-79",
    "xss": "CWE-79",
    "ssrf": "CWE-918",
    "server_side_request_forgery": "CWE-918",
    "idor": "CWE-639",
    "broken_access_control": "CWE-284",
    "rce": "CWE-94",
    "remote_code_execution": "CWE-94",
    "deserialization": "CWE-502",
    "path_traversal": "CWE-22",
    "xxe": "CWE-611",
    "csrf": "CWE-352",
}

_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _coerce_severity(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, int | float):
        return max(0.0, min(10.0, float(raw)))
    s = str(raw).strip().lower()
    if s in _PRIORITY_TO_CVSS:
        return _PRIORITY_TO_CVSS[s]
    try:
        return max(0.0, min(10.0, float(s)))
    except ValueError:
        return None


def _extract_cwe(raw: Any, fallback_text: str = "") -> str | None:
    if raw:
        s = str(raw).strip()
        m = _CWE_RE.search(s)
        if m:
            return m.group(1).upper()
        norm = s.lower().replace("-", "_").replace(" ", "_")
        for key, cwe in _VRT_TO_CWE.items():
            if key in norm:
                return cwe
    if fallback_text:
        m2 = _CWE_RE.search(fallback_text)
        if m2:
            return m2.group(1).upper()
    return None


def _extract_cve(raw: Any, fallback_text: str = "") -> str | None:
    if isinstance(raw, list) and raw:
        for item in raw:
            m = _CVE_RE.search(str(item))
            if m:
                return m.group(1).upper()
    elif raw:
        m = _CVE_RE.search(str(raw))
        if m:
            return m.group(1).upper()
    if fallback_text:
        m2 = _CVE_RE.search(fallback_text)
        if m2:
            return m2.group(1).upper()
    return None


def _as_dict(value: Any, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    """Safely narrow a dynamic JSON value to a dict[str, Any] for strict typing."""
    if isinstance(value, dict):
        return value
    return fallback if fallback is not None else {}


# ---------------------------------------------------------------------------
# Multi-Platform Bug Bounty Parsers
# ---------------------------------------------------------------------------


class HackerOnePlatformParser:
    """Parses HackerOne webhook & API report JSON payloads."""

    @property
    def platform(self) -> BugBountyPlatform:
        return BugBountyPlatform.HACKERONE

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport:
        data = _as_dict(payload.get("data"), payload)
        report = _as_dict(data.get("report"), data)
        attrs = _as_dict(report.get("attributes"), report)
        rels = _as_dict(report.get("relationships"))

        report_id = str(
            report.get("id") or attrs.get("report_id") or payload.get("report_id") or uuid6.uuid7()
        )
        title = str(attrs.get("title") or "Untitled HackerOne Report")
        description = str(attrs.get("vulnerability_information") or attrs.get("description") or "")
        impact = str(attrs.get("impact") or "")
        steps = str(attrs.get("steps_to_reproduce") or "")

        weakness_data = (rels.get("weakness") or {}).get("data", {}).get("attributes", {})
        severity_data = (rels.get("severity") or {}).get("data", {}).get("attributes", {})
        scope_data = (rels.get("structured_scope") or {}).get("data", {}).get("attributes", {})
        reporter_data = (rels.get("reporter") or {}).get("data", {}).get("attributes", {})

        cwe = _extract_cwe(
            weakness_data.get("external_id") or attrs.get("cwe") or attrs.get("weakness"),
            f"{title}\n{description}",
        )
        cve = _extract_cve(attrs.get("cve_ids") or attrs.get("cve_id"), f"{title}\n{description}")
        sev = _coerce_severity(
            severity_data.get("score")
            or severity_data.get("rating")
            or attrs.get("severity_score")
            or attrs.get("severity_rating")
        )
        asset = str(
            scope_data.get("asset_identifier")
            or attrs.get("asset_identifier")
            or attrs.get("target")
            or ""
        )
        reporter = str(reporter_data.get("username") or attrs.get("reporter") or "")
        program = str(attrs.get("program_handle") or payload.get("program") or "")

        return RawBugBountyReport(
            platform=self.platform,
            external_report_id=f"h1-{report_id}",
            title=title,
            description=description,
            impact=impact,
            steps_to_reproduce=steps,
            reporter_handle=reporter,
            asset_identifier=asset,
            endpoint_hint=str(attrs["endpoint"]) if attrs.get("endpoint") else None,
            cwe_hint=cwe,
            cve_hint=cve,
            severity_hint=sev,
            program_handle=program,
            raw_metadata={"event_type": payload.get("event_type", "report_created")},
        )


class BugcrowdPlatformParser:
    """Parses Bugcrowd webhook & submission JSON payloads (with VRT -> CWE & P1-P5 mapping)."""

    @property
    def platform(self) -> BugBountyPlatform:
        return BugBountyPlatform.BUGCROWD

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport:
        sub = _as_dict(payload.get("submission"), payload)
        sub_id = str(
            sub.get("uuid") or sub.get("reference_number") or sub.get("id") or uuid6.uuid7()
        )
        title = str(sub.get("title") or "Untitled Bugcrowd Submission")
        description = str(sub.get("description") or "")
        impact = str(sub.get("impact") or "")
        steps = str(sub.get("reproduction_steps") or sub.get("steps_to_reproduce") or "")
        vrt = sub.get("vrt_id") or sub.get("vrt") or sub.get("cwe")
        cwe = _extract_cwe(vrt, f"{title}\n{description}")
        cve = _extract_cve(sub.get("cve_id"), f"{title}\n{description}")

        priority = sub.get("priority")
        sev_raw: Any = (
            f"p{priority}"
            if isinstance(priority, int) and 1 <= priority <= 5
            else (sub.get("cvss_score") or priority or sub.get("severity"))
        )
        target = sub.get("target")
        if isinstance(target, dict):
            asset = str(target.get("name") or target.get("uri") or "")
        else:
            asset = str(target or sub.get("bug_url") or "")
        researcher = sub.get("researcher")
        reporter = (
            str(researcher.get("username") or "")
            if isinstance(researcher, dict)
            else str(researcher or "")
        )

        return RawBugBountyReport(
            platform=self.platform,
            external_report_id=f"bc-{sub_id}",
            title=title,
            description=description,
            impact=impact,
            steps_to_reproduce=steps,
            reporter_handle=reporter,
            asset_identifier=asset,
            endpoint_hint=str(sub["bug_url"]) if sub.get("bug_url") else None,
            cwe_hint=cwe,
            cve_hint=cve,
            severity_hint=_coerce_severity(sev_raw),
            program_handle=str(sub.get("program_code") or payload.get("program") or ""),
            raw_metadata={"vrt_id": vrt},
        )


class IntigritiPlatformParser:
    """Parses Intigriti webhook & submission JSON payloads."""

    @property
    def platform(self) -> BugBountyPlatform:
        return BugBountyPlatform.INTIGRITI

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport:
        sub = _as_dict(payload.get("submission"), payload)
        code = str(sub.get("code") or sub.get("id") or uuid6.uuid7())
        title = str(sub.get("title") or "Untitled Intigriti Submission")
        description = str(sub.get("description") or "")
        impact = str(sub.get("impact") or "")
        steps = str(sub.get("poc") or sub.get("steps_to_reproduce") or "")

        sev_obj = sub.get("severity")
        sev_raw = (
            sev_obj.get("vector_score") or sev_obj.get("value")
            if isinstance(sev_obj, dict)
            else (sub.get("cvss") or sev_obj)
        )
        domain = sub.get("domain")
        asset = (
            str(domain.get("endpoint") or domain.get("name") or "")
            if isinstance(domain, dict)
            else str(domain or sub.get("endpoint") or "")
        )
        researcher = sub.get("researcher")
        reporter = (
            str(researcher.get("userName") or researcher.get("username") or "")
            if isinstance(researcher, dict)
            else str(researcher or "")
        )

        return RawBugBountyReport(
            platform=self.platform,
            external_report_id=f"intigriti-{code}",
            title=title,
            description=description,
            impact=impact,
            steps_to_reproduce=steps,
            reporter_handle=reporter,
            asset_identifier=asset,
            endpoint_hint=str(sub["endpoint"]) if sub.get("endpoint") else None,
            cwe_hint=_extract_cwe(sub.get("cwe") or sub.get("type"), f"{title}\n{description}"),
            cve_hint=_extract_cve(sub.get("cve"), f"{title}\n{description}"),
            severity_hint=_coerce_severity(sev_raw),
            program_handle=str(sub.get("programId") or payload.get("program") or ""),
            raw_metadata={"state": sub.get("state")},
        )


class YesWeHackPlatformParser:
    """Parses YesWeHack webhook & report JSON payloads."""

    @property
    def platform(self) -> BugBountyPlatform:
        return BugBountyPlatform.YESWEHACK

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport:
        rep = _as_dict(payload.get("report"), payload)
        local_id = str(rep.get("local_id") or rep.get("id") or uuid6.uuid7())
        title = str(rep.get("title") or "Untitled YesWeHack Report")
        raw_desc = str(rep.get("description") or rep.get("description_html") or "")
        description = (
            _HTML_TAG_RE.sub("", raw_desc)
            if rep.get("description_html") and not rep.get("description")
            else raw_desc
        )

        cvss = rep.get("cvss")
        sev_raw = (
            cvss.get("score")
            if isinstance(cvss, dict)
            else (rep.get("cvss_score") or rep.get("severity"))
        )
        bug_type = rep.get("bug_type")
        cwe_raw = (
            bug_type.get("cwe") or bug_type.get("name")
            if isinstance(bug_type, dict)
            else (rep.get("cwe") or bug_type)
        )
        hunter = rep.get("hunter")
        reporter = (
            str(hunter.get("username") or "") if isinstance(hunter, dict) else str(hunter or "")
        )
        scope = str(rep.get("scope") or rep.get("end_point") or "")

        return RawBugBountyReport(
            platform=self.platform,
            external_report_id=f"ywh-{local_id}",
            title=title,
            description=description,
            impact=str(rep.get("impact") or ""),
            steps_to_reproduce=str(rep.get("steps_to_reproduce") or ""),
            reporter_handle=reporter,
            asset_identifier=scope,
            endpoint_hint=str(rep["end_point"]) if rep.get("end_point") else None,
            cwe_hint=_extract_cwe(cwe_raw, f"{title}\n{description}"),
            cve_hint=_extract_cve(rep.get("cve_id"), f"{title}\n{description}"),
            severity_hint=_coerce_severity(sev_raw),
            program_handle=str(rep.get("program_slug") or payload.get("program") or ""),
        )


class GenericBugBountyPlatformParser:
    """Fallback parser for direct security@ email, portal, or custom bounty intake."""

    @property
    def platform(self) -> BugBountyPlatform:
        return BugBountyPlatform.GENERIC

    def parse(self, payload: dict[str, Any]) -> RawBugBountyReport:
        rep_id = str(payload.get("report_id") or payload.get("id") or uuid6.uuid7())
        title = str(payload.get("title") or payload.get("subject") or "Bug Bounty Submission")
        description = str(payload.get("description") or payload.get("body") or "")
        return RawBugBountyReport(
            platform=self.platform,
            external_report_id=f"bounty-{rep_id}",
            title=title,
            description=description,
            impact=str(payload.get("impact") or ""),
            steps_to_reproduce=str(payload.get("steps_to_reproduce") or ""),
            reporter_handle=str(payload.get("reporter") or payload.get("sender") or ""),
            asset_identifier=str(payload.get("asset") or payload.get("service") or ""),
            endpoint_hint=str(payload["endpoint"]) if payload.get("endpoint") else None,
            cwe_hint=_extract_cwe(
                payload.get("cwe_id") or payload.get("cwe"), f"{title}\n{description}"
            ),
            cve_hint=_extract_cve(
                payload.get("cve_id") or payload.get("cve"), f"{title}\n{description}"
            ),
            severity_hint=_coerce_severity(payload.get("severity") or payload.get("cvss")),
            program_handle=str(payload.get("program") or "direct"),
        )


DEFAULT_PLATFORM_PARSERS: dict[BugBountyPlatform, BugBountyPlatformParser] = {
    BugBountyPlatform.HACKERONE: HackerOnePlatformParser(),
    BugBountyPlatform.BUGCROWD: BugcrowdPlatformParser(),
    BugBountyPlatform.INTIGRITI: IntigritiPlatformParser(),
    BugBountyPlatform.YESWEHACK: YesWeHackPlatformParser(),
    BugBountyPlatform.GENERIC: GenericBugBountyPlatformParser(),
}


def normalize_bug_bounty_payload(
    platform: BugBountyPlatform | str,
    payload: dict[str, Any],
    *,
    parsers: dict[BugBountyPlatform, BugBountyPlatformParser] | None = None,
) -> RawBugBountyReport:
    """Normalize a platform-specific bug bounty webhook into a canonical RawBugBountyReport."""
    plat = (
        platform if isinstance(platform, BugBountyPlatform) else BugBountyPlatform(platform.lower())
    )
    registry = parsers or DEFAULT_PLATFORM_PARSERS
    parser = registry.get(plat) or DEFAULT_PLATFORM_PARSERS[BugBountyPlatform.GENERIC]
    return parser.parse(payload)


# ---------------------------------------------------------------------------
# Dual-Pass Deterministic Intersection + Jev Calibrated Discrepancy Arbiter
# ---------------------------------------------------------------------------


def _norm_str(val: str | None) -> str:
    return (val or "").strip().lower()


def compute_dual_pass_intersection(
    pass_a: BountyExtractionCandidate,
    pass_b: BountyExtractionCandidate,
    *,
    severity_tolerance: float = 1.0,
) -> tuple[list[str], list[FieldDiscrepancy], dict[str, Any]]:
    """Compute exact field-level intersection and collect all discrepancies between Pass A & Pass B."""
    agreed: list[str] = []
    discrepancies: list[FieldDiscrepancy] = []
    intersection_values: dict[str, Any] = {}

    str_fields = (
        "affected_service",
        "endpoint_id",
        "endpoint_path",
        "http_method",
        "cwe_id",
        "cve_id",
        "affected_package",
        "affected_version",
    )
    for fname in str_fields:
        va = getattr(pass_a, fname)
        vb = getattr(pass_b, fname)
        if _norm_str(va) == _norm_str(vb):
            agreed.append(fname)
            intersection_values[fname] = va
        else:
            discrepancies.append(FieldDiscrepancy(field_name=fname, value_a=va, value_b=vb))

    if abs(pass_a.cwe_severity - pass_b.cwe_severity) <= severity_tolerance:
        agreed.append("cwe_severity")
        intersection_values["cwe_severity"] = round(
            (pass_a.cwe_severity + pass_b.cwe_severity) / 2.0, 2
        )
    else:
        discrepancies.append(
            FieldDiscrepancy(
                field_name="cwe_severity",
                value_a=pass_a.cwe_severity,
                value_b=pass_b.cwe_severity,
                reason=f"severity_delta_exceeds_{severity_tolerance}",
            )
        )

    for enum_field in ("trust_ring", "exposure_tier"):
        va = getattr(pass_a, enum_field)
        vb = getattr(pass_b, enum_field)
        if va == vb:
            agreed.append(enum_field)
            intersection_values[enum_field] = va
        else:
            discrepancies.append(
                FieldDiscrepancy(field_name=enum_field, value_a=va.value, value_b=vb.value)
            )

    sens_a = set(pass_a.data_sensitivity)
    sens_b = set(pass_b.data_sensitivity)
    if sens_a == sens_b:
        agreed.append("data_sensitivity")
        intersection_values["data_sensitivity"] = sorted(sens_a, key=lambda s: s.value)
    else:
        discrepancies.append(
            FieldDiscrepancy(
                field_name="data_sensitivity",
                value_a=sorted(s.value for s in sens_a),
                value_b=sorted(s.value for s in sens_b),
            )
        )

    return agreed, discrepancies, intersection_values


class BugBountyWatcher:
    """Multi-platform bug bounty watcher: Step 1 Safety/Injection Gate -> Step 2 Dual-Pass + Jev -> FactQueue."""

    def __init__(
        self,
        *,
        fact_queue: FactQueue,
        classifier: BugBountySafetyClassifier,
        extractor_a: BugBountyExtractor,
        extractor_b: BugBountyExtractor | None = None,
        decision_model: CalibratedDecisionModel,
        artifacts: ArtifactStore | None = None,
        reconciler: FactReconciler | None = None,
        parsers: dict[BugBountyPlatform, BugBountyPlatformParser] | None = None,
        arbiter_confidence_floor: float = 0.75,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._fact_queue = fact_queue
        self._classifier = classifier
        self._extractor_a = extractor_a
        self._extractor_b = extractor_b or extractor_a
        self._jev = decision_model
        self._artifacts = artifacts
        self._reconciler = reconciler
        self._parsers = dict(parsers or DEFAULT_PLATFORM_PARSERS)
        self._arbiter_confidence_floor = arbiter_confidence_floor
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    def register_platform_parser(self, parser: BugBountyPlatformParser) -> None:
        """Register or override a platform-specific bug bounty payload parser."""
        self._parsers[parser.platform] = parser

    async def _store_quarantine_artifact(
        self,
        *,
        report: RawBugBountyReport,
        reason: str,
        classification: BountyClassificationResult,
        discrepancies: list[FieldDiscrepancy] | None = None,
    ) -> str | None:
        if self._artifacts is None:
            return None
        return await self._artifacts.put_json(
            {
                "quarantine_reason": reason,
                "platform": report.platform.value,
                "external_report_id": report.external_report_id,
                "classification": classification.model_dump(mode="json"),
                "discrepancies": [d.model_dump(mode="json") for d in (discrepancies or [])],
            }
        )

    async def _adjudicate_with_jev(
        self,
        *,
        report: RawBugBountyReport,
        pass_a: BountyExtractionCandidate,
        pass_b: BountyExtractionCandidate,
        agreed_fields: list[str],
        discrepancies: list[FieldDiscrepancy],
        intersection_values: dict[str, Any],
    ) -> BountyIntersectionResult:
        """Invoke Jev (`CalibratedDecisionModel`) to judge Pass A vs. Pass B discrepancies."""
        self._telemetry.metrics.increment(
            MetricNames.BOUNTY_DISCREPANCIES_TOTAL,
            tags={"platform": report.platform.value, "count": str(len(discrepancies))},
        )
        req = DecisionModelRequest(
            feed_id="bug_bounty_arbiter",
            entity_key=report.external_report_id,
            calibration_version="bounty-arbiter-v1",
            event_payload={
                "platform": report.platform.value,
                "external_report_id": report.external_report_id,
                "cwe_hint": report.cwe_hint,
                "cve_hint": report.cve_hint,
                "severity_hint": report.severity_hint,
                "asset_identifier": report.asset_identifier,
                "pass_a": pass_a.model_dump(mode="json"),
                "pass_b": pass_b.model_dump(mode="json"),
                "discrepancies": [d.model_dump(mode="json") for d in discrepancies],
            },
            candidate_routes=[
                "select_pass_a",
                "select_pass_b",
                "merge_conservative",
                "quarantine_for_review",
            ],
            context={
                "agreed_fields": agreed_fields,
                "discrepancy_fields": [d.field_name for d in discrepancies],
            },
        )

        fallback_used = False
        chosen: Any = "merge_conservative"
        model_id = self._jev.model_id
        model_version = self._jev.model_version
        confidence = 0.0
        probs: dict[str, float] = {}
        rationale = ""

        try:
            decision = await self._jev.decide(req)
            model_id = decision.model_id
            model_version = decision.model_version
            confidence = decision.confidence
            probs = dict(decision.calibrated_probabilities)
            rationale = decision.rationale

            if decision.action in {GateAction.DROP_CALIBRATED, GateAction.REJECT}:
                chosen = "quarantine_for_review"
            else:
                preferred = next(
                    (
                        t
                        for t in decision.route_targets
                        if t
                        in {
                            "select_pass_a",
                            "select_pass_b",
                            "merge_conservative",
                            "quarantine_for_review",
                        }
                    ),
                    "merge_conservative",
                )
                if confidence < self._arbiter_confidence_floor and preferred in {
                    "select_pass_a",
                    "select_pass_b",
                }:
                    chosen = "merge_conservative"
                    fallback_used = True
                    rationale = (
                        f"Jev confidence {confidence:.2f} < floor "
                        f"{self._arbiter_confidence_floor:.2f}; using conservative merge"
                    )
                else:
                    chosen = preferred
        except Exception as exc:
            fallback_used = True
            chosen = "merge_conservative"
            rationale = f"jev_arbiter_error:{type(exc).__name__}:{exc}"

        self._telemetry.metrics.increment(
            MetricNames.BOUNTY_JEV_ARBITRATIONS_TOTAL,
            tags={
                "platform": report.platform.value,
                "resolution": str(chosen),
                "fallback": str(fallback_used).lower(),
            },
        )

        arb = JevArbitrationRecord(
            invoked=True,
            model_id=model_id,
            model_version=model_version,
            chosen_resolution=chosen,
            confidence=confidence,
            calibrated_probabilities=probs,
            fallback_used=fallback_used,
            rationale=rationale,
        )

        if chosen == "quarantine_for_review":
            return BountyIntersectionResult(
                agreed_fields=agreed_fields,
                discrepancies=discrepancies,
                arbitration=arb,
                resolved=None,
                quarantined=True,
            )

        if chosen == "select_pass_a":
            merged = pass_a.model_copy(
                update={k: v for k, v in intersection_values.items() if k != "repro_summary"}
            )
            return BountyIntersectionResult(
                agreed_fields=agreed_fields,
                discrepancies=discrepancies,
                arbitration=arb,
                resolved=merged,
                quarantined=False,
            )

        if chosen == "select_pass_b":
            merged = pass_b.model_copy(
                update={k: v for k, v in intersection_values.items() if k != "repro_summary"}
            )
            return BountyIntersectionResult(
                agreed_fields=agreed_fields,
                discrepancies=discrepancies,
                arbitration=arb,
                resolved=merged,
                quarantined=False,
            )

        # Conservative merge: fail-safe quarantine if core target service itself disagrees!
        disputed_names = {d.field_name for d in discrepancies}
        if "affected_service" in disputed_names:
            return BountyIntersectionResult(
                agreed_fields=agreed_fields,
                discrepancies=discrepancies,
                arbitration=arb.model_copy(
                    update={
                        "chosen_resolution": "quarantine_for_review",
                        "rationale": f"{rationale}; affected_service mismatch requires human review".strip(
                            "; "
                        ),
                    }
                ),
                resolved=None,
                quarantined=True,
            )

        # Safe conservative intersection over non-identity fields
        sens_intersection = sorted(
            set(pass_a.data_sensitivity) & set(pass_b.data_sensitivity),
            key=lambda s: s.value,
        )
        conservative_ring = (
            pass_a.trust_ring
            if pass_a.trust_ring.severity_rank >= pass_b.trust_ring.severity_rank
            else pass_b.trust_ring
        )
        resolved = BountyExtractionCandidate(
            pass_id="pass_a",
            extractor_id="dual_pass_conservative_intersection",
            affected_service=str(
                intersection_values.get("affected_service", pass_a.affected_service)
            ),
            endpoint_id=intersection_values.get("endpoint_id"),
            endpoint_path=intersection_values.get("endpoint_path"),
            http_method=intersection_values.get("http_method"),
            cwe_id=intersection_values.get("cwe_id") or report.cwe_hint,
            cve_id=intersection_values.get("cve_id") or report.cve_hint,
            cwe_severity=float(
                intersection_values.get(
                    "cwe_severity", min(pass_a.cwe_severity, pass_b.cwe_severity)
                )
            ),
            affected_package=intersection_values.get("affected_package"),
            affected_version=intersection_values.get("affected_version"),
            trust_ring=intersection_values.get("trust_ring", conservative_ring),
            exposure_tier=intersection_values.get("exposure_tier", ExposureTier.INTERNAL_VPC),
            data_sensitivity=list(intersection_values.get("data_sensitivity", sens_intersection)),
            repro_summary=pass_a.repro_summary or pass_b.repro_summary,
            confidence=min(pass_a.confidence, pass_b.confidence),
        )
        return BountyIntersectionResult(
            agreed_fields=agreed_fields,
            discrepancies=discrepancies,
            arbitration=arb,
            resolved=resolved,
            quarantined=False,
        )

    async def process_platform_webhook(
        self,
        *,
        platform: BugBountyPlatform | str,
        payload: dict[str, Any],
        external_delivery_id: str | None = None,
    ) -> BountyDigestOutcome:
        """Full dual-step bug bounty pipeline: Parse -> Step 1 Safety/Injection -> Step 2 Dual-Pass + Jev -> FactQueue."""
        report = normalize_bug_bounty_payload(platform, payload, parsers=self._parsers)
        delivery_id = (
            external_delivery_id or f"bounty:{report.platform.value}:{report.external_report_id}"
        )

        with self._telemetry.start_span(
            "bounty.digest",
            attributes={
                "platform": report.platform.value,
                "report_id": report.external_report_id,
            },
        ):
            # ------------------------------------------------------------------
            # STEP 1: Pre-Ingestion Prompt Injection & LLM Safety Classification
            # ------------------------------------------------------------------
            static_signals = deterministic_safety_scan(report)
            has_blocking_static = any(s.severity in {"high", "critical"} for s in static_signals)
            if has_blocking_static:
                classification = BountyClassificationResult(
                    classifier_id="deterministic_static_safety_gate",
                    is_safe_for_ingestion=False,
                    prompt_injection_detected=any(
                        s.category
                        in {
                            SafetyThreatCategory.PROMPT_INJECTION,
                            SafetyThreatCategory.JAILBREAK,
                            SafetyThreatCategory.TOOL_HIJACKING,
                            SafetyThreatCategory.DELIMITER_SMUGGLING,
                        }
                        for s in static_signals
                    ),
                    llm_safety_flags=sorted(
                        {s.category for s in static_signals}, key=lambda c: c.value
                    ),
                    static_signals=static_signals,
                    report_category=BountyReportCategory.ADVERSARIAL_INJECTION,
                    confidence=1.0,
                    rationale="; ".join(s.evidence for s in static_signals[:3]),
                )
            else:
                llm_class = await self._classifier.classify(report, static_signals=static_signals)
                classification = llm_class.model_copy(
                    update={"static_signals": [*static_signals, *llm_class.static_signals]}
                )

            is_unsafe = (
                (not classification.is_safe_for_ingestion)
                or classification.prompt_injection_detected
                or classification.report_category == BountyReportCategory.ADVERSARIAL_INJECTION
                or bool(
                    set(classification.llm_safety_flags)
                    & {
                        SafetyThreatCategory.PROMPT_INJECTION,
                        SafetyThreatCategory.JAILBREAK,
                        SafetyThreatCategory.TOOL_HIJACKING,
                        SafetyThreatCategory.DATA_EXFILTRATION,
                        SafetyThreatCategory.DELIMITER_SMUGGLING,
                    }
                )
            )
            if is_unsafe:
                q_ref = await self._store_quarantine_artifact(
                    report=report,
                    reason="step1_safety_prompt_injection_blocked",
                    classification=classification,
                )
                self._telemetry.metrics.increment(
                    MetricNames.BOUNTY_INJECTIONS_BLOCKED_TOTAL,
                    tags={"platform": report.platform.value},
                )
                self._telemetry.metrics.increment(
                    MetricNames.BOUNTY_REPORTS_TOTAL,
                    tags={"platform": report.platform.value, "outcome": "quarantined_unsafe"},
                )
                return BountyDigestOutcome(
                    platform=report.platform,
                    external_report_id=report.external_report_id,
                    status="quarantined_unsafe",
                    classification=classification,
                    quarantine_artifact_ref=q_ref,
                )

            if classification.report_category != BountyReportCategory.VALID_VULNERABILITY:
                self._telemetry.metrics.increment(
                    MetricNames.BOUNTY_REPORTS_TOTAL,
                    tags={"platform": report.platform.value, "outcome": "filtered_non_actionable"},
                )
                return BountyDigestOutcome(
                    platform=report.platform,
                    external_report_id=report.external_report_id,
                    status="filtered_non_actionable",
                    classification=classification,
                )

            # ------------------------------------------------------------------
            # STEP 2: Dual-Pass Sanitized LLM Digestion + Intersection + Jev
            # ------------------------------------------------------------------
            sanitized_report = report.model_copy(
                update={
                    "title": sanitize_untrusted_bounty_text(report.title, max_chars=500),
                    "description": sanitize_untrusted_bounty_text(report.description),
                    "impact": sanitize_untrusted_bounty_text(report.impact, max_chars=4000),
                    "steps_to_reproduce": sanitize_untrusted_bounty_text(
                        report.steps_to_reproduce, max_chars=8000
                    ),
                }
            )
            pass_a, pass_b = await asyncio.gather(
                self._extractor_a.extract(sanitized_report, pass_id="pass_a"),
                self._extractor_b.extract(sanitized_report, pass_id="pass_b"),
            )

            agreed_fields, discrepancies, intersection_values = compute_dual_pass_intersection(
                pass_a, pass_b
            )
            if not discrepancies:
                resolved = pass_a.model_copy(
                    update={
                        "cwe_severity": intersection_values["cwe_severity"],
                        "confidence": round((pass_a.confidence + pass_b.confidence) / 2.0, 3),
                    }
                )
                intersection = BountyIntersectionResult(
                    agreed_fields=agreed_fields,
                    discrepancies=[],
                    arbitration=JevArbitrationRecord(
                        invoked=False,
                        chosen_resolution="unanimous_intersection",
                        confidence=1.0,
                        rationale="Pass A and Pass B agreed on all canonical fields",
                    ),
                    resolved=resolved,
                    quarantined=False,
                )
            else:
                intersection = await self._adjudicate_with_jev(
                    report=sanitized_report,
                    pass_a=pass_a,
                    pass_b=pass_b,
                    agreed_fields=agreed_fields,
                    discrepancies=discrepancies,
                    intersection_values=intersection_values,
                )

            if intersection.quarantined or intersection.resolved is None:
                q_ref = await self._store_quarantine_artifact(
                    report=sanitized_report,
                    reason="step2_discrepancy_quarantined",
                    classification=classification,
                    discrepancies=discrepancies,
                )
                self._telemetry.metrics.increment(
                    MetricNames.BOUNTY_REPORTS_TOTAL,
                    tags={"platform": report.platform.value, "outcome": "quarantined_discrepancy"},
                )
                return BountyDigestOutcome(
                    platform=report.platform,
                    external_report_id=report.external_report_id,
                    status="quarantined_discrepancy",
                    classification=classification,
                    pass_a=pass_a,
                    pass_b=pass_b,
                    intersection=intersection,
                    quarantine_artifact_ref=q_ref,
                )

            final = intersection.resolved
            node_id = f"vuln:{report.external_report_id}"
            fact = FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher=f"bug_bounty:{report.platform.value}",
                external_delivery_id=delivery_id,
                ordering_key=f"vuln:{node_id}",
                subject_node_id=node_id,
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=VulnerabilitySourceType.BOUNTY,
                    external_id=report.external_report_id,
                    cve_id=final.cve_id,
                    cwe_id=final.cwe_id,
                    cwe_severity=final.cwe_severity,
                    affected_service=final.affected_service,
                    endpoint_id=final.endpoint_id,
                    target_snapshot_id=(
                        f"snap:{final.affected_service}:latest" if final.affected_service else ""
                    ),
                    exposure_tier=final.exposure_tier,
                    trust_ring=final.trust_ring,
                    data_sensitivity=list(final.data_sensitivity),
                    affected_package=final.affected_package,
                    affected_version=final.affected_version,
                ),
            ).with_computed_hash()

            receipt = await self._fact_queue.enqueue(fact)
            self._telemetry.metrics.increment(
                MetricNames.FACTS_ENQUEUED_TOTAL,
                tags={
                    "fact_type": fact.fact_type.value,
                    "source_watcher": fact.source_watcher,
                    "deduplicated": str(receipt.deduplicated).lower(),
                },
            )
            if receipt.deduplicated:
                self._telemetry.metrics.increment(
                    MetricNames.BOUNTY_REPORTS_TOTAL,
                    tags={"platform": report.platform.value, "outcome": "duplicate_ignored"},
                )
                return BountyDigestOutcome(
                    platform=report.platform,
                    external_report_id=report.external_report_id,
                    status="duplicate_ignored",
                    classification=classification,
                    pass_a=pass_a,
                    pass_b=pass_b,
                    intersection=intersection,
                    vulnerability_id=node_id,
                    fact_id=receipt.fact_id,
                )

            reconciled = False
            resolved_vuln_id = node_id
            if self._reconciler is not None:
                outcomes = await self._reconciler.drain_queue(
                    consumer_id=f"watcher:bug_bounty:{report.platform.value}"
                )
                reconciled = True
                for out in outcomes:
                    if out.fact_id == receipt.fact_id and "vulnerability_id" in out.details:
                        resolved_vuln_id = str(out.details["vulnerability_id"])
                        break

            self._telemetry.metrics.increment(
                MetricNames.BOUNTY_REPORTS_TOTAL,
                tags={"platform": report.platform.value, "outcome": "emitted"},
            )
            return BountyDigestOutcome(
                platform=report.platform,
                external_report_id=report.external_report_id,
                status="emitted",
                classification=classification,
                pass_a=pass_a,
                pass_b=pass_b,
                intersection=intersection,
                vulnerability_id=resolved_vuln_id,
                fact_id=receipt.fact_id,
                reconciled=reconciled,
            )
