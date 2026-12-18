"""SOC Operations Console backend — live graph snapshot, Top 10 tracker, and SSE broadcaster."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    EnforcementState,
    EnrichmentStatus,
    EnvironmentKind,
    ExposureTier,
    MutatorPrincipal,
    NodeType,
    PRStatus,
    ReproStatus,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_core.ports.bus import WorkflowSubscription

if TYPE_CHECKING:
    from wattle_ward_runtime.container import WattleWardContainer


def classify_vulnerability_stage(
    *,
    enrichment_status: EnrichmentStatus,
    repro_status: ReproStatus,
    enforcement_state: EnforcementState | None,
) -> str:
    """Map a vulnerability's deterministic states onto the 5-stage SOC pipeline."""
    if repro_status == ReproStatus.RESOLVED or enforcement_state == EnforcementState.RETIRED:
        return "remediated"
    if enforcement_state in {
        EnforcementState.ENFORCED,
        EnforcementState.SHADOW,
        EnforcementState.QUEUED_FOR_RETIREMENT,
    }:
        return "mitigated"
    if repro_status == ReproStatus.CONFIRMED:
        return "verified"
    if enrichment_status == EnrichmentStatus.VALIDATED:
        return "validated"
    return "detected"


def _event_to_stage(event: StateChangeEvent) -> str:
    after_dict = event.new_state
    if event.node_type == NodeType.VULNERABILITY:
        repro = str(after_dict.get("repro_status", ""))
        enrich = str(after_dict.get("enrichment_status", ""))
        if repro == ReproStatus.RESOLVED.value:
            return "remediated"
        if repro == ReproStatus.CONFIRMED.value:
            return "verified"
        if enrich == EnrichmentStatus.VALIDATED.value:
            return "validated"
        return "detected"
    if event.node_type == NodeType.CONTROL:
        enf = str(after_dict.get("enforcement_state", ""))
        if enf == EnforcementState.RETIRED.value:
            return "remediated"
        if enf == EnforcementState.ROLLED_BACK.value:
            return "rolled_back"
        return "mitigated"
    if event.node_type == NodeType.ORACLE:
        return "verified"
    if event.node_type == NodeType.PR:
        if str(after_dict.get("status", "")) == "merged":
            return "remediated"
        return "validated"
    return "topology"


def _summarize_event(event: StateChangeEvent) -> str:
    fields_str = ", ".join(event.changed_fields[:4])
    base = f"{event.operation.upper()} {event.node_type.value} {event.node_id} via {event.mutator.value}"
    return f"{base} ({fields_str})" if fields_str else base


class SOCEventHub:
    """In-process fan-out broadcaster pushing live Symbolic Graph & workflow updates over SSE."""

    def __init__(self, max_queue_size: int = 128) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._max_queue_size = max_queue_size

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, event_name: str, data: dict[str, Any]) -> None:
        frame = {
            "event": event_name,
            "timestamp": datetime.now(UTC).isoformat(),
            "data": data,
        }
        stale: list[asyncio.Queue[dict[str, Any]]] = []
        for q in list(self._subscribers):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            try:
                q.put_nowait(frame)
            except asyncio.QueueFull:
                stale.append(q)
        for q in stale:
            self._subscribers.discard(q)

    async def subscribe(self) -> AsyncIterator[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers.add(q)
        try:
            while True:
                item = await q.get()
                yield item
        finally:
            self._subscribers.discard(q)

    def register_bus_listeners(self, container: WattleWardContainer) -> None:
        """Subscribe to all 13 NodeTypes on EventBus so every graph mutation streams live."""

        async def _on_state_change(event: StateChangeEvent) -> None:
            self.publish(
                "workflow_event",
                {
                    "event_id": event.event_id,
                    "timestamp": event.timestamp.isoformat(),
                    "stage": _event_to_stage(event),
                    "node_id": event.node_id,
                    "node_type": event.node_type.value,
                    "operation": event.operation,
                    "mutator": event.mutator.value,
                    "state_version_hash": event.state_version_hash,
                    "summary": _summarize_event(event),
                    "changed_fields": list(event.changed_fields),
                },
            )

        for nt in NodeType:
            container.event_bus.subscribe(
                WorkflowSubscription(
                    subscription_id=f"soc_live_stream:{nt.value}",
                    node_type=nt,
                    handler=_on_state_change,
                )
            )


async def build_soc_snapshot(
    container: WattleWardContainer,
    *,
    stream_limit: int = 60,
    top_n: int = 10,
) -> dict[str, Any]:
    """Compile a full live SOC snapshot: Symbolic Graph, Top-N severe vulns, and workflow stream."""
    nodes = await container.graph_service.list_nodes()
    edges = await container.graph_store.get_edges()

    stage_counts: dict[str, int] = {
        "detected": 0,
        "validated": 0,
        "verified": 0,
        "mitigated": 0,
        "remediated": 0,
        "not_applicable": 0,
        "rolled_back": 0,
    }

    tracked_vulns: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, VulnerabilityNode):
            continue
        record = await container.graph_service.build_canonical_vulnerability(node.node_id)
        if node.enrichment_status == EnrichmentStatus.NOT_APPLICABLE:
            stage = "not_applicable"
            stage_counts["not_applicable"] += 1
        elif record.enforcement_state == EnforcementState.ROLLED_BACK:
            stage = "rolled_back"
            stage_counts["rolled_back"] += 1
        else:
            stage = classify_vulnerability_stage(
                enrichment_status=node.enrichment_status,
                repro_status=node.repro_status,
                enforcement_state=record.enforcement_state,
            )
            stage_counts[stage] += 1

        tracked_vulns.append(
            {
                "vuln_id": node.node_id,
                "cve_id": node.cve_id,
                "cwe_id": node.cwe_id,
                "cwe_severity": node.cwe_severity,
                "priority_score": node.priority_score,
                "affected_service": node.affected_service,
                "affected_package": node.affected_package,
                "trust_ring": node.trust_ring.value,
                "exposure_tier": node.exposure_tier.value,
                "enrichment_status": node.enrichment_status.value,
                "repro_status": node.repro_status.value,
                "enforcement_state": (
                    record.enforcement_state.value if record.enforcement_state else None
                ),
                "evidence_bundle_hash": record.evidence_bundle_hash,
                "exposure_alert_open": node.exposure_alert_open,
                "stage": stage,
                "updated_at": node.updated_at.isoformat(),
            }
        )

    # Active/open severe findings prioritized above resolved/not_applicable, then by priority + CVSS
    def _rank_key(item: dict[str, Any]) -> tuple[int, float, float]:
        is_active = 1 if item["stage"] not in {"remediated", "not_applicable"} else 0
        return (is_active, float(item["priority_score"]), float(item["cwe_severity"]))

    tracked_vulns.sort(key=_rank_key, reverse=True)
    top_vulns = tracked_vulns[:top_n]
    for idx, item in enumerate(top_vulns, start=1):
        item["rank"] = idx

    events = await container.ledger_store.list_events(limit=stream_limit)
    workflow_stream = [
        {
            "event_id": evt.event_id,
            "timestamp": evt.timestamp.isoformat(),
            "stage": _event_to_stage(evt),
            "node_id": evt.node_id,
            "node_type": evt.node_type.value,
            "operation": evt.operation,
            "mutator": evt.mutator.value,
            "state_version_hash": evt.state_version_hash,
            "summary": _summarize_event(evt),
            "changed_fields": list(evt.changed_fields),
        }
        for evt in reversed(events)
    ]

    queue_depth = await container.fact_queue.depth()
    active_packs = await container.rule_set_provider.get_active_packs()
    leases = await container.scheduler_lease_store.list_leases()

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "graph": {
            "nodes": [n.model_dump(mode="json") for n in nodes],
            "edges": [e.model_dump(mode="json") for e in edges],
        },
        "top_vulnerabilities": top_vulns,
        "all_vulnerabilities_count": len(tracked_vulns),
        "stage_counts": stage_counts,
        "workflow_stream": workflow_stream,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "fact_queue": queue_depth,
            "active_rule_packs": len(active_packs),
            "active_leases": len(leases),
            "env": container.settings.env,
            "decision_model": container.decision_model.model_id,
            "sse_subscribers": container.soc_hub.subscriber_count,
        },
    }


def format_sse_frame(event_name: str, payload: dict[str, Any]) -> str:
    """Serialize an event frame in standard Server-Sent Events wire format."""
    encoded = json.dumps(payload, separators=(",", ":"))
    return f"event: {event_name}\ndata: {encoded}\n\n"


async def run_soc_live_simulation(
    container: WattleWardContainer,
    *,
    step_delay_ms: int = 200,
) -> dict[str, Any]:
    """Run an animated multi-vulnerability live SOC lifecycle scenario (dev/demo mode only)."""
    delay_s = max(0.0, min(step_delay_ms, 2000)) / 1000.0

    async def _pause() -> None:
        if delay_s > 0:
            await asyncio.sleep(delay_s)

    # 1. Topology: Application -> Production & Staging Environments -> Services -> Endpoints
    await container.graph_service.commit_node(
        ApplicationNode(
            node_id="app:payments",
            name="Payments Platform",
            owner_team="payments-core",
            default_staging_env_id="env:payments-staging",
        ),
        mutator=MutatorPrincipal.INFRA_WATCHER,
    )
    await container.graph_service.commit_node(
        EnvironmentNode(
            node_id="env:payments-prod",
            name="payments-prod",
            environment_kind=EnvironmentKind.PRODUCTION,
            application_id="app:payments",
            tier=TrustRing.RING_0,
            exposure_tier=ExposureTier.INTERNET_FACING,
            compliance_domains=["PCI-DSS", "SOC2"],
        ),
        mutator=MutatorPrincipal.INFRA_WATCHER,
    )
    await container.graph_service.commit_node(
        EnvironmentNode(
            node_id="env:payments-staging",
            name="payments-staging",
            environment_kind=EnvironmentKind.STAGING,
            application_id="app:payments",
            tier=TrustRing.RING_1,
            exposure_tier=ExposureTier.EDGE_MESH,
            base_url="https://payments.staging.example",
            repro_target_eligible=True,
        ),
        mutator=MutatorPrincipal.INFRA_WATCHER,
    )
    await container.graph_service.commit_edge(
        edge_type=EdgeType.HAS_ENVIRONMENT,
        source_id="app:payments",
        target_id="env:payments-prod",
        mutator=MutatorPrincipal.INFRA_WATCHER,
    )
    await container.graph_service.commit_edge(
        edge_type=EdgeType.HAS_ENVIRONMENT,
        source_id="app:payments",
        target_id="env:payments-staging",
        mutator=MutatorPrincipal.INFRA_WATCHER,
    )
    await _pause()

    for svc_id, svc_name, ring, ep_path in [
        ("svc:payments-ingress", "payments-ingress", TrustRing.RING_0, "/v2/webhooks"),
        ("svc:checkout-api", "checkout-api", TrustRing.RING_0, "/v1/checkout"),
        ("svc:auth-gateway", "auth-gateway", TrustRing.RING_1, "/v1/token"),
    ]:
        await container.deployment_watcher.handle(
            {
                "kind": "service",
                "node_id": svc_id,
                "name": svc_name,
                "environment_id": "env:payments-prod",
                "codeowners": [f"@team-{svc_name}"],
                "trust_ring": ring.value,
                "data_sensitivity": [DataSensitivity.PCI.value],
            }
        )
        await container.deployment_watcher.handle(
            {
                "kind": "endpoint",
                "node_id": f"ep:{svc_id}/POST{ep_path}",
                "service_id": svc_id,
                "method": "POST",
                "path": ep_path,
                "ingress": ExposureTier.INTERNET_FACING.value,
            }
        )
        await _pause()

    # 2. Detect 5 vulnerabilities across services
    seeded_specs = [
        (
            "vuln:CVE-2026-0812",
            "CVE-2026-0812",
            "CWE-89",
            9.8,
            "svc:payments-ingress",
            "ep:svc:payments-ingress/POST/v2/webhooks",
            TrustRing.RING_0,
            96.0,
        ),
        (
            "vuln:CVE-2026-4102",
            "CVE-2026-4102",
            "CWE-502",
            9.4,
            "svc:checkout-api",
            "ep:svc:checkout-api/POST/v1/checkout",
            TrustRing.RING_0,
            92.0,
        ),
        (
            "vuln:CVE-2026-3319",
            "CVE-2026-3319",
            "CWE-287",
            9.1,
            "svc:auth-gateway",
            "ep:svc:auth-gateway/POST/v1/token",
            TrustRing.RING_0,
            88.5,
        ),
        (
            "vuln:CVE-2026-1178",
            "CVE-2026-1178",
            "CWE-918",
            8.6,
            "svc:auth-gateway",
            "ep:svc:auth-gateway/POST/v1/token",
            TrustRing.RING_1,
            81.0,
        ),
        (
            "vuln:CVE-2026-2904",
            "CVE-2026-2904",
            "CWE-79",
            7.8,
            "svc:checkout-api",
            "ep:svc:checkout-api/POST/v1/checkout",
            TrustRing.RING_1,
            72.0,
        ),
    ]
    vuln_ids: list[str] = []
    for vid, cve, cwe, sev, svc, ep, ring, score in seeded_specs:
        res = await container.intake_service.ingest_finding(
            {
                "node_id": vid,
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": cve,
                "cwe_id": cwe,
                "cwe_severity": sev,
                "affected_service": svc,
                "endpoint_id": ep,
                "trust_ring": ring.value,
                "exposure_tier": ExposureTier.INTERNET_FACING.value,
            }
        )
        # Ensure deterministic baseline priority score for clear Top 10 ordering
        cur = await container.graph_service.get_node(res.vulnerability.node_id)
        if isinstance(cur, VulnerabilityNode) and cur.priority_score < score:
            await container.graph_service.commit_node(
                cur.model_copy(update={"priority_score": score}),
                mutator=MutatorPrincipal.BLAST_RADIUS_SCORER,
            )
        vuln_ids.append(res.vulnerability.node_id)
        await _pause()

    # 3. Enrich top 4 findings (CVE-2026-1178 stays freshly 'detected')
    for vid in (
        "vuln:CVE-2026-0812",
        "vuln:CVE-2026-4102",
        "vuln:CVE-2026-3319",
        "vuln:CVE-2026-2904",
    ):
        await container.enrichment_workflow.enrich_vulnerability(vid)
        await _pause()

    # 4. Stage 1 + Stage 2 virgin oracle verification for top 3 findings
    for vid in ("vuln:CVE-2026-0812", "vuln:CVE-2026-4102", "vuln:CVE-2026-3319"):
        await container.verification_workflow.execute(vid)
        await _pause()

    # 5. Synthesize + Shadow + Ed25519 HITL Enforce on #1 (CVE-2026-0812) & #2 (CVE-2026-4102)
    provider = container.registry.get_adapter_provider(container.settings.key_verifier_backend)
    signer = provider.create_demo_signer("soc-lead@wattle-ward.internal")
    container.key_verifier.register_key(signer.authorized_key)
    shadow = ShadowTelemetryDigest(
        observation_window_hours=24,
        evaluated_requests=14_205_500,
        simulated_drops=0,
        false_positive_probability=0.0,
        p99_latency_delta_ms=0.06,
    )
    for vid in ("vuln:CVE-2026-0812", "vuln:CVE-2026-4102"):
        mit = await container.mitigation_workflow.synthesize_and_shadow(
            vid, shadow_telemetry=shadow
        )
        await _pause()
        if mit.evidence_bundle is not None:
            chal = await container.attestation_gate.request_enforcement_token(
                mit.evidence_bundle.bundle_id
            )
            await container.attestation_gate.submit_attestation(signer.sign_challenge(chal))
            await _pause()

    # 6. Merge remediation PR for #2 (CVE-2026-4102) -> Naked Repro Gate retires stopgap!
    await container.github_watcher.handle(
        {
            "repo": "acme/checkout-api",
            "pr_number": 518,
            "title": "Fix deserialization gadget (CVE-2026-4102)",
            "status": PRStatus.MERGED.value,
            "commit_sha": "f9e8d7c6",
            "candidate_image_digest": "img:checkout-api:patched-v2.4.1",
            "remediates_vuln_ids": ["vuln:CVE-2026-4102"],
        }
    )
    await _pause()
    await container.naked_repro_workflow.evaluate_merged_pr("pr:acme/checkout-api#518")

    return {
        "status": "completed",
        "vulnerabilities_seeded": vuln_ids,
        "enforced_vulnerability": "vuln:CVE-2026-0812",
        "remediated_vulnerability": "vuln:CVE-2026-4102",
    }
