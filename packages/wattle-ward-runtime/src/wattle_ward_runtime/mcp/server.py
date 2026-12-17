"""FastMCP server with --mode readonly (developer & telemetry queries) and --mode full (all 15 tools)."""

from __future__ import annotations

import time
from collections.abc import Awaitable
from datetime import datetime
from typing import Any, Literal, TypeVar

from mcp.server.mcpserver import MCPServer
from wattle_ward_core.domain.enums import (
    EnforcementState,
    NodeType,
    ReproStatus,
)
from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames

from wattle_ward_runtime.container import WattleWardContainer

T = TypeVar("T")


def build_mcp_server(
    container: WattleWardContainer,
    *,
    mode: Literal["readonly", "full"] = "readonly",
) -> MCPServer:
    """Construct the official MCP server bound to a WattleWardContainer."""
    mcp = MCPServer("wattle-ward")

    async def _instrument(tool_name: str, coro: Awaitable[T]) -> T:
        t0 = time.perf_counter()
        outcome = "ok"
        with container.telemetry.start_span("mcp.tool", attributes={"tool": tool_name}):
            try:
                return await coro
            except Exception:
                outcome = "error"
                raise
            finally:
                duration_ms = (time.perf_counter() - t0) * 1000.0
                container.telemetry.metrics.increment(
                    MetricNames.MCP_TOOL_CALLS_TOTAL,
                    tags={"tool": tool_name, "outcome": outcome},
                )
                container.telemetry.metrics.observe_histogram(
                    MetricNames.MCP_TOOL_DURATION_MS,
                    duration_ms,
                    tags={"tool": tool_name},
                )

    # ------------------------------------------------------------------
    # Read-Only Developer & Audit Tools (enabled in both readonly & full)
    # ------------------------------------------------------------------

    @mcp.tool()
    async def list_unresolved_vulnerabilities(
        tier: str | None = None,
        min_priority: float = 0.0,
        state: str | None = None,
    ) -> list[dict[str, Any]]:
        """List unresolved canonical vulnerability records matching optional tier/priority/state."""
        vulns = await container.graph_service.list_nodes(NodeType.VULNERABILITY)
        results: list[dict[str, Any]] = []
        for node in vulns:
            if not isinstance(node, VulnerabilityNode):
                continue
            if node.repro_status == ReproStatus.RESOLVED:
                continue
            if node.priority_score < min_priority:
                continue
            if tier and node.trust_ring.value != tier and node.exposure_tier.value != tier:
                continue
            record = await container.graph_service.build_canonical_vulnerability(node.node_id)
            if state:
                if state == "shadow_complete":
                    if (
                        record.enforcement_state != EnforcementState.SHADOW
                        or not record.evidence_bundle_hash
                    ):
                        continue
                elif record.enforcement_state is None or record.enforcement_state.value != state:
                    continue
            results.append(record.model_dump(mode="json"))
        return sorted(results, key=lambda r: float(r["priority_score"]), reverse=True)

    @mcp.tool()
    async def get_evidence_bundle(vuln_id: str) -> dict[str, Any]:
        """Fetch the content-addressed EvidenceBundle JSON for a vulnerability's mitigation."""
        record = await container.graph_service.build_canonical_vulnerability(vuln_id)
        if not record.evidence_bundle_hash:
            return {"error": f"No EvidenceBundle compiled yet for '{vuln_id}'"}
        bundle = await container.artifact_store.get_json(record.evidence_bundle_hash)
        return dict(bundle)

    @mcp.tool()
    async def query_symbolic_blast_radius(
        target_symbol: str,
        depth: int = 3,
    ) -> dict[str, Any]:
        """Traverse the live Symbolic Graph around `target_symbol` up to `depth` hops."""
        traversal = await container.graph_service.query_blast_radius(target_symbol, depth=depth)
        return {
            "root_id": traversal.root_id,
            "node_count": len(traversal.nodes),
            "edge_count": len(traversal.edges),
            "nodes": {nid: n.model_dump(mode="json") for nid, n in traversal.nodes.items()},
            "edges": [e.model_dump(mode="json") for e in traversal.edges],
        }

    @mcp.tool()
    async def verify_compensating_controls(
        service_id: str,
        cwe_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return live WAF/eBPF ControlNodes shielding `service_id` (optionally filtered by CWE)."""
        controls = await container.graph_service.list_nodes(NodeType.CONTROL)
        matched: list[dict[str, Any]] = []
        for node in controls:
            if not isinstance(node, ControlNode):
                continue
            if node.target_service_id != service_id:
                continue
            if cwe_id and node.target_cwe_id != cwe_id:
                continue
            matched.append(node.model_dump(mode="json"))
        return matched

    @mcp.tool()
    async def get_deployment_lineage(commit_sha: str, env: str) -> dict[str, Any]:
        """Map a git commit SHA + environment to running deployments, PRs, and security oracles."""
        return await container.lineage_service.get_deployment_lineage(
            commit_sha=commit_sha, env=env
        )

    @mcp.tool()
    async def inspect_reasoning_trace(decision_id: str) -> dict[str, Any]:
        """Return the full deterministic graph path and proof hash for an automated decision."""
        trace = await container.ledger_store.get_trace(decision_id)
        if trace is None:
            return {"error": f"ReasoningTrace '{decision_id}' not found"}
        return trace.model_dump(mode="json")

    @mcp.tool()
    async def get_posture_changelog(since_timestamp: str | None = None) -> list[dict[str, Any]]:
        """Return recent immutable state-change events for morning standup situational awareness."""
        since_dt = (
            datetime.fromisoformat(since_timestamp.replace("Z", "+00:00"))
            if since_timestamp
            else None
        )
        events = await container.ledger_store.list_events(since=since_dt)
        return [e.model_dump(mode="json") for e in events]

    @mcp.tool()
    async def check_dependency_reachability(
        package_name: str,
        ecosystem: str | None = None,
        symbols: list[str] | None = None,
    ) -> dict[str, Any]:
        """Answer 'which repos have this dependency?' and 'is this in use?' via AST/manifest scan."""
        return await _instrument(
            "check_dependency_reachability",
            container.check_dependency_reachability(
                package_name=package_name,
                ecosystem=ecosystem,
                symbols=symbols,
            ),
        )

    @mcp.tool()
    async def get_telemetry_snapshot(span_limit: int = 25) -> dict[str, Any]:
        """Return live metrics snapshot (counters, gauges, latency histograms) and recent spans."""

        async def _run() -> dict[str, Any]:
            return container.get_telemetry_snapshot(span_limit=max(0, min(span_limit, 200)))

        return await _instrument("get_telemetry_snapshot", _run())

    @mcp.tool()
    async def list_application_environments(application_id: str) -> dict[str, Any]:
        """List all dev/qa/staging/prod EnvironmentNodes for an application and its active repro target."""
        return await _instrument(
            "list_application_environments",
            container.list_application_environments(application_id),
        )

    # ------------------------------------------------------------------
    # Full AppSec Operational & Governance Tools (ONLY in --mode full)
    # ------------------------------------------------------------------
    if mode == "full":

        @mcp.tool()
        async def dispatch_enrichment(vuln_id: str) -> dict[str, Any]:
            """Run matching EnrichmentProviders (e.g. CVE research) and validate applicability."""
            outcome = await container.enrichment_workflow.enrich_vulnerability(vuln_id)
            return outcome.model_dump(mode="json")

        @mcp.tool()
        async def dispatch_reproduction(
            vuln_id: str,
            force_fresh: bool = True,
        ) -> dict[str, Any]:
            """Trigger isolated Stage 1 Synthesis + Stage 2 Cold-Boot Validation for `vuln_id`."""
            outcome = await container.verification_workflow.execute(vuln_id)
            return {
                "vulnerability_id": outcome.vulnerability.node_id,
                "repro_status": outcome.vulnerability.repro_status.value,
                "oracle_node_id": outcome.oracle.node_id,
                "repro_script_ref": outcome.repro_script_ref,
                "trace_artifact_ref": outcome.trace_artifact_ref,
                "stage1_sandbox_id": outcome.stage1_sandbox_id,
                "stage2_sandbox_id": outcome.stage2_sandbox_id,
                "force_fresh": force_fresh,
            }

        @mcp.tool()
        async def request_enforcement_token(bundle_hash: str) -> dict[str, Any]:
            """Validate roll-forward gates and issue a single-use Ed25519 signing challenge."""
            challenge = await container.attestation_gate.request_enforcement_token(bundle_hash)
            return challenge.model_dump(mode="json")

        @mcp.tool()
        async def submit_attestation(token: dict[str, Any]) -> dict[str, Any]:
            """Verify signed Ed25519 HITL attestation token and promote mitigation to enforced."""
            parsed = HITLAttestationToken.model_validate(token)
            ctrl, receipt = await container.attestation_gate.submit_attestation(parsed)
            return {
                "control_id": ctrl.node_id,
                "enforcement_state": ctrl.enforcement_state.value,
                "edge_mode": receipt.mode,
                "confirmed_at": receipt.confirmed_at.isoformat(),
            }

        @mcp.tool()
        async def abort_mitigation_rollback(vuln_id: str, reason: str) -> dict[str, Any]:
            """ZERO-AUTH emergency rollback: atomically unbind active mitigation in <100ms."""
            receipt = await container.rollback_engine.rollback_for_vulnerability(
                vuln_id,
                reason=reason,
                trigger_source="manual_mcp",
            )
            return receipt.model_dump(mode="json")

    return mcp
