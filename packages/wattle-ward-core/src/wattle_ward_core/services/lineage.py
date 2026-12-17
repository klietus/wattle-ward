"""LineageService — provenance chains, deployment lineage, and threat-model invariant checks."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import EdgeType, EnforcementState, NodeType
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.services.graph_service import SymbolicGraphService


class LineageService:
    """Single-hop and multi-hop provenance and drift queries over the Symbolic Graph."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        self._graph = graph_service

    async def get_deployment_lineage(self, *, commit_sha: str, env: str) -> dict[str, Any]:
        """Map a git commit SHA + environment to running deployments, flags, PRs, and oracles."""
        deployments = [
            n
            for n in await self._graph.list_nodes(NodeType.DEPLOYMENT)
            if isinstance(n, DeploymentNode)
            and n.commit_sha.startswith(commit_sha)
            and (n.environment_id == env or n.environment_id.endswith(env))
        ]
        prs = [
            n
            for n in await self._graph.list_nodes(NodeType.PR)
            if isinstance(n, PRNode) and n.commit_sha.startswith(commit_sha)
        ]
        service_ids = {d.service_id for d in deployments}
        oracles = [
            n
            for n in await self._graph.list_nodes(NodeType.ORACLE)
            if isinstance(n, OracleNode) and n.service_id in service_ids
        ]
        return {
            "commit_sha": commit_sha,
            "environment": env,
            "deployments": [d.model_dump(mode="json") for d in deployments],
            "pull_requests": [p.model_dump(mode="json") for p in prs],
            "security_oracles": [o.model_dump(mode="json") for o in oracles],
        }

    async def get_bug_bounty_lineage(self, vuln_id: str) -> dict[str, Any]:
        """Traverse VulnerabilityNode <- remediates <- [PRs] <- bundles <- Deployment + Controls."""
        vuln = await self._graph.require_node(vuln_id)
        if not isinstance(vuln, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")

        remediating_edges = await self._graph.graph.get_edges(
            target_id=vuln.node_id, edge_type=EdgeType.REMEDIATES
        )
        closing_edges = await self._graph.graph.get_edges(
            target_id=vuln.node_id, edge_type=EdgeType.CLOSES
        )
        pr_nodes: list[PRNode] = []
        deployment_nodes: list[DeploymentNode] = []
        for edge in remediating_edges + closing_edges:
            pr = await self._graph.get_node(edge.source_id)
            if isinstance(pr, PRNode):
                pr_nodes.append(pr)
                bundle_edges = await self._graph.graph.get_edges(
                    target_id=pr.node_id, edge_type=EdgeType.BUNDLES
                )
                for b_edge in bundle_edges:
                    dep = await self._graph.get_node(b_edge.source_id)
                    if isinstance(dep, DeploymentNode):
                        deployment_nodes.append(dep)

        mit_edges = await self._graph.graph.get_edges(
            target_id=vuln.node_id, edge_type=EdgeType.MITIGATES
        )
        controls = []
        for edge in mit_edges:
            ctrl = await self._graph.get_node(edge.source_id)
            if isinstance(ctrl, ControlNode):
                controls.append(
                    {
                        "control": ctrl.model_dump(mode="json"),
                        "edge_properties": dict(edge.properties),
                    }
                )

        return {
            "vulnerability": vuln.model_dump(mode="json"),
            "remediating_prs": [p.model_dump(mode="json") for p in pr_nodes],
            "deployments": [d.model_dump(mode="json") for d in deployment_nodes],
            "controls": controls,
        }

    async def get_project_lineage(self, project_id: str) -> dict[str, Any]:
        """Traverse ProjectNode <- advances/completes <- [PRs] <- bundles <- Deployments."""
        proj = await self._graph.require_node(project_id)
        if not isinstance(proj, ProjectNode):
            raise TypeError(f"Expected ProjectNode for '{project_id}'")

        edges = await self._graph.graph.get_edges(
            target_id=proj.node_id, edge_type=EdgeType.ADVANCES
        ) + await self._graph.graph.get_edges(target_id=proj.node_id, edge_type=EdgeType.COMPLETES)
        prs: list[PRNode] = []
        deployments: list[DeploymentNode] = []
        for edge in edges:
            pr = await self._graph.get_node(edge.source_id)
            if isinstance(pr, PRNode):
                prs.append(pr)
                for b_edge in await self._graph.graph.get_edges(
                    target_id=pr.node_id, edge_type=EdgeType.BUNDLES
                ):
                    dep = await self._graph.get_node(b_edge.source_id)
                    if isinstance(dep, DeploymentNode):
                        deployments.append(dep)

        return {
            "project": proj.model_dump(mode="json"),
            "pull_requests": [p.model_dump(mode="json") for p in prs],
            "deployments": [d.model_dump(mode="json") for d in deployments],
        }

    async def detect_broken_invariants(self) -> list[dict[str, Any]]:
        """Detect ThreatModels/ADRs whose assumed controls are inactive or governed services deprecated."""
        findings: list[dict[str, Any]] = []
        tms = [
            n
            for n in await self._graph.list_nodes(NodeType.THREAT_MODEL)
            if isinstance(n, ThreatModelNode)
        ]
        for tm in tms:
            assumes_edges = await self._graph.graph.get_edges(
                source_id=tm.node_id, edge_type=EdgeType.ASSUMES
            )
            for edge in assumes_edges:
                ctrl = await self._graph.get_node(edge.target_id)
                if (
                    isinstance(ctrl, ControlNode)
                    and ctrl.enforcement_state != EnforcementState.ENFORCED
                ):
                    findings.append(
                        {
                            "threat_model_id": tm.node_id,
                            "violation_type": "assumed_control_not_enforced",
                            "control_id": ctrl.node_id,
                            "control_state": ctrl.enforcement_state.value,
                        }
                    )

            governs_edges = await self._graph.graph.get_edges(
                source_id=tm.node_id, edge_type=EdgeType.GOVERNS
            )
            for edge in governs_edges:
                svc = await self._graph.get_node(edge.target_id)
                if isinstance(svc, ServiceNode) and svc.deprecated:
                    findings.append(
                        {
                            "threat_model_id": tm.node_id,
                            "violation_type": "governed_service_deprecated",
                            "service_id": svc.node_id,
                        }
                    )
        return findings
