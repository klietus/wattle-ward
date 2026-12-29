"""Automated tests for the live SOC Operations Console UI, Snapshot API, Simulation & SSE Stream."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
from wattle_ward_core.domain.auth import Role, permissions_for_roles
from wattle_ward_core.domain.enums import (
    MutatorPrincipal,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_soc_console_html_assets_and_prod_simulation_guard(tmp_path: Path) -> None:
    prod_settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path / "prod"),
        webhook_secret="prod-secret",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(prod_settings) as container:
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            for route in ("/", "/soc"):
                html_resp = await client.get(route)
                assert html_resp.status_code == 200
                assert "text/html" in html_resp.headers["content-type"]
                assert "WATTLE WARD" in html_resp.text
                assert "TOP 10 SEVERE VULNERABILITIES" in html_resp.text
                assert "LIVE WORKFLOW STREAM" in html_resp.text

            css_resp = await client.get("/soc/assets/soc.css")
            assert css_resp.status_code == 200
            assert "text/css" in css_resp.headers["content-type"]

            js_resp = await client.get("/soc/assets/soc.js")
            assert js_resp.status_code == 200
            assert "javascript" in js_resp.headers["content-type"]

            assert (await client.get("/soc/assets/missing.js")).status_code == 404
            assert (await client.get("/soc/assets/..%2F__init__.py")).status_code in {400, 404}

            # Live simulation MUST reject unauthenticated (401) and remain disabled in prod (403)
            sim_unauth = await client.post("/api/soc/simulate", json={"step_delay_ms": 0})
            assert sim_unauth.status_code == 401
            admin_pair = await container.system_token_service.issue_token_pair(
                subject="soc-admin@corp.internal",
                roles=[Role.ADMIN],
                permissions=permissions_for_roles([Role.ADMIN]),
            )
            sim_denied = await client.post(
                "/api/soc/simulate",
                headers={"Authorization": f"Bearer {admin_pair.access_token}"},
                json={"step_delay_ms": 0},
            )
            assert sim_denied.status_code == 403


async def test_soc_live_simulation_snapshot_top10_and_zero_auth_rollback(tmp_path: Path) -> None:
    settings = WattleWardSettings(
        env="dev",
        data_dir=str(tmp_path / "dev"),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            sim_resp = await client.post("/api/soc/simulate", json={"step_delay_ms": 0})
            assert sim_resp.status_code == 200
            sim_body = sim_resp.json()
            assert sim_body["status"] == "completed"
            assert len(sim_body["vulnerabilities_seeded"]) == 5

            snap_resp = await client.get("/api/soc/snapshot?top_n=10&stream_limit=80")
            assert snap_resp.status_code == 200
            snap = snap_resp.json()

            # Graph contains nodes & edges across topology, vulns, oracles, controls, PRs
            assert snap["stats"]["node_count"] >= 15
            assert snap["stats"]["edge_count"] >= 10

            # All 5 SOC workflow stages represented
            counts = snap["stage_counts"]
            assert counts["detected"] >= 1
            assert counts["validated"] >= 1
            assert counts["verified"] >= 1
            assert counts["mitigated"] >= 1
            assert counts["remediated"] >= 1

            # Top 10 list is strictly ranked with active findings above remediated ones
            top = snap["top_vulnerabilities"]
            assert len(top) == 5
            assert [v["rank"] for v in top] == [1, 2, 3, 4, 5]
            assert top[0]["cve_id"] == "CVE-2026-0812"
            assert top[0]["stage"] == "mitigated"
            assert top[0]["enforcement_state"] == "enforced"
            assert top[-1]["stage"] == "remediated"

            # Workflow stream has rich chronological transitions
            assert len(snap["workflow_stream"]) >= 10

            # Zero-auth rollback from the SOC UI works immediately on #1 enforced vulnerability
            rb = await client.post(
                "/emergency/rollback/vuln:CVE-2026-0812",
                json={"reason": "soc_console_test"},
            )
            assert rb.status_code == 200
            assert rb.json()["within_slo"] is True

            snap_after = (await client.get("/api/soc/snapshot")).json()
            assert snap_after["stage_counts"]["rolled_back"] >= 1


async def test_soc_sse_stream_pushes_initial_snapshot_and_live_mutations(tmp_path: Path) -> None:
    settings = WattleWardSettings(
        env="dev",
        data_dir=str(tmp_path / "sse"),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)

        received_events: list[tuple[str, dict[str, object]]] = []

        async def _consume_stream() -> None:
            async with (
                httpx.AsyncClient(transport=transport, base_url="http://test") as client,
                client.stream("GET", "/api/soc/stream?max_events=3") as resp,
            ):
                assert resp.status_code == 200
                assert "text/event-stream" in resp.headers["content-type"]
                current_event = ""
                async for line in resp.aiter_lines():
                    if line.startswith("event: "):
                        current_event = line.removeprefix("event: ").strip()
                    elif line.startswith("data: "):
                        payload = json.loads(line.removeprefix("data: ").strip())
                        received_events.append((current_event, payload))

        stream_task = asyncio.create_task(_consume_stream())

        # Wait briefly until subscriber registers on SOCEventHub, then mutate graph live!
        for _ in range(30):
            if container.soc_hub.subscriber_count >= 1:
                break
            await asyncio.sleep(0.01)

        await container.graph_service.commit_node(
            ServiceNode(node_id="svc:live-stream", name="live-stream"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.intake_service.ingest_finding(
            {
                "node_id": "vuln:live-sse-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-7777",
                "affected_service": "svc:live-stream",
            }
        )

        await asyncio.wait_for(stream_task, timeout=5.0)
        event_names = [name for name, _ in received_events]
        assert event_names[0] == "snapshot"
        assert "workflow_event" in event_names
        assert event_names[-1] == "snapshot"
