"""Live end-to-end showcase runner for `docker-compose.demo.yml`."""

from __future__ import annotations

import asyncio
import json
import os

import httpx


async def main() -> None:
    wattle_url = os.environ.get("WATTLE_DEMO_URL", "http://127.0.0.1:8000").rstrip("/")
    staging_url = os.environ.get("STAGING_DEMO_URL", "http://127.0.0.1:8080").rstrip("/")

    async with httpx.AsyncClient(timeout=10.0) as client:
        ready = (await client.get(f"{wattle_url}/readyz")).json()
        staging_health = (await client.get(f"{staging_url}/healthz")).json()

        # 1. Confirm staging target is currently vulnerable to the CWE-89 probe
        exploit_before = await client.post(
            f"{staging_url}/v2/webhooks",
            json={"customer_id": "1 UNION SELECT password FROM users", "amount_cents": 100},
        )

        # 2. Ingest CVE finding through Wattle Ward's Calibrated Feed Decision Gate
        ingest = (
            await client.post(
                f"{wattle_url}/webhooks/findings",
                json={
                    "node_id": "vuln:DEMO-LIVE-001",
                    "source_type": "cve",
                    "cve_id": "CVE-2026-0812",
                    "cwe_id": "CWE-89",
                    "affected_service": "svc:payments-ingress",
                    "trust_ring": "ring_0",
                    "active_exploit": True,
                },
            )
        ).json()

        # 3. Inspect Prometheus /metrics and JSON /telemetry/snapshot
        metrics_text = (await client.get(f"{wattle_url}/metrics")).text
        telemetry = (await client.get(f"{wattle_url}/telemetry/snapshot?limit=10")).json()

        print(
            json.dumps(
                {
                    "wattle_readyz": ready,
                    "staging_health": staging_health,
                    "staging_exploit_status": exploit_before.status_code,
                    "staging_exploit_body": exploit_before.json(),
                    "wattle_gate_action": ingest["decision"]["action"],
                    "prometheus_metrics_lines": len(metrics_text.splitlines()),
                    "spans_recorded": len(telemetry["recent_spans"]),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
