"""Sample intentionally vulnerable staging microservice for Wattle Ward live Docker Compose demo.

Safe by design: simulates a CWE-89 SQL-injection response and an inline WAF edge filter toggle
without executing any real SQL or OS commands.
"""

import os
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict


class WebhookPayload(BaseModel):
    model_config = ConfigDict(extra="allow")
    customer_id: str = "cust-100"
    amount_cents: int = 1000


class EdgeRuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["disabled", "shadow", "enforced", "rolled_back"]


def create_staging_app() -> FastAPI:
    app = FastAPI(title="Staging Payments Target (Wattle Ward Demo)", version="0.1.0")
    state: dict[str, Any] = {"waf_mode": "disabled", "shadow_matches": 0}

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "service": "staging-payments", "waf_mode": state["waf_mode"]}

    @app.post("/_edge/waf")
    async def set_waf_mode(body: EdgeRuleUpdate) -> dict[str, Any]:
        state["waf_mode"] = body.mode
        return {"status": "updated", "waf_mode": state["waf_mode"]}

    @app.post("/v2/webhooks")
    async def process_webhook(payload: WebhookPayload) -> JSONResponse:
        suspicious = "union select" in payload.customer_id.lower()
        if suspicious:
            if state["waf_mode"] == "enforced":
                return JSONResponse(
                    status_code=403,
                    content={"error": "BLOCKED_BY_WAF", "rule": "wattle-ward-cwe-89"},
                )
            if state["waf_mode"] == "shadow":
                state["shadow_matches"] += 1
            return JSONResponse(
                status_code=500,
                content={
                    "error": "VULN_TRIGGERED:CWE-89",
                    "detail": "Simulated SQL injection trigger in staging payments webhook",
                    "shadow_matches": state["shadow_matches"],
                },
            )
        return JSONResponse(
            status_code=200,
            content={"status": "accepted", "customer_id": payload.customer_id},
        )

    return app


app = create_staging_app()


if __name__ == "__main__":
    host = os.environ.get("STAGING_HOST", "127.0.0.1")
    port = int(os.environ.get("STAGING_PORT", "8080"))
    uvicorn.run(app, host=host, port=port)
