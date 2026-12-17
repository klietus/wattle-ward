"""Tests for HTTPTrafficReplayEngine, GitHubRepoInspector, GitHubPRCreator, and demo staging app."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.verification import (
    RemediationPatchProposal,
    RemediationValidationResult,
)
from wattle_ward_local.github_integration import (
    GitHubIntegrationConfig,
    GitHubPRCreator,
    GitHubRepoInspector,
)
from wattle_ward_local.traffic_replay import (
    HTTPTrafficReplayConfig,
    HTTPTrafficReplayEngine,
    ReplayCorpusRequest,
)
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def _load_demo_staging_app() -> Any:
    import sys

    demo_path = Path(__file__).resolve().parents[1] / "demo" / "staging_payments_app.py"
    spec = importlib.util.spec_from_file_location("staging_payments_app", demo_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["staging_payments_app"] = mod
    spec.loader.exec_module(mod)
    return mod.create_staging_app()


async def test_http_traffic_replay_engine_with_ndjson_corpus_and_live_demo_app(
    tmp_path: Path,
) -> None:
    staging_app = _load_demo_staging_app()
    transport = httpx.ASGITransport(app=staging_app)

    # 1. Verify demo staging app triggers VULN_TRIGGERED, blocks when WAF enforced, and reverts on rollback
    async with httpx.AsyncClient(transport=transport, base_url="http://staging-payments") as client:
        assert (await client.get("/healthz")).status_code == 200
        vuln_resp = await client.post(
            "/v2/webhooks", json={"customer_id": "1 UNION SELECT 1", "amount_cents": 100}
        )
        assert vuln_resp.status_code == 500
        assert "VULN_TRIGGERED" in vuln_resp.json()["error"]

        await client.post("/_edge/waf", json={"mode": "enforced"})
        blocked_resp = await client.post(
            "/v2/webhooks", json={"customer_id": "1 UNION SELECT 1", "amount_cents": 100}
        )
        assert blocked_resp.status_code == 403

        await client.post("/_edge/waf", json={"mode": "rolled_back"})
        reopened_resp = await client.post(
            "/v2/webhooks", json={"customer_id": "1 UNION SELECT 1", "amount_cents": 100}
        )
        assert reopened_resp.status_code == 500

    # 2. Replay real NDJSON corpus from demo/corpus/ against the live ASGI staging app
    corpus_dir = Path(__file__).resolve().parents[1] / "demo" / "corpus"
    replay = HTTPTrafficReplayEngine(
        HTTPTrafficReplayConfig(
            target_base_url="http://staging-payments",
            corpus_dir=str(corpus_dir),
        ),
        transport=transport,
    )
    clean_result = await replay.evaluate(
        mitigation_artifact='SecRule ARGS "@rx union\\s+select" "id:1,deny,status:403"',
        corpus_id="prod-historical-corpus",
    )
    assert clean_result.evaluated_requests == 4
    assert clean_result.false_positives == 0
    assert clean_result.false_positive_rate == 0.0
    assert clean_result.p99_latency_delta_ms >= 0.0

    # 3. Verify JSON list corpus & false-positive detection when benign traffic gets 403/500
    json_corpus_dir = tmp_path / "corpora"
    json_corpus_dir.mkdir()
    (json_corpus_dir / "fp-check.json").write_text(
        json.dumps(
            [
                {"method": "GET", "path": "/ok", "expected_status": 200},
                {"method": "GET", "path": "/blocked-by-bad-rule", "expected_status": 200},
            ]
        ),
        encoding="utf-8",
    )

    def _fp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/blocked-by-bad-rule":
            return httpx.Response(403, text="false positive")
        return httpx.Response(200, text="ok")

    fp_replay = HTTPTrafficReplayEngine(
        HTTPTrafficReplayConfig(
            target_base_url="http://shadow.local",
            corpus_dir=str(json_corpus_dir),
        ),
        transport=httpx.MockTransport(_fp_handler),
    )
    fp_result = await fp_replay.evaluate(mitigation_artifact="bad-rule", corpus_id="fp-check")
    assert fp_result.evaluated_requests == 2
    assert fp_result.false_positives == 1
    assert fp_result.false_positive_rate == pytest.approx(0.5)

    # 4. Inline corpus fallback + connection error counts as false positive
    inline_replay = HTTPTrafficReplayEngine(
        HTTPTrafficReplayConfig(target_base_url="http://err.local"),
        inline_corpus=[ReplayCorpusRequest(method="GET", path="/boom", expected_status=200)],
        transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("down"))),
    )
    err_res = await inline_replay.evaluate(mitigation_artifact="r", corpus_id="inline")
    assert err_res.false_positives == 1


async def test_github_repo_inspector_and_draft_pr_creator(tmp_path: Path) -> None:
    pyproject_b64 = base64.b64encode(
        b'[project]\nname = "payments"\ndependencies = ["PyYAML>=6.0"]\n'
        b'[project.optional-dependencies]\ndev = ["pytest>=8.0"]\n'
    ).decode("ascii")
    pkg_json_b64 = base64.b64encode(
        json.dumps(
            {"dependencies": {"lodash": "^4.17.20"}, "devDependencies": {"vitest": "^1.0"}}
        ).encode()
    ).decode("ascii")
    gomod_b64 = base64.b64encode(
        b"module acme/gw\nrequire github.com/gin-gonic/gin v1.9.1\n"
    ).decode("ascii")
    cargo_b64 = base64.b64encode(b'[dependencies]\nserde = "1.0"\n').decode("ascii")

    pr_calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def _github_router(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        pr_calls.append((request.method, path, body))

        if path == "/orgs/acme/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": "acme/payments", "archived": False},
                    {"full_name": "acme/web", "archived": False},
                    {"full_name": "acme/old", "archived": True},
                ],
            )
        if path == "/repos/acme/payments/contents/pyproject.toml":
            return httpx.Response(200, json={"content": pyproject_b64})
        if path == "/repos/acme/payments/contents/go.mod":
            return httpx.Response(200, json={"content": gomod_b64})
        if path == "/repos/acme/payments/contents/Cargo.toml":
            return httpx.Response(200, json={"content": cargo_b64})
        if path == "/repos/acme/web/contents/package.json":
            return httpx.Response(200, json={"content": pkg_json_b64})
        if path == "/search/code":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"path": "src/payments/loader.py"},
                        {"path": "tests/test_loader.py"},
                    ]
                },
            )
        if path == "/repos/acme/payments/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "abc123def456"}})
        if path == "/repos/acme/payments/git/refs":
            return httpx.Response(201, json={"ref": body["ref"] if body else ""})
        if path.startswith("/repos/acme/payments/contents/.wattle-ward/remediations/"):
            return httpx.Response(201, json={"commit": {"sha": "commit999"}})
        if path == "/repos/acme/payments/pulls":
            return httpx.Response(
                201,
                json={
                    "number": 412,
                    "html_url": "https://github.com/acme/payments/pull/412",
                    "draft": True,
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    cfg = GitHubIntegrationConfig(
        api_url="https://api.github.local",
        token="ghp-test-token",  # pragma: allowlist secret
        org="acme",
    )
    inspector = GitHubRepoInspector(cfg, transport=httpx.MockTransport(_github_router))

    repos = await inspector.list_repositories()
    assert repos == ["acme/payments", "acme/web"]

    py_matches = await inspector.find_dependency_in_repos("pyyaml", ecosystem="PyPI")
    assert len(py_matches) == 1
    assert py_matches[0].repo_id == "acme/payments"
    assert py_matches[0].is_dev_only is False

    npm_matches = await inspector.find_dependency_in_repos("lodash", ecosystem="npm")
    assert len(npm_matches) == 1 and npm_matches[0].repo_id == "acme/web"

    go_matches = await inspector.find_dependency_in_repos(
        "github.com/gin-gonic/gin", ecosystem="Go"
    )
    assert len(go_matches) == 1

    rust_matches = await inspector.find_dependency_in_repos("serde", ecosystem="crates.io")
    assert len(rust_matches) == 1

    usages = await inspector.find_symbol_usages("acme/payments", "pyyaml", symbols=["load"])
    assert len(usages) == 2
    assert any(not u.in_test_code for u in usages)
    assert any(u.in_test_code for u in usages)

    # Draft PR Creator
    creator = GitHubPRCreator(cfg, transport=httpx.MockTransport(_github_router))
    proposal = RemediationPatchProposal(
        target_files=["src/payments/loader.py"],
        unified_diff="--- a/src/payments/loader.py\n+++ b/src/payments/loader.py\n-yaml.load(x)\n+yaml.safe_load(x)\n",
        summary="Switch yaml.load to yaml.safe_load",
        line_churn=2,
    )

    # Unverified remediation MUST be rejected!
    unverified = RemediationValidationResult(
        vulnerability_node_id="vuln:gh-1",
        canonical_id="CVE-2026-5000",
        patch_artifact_ref="sha256:abc",
        repro_defeated=False,
        regression_suite_passed=True,
        ready_for_appsec_pr=False,
        target_files=proposal.target_files,
        line_churn=2,
    )
    with pytest.raises(WattleWardError, match="Refusing to open remediation PR"):
        await creator.open_draft_remediation_pr(
            repo="acme/payments", validation=unverified, proposal=proposal
        )

    # Verified remediation opens a DRAFT PR
    verified = unverified.model_copy(update={"repro_defeated": True, "ready_for_appsec_pr": True})
    opened = await creator.open_draft_remediation_pr(
        repo="acme/payments",
        validation=verified,
        proposal=proposal,
        cve_id="CVE-2026-5000",
        repro_script_ref="sha256:repro123",
    )
    assert opened.pr_number == 412
    assert opened.draft is True
    assert opened.html_url == "https://github.com/acme/payments/pull/412"

    # Verify runtime DI switching for replay_backend="http" and repo_inspector_backend="github"
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        replay_backend="http",
        replay_target_url="http://staging-payments:8080",
        repo_inspector_backend="github",
        github_org="acme",
        github_repos="acme/payments,acme/web",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        assert isinstance(container.replay_engine, HTTPTrafficReplayEngine)
        assert isinstance(container.repo_inspector, GitHubRepoInspector)
