"""Tests for OSVLiveEnrichmentProvider, CodeReachabilityEnrichmentProvider, and chained enrichment."""

from __future__ import annotations

from pathlib import Path

import httpx
from wattle_ward_core.domain.enums import (
    EnrichmentStatus,
    ReachabilityVerdict,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_local.code_reachability import (
    CodeReachabilityEnrichmentProvider,
    LocalFilesystemRepoInspector,
)
from wattle_ward_local.osv_enrichment import OSVLiveEnrichmentProvider, OSVProviderConfig
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def _create_sample_repos(base: Path) -> tuple[Path, Path, Path]:
    """Create 3 realistic multi-language repos: vulnerable-in-use, unused-dep, and js/go repo."""
    # Repo 1: Python repo declaring PyYAML and calling vulnerable yaml.load() in production code
    repo_active = base / "payments-service"
    (repo_active / "src").mkdir(parents=True)
    (repo_active / "pyproject.toml").write_text(
        '[project]\nname = "payments-service"\ndependencies = ["PyYAML==5.3.1", "pydantic>=2.0"]\n',
        encoding="utf-8",
    )
    (repo_active / "src" / "config_loader.py").write_text(
        "import yaml\n\ndef load_tenant_config(raw: str) -> object:\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )

    # Repo 2: Python repo declaring PyYAML ONLY in dev deps / test file (NOT in prod use!)
    repo_unused = base / "reporting-worker"
    (repo_unused / "tests").mkdir(parents=True)
    (repo_unused / "pyproject.toml").write_text(
        '[project]\nname = "reporting-worker"\ndependencies = ["httpx>=0.28"]\n'
        '[project.optional-dependencies]\ndev = ["PyYAML==5.3.1"]\n',
        encoding="utf-8",
    )
    (repo_unused / "tests" / "test_fixture.py").write_text(
        "import yaml\n\ndef test_parse():\n    assert yaml.load('a: 1') == {'a': 1}\n",
        encoding="utf-8",
    )

    # Repo 3: JS + Go + Rust polyglot repo declaring lodash, golang.org/x/net, and serde
    repo_poly = base / "web-edge"
    (repo_poly / "src").mkdir(parents=True)
    (repo_poly / "package.json").write_text(
        '{"name": "web-edge", "dependencies": {"lodash": "4.17.15"}}\n',
        encoding="utf-8",
    )
    (repo_poly / "src" / "merge.ts").write_text(
        "import merge from 'lodash';\nexport function combine(a: any, b: any) { return merge(a, b); }\n",
        encoding="utf-8",
    )
    (repo_poly / "go.mod").write_text(
        "module example.com/edge\nrequire golang.org/x/net v0.17.0\n",
        encoding="utf-8",
    )
    (repo_poly / "Cargo.toml").write_text(
        '[package]\nname = "edge"\n[dependencies]\nserde = "1.0"\n',
        encoding="utf-8",
    )
    return repo_active, repo_unused, repo_poly


async def test_multi_repo_dependency_discovery_and_ast_reachability(tmp_path: Path) -> None:
    repo_active, repo_unused, repo_poly = _create_sample_repos(tmp_path)
    inspector = LocalFilesystemRepoInspector([repo_active, repo_unused, repo_poly])
    provider = CodeReachabilityEnrichmentProvider(inspector=inspector)

    # Question 1 & 2: Which repos have PyYAML, and is yaml.load in use?
    pyyaml_report = await provider.analyze_package_reachability(
        package_name="PyYAML",
        ecosystem="PyPI",
        symbols=["load"],
    )
    assert pyyaml_report["in_use"] is True
    assert pyyaml_report["reachability_verdict"] == ReachabilityVerdict.REACHABLE.value
    matched_repos = {r["repo_id"] for r in pyyaml_report["affected_repos"]}
    assert matched_repos == {"payments-service", "reporting-worker"}
    prod_calls = [
        u
        for u in pyyaml_report["usage_locations"]
        if not u["in_test_code"] and u["usage_kind"] == "call"
    ]
    assert len(prod_calls) == 1
    assert prod_calls[0]["repo_id"] == "payments-service"
    assert prod_calls[0]["file_path"] == "src/config_loader.py"
    assert prod_calls[0]["line_number"] == 4

    # If vulnerable symbol is `unsafe_load` (NOT called anywhere), reachability is UNREACHABLE!
    symbol_miss = await provider.analyze_package_reachability(
        package_name="PyYAML",
        symbols=["unsafe_load"],
    )
    assert symbol_miss["in_use"] is False
    assert symbol_miss["reachability_verdict"] == ReachabilityVerdict.UNREACHABLE.value

    # Polyglot JS / Go / Rust manifest & usage checks
    lodash_report = await provider.analyze_package_reachability(
        package_name="lodash", ecosystem="npm", symbols=["merge"]
    )
    assert lodash_report["in_use"] is True
    assert lodash_report["affected_repos"][0]["repo_id"] == "web-edge"

    go_matches = await inspector.find_dependency_in_repos("golang.org/x/net", ecosystem="Go")
    assert len(go_matches) == 1 and go_matches[0].version_spec == "v0.17.0"

    rust_matches = await inspector.find_dependency_in_repos("serde", ecosystem="crates.io")
    assert len(rust_matches) == 1

    # Absent package -> not in use
    absent = await provider.analyze_package_reachability(package_name="nonexistent-lib")
    assert absent["in_use"] is False
    assert absent["affected_repos"] == []


async def test_chained_osv_live_and_code_reachability_workflow(tmp_path: Path) -> None:
    """Raw CVE (no package name yet) -> osv_live discovers PyYAML + symbol `load` ->
    code_reachability proves in-use in `payments-service` vs. unused in `reporting-worker`."""
    repo_active, repo_unused, _ = _create_sample_repos(tmp_path / "repos")

    osv_advisory = {
        "id": "GHSA-8q59-q68h-6hv4",
        "aliases": ["CVE-2020-14343"],
        "database_specific": {"cwe_ids": ["CWE-502"], "severity": "CRITICAL"},
        "affected": [
            {
                "package": {"name": "PyYAML", "ecosystem": "PyPI"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}
                ],
                "ecosystem_specific": {"imports": [{"path": "yaml", "symbols": ["load"]}]},
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-14343"}
        ],
    }

    def _osv_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/v1/vulns/CVE-2020-14343"):
            return httpx.Response(200, json=osv_advisory)
        return httpx.Response(404, json={"message": "not found"})

    osv_provider = OSVLiveEnrichmentProvider(
        OSVProviderConfig(base_url="https://api.osv.dev"),
        transport=httpx.MockTransport(_osv_handler),
    )

    # Case 1: Scanning repo where PyYAML.load IS actively called -> VALIDATED & ready for repro
    settings1 = WattleWardSettings(
        data_dir=str(tmp_path / "data1"),
        enable_reactive_workflows=False,
        enrichment_providers="code_reachability",
        repo_roots=str(repo_active),
    )
    async with WattleWardContainer(settings1) as c1:
        # Place osv_live ahead of code_reachability to test ordered enrichment chaining
        c1.enrichment_workflow._providers = [
            osv_provider,
            CodeReachabilityEnrichmentProvider(LocalFilesystemRepoInspector([repo_active])),
        ]
        intake = await c1.intake_service.ingest_finding(
            {
                "node_id": "vuln:pyyaml-active",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2020-14343",
                "affected_service": "svc:payments-service",
                # Notice: affected_package intentionally OMITTED — osv_live discovers it!
            }
        )
        outcome = await c1.enrichment_workflow.enrich_vulnerability(intake.vulnerability.node_id)
        assert outcome.final_status == EnrichmentStatus.VALIDATED
        assert outcome.ready_for_repro is True
        assert outcome.in_use is True
        assert outcome.reachability_verdict == ReachabilityVerdict.REACHABLE
        assert [r.repo_id for r in outcome.affected_repos] == ["payments-service"]
        assert len(outcome.usage_locations) >= 2  # import + call

        updated = await c1.graph_service.get_node(intake.vulnerability.node_id)
        assert isinstance(updated, VulnerabilityNode)
        assert updated.affected_package == "PyYAML"
        assert updated.affected_repos == ["payments-service"]
        assert updated.dependency_in_use is True
        assert updated.cwe_id == "CWE-502"

    # Case 2: Scanning ONLY repo_unused (dev/test-only dep) -> NOT_APPLICABLE, skips sandbox!
    settings2 = WattleWardSettings(
        data_dir=str(tmp_path / "data2"),
        enable_reactive_workflows=False,
        enrichment_providers="code_reachability",
        repo_roots=str(repo_unused),
    )
    async with WattleWardContainer(settings2) as c2:
        c2.enrichment_workflow._providers = [
            osv_provider,
            CodeReachabilityEnrichmentProvider(LocalFilesystemRepoInspector([repo_unused])),
        ]
        intake2 = await c2.intake_service.ingest_finding(
            {
                "node_id": "vuln:pyyaml-unused",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2020-14343",
                "affected_service": "svc:reporting-worker",
            }
        )
        outcome2 = await c2.enrichment_workflow.enrich_vulnerability(intake2.vulnerability.node_id)
        assert outcome2.final_status == EnrichmentStatus.NOT_APPLICABLE
        assert outcome2.ready_for_repro is False
        assert outcome2.in_use is False
        assert outcome2.reachability_verdict == ReachabilityVerdict.UNREACHABLE
        trace2 = await c2.ledger_store.get_trace(outcome2.reasoning_trace_id)
        assert trace2 is not None
        assert trace2.verdict == "ENRICHMENT_DEPENDENCY_NOT_IN_USE_SKIP_REPRO"


async def test_osv_query_fallback_patched_skip_errors_and_container_reachability(
    tmp_path: Path,
) -> None:
    """Covers OSV /v1/query fallback, patched version skip, HTTP error fail-safe,
    `from pkg import sym` AST calls, and WattleWardContainer.check_dependency_reachability."""
    from wattle_ward_core.domain.enrichment import EnrichmentRequest

    # 1. OSV /v1/query fallback + patched version skip + HTTP error handling
    def _query_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/query":
            return httpx.Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "PYSEC-2026-1",
                            "aliases": ["CVE-2026-7777"],
                            "severity": [
                                {
                                    "type": "CVSS_V3",
                                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            ],
                            "affected": [
                                {
                                    "package": {"name": "requests", "ecosystem": "PyPI"},
                                    "versions": ["2.28.0"],
                                    "ranges": [
                                        {
                                            "type": "ECOSYSTEM",
                                            "events": [{"introduced": "0"}, {"fixed": "2.32.0"}],
                                        }
                                    ],
                                    "ecosystem_specific": {"symbols": ["get"]},
                                }
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    osv_query = OSVLiveEnrichmentProvider(
        OSVProviderConfig(), transport=httpx.MockTransport(_query_handler)
    )
    patched_res = await osv_query.enrich(
        EnrichmentRequest(
            vulnerability={
                "source_type": "sca",
                "affected_package": "requests",
                "affected_version": "2.32.0",
                "affected_ecosystem": "PyPI",
            }
        )
    )
    assert patched_res.status == EnrichmentStatus.NOT_APPLICABLE
    assert patched_res.cve_id == "CVE-2026-7777"
    assert patched_res.cwe_severity == 8.5

    def _err_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    osv_err = OSVLiveEnrichmentProvider(
        OSVProviderConfig(), transport=httpx.MockTransport(_err_handler)
    )
    err_res = await osv_err.enrich(
        EnrichmentRequest(vulnerability={"source_type": "cve", "cve_id": "CVE-2026-0001"})
    )
    assert err_res.status == EnrichmentStatus.FAILED

    osv_404 = OSVLiveEnrichmentProvider(
        OSVProviderConfig(),
        transport=httpx.MockTransport(lambda _r: httpx.Response(404)),
    )
    miss_res = await osv_404.enrich(
        EnrichmentRequest(vulnerability={"source_type": "cve", "cve_id": "CVE-2099-9999"})
    )
    assert miss_res.status == EnrichmentStatus.FAILED

    # 2. `from yaml import load as yload` AST call-site detection + container integration
    repo = tmp_path / "svc-alias"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[dependency-groups]\ndev = ["pytest>=8"]\n[project]\nname = "svc-alias"\ndependencies = ["PyYAML==5.3.1"]\n',
        encoding="utf-8",
    )
    (repo / "handler.py").write_text(
        "from yaml import load as yload\n\ndef parse(s: str) -> object:\n    return yload(s)\n",
        encoding="utf-8",
    )

    settings = WattleWardSettings(
        data_dir=str(tmp_path / "rt"),
        enable_reactive_workflows=False,
        enrichment_providers="osv_live,code_reachability,graph_context",
        repo_roots=str(repo),
    )
    async with WattleWardContainer(settings) as c:
        res = await c.check_dependency_reachability(
            package_name="PyYAML", ecosystem="PyPI", symbols=["load"]
        )
        assert res["in_use"] is True
        assert res["reachability_verdict"] == ReachabilityVerdict.REACHABLE.value
        assert any(
            u["usage_kind"] == "call" and u["symbol"] == "load" for u in res["usage_locations"]
        )

        res_miss = await c.check_dependency_reachability(
            package_name="PyYAML", ecosystem="PyPI", symbols=["never_called"]
        )
        assert res_miss["in_use"] is False
