"""GitHub Integration Pack — remote GitHubRepoInspector and verified draft GitHubPRCreator."""

from __future__ import annotations

import base64
import json
import re
import tomllib

import httpx
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.enrichment import CodeUsageLocation, RepoDependencyMatch
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.verification import (
    RemediationPatchProposal,
    RemediationValidationResult,
)

from wattle_ward_local.code_reachability import (
    _is_test_file as _is_test_path,
)
from wattle_ward_local.code_reachability import (
    _normalize_pkg_name as _normalize_pkg,
)
from wattle_ward_local.code_reachability import (
    _parse_req_line as _parse_requirement_line,
)

_MANIFEST_SPECS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "PyPI"),
    ("requirements.txt", "PyPI"),
    ("package.json", "npm"),
    ("go.mod", "Go"),
    ("Cargo.toml", "crates.io"),
)


class GitHubIntegrationConfig(BaseModel):
    """Configuration for GitHub REST API reachability inspection and draft PR creation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    api_url: str = "https://api.github.com"
    token: str | None = None
    org: str | None = None
    repos: tuple[str, ...] = ()
    timeout_s: float = Field(default=10.0, ge=0.5, le=60.0)


class OpenedDraftPR(BaseModel):
    """Immutable receipt returned when a verified remediation opens a draft GitHub PR."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo: str
    pr_number: int
    html_url: str
    head_branch: str
    base_branch: str
    draft: bool = True
    patch_artifact_ref: str


def _github_headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wattle-ward/0.1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _extract_manifest_matches(
    repo_id: str,
    manifest_path: str,
    ecosystem: str,
    content: str,
    target_norm: str,
) -> list[RepoDependencyMatch]:
    matches: list[RepoDependencyMatch] = []
    if manifest_path == "pyproject.toml":
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return []
        project = data.get("project", {}) if isinstance(data, dict) else {}
        if isinstance(project, dict):
            for req in project.get("dependencies", []) or []:
                parsed = _parse_requirement_line(str(req))
                if parsed and _normalize_pkg(parsed[0]) == target_norm:
                    matches.append(
                        RepoDependencyMatch(
                            repo_id=repo_id,
                            manifest_path=manifest_path,
                            package_name=parsed[0],
                            version_spec=parsed[1],
                            ecosystem=ecosystem,
                            is_dev_only=False,
                        )
                    )
            opt = project.get("optional-dependencies", {}) or {}
            if isinstance(opt, dict):
                for group_name, reqs in opt.items():
                    is_dev = any(
                        tok in str(group_name).lower() for tok in ("dev", "test", "lint", "doc")
                    )
                    for req in reqs or []:
                        parsed = _parse_requirement_line(str(req))
                        if parsed and _normalize_pkg(parsed[0]) == target_norm:
                            matches.append(
                                RepoDependencyMatch(
                                    repo_id=repo_id,
                                    manifest_path=manifest_path,
                                    package_name=parsed[0],
                                    version_spec=parsed[1],
                                    ecosystem=ecosystem,
                                    is_dev_only=is_dev,
                                )
                            )
    elif manifest_path == "requirements.txt":
        for line in content.splitlines():
            parsed = _parse_requirement_line(line)
            if parsed and _normalize_pkg(parsed[0]) == target_norm:
                matches.append(
                    RepoDependencyMatch(
                        repo_id=repo_id,
                        manifest_path=manifest_path,
                        package_name=parsed[0],
                        version_spec=parsed[1],
                        ecosystem=ecosystem,
                        is_dev_only=False,
                    )
                )
    elif manifest_path == "package.json":
        try:
            pkg_data = json.loads(content)
        except json.JSONDecodeError:
            return []
        if isinstance(pkg_data, dict):
            for section, is_dev in (("dependencies", False), ("devDependencies", True)):
                deps = pkg_data.get(section, {})
                if isinstance(deps, dict):
                    for dep_name, ver in deps.items():
                        if _normalize_pkg(str(dep_name)) == target_norm:
                            matches.append(
                                RepoDependencyMatch(
                                    repo_id=repo_id,
                                    manifest_path=manifest_path,
                                    package_name=str(dep_name),
                                    version_spec=str(ver),
                                    ecosystem=ecosystem,
                                    is_dev_only=is_dev,
                                )
                            )
    elif manifest_path == "go.mod":
        for line in content.splitlines():
            m = re.match(r"^\s*(?:require\s+)?([^\s/]+(?:/[^\s]+)+)\s+(v[^\s]+)", line)
            if m and _normalize_pkg(m.group(1)) == target_norm:
                matches.append(
                    RepoDependencyMatch(
                        repo_id=repo_id,
                        manifest_path=manifest_path,
                        package_name=m.group(1),
                        version_spec=m.group(2),
                        ecosystem=ecosystem,
                        is_dev_only=False,
                    )
                )
    elif manifest_path == "Cargo.toml":
        try:
            cargo = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return []
        if isinstance(cargo, dict):
            for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
                deps = cargo.get(section, {})
                if isinstance(deps, dict):
                    for dep_name, spec in deps.items():
                        if _normalize_pkg(str(dep_name)) == target_norm:
                            ver = spec.get("version", "") if isinstance(spec, dict) else str(spec)
                            matches.append(
                                RepoDependencyMatch(
                                    repo_id=repo_id,
                                    manifest_path=manifest_path,
                                    package_name=str(dep_name),
                                    version_spec=str(ver),
                                    ecosystem=ecosystem,
                                    is_dev_only=is_dev,
                                )
                            )
    return matches


class GitHubRepoInspector:
    """Remote GitHub API RepoInspector scanning org/repo manifests and code search without local clones."""

    def __init__(
        self,
        config: GitHubIntegrationConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or GitHubIntegrationConfig()
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._config.api_url.rstrip("/"),
            headers=_github_headers(self._config.token),
            timeout=self._config.timeout_s,
            transport=self._transport,
        )

    async def list_repositories(self) -> list[str]:
        if self._config.repos:
            return sorted(set(self._config.repos))
        if not self._config.org:
            return []
        async with self._client() as client:
            resp = await client.get(f"/orgs/{self._config.org}/repos", params={"per_page": 100})
            if resp.status_code != 200:
                return []
            items = resp.json()
            if not isinstance(items, list):
                return []
            return sorted(
                str(r["full_name"])
                for r in items
                if isinstance(r, dict) and r.get("full_name") and not r.get("archived", False)
            )

    async def find_dependency_in_repos(
        self,
        package_name: str,
        *,
        ecosystem: str | None = None,
    ) -> list[RepoDependencyMatch]:
        repos = await self.list_repositories()
        if not repos:
            return []
        target_norm = _normalize_pkg(package_name)
        eco_lower = ecosystem.lower() if ecosystem else None
        matches: list[RepoDependencyMatch] = []

        async with self._client() as client:
            for repo_id in repos:
                for manifest_path, manifest_eco in _MANIFEST_SPECS:
                    if eco_lower and manifest_eco.lower() != eco_lower:
                        continue
                    resp = await client.get(f"/repos/{repo_id}/contents/{manifest_path}")
                    if resp.status_code != 200:
                        continue
                    payload = resp.json()
                    if not isinstance(payload, dict) or not payload.get("content"):
                        continue
                    try:
                        decoded = base64.b64decode(str(payload["content"])).decode(
                            "utf-8", errors="replace"
                        )
                    except Exception:
                        continue
                    matches.extend(
                        _extract_manifest_matches(
                            repo_id, manifest_path, manifest_eco, decoded, target_norm
                        )
                    )
        return matches

    async def find_symbol_usages(
        self,
        repo_id: str,
        package_name: str,
        *,
        symbols: list[str] | None = None,
    ) -> list[CodeUsageLocation]:
        queries = list(symbols) if symbols else [package_name]
        usages: list[CodeUsageLocation] = []
        seen: set[tuple[str, str]] = set()

        async with self._client() as client:
            for term in queries:
                resp = await client.get(
                    "/search/code",
                    params={"q": f"{term} repo:{repo_id}", "per_page": 20},
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                items = data.get("items", []) if isinstance(data, dict) else []
                for item in items:
                    if not isinstance(item, dict) or not item.get("path"):
                        continue
                    file_path = str(item["path"])
                    key = (file_path, term)
                    if key in seen:
                        continue
                    seen.add(key)
                    usages.append(
                        CodeUsageLocation(
                            repo_id=repo_id,
                            file_path=file_path,
                            line_number=1,
                            symbol=term,
                            usage_kind="call" if symbols else "import",
                            snippet=f"GitHub code search match for '{term}' in {file_path}",
                            in_test_code=_is_test_path(file_path),
                        )
                    )
        return usages


class GitHubPRCreator:
    """Opens verified DRAFT remediation Pull Requests on GitHub (never auto-merges)."""

    def __init__(
        self,
        config: GitHubIntegrationConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or GitHubIntegrationConfig()
        self._transport = transport

    async def open_draft_remediation_pr(
        self,
        *,
        repo: str,
        validation: RemediationValidationResult,
        proposal: RemediationPatchProposal,
        base_branch: str = "main",
        cve_id: str | None = None,
        repro_script_ref: str | None = None,
    ) -> OpenedDraftPR:
        if not validation.ready_for_appsec_pr:
            raise WattleWardError(
                f"Refusing to open remediation PR for '{validation.vulnerability_node_id}': "
                "remediation validation did not pass (repro must be defeated and regression suite must pass)"
            )

        safe_vuln_slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", validation.vulnerability_node_id)
        head_branch = f"wattle-ward/fix-{safe_vuln_slug}"
        patch_file_path = f".wattle-ward/remediations/{safe_vuln_slug}.patch"

        async with httpx.AsyncClient(
            base_url=self._config.api_url.rstrip("/"),
            headers=_github_headers(self._config.token),
            timeout=self._config.timeout_s,
            transport=self._transport,
        ) as client:
            # 1. Resolve base branch HEAD SHA
            ref_resp = await client.get(f"/repos/{repo}/git/ref/heads/{base_branch}")
            ref_resp.raise_for_status()
            base_sha = str(ref_resp.json()["object"]["sha"])

            # 2. Create remediation branch (idempotent if branch already exists)
            create_ref = await client.post(
                f"/repos/{repo}/git/refs",
                json={"ref": f"refs/heads/{head_branch}", "sha": base_sha},
            )
            if create_ref.status_code not in {200, 201, 422}:
                create_ref.raise_for_status()

            # 3. Commit verified unified diff artifact to remediation branch
            encoded_patch = base64.b64encode(proposal.unified_diff.encode("utf-8")).decode("ascii")
            put_resp = await client.put(
                f"/repos/{repo}/contents/{patch_file_path}",
                json={
                    "message": f"fix(security): verified remediation patch for {cve_id or validation.vulnerability_node_id}",
                    "content": encoded_patch,
                    "branch": head_branch,
                },
            )
            put_resp.raise_for_status()

            # 4. Open DRAFT Pull Request with full deterministic proof metadata
            pr_body = (
                f"## Wattle Ward Verified Remediation (Draft)\n\n"
                f"- **Vulnerability**: `{validation.vulnerability_node_id}`"
                + (f" (`{cve_id}`)" if cve_id else "")
                + "\n"
                f"- **Patch Artifact (CAS)**: `{validation.patch_artifact_ref}`\n"
                + (
                    f"- **Stage 2 Repro Script (CAS)**: `{repro_script_ref}`\n"
                    if repro_script_ref
                    else ""
                )
                + f"- **Repro Defeated (Naked Check)**: `{validation.repro_defeated}`\n"
                f"- **Regression Suite Passed**: `{validation.regression_suite_passed}`\n"
                f"- **Target Files**: {', '.join(f'`{f}`' for f in proposal.target_files)}\n"
                f"- **Line Churn**: `{proposal.line_churn}`\n\n"
                f"### Summary\n{proposal.summary}\n\n"
                "> Opened in **draft** mode by Wattle Ward. Merging triggers the deterministic Naked Repro Gate to safely retire active WAF/eBPF stopgaps.\n"
            )
            pr_resp = await client.post(
                f"/repos/{repo}/pulls",
                json={
                    "title": f"[Wattle Ward] Remediate {cve_id or validation.vulnerability_node_id}: {proposal.summary[:72]}",
                    "head": head_branch,
                    "base": base_branch,
                    "body": pr_body,
                    "draft": True,
                },
            )
            pr_resp.raise_for_status()
            pr_data = pr_resp.json()

        return OpenedDraftPR(
            repo=repo,
            pr_number=int(pr_data["number"]),
            html_url=str(pr_data["html_url"]),
            head_branch=head_branch,
            base_branch=base_branch,
            draft=bool(pr_data.get("draft", True)),
            patch_artifact_ref=validation.patch_artifact_ref,
        )
