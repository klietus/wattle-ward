"""Code Reachability Agent — multi-repo dependency scanner & AST/source symbol usage analyzer."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path
from typing import Any

from wattle_ward_core.domain.enrichment import (
    CodeUsageLocation,
    EnrichmentRequest,
    EnrichmentResult,
    RepoDependencyMatch,
    ReproHypothesis,
)
from wattle_ward_core.domain.enums import (
    EnrichmentStatus,
    OracleAssertionType,
    ReachabilityVerdict,
    VulnerabilitySourceType,
)
from wattle_ward_core.ports.enrichment import RepoInspector

# Common Python distribution-name -> import-module-name aliases
_PY_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "python-dateutil": ("dateutil",),
    "pyjwt": ("jwt",),
    "python-multipart": ("multipart",),
    "psycopg2-binary": ("psycopg2",),
    "google-cloud-storage": ("google.cloud.storage",),
    "google-cloud-firestore": ("google.cloud.firestore",),
    "google-cloud-pubsub": ("google.cloud.pubsub",),
    "google-cloud-spanner": ("google.cloud.spanner",),
    "google-cloud-kms": ("google.cloud.kms",),
}

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
    }
)


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _import_candidates(package_name: str) -> set[str]:
    norm = _normalize_pkg_name(package_name)
    candidates = {
        package_name.strip(),
        package_name.strip().lower(),
        norm.replace("-", "_"),
        norm,
    }
    if norm in _PY_IMPORT_ALIASES:
        candidates.update(_PY_IMPORT_ALIASES[norm])
    return candidates


def _is_test_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    parts = Path(lower).parts
    if any(p in {"tests", "test", "__tests__", "spec", "specs"} for p in parts):
        return True
    filename = Path(lower).name
    return (
        filename.startswith("test_")
        or filename.endswith("_test.py")
        or filename.endswith("_test.go")
        or filename.endswith(".test.ts")
        or filename.endswith(".test.js")
        or filename.endswith(".spec.ts")
        or filename.endswith(".spec.js")
    )


def _parse_req_line(line: str) -> tuple[str, str] | None:
    cleaned = line.split("#", 1)[0].strip()
    if not cleaned or cleaned.startswith("-"):
        return None
    match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$", cleaned)
    if not match:
        return None
    return match.group(1), match.group(2).strip()


class LocalFilesystemRepoInspector:
    """Scans local repository directories to answer dependency presence and AST/source usage."""

    def __init__(self, repo_roots: dict[str, Path] | list[Path] | None = None) -> None:
        self._repos: dict[str, Path] = {}
        if isinstance(repo_roots, dict):
            self._repos = {k: Path(v) for k, v in repo_roots.items()}
        elif isinstance(repo_roots, list):
            for p in repo_roots:
                path_obj = Path(p)
                self._repos[path_obj.name] = path_obj

    def register_repository(self, repo_id: str, path: str | Path) -> None:
        self._repos[repo_id] = Path(path)

    async def list_repositories(self) -> list[str]:
        return sorted(self._repos.keys())

    async def find_dependency_in_repos(
        self,
        package_name: str,
        *,
        ecosystem: str | None = None,
    ) -> list[RepoDependencyMatch]:
        """Return every registered repo declaring `package_name` in its dependency manifests."""
        target_norm = _normalize_pkg_name(package_name)
        matches: list[RepoDependencyMatch] = []

        for repo_id, root in sorted(self._repos.items()):
            if not root.exists():
                continue
            matches.extend(self._scan_repo_manifests(repo_id, root, target_norm, ecosystem))
        return matches

    def _scan_repo_manifests(
        self,
        repo_id: str,
        root: Path,
        target_norm: str,
        ecosystem: str | None,
    ) -> list[RepoDependencyMatch]:
        found: list[RepoDependencyMatch] = []
        eco_lower = ecosystem.lower() if ecosystem else None

        for path in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            name = path.name
            rel = str(path.relative_to(root))

            # Python pyproject.toml
            if name == "pyproject.toml" and eco_lower in {None, "pypi", "python"}:
                found.extend(self._check_pyproject(repo_id, path, rel, target_norm))

            # Python requirements*.txt
            elif (
                name.startswith("requirements")
                and name.endswith(".txt")
                and eco_lower in {None, "pypi", "python"}
            ):
                is_dev = "dev" in name.lower() or "test" in name.lower()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parsed = _parse_req_line(line)
                    if parsed and _normalize_pkg_name(parsed[0]) == target_norm:
                        found.append(
                            RepoDependencyMatch(
                                repo_id=repo_id,
                                manifest_path=rel,
                                package_name=parsed[0],
                                ecosystem="PyPI",
                                version_spec=parsed[1],
                                is_dev_only=is_dev,
                            )
                        )

            # JavaScript / TypeScript package.json
            elif name == "package.json" and eco_lower in {None, "npm", "javascript", "typescript"}:
                found.extend(self._check_package_json(repo_id, path, rel, target_norm))

            # Go go.mod
            elif name == "go.mod" and eco_lower in {None, "go", "golang"}:
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)", stripped)
                    if m and (
                        _normalize_pkg_name(m.group(1)) == target_norm
                        or m.group(1).lower().endswith(f"/{target_norm}")
                    ):
                        found.append(
                            RepoDependencyMatch(
                                repo_id=repo_id,
                                manifest_path=rel,
                                package_name=m.group(1),
                                ecosystem="Go",
                                version_spec=m.group(2),
                                is_dev_only=False,
                            )
                        )

            # Rust Cargo.toml
            elif name == "Cargo.toml" and eco_lower in {None, "crates.io", "rust"}:
                found.extend(self._check_cargo_toml(repo_id, path, rel, target_norm))

        return found

    def _check_pyproject(
        self, repo_id: str, path: Path, rel: str, target_norm: str
    ) -> list[RepoDependencyMatch]:
        results: list[RepoDependencyMatch] = []
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return results

        proj = data.get("project", {})
        if isinstance(proj, dict):
            for dep in proj.get("dependencies", []):
                parsed = _parse_req_line(str(dep))
                if parsed and _normalize_pkg_name(parsed[0]) == target_norm:
                    results.append(
                        RepoDependencyMatch(
                            repo_id=repo_id,
                            manifest_path=rel,
                            package_name=parsed[0],
                            ecosystem="PyPI",
                            version_spec=parsed[1],
                            is_dev_only=False,
                        )
                    )
            opt_deps = proj.get("optional-dependencies", {})
            if isinstance(opt_deps, dict):
                for group_name, deps in opt_deps.items():
                    is_dev = str(group_name).lower() in {"dev", "test", "tests", "lint", "docs"}
                    for dep in deps:
                        parsed = _parse_req_line(str(dep))
                        if parsed and _normalize_pkg_name(parsed[0]) == target_norm:
                            results.append(
                                RepoDependencyMatch(
                                    repo_id=repo_id,
                                    manifest_path=rel,
                                    package_name=parsed[0],
                                    ecosystem="PyPI",
                                    version_spec=parsed[1],
                                    is_dev_only=is_dev,
                                )
                            )

        dep_groups = data.get("dependency-groups", {})
        if isinstance(dep_groups, dict):
            for group_name, deps in dep_groups.items():
                is_dev = str(group_name).lower() in {"dev", "test", "tests", "lint"}
                for dep in deps:
                    if isinstance(dep, str):
                        parsed = _parse_req_line(dep)
                        if parsed and _normalize_pkg_name(parsed[0]) == target_norm:
                            results.append(
                                RepoDependencyMatch(
                                    repo_id=repo_id,
                                    manifest_path=rel,
                                    package_name=parsed[0],
                                    ecosystem="PyPI",
                                    version_spec=parsed[1],
                                    is_dev_only=is_dev,
                                )
                            )
        return results

    def _check_package_json(
        self, repo_id: str, path: Path, rel: str, target_norm: str
    ) -> list[RepoDependencyMatch]:
        results: list[RepoDependencyMatch] = []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return results
        if not isinstance(data, dict):
            return results
        for section, is_dev in (("dependencies", False), ("devDependencies", True)):
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for pkg, ver in deps.items():
                    if _normalize_pkg_name(str(pkg)) == target_norm:
                        results.append(
                            RepoDependencyMatch(
                                repo_id=repo_id,
                                manifest_path=rel,
                                package_name=str(pkg),
                                ecosystem="npm",
                                version_spec=str(ver),
                                is_dev_only=is_dev,
                            )
                        )
        return results

    def _check_cargo_toml(
        self, repo_id: str, path: Path, rel: str, target_norm: str
    ) -> list[RepoDependencyMatch]:
        results: list[RepoDependencyMatch] = []
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return results
        for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for pkg, spec in deps.items():
                    if _normalize_pkg_name(str(pkg)) == target_norm:
                        ver = spec.get("version", "") if isinstance(spec, dict) else str(spec)
                        results.append(
                            RepoDependencyMatch(
                                repo_id=repo_id,
                                manifest_path=rel,
                                package_name=str(pkg),
                                ecosystem="crates.io",
                                version_spec=str(ver),
                                is_dev_only=is_dev,
                            )
                        )
        return results

    async def find_symbol_usages(
        self,
        repo_id: str,
        package_name: str,
        *,
        symbols: list[str] | None = None,
    ) -> list[CodeUsageLocation]:
        """Inspect AST / source files in `repo_id` to prove whether `package_name` / `symbols` are used."""
        root = self._repos.get(repo_id)
        if root is None or not root.exists():
            return []

        candidates = _import_candidates(package_name)
        target_symbols = {s.strip() for s in (symbols or []) if s.strip()}
        usages: list[CodeUsageLocation] = []

        for path in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            rel = str(path.relative_to(root))
            in_test = _is_test_file(rel)

            if path.suffix == ".py":
                usages.extend(
                    self._analyze_python_ast(
                        repo_id, path, rel, candidates, target_symbols, in_test
                    )
                )
            elif path.suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".go", ".rs"}:
                usages.extend(
                    self._analyze_source_regex(
                        repo_id, path, rel, package_name, target_symbols, in_test
                    )
                )
        return usages

    def _analyze_python_ast(
        self,
        repo_id: str,
        path: Path,
        rel: str,
        candidates: set[str],
        target_symbols: set[str],
        in_test: bool,
    ) -> list[CodeUsageLocation]:
        source = path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError:
            return []

        lines = source.splitlines()
        usages: list[CodeUsageLocation] = []
        bound_module_aliases: set[str] = set()
        bound_symbol_aliases: dict[str, str] = {}

        def _snippet(lineno: int) -> str:
            return lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if alias.name in candidates or top in candidates:
                        bound = alias.asname or top
                        bound_module_aliases.add(bound)
                        usages.append(
                            CodeUsageLocation(
                                repo_id=repo_id,
                                file_path=rel,
                                line_number=node.lineno,
                                symbol=alias.name,
                                usage_kind="import",
                                in_test_code=in_test,
                                snippet=_snippet(node.lineno),
                            )
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if node.module in candidates or top in candidates:
                    for alias in node.names:
                        bound = alias.asname or alias.name
                        bound_symbol_aliases[bound] = alias.name
                        usages.append(
                            CodeUsageLocation(
                                repo_id=repo_id,
                                file_path=rel,
                                line_number=node.lineno,
                                symbol=f"{node.module}.{alias.name}",
                                usage_kind="import",
                                in_test_code=in_test,
                                snippet=_snippet(node.lineno),
                            )
                        )

        # Second pass: find concrete call sites on imported modules / vulnerable symbols
        if bound_module_aliases or bound_symbol_aliases:
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    if func.value.id in bound_module_aliases:
                        sym_name = func.attr
                        if not target_symbols or sym_name in target_symbols:
                            usages.append(
                                CodeUsageLocation(
                                    repo_id=repo_id,
                                    file_path=rel,
                                    line_number=node.lineno,
                                    symbol=f"{func.value.id}.{sym_name}",
                                    usage_kind="call",
                                    in_test_code=in_test,
                                    snippet=_snippet(node.lineno),
                                )
                            )
                elif isinstance(func, ast.Name) and func.id in bound_symbol_aliases:
                    orig_sym = bound_symbol_aliases[func.id]
                    if not target_symbols or orig_sym in target_symbols:
                        usages.append(
                            CodeUsageLocation(
                                repo_id=repo_id,
                                file_path=rel,
                                line_number=node.lineno,
                                symbol=orig_sym,
                                usage_kind="call",
                                in_test_code=in_test,
                                snippet=_snippet(node.lineno),
                            )
                        )
        return usages

    def _analyze_source_regex(
        self,
        repo_id: str,
        path: Path,
        rel: str,
        package_name: str,
        target_symbols: set[str],
        in_test: bool,
    ) -> list[CodeUsageLocation]:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        escaped = re.escape(package_name)
        import_re = re.compile(
            rf"""(?:from\s+['"]{escaped}(?:/[^'"]*)?['"]|require\(\s*['"]{escaped}(?:/[^'"]*)?['"]\s*\)|import\s+['"][^'"]*{escaped}[^'"]*['"]|use\s+{escaped.replace("-", "_")}\b)"""
        )
        usages: list[CodeUsageLocation] = []
        imported = False
        for idx, line in enumerate(lines, start=1):
            if import_re.search(line):
                imported = True
                usages.append(
                    CodeUsageLocation(
                        repo_id=repo_id,
                        file_path=rel,
                        line_number=idx,
                        symbol=package_name,
                        usage_kind="import",
                        in_test_code=in_test,
                        snippet=line.strip(),
                    )
                )
        if imported and target_symbols:
            for idx, line in enumerate(lines, start=1):
                for sym in target_symbols:
                    if re.search(rf"\b{re.escape(sym)}\s*\(", line):
                        usages.append(
                            CodeUsageLocation(
                                repo_id=repo_id,
                                file_path=rel,
                                line_number=idx,
                                symbol=sym,
                                usage_kind="call",
                                in_test_code=in_test,
                                snippet=line.strip(),
                            )
                        )
        return usages


class CodeReachabilityEnrichmentProvider:
    """EnrichmentProvider answering 'which repos have dependency X?' and 'is it actually in use?'."""

    def __init__(self, inspector: RepoInspector | None = None) -> None:
        self._inspector: RepoInspector = inspector or LocalFilesystemRepoInspector()

    @property
    def inspector(self) -> RepoInspector:
        return self._inspector

    @property
    def provider_id(self) -> str:
        return "code_reachability"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset(
            {
                VulnerabilitySourceType.CVE,
                VulnerabilitySourceType.SCA,
                VulnerabilitySourceType.SAST,
                VulnerabilitySourceType.BOUNTY,
            }
        )

    async def analyze_package_reachability(
        self,
        *,
        package_name: str,
        ecosystem: str | None = None,
        symbols: list[str] | None = None,
    ) -> dict[str, Any]:
        """Direct query helper for MCP / API: returns matched repos, usage sites, and `in_use` verdict."""
        repos = await self._inspector.list_repositories()
        if not repos:
            return {
                "package_name": package_name,
                "scanned_repos": [],
                "affected_repos": [],
                "usage_locations": [],
                "in_use": None,
                "reachability_verdict": ReachabilityVerdict.UNKNOWN.value,
                "summary": "No repositories configured for reachability scanning.",
            }

        matches = await self._inspector.find_dependency_in_repos(package_name, ecosystem=ecosystem)
        usage_locations: list[CodeUsageLocation] = []
        matched_repo_ids = sorted({m.repo_id for m in matches})
        for repo_id in matched_repo_ids:
            usage_locations.extend(
                await self._inspector.find_symbol_usages(repo_id, package_name, symbols=symbols)
            )

        prod_manifests = [m for m in matches if not m.is_dev_only]
        prod_usages = [u for u in usage_locations if not u.in_test_code]
        prod_calls = [u for u in prod_usages if u.usage_kind == "call"]

        if not matches:
            in_use: bool | None = False
            verdict = ReachabilityVerdict.UNREACHABLE
            summary = (
                f"Dependency '{package_name}' not declared in any of {len(repos)} scanned repos."
            )
        elif not prod_manifests and not prod_usages:
            in_use = False
            verdict = ReachabilityVerdict.UNREACHABLE
            summary = f"Dependency '{package_name}' is dev/test-only across {matched_repo_ids}."
        elif not prod_usages:
            in_use = False
            verdict = ReachabilityVerdict.UNREACHABLE
            summary = (
                f"Dependency '{package_name}' is declared in {matched_repo_ids} "
                "but has zero production imports or call sites."
            )
        elif symbols and not prod_calls:
            # Imported in prod, but none of the specific vulnerable symbols are called
            in_use = False
            verdict = ReachabilityVerdict.UNREACHABLE
            summary = (
                f"Dependency '{package_name}' is imported in {matched_repo_ids}, "
                f"but vulnerable symbols {symbols} have zero production call sites."
            )
        else:
            in_use = True
            verdict = ReachabilityVerdict.REACHABLE
            summary = (
                f"Dependency '{package_name}' is IN USE across {matched_repo_ids} "
                f"({len(prod_usages)} production usage site(s), {len(prod_calls)} call site(s))."
            )

        return {
            "package_name": package_name,
            "scanned_repos": repos,
            "affected_repos": [m.model_dump(mode="json") for m in matches],
            "usage_locations": [u.model_dump(mode="json") for u in usage_locations],
            "in_use": in_use,
            "reachability_verdict": verdict.value,
            "summary": summary,
        }

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        vuln = request.vulnerability
        pkg = str(vuln.get("affected_package") or "").strip()
        if not pkg:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                reachability_verdict=ReachabilityVerdict.UNKNOWN,
                in_use=None,
                notes="No affected_package available to scan for code reachability.",
                confidence=0.5,
            )

        ecosystem = str(vuln.get("affected_ecosystem") or "") or None
        raw_symbols = vuln.get("affected_symbols")
        symbols = [str(s) for s in raw_symbols] if isinstance(raw_symbols, list) else None

        report = await self.analyze_package_reachability(
            package_name=pkg,
            ecosystem=ecosystem,
            symbols=symbols,
        )
        verdict = ReachabilityVerdict(report["reachability_verdict"])
        in_use: bool | None = report["in_use"]
        affected_repos = [RepoDependencyMatch.model_validate(r) for r in report["affected_repos"]]
        usage_locations = [CodeUsageLocation.model_validate(u) for u in report["usage_locations"]]

        if verdict == ReachabilityVerdict.UNKNOWN:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                affected_package=pkg,
                reachability_verdict=ReachabilityVerdict.UNKNOWN,
                in_use=None,
                raw_evidence=report,
                confidence=0.5,
                notes=str(report["summary"]),
            )

        if in_use is False:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.NOT_APPLICABLE,
                affected_package=pkg,
                affected_repos=affected_repos,
                usage_locations=usage_locations,
                reachability_verdict=ReachabilityVerdict.UNREACHABLE,
                in_use=False,
                raw_evidence=report,
                confidence=0.94,
                notes=str(report["summary"]),
            )

        first_prod = next((u for u in usage_locations if not u.in_test_code), None)
        hypotheses: list[ReproHypothesis] = []
        if first_prod is not None:
            hypotheses.append(
                ReproHypothesis(
                    target_route=f"code:{first_prod.repo_id}/{first_prod.file_path}:{first_prod.line_number}",
                    preconditions=[
                        f"repo:{first_prod.repo_id}",
                        f"symbol:{first_prod.symbol}",
                    ],
                    candidate_payload=f"reachability_entry:{first_prod.symbol}",
                    expected_assertion_type=OracleAssertionType.REGEX_MATCH,
                    expected_value="VULN_TRIGGERED",
                    confidence=0.91,
                )
            )

        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            affected_package=pkg,
            affected_repos=affected_repos,
            usage_locations=usage_locations,
            reachability_verdict=ReachabilityVerdict.REACHABLE,
            in_use=True,
            repro_hypotheses=hypotheses,
            raw_evidence=report,
            confidence=0.94,
            notes=str(report["summary"]),
        )
