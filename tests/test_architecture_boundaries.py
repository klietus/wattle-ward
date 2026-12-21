"""Automated AST architecture boundary tests enforcing AGENTS.md dependency invariants."""

from __future__ import annotations

import ast
from pathlib import Path

from wattle_ward_core.domain.enums import NodeType
from wattle_ward_core.domain.mutation_matrix import MUTATION_MATRIX
from wattle_ward_core.domain.nodes.registry import NODE_REGISTRY

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / "packages"


def _collect_imports(src_dir: Path) -> list[tuple[Path, str]]:
    imports: list[tuple[Path, str]] = []
    for py_file in sorted(src_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append((py_file, alias.name.split(".")[0]))
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append((py_file, node.module.split(".")[0]))
    return imports


def test_core_has_zero_forbidden_imports() -> None:
    forbidden = {
        "wattle_ward_local",
        "wattle_ward_aws",
        "wattle_ward_gcp",
        "wattle_ward_runtime",
        "cryptography",
        "fastapi",
        "uvicorn",
        "mcp",
        "aiosqlite",
        "sqlite3",
        "httpx",
        "boto3",
        "google",
    }
    violations = [
        (str(path.relative_to(ROOT)), mod)
        for path, mod in _collect_imports(PACKAGES / "wattle-ward-core" / "src")
        if mod in forbidden
    ]
    assert violations == [], f"Forbidden imports found in wattle-ward-core: {violations}"


def test_adapters_are_mutually_isolated() -> None:
    adapter_pkgs = {
        "wattle-ward-local": {"wattle_ward_aws", "wattle_ward_gcp", "wattle_ward_runtime"},
        "wattle-ward-aws": {"wattle_ward_local", "wattle_ward_gcp", "wattle_ward_runtime"},
        "wattle-ward-gcp": {"wattle_ward_local", "wattle_ward_aws", "wattle_ward_runtime"},
    }
    for pkg_dir, forbidden in adapter_pkgs.items():
        violations = [
            (str(path.relative_to(ROOT)), mod)
            for path, mod in _collect_imports(PACKAGES / pkg_dir / "src")
            if mod in forbidden
        ]
        assert violations == [], f"Cross-adapter import violations in {pkg_dir}: {violations}"


def test_runtime_never_hard_imports_concrete_adapters() -> None:
    forbidden = {"wattle_ward_local", "wattle_ward_aws", "wattle_ward_gcp"}
    violations = [
        (str(path.relative_to(ROOT)), mod)
        for path, mod in _collect_imports(PACKAGES / "wattle-ward-runtime" / "src")
        if mod in forbidden
    ]
    assert violations == [], f"Runtime must discover adapters via entry_points only: {violations}"


def test_one_file_per_node_type_and_complete_policies() -> None:
    nodes_dir = PACKAGES / "wattle-ward-core" / "src" / "wattle_ward_core" / "domain" / "nodes"
    node_files = {
        p.stem for p in nodes_dir.glob("*.py") if p.stem not in {"__init__", "base", "registry"}
    }
    assert len(node_files) == len(NodeType) == 13
    assert set(NODE_REGISTRY.keys()) == set(NodeType)
    assert set(MUTATION_MATRIX.keys()) == set(NodeType)


def test_all_watchers_route_strictly_through_fact_queue() -> None:
    """No watcher may directly import graph stores/services or domain node models — all emit FactEnvelopes."""
    watchers_dir = PACKAGES / "wattle-ward-core" / "src" / "wattle_ward_core" / "watchers"
    local_k8s_watcher = (
        PACKAGES / "wattle-ward-local" / "src" / "wattle_ward_local" / "k8s_watcher.py"
    )
    local_cartography_adapter = (
        PACKAGES / "wattle-ward-local" / "src" / "wattle_ward_local" / "cartography_adapter.py"
    )
    watcher_files = [
        *sorted(watchers_dir.rglob("*.py")),
        local_k8s_watcher,
        local_cartography_adapter,
    ]

    forbidden_modules = (
        "wattle_ward_core.services.graph_service",
        "wattle_ward_core.services.inheritance",
        "wattle_ward_core.services.lineage",
        "wattle_ward_core.ports.graph",
        "wattle_ward_core.domain.nodes",
    )
    violations: list[tuple[str, str]] = []
    for py_file in watcher_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if any(
                    node.module == fm or node.module.startswith(f"{fm}.")
                    for fm in forbidden_modules
                ):
                    violations.append((str(py_file.relative_to(ROOT)), node.module))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if any(
                        alias.name == fm or alias.name.startswith(f"{fm}.")
                        for fm in forbidden_modules
                    ):
                        violations.append((str(py_file.relative_to(ROOT)), alias.name))
    assert violations == [], (
        f"Watchers must emit FactEnvelopes via FactQueue rather than direct graph access: {violations}"
    )
