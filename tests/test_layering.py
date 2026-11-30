"""Keep engine and storage code independent of HTTP, MCP, and legacy UI adapters."""

from __future__ import annotations

import ast
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1] / "app"
ADAPTER_PREFIXES = ("app.web", "app.api", "app.agents.routes", "app.agents.mcp", "app.ui", "app.main")

# Existing upward dependencies are tracked by exact source and imported module.
# Each entry must disappear when the import is removed; new entries require review.
ALLOWLIST: dict[tuple[str, str], str] = {
    ("app.agents.middleware", "app.api.deps"): "Agent HTTP middleware still shares API dependency wiring.",
    ("app.agents.spool", "app.api.queue"): "Agent spool still submits through the API job queue.",
    ("app.agents.submission", "app.agents.routes"): "Agent submission reuses route authorization helpers.",
    ("app.agents.submission", "app.api.deps"): "Agent submission still resolves API repository and queue dependencies.",
    ("app.agents.submission", "app.api.routers.pcaps"): "Agent submission reuses the API upload path helper.",
    ("app.agents.submission", "app.api.validation"): "Agent submission reuses the API capture validator.",
    ("app.reports.pdf_generator", "app.ui.charts"): "PDF renderer still imports legacy UI chart functions.",
    ("app.reports.pdf_generator", "app.ui.colors"): "PDF renderer still imports the legacy UI color palette.",
}


def _module_name(path: Path, app_dir: Path) -> str:
    parts = ("app", *path.relative_to(app_dir).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _imports(tree: ast.AST, source: str, modules: set[str], *, is_package: bool = False) -> set[str]:
    """Resolve imports anywhere in the AST, including function and relative imports."""
    package = source if is_package else source.rpartition(".")[0]
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names if alias.name.startswith("app."))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parents = package.split(".")
                base = ".".join(parents[: len(parents) - node.level + 1])
                target = f"{base}.{node.module}" if node.module else base
            else:
                target = node.module or ""
            if target == "app" or target.startswith("app."):
                for alias in node.names:
                    child = f"{target}.{alias.name}"
                    found.add(child if child in modules else target)
    return found


def _import_graph(app_dir: Path) -> set[tuple[str, str]]:
    paths = sorted(app_dir.rglob("*.py"))
    module_paths = {_module_name(path, app_dir): path for path in paths}
    modules = set(module_paths)
    graph = set()
    for source, path in module_paths.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        graph.update(
            (source, imported) for imported in _imports(tree, source, modules, is_package=path.name == "__init__.py")
        )
    return graph


def _is_adapter(module: str) -> bool:
    return any(module == prefix or module.startswith(f"{prefix}.") for prefix in ADAPTER_PREFIXES)


def _violates_boundary(source: str, imported: str) -> bool:
    if (source == "app.database" or source.startswith("app.database.")) and (
        imported == "app.agents" or imported.startswith("app.agents.")
    ):
        return True
    if (source == "app.reports" or source.startswith("app.reports.")) and (
        imported == "app.ui" or imported.startswith("app.ui.")
    ):
        return True
    return _is_adapter(imported) and not _is_adapter(source)


def test_import_graph_resolves_relative_and_function_level_imports(tmp_path):
    app_dir = tmp_path / "app"
    (app_dir / "web").mkdir(parents=True)
    (app_dir / "engine").mkdir()
    (app_dir / "__init__.py").write_text("")
    (app_dir / "web" / "__init__.py").write_text("from . import routes\n")
    (app_dir / "web" / "routes.py").write_text("")
    (app_dir / "engine" / "__init__.py").write_text("")
    (app_dir / "engine" / "worker.py").write_text(
        "def run():\n    import app.web.routes\n    from ..web import routes\n    from app.web import routes\n"
    )

    assert ("app.engine.worker", "app.web.routes") in _import_graph(app_dir)
    assert ("app.web", "app.web.routes") in _import_graph(app_dir)


def test_app_imports_respect_target_layers():
    violations = {
        (source, imported) for source, imported in _import_graph(APP_DIR) if _violates_boundary(source, imported)
    }
    unreviewed = violations - ALLOWLIST.keys()
    stale = ALLOWLIST.keys() - violations

    assert not unreviewed, f"New upward imports: {sorted(unreviewed)}"
    assert not stale, f"Remove obsolete layering exceptions: {sorted(stale)}"
    assert all(reason.strip() for reason in ALLOWLIST.values())


def test_tls_consumers_use_contract_instead_of_pipeline():
    graph = _import_graph(APP_DIR)
    for source in ("app.analysis.correlation", "app.analysis.narrator", "app.threat_intel.attack_mapping"):
        assert (source, "app.pipeline.tls_certs") not in graph
        assert (source, "app.contracts.tls") in graph


def test_contracts_and_database_stores_do_not_import_pipeline_or_numpy():
    for area in ("contracts", "database"):
        for path in (APP_DIR / area).glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = {
                name
                for node in ast.walk(tree)
                for name in (
                    [alias.name for alias in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                    if isinstance(node, ast.ImportFrom)
                    else []
                )
            }
            assert not {name for name in imported if name.split(".")[0] in {"numpy", "pandas"}}, path
            if area == "database":
                assert not {name for name in imported if name.startswith("app.pipeline.")}, path
