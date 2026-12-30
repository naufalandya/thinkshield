from __future__ import annotations

import ast
import sys
from pathlib import Path

from thinkshield.domain.rules import RULE_CATALOG, RULE_INDEX

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "thinkshield"
STDLIB_MODULES = sys.stdlib_module_names


def _imported_roots(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module)
    return roots


def test_domain_has_zero_outer_layer_imports() -> None:
    forbidden = ("thinkshield.application", "thinkshield.infrastructure", "thinkshield.interfaces")
    for py_file in (SRC_ROOT / "domain").rglob("*.py"):
        bad = [imp for imp in _imported_roots(py_file) if imp.startswith(forbidden)]
        assert not bad, f"{py_file} violates Clean Architecture domain boundary: {bad}"


def test_application_has_zero_infra_or_interface_imports() -> None:
    forbidden = ("thinkshield.infrastructure", "thinkshield.interfaces")
    for py_file in (SRC_ROOT / "application").rglob("*.py"):
        bad = [imp for imp in _imported_roots(py_file) if imp.startswith(forbidden)]
        assert not bad, f"{py_file} violates Clean Architecture application boundary: {bad}"


def test_infrastructure_has_zero_interface_imports() -> None:
    for py_file in (SRC_ROOT / "infrastructure").rglob("*.py"):
        bad = [imp for imp in _imported_roots(py_file) if imp.startswith("thinkshield.interfaces")]
        assert not bad, f"{py_file} violates Clean Architecture infrastructure boundary: {bad}"


def test_zero_third_party_runtime_dependencies() -> None:
    for py_file in SRC_ROOT.rglob("*.py"):
        for imp in _imported_roots(py_file):
            top = imp.split(".")[0]
            assert top in STDLIB_MODULES or top == "thinkshield", (
                f"Unexpected non-stdlib runtime dependency '{imp}' in {py_file}"
            )


def test_rule_catalog_unique_and_complete() -> None:
    ids = [r.rule_id for r in RULE_CATALOG]
    assert len(ids) == len(set(ids)) == 12
    assert set(RULE_INDEX.keys()) == set(ids)
    for spec in RULE_CATALOG:
        assert spec.rule_id.startswith("THK-")
        assert spec.short_description
        assert spec.remediation
