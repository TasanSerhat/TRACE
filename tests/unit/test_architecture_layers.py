"""Verify one-way layered architecture import boundaries (ARCHITECTURE.md 4.2, CONTRIBUTING.md 5)."""

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).parents[2] / "src" / "trace_engine"

ALLOWED_TOP_LEVEL_IMPORTS: dict[str, set[str]] = {
    "contracts": {"contracts"},
    "data": {"contracts", "data"},
    "domain": {"contracts", "domain"},
    "application": {"contracts", "data", "domain", "application"},
    "presentation": {"contracts", "application", "presentation"},
    "simulation": {"contracts", "simulation"},
}


def _top_level_trace_imports(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    imported_layers: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            parts = node.module.split(".")
            if parts[0] == "trace_engine" and len(parts) > 1:
                imported_layers.add(parts[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "trace_engine" and len(parts) > 1:
                    imported_layers.add(parts[1])
    return imported_layers


def test_layered_dependency_boundaries_are_respected():
    for layer, allowed in ALLOWED_TOP_LEVEL_IMPORTS.items():
        layer_dir = SRC_ROOT / layer
        assert layer_dir.is_dir(), f"Missing layer directory: {layer}"
        for py_file in layer_dir.glob("*.py"):
            imports = _top_level_trace_imports(py_file)
            forbidden = imports - allowed
            assert not forbidden, (
                f"{py_file.relative_to(SRC_ROOT)} imports forbidden layer(s): {sorted(forbidden)}"
            )


def test_nfr_08_only_standard_crypto_libraries_are_used():
    """Verify code uses only standard mature crypto libraries (hashlib, cryptography)."""
    disallowed_crypto = {"Crypto", "Cryptodome", "nacl", "ecdsa", "rsa", "OpenSSL"}
    crypto_imports_found: set[str] = set()
    for py_file in SRC_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in disallowed_crypto, f"Disallowed crypto import {top} in {py_file}"
                if top in {"hashlib", "cryptography"}:
                    crypto_imports_found.add(top)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in disallowed_crypto, (
                        f"Disallowed crypto import {top} in {py_file}"
                    )
                    if top in {"hashlib", "cryptography"}:
                        crypto_imports_found.add(top)
    assert crypto_imports_found == {"hashlib", "cryptography"}
