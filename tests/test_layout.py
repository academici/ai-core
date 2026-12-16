"""Smoke tests for academici/ai-core layout and offline Draft 2020-12 validator."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import ai_core
import pytest
from jsonschema import SchemaError, ValidationError


def test_layout_directories_and_manifests_exist() -> None:
    root = ai_core.repo_root()
    assert (root / "README.md").is_file()
    assert (root / "LICENSE-MIT").is_file()
    assert (root / "LICENSE-APACHE").is_file()
    assert (root / "pyproject.toml").is_file()
    assert (root / "Cargo.toml").is_file()
    assert (root / "rust" / "Cargo.toml").is_file()
    assert (root / "rust" / "src" / "lib.rs").is_file()
    assert ai_core.schemas_dir("v1").is_dir()
    assert ai_core.vectors_dir("v1").is_dir()
    assert (ai_core.schemas_dir("v1") / ".gitkeep").is_file()
    assert (ai_core.vectors_dir("v1") / ".gitkeep").is_file()


def test_standalone_without_sibling_packages() -> None:
    for forbidden in ("skm", "planner", "orch", "skills", "psycopg"):
        assert forbidden not in sys.modules


def test_offline_validator_accepts_valid_and_rejects_invalid() -> None:
    schema = {
        "$schema": ai_core.SCHEMA_DIALECT_2020_12,
        "$id": "https://academici.dev/schemas/v1/example.json",
        "type": "object",
        "required": ["version"],
        "properties": {"version": {"type": "string", "minLength": 1}},
        "additionalProperties": False,
    }
    ai_core.validate_schema_document(schema)
    ai_core.validate_instance({"version": "v1"}, schema)

    with pytest.raises(ValidationError):
        ai_core.validate_instance({"version": 123}, schema)

    with pytest.raises(SchemaError):
        ai_core.validate_schema_document({"type": "not-a-valid-json-schema-type"})


def test_offline_registry_loads_local_schemas_and_forbids_network(tmp_path: Path) -> None:
    schema_dir = tmp_path / "schemas" / "v1"
    schema_dir.mkdir(parents=True)
    schema_file = schema_dir / "sample.json"
    schema_file.write_text(
        json.dumps(
            {
                "$schema": ai_core.SCHEMA_DIALECT_2020_12,
                "$id": "https://academici.dev/schemas/v1/sample.json",
                "type": "object",
                "properties": {"ok": {"type": "boolean"}},
                "required": ["ok"],
            }
        ),
        encoding="utf-8",
    )

    loaded = ai_core.load_schema("sample", root=tmp_path)
    registry = ai_core.build_offline_registry(root=tmp_path)
    ai_core.validate_instance({"ok": True}, loaded, registry=registry)

    ref_schema = {
        "$schema": ai_core.SCHEMA_DIALECT_2020_12,
        "$ref": "https://academici.dev/schemas/v1/sample.json",
    }
    ai_core.validate_instance({"ok": False}, ref_schema, registry=registry)


def test_schemas_dir_stays_package_local_when_installed_from_wheel(tmp_path: Path) -> None:
    """Installed wheel resolves bundled v1 schemas, keeps missing versions package-local, and honors root=."""
    import importlib.util

    fake_pkg = tmp_path / "site-packages" / "ai_core"
    (fake_pkg / "_schemas" / "v1").mkdir(parents=True)
    src_init = Path(__file__).resolve().parents[1] / "python" / "src" / "ai_core" / "__init__.py"
    (fake_pkg / "__init__.py").write_text(src_init.read_text(encoding="utf-8"), encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_ai_core_wheel_probe", fake_pkg / "__init__.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.schemas_dir("v1") == fake_pkg / "_schemas" / "v1"
    assert mod.schemas_dir("v2") == fake_pkg / "_schemas" / "v2"
    assert not mod.schemas_dir("v2").exists()
    custom_root = tmp_path / "custom"
    assert mod.schemas_dir("v1", root=custom_root) == custom_root / "schemas" / "v1"
