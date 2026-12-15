"""Cross-language schema, canonical JSON, and contract parity tests for ``academici/ai-core``."""

from __future__ import annotations

import json
from typing import Any

import ai_core
import pytest
from jsonschema import ValidationError

ALLOWED_CONSUMERS = frozenset({"orch", "planner", "skills", "agenthub"})


def _load_vectors(filename: str) -> dict[str, Any]:
    path = ai_core.vectors_dir("v1") / filename
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _assert_object_schemas_closed(node: Any, path: str) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and not path.endswith(".properties.details"):
            assert node.get("additionalProperties") is False, (
                f"{path} must set additionalProperties: false"
            )
        for key, value in node.items():
            _assert_object_schemas_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_object_schemas_closed(item, f"{path}[{idx}]")


def test_exact_minimal_schema_set_and_two_plus_consumers() -> None:
    disk_files = tuple(p.name for p in ai_core.list_schemas("v1"))
    assert set(disk_files) == set(ai_core.CONTRACT_SCHEMA_FILES)
    assert len(disk_files) == 8

    for schema_name in ai_core.CONTRACT_SCHEMA_FILES:
        schema = ai_core.load_schema(schema_name)
        ai_core.validate_schema_document(schema)
        assert schema.get("$schema") == ai_core.SCHEMA_DIALECT_2020_12
        assert schema.get("$id") == f"https://academici.dev/schemas/v1/{schema_name}"

        consumers = schema.get("x-consumers")
        assert isinstance(consumers, list), f"{schema_name} missing x-consumers"
        unique_consumers = set(consumers)
        assert len(unique_consumers) >= 2, f"{schema_name} must have >=2 independent consumers"
        assert unique_consumers <= ALLOWED_CONSUMERS, f"{schema_name} has unknown consumer"

        _assert_object_schemas_closed(schema, schema_name)


def test_canonical_positive_vectors_parity() -> None:
    doc = _load_vectors("parity_positive.json")
    assert doc["schema_version"] == "v1"
    vectors = doc["canonical_vectors"]
    assert len(vectors) >= 4

    for vec in vectors:
        vid = vec["id"]
        actual_json = ai_core.canonical_json_str(vec["input"])
        actual_digest = ai_core.canonical_json_digest(vec["input"])
        assert actual_json == vec["expected_canonical_json"], f"canonical JSON mismatch on {vid}"
        assert actual_digest == vec["expected_digest"], f"canonical digest mismatch on {vid}"
        assert ai_core.is_valid_digest(actual_digest)
        # Re-parsing canonical JSON must be idempotent.
        reparsed = ai_core.parse_canonical_json(actual_json)
        assert ai_core.canonical_json_str(reparsed) == actual_json
        assert ai_core.canonical_json_digest(reparsed) == actual_digest


def test_contract_positive_vectors_schema_and_typed_parity() -> None:
    doc = _load_vectors("parity_positive.json")
    vectors = doc["contract_vectors"]
    registry = ai_core.build_offline_registry("v1")
    covered_schemas: set[str] = set()

    for vec in vectors:
        vid = vec["id"]
        schema_name = vec["schema"]
        payload = vec["payload"]
        covered_schemas.add(schema_name)

        parsed = ai_core.validate_contract(schema_name, payload, registry=registry)
        roundtrip = parsed.to_dict()
        actual_json = ai_core.canonical_json_str(roundtrip)
        actual_digest = ai_core.canonical_json_digest(roundtrip)
        assert actual_json == vec["expected_canonical_json"], f"roundtrip JSON mismatch on {vid}"
        assert actual_digest == vec["expected_digest"], f"roundtrip digest mismatch on {vid}"

    assert covered_schemas == set(ai_core.CONTRACT_SCHEMA_FILES)


def test_canonical_negative_vectors_rejected() -> None:
    doc = _load_vectors("parity_negative.json")
    assert doc["schema_version"] == "v1"
    vectors = doc["canonical_negative_vectors"]
    assert len(vectors) >= 4

    for vec in vectors:
        vid = vec["id"]
        with pytest.raises(ai_core.CanonicalError) as exc_info:
            ai_core.parse_canonical_json(vec["input_json"])
        assert exc_info.value.kind == vec["expected_error_kind"], f"wrong error kind on {vid}"


def test_contract_negative_vectors_rejected_by_both_schema_and_types() -> None:
    doc = _load_vectors("parity_negative.json")
    vectors = doc["contract_negative_vectors"]
    assert len(vectors) >= 20
    registry = ai_core.build_offline_registry("v1")
    covered_schemas: set[str] = set()

    for vec in vectors:
        vid = vec["id"]
        schema_name = vec["schema"]
        payload = vec["payload"]
        covered_schemas.add(schema_name)

        schema = ai_core.load_schema(schema_name)
        with pytest.raises(ValidationError, match="."):
            ai_core.validate_instance(payload, schema, registry=registry)

        with pytest.raises(ai_core.ContractValidationError):
            ai_core.parse_contract(schema_name, payload)

        # Ensure failure reason is documented for every negative vector.
        assert isinstance(vec.get("reason"), str) and vec["reason"], f"{vid} missing reason"

    assert covered_schemas == set(ai_core.CONTRACT_SCHEMA_FILES)


def test_canonical_edge_rejections() -> None:
    with pytest.raises(ai_core.CanonicalError) as lone_surrogate:
        ai_core.canonical_json_str({"bad": "\ud800"})
    assert lone_surrogate.value.kind == "invalid_string"

    with pytest.raises(ai_core.CanonicalError) as bad_key:
        ai_core.canonical_json_str({1: "nope"})
    assert bad_key.value.kind == "invalid_object_key"

    with pytest.raises(ai_core.CanonicalError) as bad_type:
        ai_core.canonical_json_str(b"raw")
    assert bad_type.value.kind == "unsupported_type"

    nested: Any = {}
    cursor = nested
    for _ in range(70):
        nxt: dict[str, Any] = {}
        cursor["a"] = nxt
        cursor = nxt
    with pytest.raises(ai_core.CanonicalError) as too_deep:
        ai_core.canonical_json_str(nested)
    assert too_deep.value.kind == "max_depth_exceeded"
