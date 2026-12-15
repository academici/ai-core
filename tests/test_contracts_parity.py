"""Cross-language schema, canonical JSON, and contract parity tests for ``academici/ai-core``."""

from __future__ import annotations

import copy
import json
from typing import Any

import ai_core
import pytest
from jsonschema import ValidationError

ALLOWED_CONSUMERS = frozenset({"orch", "planner", "skills"})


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
        assert len(unique_consumers) == len(consumers), f"{schema_name} has duplicate consumers"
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


def _iter_digest_paths(node: Any, path: tuple[str | int, ...] = ()) -> list[tuple[str | int, ...]]:
    found: list[tuple[str | int, ...]] = []
    if isinstance(node, str) and ai_core.is_valid_digest(node):
        found.append(path)
    elif isinstance(node, dict):
        for key, value in node.items():
            found.extend(_iter_digest_paths(value, (*path, key)))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_digest_paths(item, (*path, idx)))
    return found


def _set_at_path(root: Any, path: tuple[str | int, ...], new_value: Any) -> None:
    cursor = root
    for segment in path[:-1]:
        cursor = cursor[segment]
    cursor[path[-1]] = new_value


def test_trailing_lf_rejected_across_all_digests_and_patterned_fields() -> None:
    doc = _load_vectors("parity_positive.json")
    registry = ai_core.build_offline_registry("v1")

    digest_checks = 0
    for vec in doc["contract_vectors"]:
        schema_name = vec["schema"]
        schema = ai_core.load_schema(schema_name)
        for path in _iter_digest_paths(vec["payload"]):
            mutated = copy.deepcopy(vec["payload"])
            cursor: Any = mutated
            for segment in path:
                cursor = cursor[segment]
            assert isinstance(cursor, str)
            _set_at_path(mutated, path, cursor + "\n")
            digest_checks += 1
            with pytest.raises(ValidationError, match="."):
                ai_core.validate_instance(mutated, schema, registry=registry)
            with pytest.raises(ai_core.ContractValidationError):
                ai_core.parse_contract(schema_name, mutated)

    assert digest_checks >= 18

    # Also verify trailing LF rejection on every variable-length patterned field class.
    pos_by_id = {v["id"]: v for v in doc["contract_vectors"]}
    patterned_cases: list[tuple[str, tuple[str | int, ...]]] = [
        ("advance-decision-run-stage", ("decided_at",)),
        ("wire-event-session-started", ("at",)),
        ("skill-bundle-manifest-orch-builtin", ("bundle_id",)),
        ("skill-bundle-manifest-orch-builtin", ("bundle_version",)),
        ("skill-bundle-manifest-orch-builtin", ("skills", 0, "key")),
        ("skill-bundle-manifest-orch-builtin", ("skills", 0, "version")),
        ("skill-bundle-manifest-orch-builtin", ("skills", 0, "path")),
    ]
    for vid, path in patterned_cases:
        vec = pos_by_id[vid]
        schema_name = vec["schema"]
        schema = ai_core.load_schema(schema_name)
        mutated = copy.deepcopy(vec["payload"])
        cursor = mutated
        for segment in path:
            cursor = cursor[segment]
        assert isinstance(cursor, str)
        _set_at_path(mutated, path, cursor + "\n")
        with pytest.raises(ValidationError, match="."):
            ai_core.validate_instance(mutated, schema, registry=registry)
        with pytest.raises(ai_core.ContractValidationError):
            ai_core.parse_contract(schema_name, mutated)


def test_lone_surrogates_rejected_before_returning_contract_objects() -> None:
    doc = _load_vectors("parity_positive.json")
    pos_by_id = {v["id"]: v["payload"] for v in doc["contract_vectors"]}
    registry = ai_core.build_offline_registry("v1")

    for bad_char in ("\ud800", "\udc00"):
        ref_payload = copy.deepcopy(pos_by_id["digest-resource-ref-minimal"])
        ref_payload["uri"] = bad_char
        with pytest.raises(ai_core.ContractValidationError) as exc_info:
            ai_core.validate_contract("digest.schema.json", ref_payload, registry=registry)
        assert exc_info.value.code == "invalid_string"

    err_val_payload = copy.deepcopy(pos_by_id["error-envelope-with-details"])
    err_val_payload["details"]["bad_val"] = "prefix\ud800suffix"
    with pytest.raises(ai_core.ContractValidationError) as err_val_exc:
        ai_core.validate_contract("error_code.schema.json", err_val_payload, registry=registry)
    assert err_val_exc.value.code == "invalid_string"

    err_key_payload = copy.deepcopy(pos_by_id["error-envelope-with-details"])
    err_key_payload["details"]["k\ud800"] = "ok"
    with pytest.raises(ai_core.ContractValidationError) as err_key_exc:
        ai_core.validate_contract("error_code.schema.json", err_key_payload, registry=registry)
    assert err_key_exc.value.code == "invalid_string"

    spec_payload = copy.deepcopy(pos_by_id["execution-spec-adhoc"])
    spec_payload["tasks"][0]["instruction_text"] = "bad\ud800text"
    with pytest.raises(ai_core.ContractValidationError) as spec_exc:
        ai_core.validate_contract("execution_spec.schema.json", spec_payload, registry=registry)
    assert spec_exc.value.code == "invalid_string"


def test_execution_spec_preserves_multistep_task_and_completion_conditions() -> None:
    doc = _load_vectors("parity_positive.json")
    registry = ai_core.build_offline_registry("v1")
    vec = next(v for v in doc["contract_vectors"] if v["id"] == "execution-spec-plan-compiled")

    parsed = ai_core.validate_contract(
        "execution_spec.schema.json", vec["payload"], registry=registry
    )
    assert isinstance(parsed, ai_core.ExecutionSpec)
    assert len(parsed.tasks) == 1
    task = parsed.tasks[0]
    assert task.task_key == "T1"
    assert task.steps is not None
    assert len(task.steps) == 2
    assert task.steps[0].step_id == "execute"
    assert task.steps[0].kind is ai_core.ExecutionStepKind.AGENT_STEP
    assert task.steps[1].step_id == "review"
    assert task.steps[1].kind is ai_core.ExecutionStepKind.AGENT_REVIEW
    assert task.steps[1].depends_on == ("execute",)

    assert task.completion_conditions is not None
    assert [c.kind for c in task.completion_conditions] == [
        ai_core.CompletionConditionKind.CHECKS_PASSED,
        ai_core.CompletionConditionKind.REVIEW_APPROVED,
    ]
    assert parsed.completion_conditions is not None
    assert [c.kind for c in parsed.completion_conditions] == [
        ai_core.CompletionConditionKind.ALL_TASKS_SUCCEEDED,
        ai_core.CompletionConditionKind.ARTIFACT_PRODUCED,
    ]

    roundtrip = parsed.to_dict()
    assert ai_core.canonical_json_str(roundtrip) == vec["expected_canonical_json"]
    assert ai_core.canonical_json_digest(roundtrip) == vec["expected_digest"]


def test_provider_wire_event_from_dict_rejects_mismatched_event_type() -> None:
    doc = _load_vectors("parity_positive.json")
    pos_by_id = {v["id"]: v["payload"] for v in doc["contract_vectors"]}

    variant_classes: list[tuple[str, type[Any], str]] = [
        ("wire-event-session-started", ai_core.SessionStartedEvent, "text_delta"),
        ("wire-event-text-delta", ai_core.TextDeltaEvent, "session_started"),
        ("wire-event-tool-requested", ai_core.ToolRequestedEvent, "tool_completed"),
        ("wire-event-tool-completed", ai_core.ToolCompletedEvent, "tool_requested"),
        ("wire-event-usage-reported", ai_core.UsageReportedEvent, "text_delta"),
        ("wire-event-checkpoint-available", ai_core.CheckpointAvailableEvent, "session_started"),
        ("wire-event-cancel-ignored", ai_core.CancelIgnoredEvent, "session_failed"),
        ("wire-event-session-completed", ai_core.SessionCompletedEvent, "session_failed"),
        ("wire-event-session-failed", ai_core.SessionFailedEvent, "session_completed"),
    ]
    assert len(variant_classes) == 9

    for vid, event_cls, wrong_valid_tag in variant_classes:
        for bad_tag in ("unknown", wrong_valid_tag):
            mutated = copy.deepcopy(pos_by_id[vid])
            mutated["event_type"] = bad_tag
            with pytest.raises(ai_core.ContractValidationError) as exc_info:
                event_cls.from_dict(mutated)
            assert exc_info.value.code == "invalid_const"

        unknown_payload = copy.deepcopy(pos_by_id[vid])
        unknown_payload["event_type"] = "unknown"
        with pytest.raises(ai_core.ContractValidationError) as dispatch_exc:
            ai_core.parse_provider_wire_event(unknown_payload)
        assert dispatch_exc.value.code == "invalid_discriminator"
