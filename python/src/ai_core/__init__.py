"""Offline JSON Schema Draft 2020-12 loader and validator for ``academici/ai-core``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource
from referencing.jsonschema import DRAFT202012

from ai_core.canonical import (
    CanonicalError,
    canonical_json_bytes,
    canonical_json_digest,
    canonical_json_str,
    is_valid_digest,
    parse_canonical_json,
    require_valid_digest,
    sha256_bytes,
    sha256_text,
)
from ai_core.contracts import (
    CONTRACT_SCHEMA_FILES,
    AdvanceActionKind,
    AdvanceDecision,
    BudgetClass,
    CancelIgnoredEvent,
    CancelSignal,
    CauseRef,
    CheckpointAvailableEvent,
    CompletionCondition,
    CompletionConditionKind,
    ContextDocument,
    ContextDraft,
    ContextFinalization,
    ContractDocument,
    ContractValidationError,
    DraftBlockMeta,
    ErrorCategory,
    ErrorCode,
    ErrorEnvelope,
    ExcludedBlock,
    ExecutionLimits,
    ExecutionMode,
    ExecutionOrigin,
    ExecutionSpec,
    ExecutionStepKind,
    ExecutionStepSpec,
    ExecutionTaskSpec,
    HookDecision,
    HookMode,
    HookVerdict,
    HostBlockResult,
    HostInputKind,
    HostInputRequestSpec,
    HostLimits,
    HostReadStatus,
    OriginSource,
    ProviderWireEvent,
    ResourceKind,
    ResourceRef,
    SessionCompletedEvent,
    SessionFailedEvent,
    SessionStartedEvent,
    SkillBundleEntry,
    SkillBundleManifest,
    StopReason,
    TextChannel,
    TextDeltaEvent,
    ToolCallStatus,
    ToolCompletedEvent,
    ToolRequestedEvent,
    UsageReportedEvent,
    parse_context_document,
    parse_contract,
    parse_provider_wire_event,
)

SCHEMA_VERSION = "v1"
SCHEMA_DIALECT_2020_12 = "https://json-schema.org/draft/2020-12/schema"


def repo_root() -> Path:
    """Return the repository root directory containing ``schemas/`` and ``vectors/``."""
    return Path(__file__).resolve().parents[3]


def schemas_dir(version: str = SCHEMA_VERSION, *, root: Path | None = None) -> Path:
    """Return the directory for versioned JSON Schema files."""
    if root is not None:
        return root / "schemas" / version
    packaged_root = Path(__file__).resolve().parent / "_schemas"
    if packaged_root.is_dir():
        return packaged_root / version
    return repo_root() / "schemas" / version


def vectors_dir(version: str = SCHEMA_VERSION, *, root: Path | None = None) -> Path:
    """Return the directory for versioned golden test vectors."""
    base = repo_root() if root is None else root
    return base / "vectors" / version


def list_schemas(version: str = SCHEMA_VERSION, *, root: Path | None = None) -> list[Path]:
    """Return sorted ``*.json`` schema files under ``schemas/<version>``."""
    directory = schemas_dir(version, root=root)
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix == ".json")


def _read_schema_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"Schema {path} must decode to a JSON object")
    return data


def load_schema(
    name: str,
    version: str = SCHEMA_VERSION,
    *,
    root: Path | None = None,
) -> dict[str, Any]:
    """Load a JSON Schema file by filename (with or without ``.json``) from disk."""
    filename = name if name.endswith(".json") else f"{name}.json"
    path = schemas_dir(version, root=root) / filename
    return _read_schema_object(path)


def _forbid_network_retrieve(uri: str) -> Resource[Any]:
    raise NoSuchResource(ref=uri)


def build_offline_registry(
    version: str = SCHEMA_VERSION,
    *,
    root: Path | None = None,
) -> Registry[Any]:
    """Build an offline ``referencing.Registry`` from local ``schemas/<version>/*.json`` files."""
    registry: Registry[Any] = Registry(retrieve=_forbid_network_retrieve)
    for path in list_schemas(version, root=root):
        schema = _read_schema_object(path)
        resource = DRAFT202012.create_resource(schema)
        schema_id = schema.get("$id")
        uri = schema_id if isinstance(schema_id, str) and schema_id else path.name
        registry = registry.with_resource(uri, resource)
    return registry


def validate_schema_document(schema: dict[str, Any]) -> None:
    """Validate that ``schema`` conforms to JSON Schema Draft 2020-12."""
    Draft202012Validator.check_schema(schema)


def validate_instance(
    instance: Any,
    schema: dict[str, Any],
    *,
    registry: Registry[Any] | None = None,
) -> None:
    """Validate ``instance`` against ``schema`` offline using Draft 2020-12."""
    validate_schema_document(schema)
    active_registry = Registry(retrieve=_forbid_network_retrieve) if registry is None else registry
    validator = Draft202012Validator(schema, registry=active_registry)
    validator.validate(instance)


def validate_contract(
    schema_name: str,
    instance: Any,
    *,
    version: str = SCHEMA_VERSION,
    root: Path | None = None,
    registry: Registry[Any] | None = None,
) -> ContractDocument:
    """Validate ``instance`` offline against both Draft 2020-12 JSON Schema and typed contract."""
    active_registry = build_offline_registry(version, root=root) if registry is None else registry
    schema = load_schema(schema_name, version, root=root)
    validate_instance(instance, schema, registry=active_registry)
    return parse_contract(schema_name, instance)


__all__ = [
    "CONTRACT_SCHEMA_FILES",
    "SCHEMA_DIALECT_2020_12",
    "SCHEMA_VERSION",
    "AdvanceActionKind",
    "AdvanceDecision",
    "BudgetClass",
    "CancelIgnoredEvent",
    "CancelSignal",
    "CanonicalError",
    "CauseRef",
    "CheckpointAvailableEvent",
    "CompletionCondition",
    "CompletionConditionKind",
    "ContextDocument",
    "ContextDraft",
    "ContextFinalization",
    "ContractDocument",
    "ContractValidationError",
    "DraftBlockMeta",
    "ErrorCategory",
    "ErrorCode",
    "ErrorEnvelope",
    "ExcludedBlock",
    "ExecutionLimits",
    "ExecutionMode",
    "ExecutionOrigin",
    "ExecutionSpec",
    "ExecutionStepKind",
    "ExecutionStepSpec",
    "ExecutionTaskSpec",
    "HookDecision",
    "HookMode",
    "HookVerdict",
    "HostBlockResult",
    "HostInputKind",
    "HostInputRequestSpec",
    "HostLimits",
    "HostReadStatus",
    "OriginSource",
    "ProviderWireEvent",
    "ResourceKind",
    "ResourceRef",
    "SessionCompletedEvent",
    "SessionFailedEvent",
    "SessionStartedEvent",
    "SkillBundleEntry",
    "SkillBundleManifest",
    "StopReason",
    "TextChannel",
    "TextDeltaEvent",
    "ToolCallStatus",
    "ToolCompletedEvent",
    "ToolRequestedEvent",
    "UsageReportedEvent",
    "build_offline_registry",
    "canonical_json_bytes",
    "canonical_json_digest",
    "canonical_json_str",
    "is_valid_digest",
    "list_schemas",
    "load_schema",
    "parse_canonical_json",
    "parse_context_document",
    "parse_contract",
    "parse_provider_wire_event",
    "repo_root",
    "require_valid_digest",
    "schemas_dir",
    "sha256_bytes",
    "sha256_text",
    "validate_contract",
    "validate_instance",
    "validate_schema_document",
    "vectors_dir",
]
