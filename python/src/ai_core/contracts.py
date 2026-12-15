"""Typed v1 contract models and strict validators for ``academici/ai-core``."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from ai_core.canonical import I64_MAX, I64_MIN, is_valid_digest

SCHEMA_VERSION_V1 = "v1"

CONTRACT_SCHEMA_FILES: tuple[str, ...] = (
    "digest.schema.json",
    "error_code.schema.json",
    "execution_spec.schema.json",
    "advance_decision.schema.json",
    "context_finalization.schema.json",
    "provider_wire_event.schema.json",
    "hook_decision.schema.json",
    "skill_bundle_manifest.schema.json",
)

_UTC_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$"
)
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
_SKILL_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_BUNDLE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SAFE_REL_PATH_RE = re.compile(
    r"^(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+)"
    r"(?:/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*$"
)


class ContractValidationError(ValueError):
    """Raised when a contract document violates v1 schema or semantic invariants."""

    def __init__(self, code: str, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.field = field


def _check_no_surrogates(value: str, *, field: str | None = None) -> str:
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            label = field if field is not None else "string"
            raise ContractValidationError(
                "invalid_string",
                f"{label} must not contain lone UTF-16 surrogates",
                field=field,
            )
    return value


def _require_const(obj: Mapping[str, Any], *, field: str, expected: str) -> str:
    actual = obj.get(field)
    if actual != expected:
        raise ContractValidationError(
            "invalid_const",
            f"{field} must be {expected!r}, got {actual!r}",
            field=field,
        )
    return expected


def _as_object(
    data: Any,
    *,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
    context: str,
) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ContractValidationError("invalid_type", f"{context} must be a JSON object")
    allowed = required | optional
    keys: set[str] = set()
    for raw_key in data:
        if not isinstance(raw_key, str):
            raise ContractValidationError(
                "invalid_key",
                f"{context} keys must be strings",
            )
        _check_no_surrogates(raw_key, field=f"{context}.<key>")
        keys.add(raw_key)
    extra = sorted(keys - allowed)
    if extra:
        raise ContractValidationError(
            "additional_properties",
            f"{context} contains unknown field(s): {', '.join(extra)}",
            field=extra[0],
        )
    missing = sorted(required - keys)
    if missing:
        raise ContractValidationError(
            "missing_field",
            f"{context} is missing required field(s): {', '.join(missing)}",
            field=missing[0],
        )
    return data


def _require_schema_version(obj: Mapping[str, Any], *, context: str) -> str:
    ver = obj.get("schema_version")
    if ver != SCHEMA_VERSION_V1:
        raise ContractValidationError(
            "incompatible_schema_version",
            f"{context}.schema_version must be {SCHEMA_VERSION_V1!r}, got {ver!r}",
            field="schema_version",
        )
    return SCHEMA_VERSION_V1


def _require_str(
    value: Any,
    *,
    field: str,
    min_len: int = 1,
    max_len: int | None = None,
    pattern: re.Pattern[str] | None = None,
) -> str:
    if not isinstance(value, str):
        raise ContractValidationError("invalid_type", f"{field} must be a string", field=field)
    _check_no_surrogates(value, field=field)
    if len(value) < min_len:
        raise ContractValidationError(
            "invalid_length",
            f"{field} length must be >= {min_len}",
            field=field,
        )
    if max_len is not None and len(value) > max_len:
        raise ContractValidationError(
            "invalid_length",
            f"{field} length must be <= {max_len}",
            field=field,
        )
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ContractValidationError(
            "invalid_format",
            f"{field} does not match required pattern",
            field=field,
        )
    return value


def _optional_nullable_str(
    value: Any,
    *,
    field: str,
    min_len: int = 0,
    max_len: int | None = None,
) -> str | None:
    if value is None:
        return None
    return _require_str(value, field=field, min_len=min_len, max_len=max_len)


def _require_int(value: Any, *, field: str, minimum: int = I64_MIN) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError("invalid_type", f"{field} must be an integer", field=field)
    if value < minimum or value > I64_MAX:
        raise ContractValidationError(
            "out_of_range",
            f"{field} must be in [{minimum}, {I64_MAX}]",
            field=field,
        )
    return value


def _optional_nullable_int(value: Any, *, field: str, minimum: int = 0) -> int | None:
    if value is None:
        return None
    return _require_int(value, field=field, minimum=minimum)


def _require_bool(value: Any, *, field: str) -> bool:
    if not isinstance(value, bool):
        raise ContractValidationError("invalid_type", f"{field} must be a boolean", field=field)
    return value


def _require_digest(value: Any, *, field: str) -> str:
    if not is_valid_digest(value):
        raise ContractValidationError(
            "invalid_digest",
            f"{field} must match ^sha256:[0-9a-f]{{64}}$",
            field=field,
        )
    return str(value)


def _require_enum[E: StrEnum](enum_cls: type[E], value: Any, *, field: str) -> E:
    if not isinstance(value, str):
        raise ContractValidationError("invalid_type", f"{field} must be a string", field=field)
    try:
        return enum_cls(value)
    except ValueError as exc:
        raise ContractValidationError(
            "invalid_enum",
            f"{field} has unsupported value {value!r}",
            field=field,
        ) from exc


def _require_str_list(
    value: Any,
    *,
    field: str,
    min_items: int = 0,
    item_min_len: int = 1,
    item_max_len: int | None = None,
    item_pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ContractValidationError("invalid_type", f"{field} must be an array", field=field)
    if len(value) < min_items:
        raise ContractValidationError(
            "invalid_length",
            f"{field} must contain at least {min_items} item(s)",
            field=field,
        )
    out: list[str] = []
    for idx, item in enumerate(value):
        out.append(
            _require_str(
                item,
                field=f"{field}[{idx}]",
                min_len=item_min_len,
                max_len=item_max_len,
                pattern=item_pattern,
            )
        )
    return tuple(out)


# --- 1. Digest / ResourceRef ---


class ResourceKind(StrEnum):
    ARTIFACT = "artifact"
    BLOB = "blob"
    CONTEXT_MANIFEST = "context_manifest"
    EXECUTION_SPEC = "execution_spec"
    PROMPT = "prompt"
    SKILL_BUNDLE = "skill_bundle"
    SKILL = "skill"
    PROFILE = "profile"


@dataclass(frozen=True, slots=True)
class ResourceRef:
    schema_version: str
    kind: ResourceKind
    uri: str
    digest: str
    size_bytes: int | None = None
    media_type: str | None = None
    version: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ResourceRef:
        obj = _as_object(
            data,
            required=frozenset({"schema_version", "kind", "uri", "digest"}),
            optional=frozenset({"size_bytes", "media_type", "version"}),
            context="ResourceRef",
        )
        schema_version = _require_schema_version(obj, context="ResourceRef")
        kind = _require_enum(ResourceKind, obj["kind"], field="kind")
        uri = _require_str(obj["uri"], field="uri", min_len=1, max_len=512)
        digest = _require_digest(obj["digest"], field="digest")
        size_bytes = (
            _require_int(obj["size_bytes"], field="size_bytes", minimum=0)
            if "size_bytes" in obj
            else None
        )
        media_type = (
            _require_str(obj["media_type"], field="media_type", min_len=1, max_len=128)
            if "media_type" in obj
            else None
        )
        version = (
            _require_str(obj["version"], field="version", min_len=1, max_len=64)
            if "version" in obj
            else None
        )
        return cls(
            schema_version=schema_version,
            kind=kind,
            uri=uri,
            digest=digest,
            size_bytes=size_bytes,
            media_type=media_type,
            version=version,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "kind": self.kind.value,
            "uri": self.uri,
            "digest": self.digest,
        }
        if self.size_bytes is not None:
            out["size_bytes"] = self.size_bytes
        if self.media_type is not None:
            out["media_type"] = self.media_type
        if self.version is not None:
            out["version"] = self.version
        return out


# --- 2. ErrorCode / ErrorEnvelope ---


class ErrorCategory(StrEnum):
    VALIDATION = "validation"
    CONFLICT = "conflict"
    PRECONDITION = "precondition"
    FORBIDDEN = "forbidden"
    UNAUTHENTICATED = "unauthenticated"
    NOT_FOUND = "not_found"
    CAPABILITY = "capability"
    BACKEND = "backend"
    OUTCOME_UNKNOWN = "outcome_unknown"
    WAITING = "waiting"
    INTERNAL = "internal"


class ErrorCode(StrEnum):
    SCHEMA_INVALID = "SCHEMA_INVALID"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    NOT_FOUND = "NOT_FOUND"
    VERSION_CONFLICT = "VERSION_CONFLICT"
    IDEMPOTENCY_KEY_REUSED = "IDEMPOTENCY_KEY_REUSED"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    FORBIDDEN = "FORBIDDEN"
    BLOB_DIGEST_MISMATCH = "BLOB_DIGEST_MISMATCH"
    CONTEXT_INPUT_MISSING = "CONTEXT_INPUT_MISSING"
    CONTEXT_MANIFEST_TAMPERED = "CONTEXT_MANIFEST_TAMPERED"
    CONTEXT_OVER_BUDGET = "CONTEXT_OVER_BUDGET"
    POLICY_DENIED = "POLICY_DENIED"
    WRITE_SCOPE_VIOLATION = "WRITE_SCOPE_VIOLATION"
    LEASE_LOST = "LEASE_LOST"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    REWORK_LIMIT_REACHED = "REWORK_LIMIT_REACHED"
    CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"
    RUNTIME_TIMEOUT = "RUNTIME_TIMEOUT"
    RUNTIME_CRASHED = "RUNTIME_CRASHED"
    RATE_LIMITED = "RATE_LIMITED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    SESSION_CANCELLED = "SESSION_CANCELLED"
    CANCEL_IGNORED = "CANCEL_IGNORED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    HOOK_BACKEND_UNAVAILABLE = "HOOK_BACKEND_UNAVAILABLE"
    EXTENSION_DIGEST_CONFLICT = "EXTENSION_DIGEST_CONFLICT"
    EXTENSION_INCOMPATIBLE = "EXTENSION_INCOMPATIBLE"
    BACKEND_UNAVAILABLE = "BACKEND_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


type ErrorDetailScalar = str | int | bool | None


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    schema_version: str
    code: ErrorCode
    category: ErrorCategory
    message: str
    retryable: bool
    details: dict[str, ErrorDetailScalar] | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ErrorEnvelope:
        obj = _as_object(
            data,
            required=frozenset({"schema_version", "code", "category", "message", "retryable"}),
            optional=frozenset({"details"}),
            context="ErrorEnvelope",
        )
        schema_version = _require_schema_version(obj, context="ErrorEnvelope")
        code = _require_enum(ErrorCode, obj["code"], field="code")
        category = _require_enum(ErrorCategory, obj["category"], field="category")
        message = _require_str(obj["message"], field="message", min_len=1, max_len=1000)
        retryable = _require_bool(obj["retryable"], field="retryable")
        details: dict[str, ErrorDetailScalar] | None = None
        if "details" in obj:
            raw_details = obj["details"]
            if not isinstance(raw_details, Mapping):
                raise ContractValidationError(
                    "invalid_type", "details must be a JSON object", field="details"
                )
            parsed_details: dict[str, ErrorDetailScalar] = {}
            for k, v in raw_details.items():
                key = _require_str(k, field="details.<key>", min_len=1, max_len=64)
                if v is None or isinstance(v, bool):
                    parsed_details[key] = v
                elif isinstance(v, str):
                    parsed_details[key] = _require_str(v, field=f"details.{key}", min_len=0)
                elif isinstance(v, int):
                    parsed_details[key] = _require_int(v, field=f"details.{key}")
                else:
                    raise ContractValidationError(
                        "invalid_type",
                        f"details.{key} must be string, integer, boolean, or null",
                        field=f"details.{key}",
                    )
            details = parsed_details
        return cls(
            schema_version=schema_version,
            code=code,
            category=category,
            message=message,
            retryable=retryable,
            details=details,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "code": self.code.value,
            "category": self.category.value,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.details is not None:
            out["details"] = dict(self.details)
        return out


# --- 3. ExecutionSpec ---


class ExecutionMode(StrEnum):
    AD_HOC = "ad_hoc"
    REVIEW_ONLY = "review_only"
    RESEARCH_ONLY = "research_only"
    WORKFLOW = "workflow"
    PLAN_COMPILED = "plan_compiled"


class OriginSource(StrEnum):
    ORCH_CLI = "orch_cli"
    PLANNER_ADHOC = "planner_adhoc"
    PLANNER_REVISION = "planner_revision"
    API = "api"


@dataclass(frozen=True, slots=True)
class ExecutionOrigin:
    source: OriginSource
    ref_id: str
    revision_digest: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ExecutionOrigin:
        obj = _as_object(
            data,
            required=frozenset({"source", "ref_id"}),
            optional=frozenset({"revision_digest"}),
            context="ExecutionOrigin",
        )
        return cls(
            source=_require_enum(OriginSource, obj["source"], field="origin.source"),
            ref_id=_require_str(obj["ref_id"], field="origin.ref_id", min_len=1, max_len=128),
            revision_digest=(
                _require_digest(obj["revision_digest"], field="origin.revision_digest")
                if "revision_digest" in obj
                else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "source": self.source.value,
            "ref_id": self.ref_id,
        }
        if self.revision_digest is not None:
            out["revision_digest"] = self.revision_digest
        return out


class ExecutionStepKind(StrEnum):
    PREPARE = "prepare"
    AGENT_STEP = "agent_step"
    RUN_CHECKS = "run_checks"
    AGENT_REVIEW = "agent_review"
    ACCEPTANCE_GATE = "acceptance_gate"
    INTEGRATE = "integrate"


@dataclass(frozen=True, slots=True)
class ExecutionStepSpec:
    step_id: str
    kind: ExecutionStepKind
    depends_on: tuple[str, ...]
    profile: str | None = None
    instruction_ref: ResourceRef | None = None
    instruction_text: str | None = None
    checks: tuple[str, ...] | None = None
    optional: bool | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ExecutionStepSpec:
        obj = _as_object(
            data,
            required=frozenset({"step_id", "kind", "depends_on"}),
            optional=frozenset(
                {"profile", "instruction_ref", "instruction_text", "checks", "optional"}
            ),
            context="ExecutionStepSpec",
        )
        return cls(
            step_id=_require_str(obj["step_id"], field="step_id", min_len=1, max_len=128),
            kind=_require_enum(ExecutionStepKind, obj["kind"], field="kind"),
            depends_on=_require_str_list(obj["depends_on"], field="depends_on", item_max_len=128),
            profile=(
                _require_str(obj["profile"], field="profile", min_len=1, max_len=128)
                if "profile" in obj
                else None
            ),
            instruction_ref=(
                ResourceRef.from_dict(obj["instruction_ref"]) if "instruction_ref" in obj else None
            ),
            instruction_text=(
                _require_str(obj["instruction_text"], field="instruction_text", min_len=1)
                if "instruction_text" in obj
                else None
            ),
            checks=(
                _require_str_list(obj["checks"], field="checks", item_max_len=128)
                if "checks" in obj
                else None
            ),
            optional=(
                _require_bool(obj["optional"], field="optional") if "optional" in obj else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "step_id": self.step_id,
            "kind": self.kind.value,
            "depends_on": list(self.depends_on),
        }
        if self.profile is not None:
            out["profile"] = self.profile
        if self.instruction_ref is not None:
            out["instruction_ref"] = self.instruction_ref.to_dict()
        if self.instruction_text is not None:
            out["instruction_text"] = self.instruction_text
        if self.checks is not None:
            out["checks"] = list(self.checks)
        if self.optional is not None:
            out["optional"] = self.optional
        return out


class CompletionConditionKind(StrEnum):
    ALL_TASKS_SUCCEEDED = "all_tasks_succeeded"
    ALL_STEPS_SUCCEEDED = "all_steps_succeeded"
    CHECKS_PASSED = "checks_passed"
    REVIEW_APPROVED = "review_approved"
    MANUAL_APPROVAL = "manual_approval"
    ARTIFACT_PRODUCED = "artifact_produced"


@dataclass(frozen=True, slots=True)
class CompletionCondition:
    condition_id: str
    kind: CompletionConditionKind
    required: bool
    description: str | None = None
    target: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> CompletionCondition:
        obj = _as_object(
            data,
            required=frozenset({"condition_id", "kind", "required"}),
            optional=frozenset({"description", "target"}),
            context="CompletionCondition",
        )
        return cls(
            condition_id=_require_str(
                obj["condition_id"], field="condition_id", min_len=1, max_len=128
            ),
            kind=_require_enum(CompletionConditionKind, obj["kind"], field="kind"),
            required=_require_bool(obj["required"], field="required"),
            description=(
                _require_str(obj["description"], field="description", min_len=1, max_len=500)
                if "description" in obj
                else None
            ),
            target=(
                _require_str(obj["target"], field="target", min_len=1, max_len=256)
                if "target" in obj
                else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "condition_id": self.condition_id,
            "kind": self.kind.value,
            "required": self.required,
        }
        if self.description is not None:
            out["description"] = self.description
        if self.target is not None:
            out["target"] = self.target
        return out


@dataclass(frozen=True, slots=True)
class ExecutionTaskSpec:
    task_key: str
    title: str
    depends_on: tuple[str, ...]
    profile: str
    write_scope: tuple[str, ...]
    checks: tuple[str, ...]
    review_required: bool
    instruction_ref: ResourceRef | None = None
    instruction_text: str | None = None
    steps: tuple[ExecutionStepSpec, ...] | None = None
    completion_conditions: tuple[CompletionCondition, ...] | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ExecutionTaskSpec:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "task_key",
                    "title",
                    "depends_on",
                    "profile",
                    "write_scope",
                    "checks",
                    "review_required",
                }
            ),
            optional=frozenset(
                {"instruction_ref", "instruction_text", "steps", "completion_conditions"}
            ),
            context="ExecutionTaskSpec",
        )
        if "instruction_ref" not in obj and "instruction_text" not in obj:
            raise ContractValidationError(
                "missing_instruction",
                "ExecutionTaskSpec requires instruction_ref or instruction_text",
                field="instruction_text",
            )
        steps: tuple[ExecutionStepSpec, ...] | None = None
        if "steps" in obj:
            raw_steps = obj["steps"]
            if not isinstance(raw_steps, list) or len(raw_steps) < 1:
                raise ContractValidationError(
                    "invalid_length", "steps must be a non-empty array", field="steps"
                )
            steps = tuple(ExecutionStepSpec.from_dict(item) for item in raw_steps)
        completion_conditions: tuple[CompletionCondition, ...] | None = None
        if "completion_conditions" in obj:
            raw_conds = obj["completion_conditions"]
            if not isinstance(raw_conds, list) or len(raw_conds) < 1:
                raise ContractValidationError(
                    "invalid_length",
                    "completion_conditions must be a non-empty array",
                    field="completion_conditions",
                )
            completion_conditions = tuple(CompletionCondition.from_dict(item) for item in raw_conds)
        return cls(
            task_key=_require_str(obj["task_key"], field="task_key", min_len=1, max_len=128),
            title=_require_str(obj["title"], field="title", min_len=1, max_len=256),
            depends_on=_require_str_list(obj["depends_on"], field="depends_on", item_max_len=128),
            profile=_require_str(obj["profile"], field="profile", min_len=1, max_len=128),
            instruction_ref=(
                ResourceRef.from_dict(obj["instruction_ref"]) if "instruction_ref" in obj else None
            ),
            instruction_text=(
                _require_str(obj["instruction_text"], field="instruction_text", min_len=1)
                if "instruction_text" in obj
                else None
            ),
            write_scope=_require_str_list(
                obj["write_scope"], field="write_scope", item_max_len=256
            ),
            checks=_require_str_list(obj["checks"], field="checks", item_max_len=128),
            review_required=_require_bool(obj["review_required"], field="review_required"),
            steps=steps,
            completion_conditions=completion_conditions,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "task_key": self.task_key,
            "title": self.title,
            "depends_on": list(self.depends_on),
            "profile": self.profile,
            "write_scope": list(self.write_scope),
            "checks": list(self.checks),
            "review_required": self.review_required,
        }
        if self.instruction_ref is not None:
            out["instruction_ref"] = self.instruction_ref.to_dict()
        if self.instruction_text is not None:
            out["instruction_text"] = self.instruction_text
        if self.steps is not None:
            out["steps"] = [step.to_dict() for step in self.steps]
        if self.completion_conditions is not None:
            out["completion_conditions"] = [cond.to_dict() for cond in self.completion_conditions]
        return out


@dataclass(frozen=True, slots=True)
class ExecutionLimits:
    max_attempts: int
    max_rework_rounds: int
    max_review_rounds: int
    timeout_seconds: int

    @classmethod
    def from_dict(cls, data: Any) -> ExecutionLimits:
        obj = _as_object(
            data,
            required=frozenset(
                {"max_attempts", "max_rework_rounds", "max_review_rounds", "timeout_seconds"}
            ),
            context="ExecutionLimits",
        )
        return cls(
            max_attempts=_require_int(obj["max_attempts"], field="max_attempts", minimum=1),
            max_rework_rounds=_require_int(
                obj["max_rework_rounds"], field="max_rework_rounds", minimum=0
            ),
            max_review_rounds=_require_int(
                obj["max_review_rounds"], field="max_review_rounds", minimum=0
            ),
            timeout_seconds=_require_int(
                obj["timeout_seconds"], field="timeout_seconds", minimum=1
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_attempts": self.max_attempts,
            "max_rework_rounds": self.max_rework_rounds,
            "max_review_rounds": self.max_review_rounds,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(frozen=True, slots=True)
class ExecutionSpec:
    schema_version: str
    spec_id: str
    mode: ExecutionMode
    origin: ExecutionOrigin
    tasks: tuple[ExecutionTaskSpec, ...]
    materials: tuple[ResourceRef, ...]
    limits: ExecutionLimits
    spec_digest: str
    completion_conditions: tuple[CompletionCondition, ...] | None = None

    @classmethod
    def from_dict(cls, data: Any) -> ExecutionSpec:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "spec_id",
                    "mode",
                    "origin",
                    "tasks",
                    "materials",
                    "limits",
                    "spec_digest",
                }
            ),
            optional=frozenset({"completion_conditions"}),
            context="ExecutionSpec",
        )
        schema_version = _require_schema_version(obj, context="ExecutionSpec")
        raw_tasks = obj["tasks"]
        if not isinstance(raw_tasks, list) or len(raw_tasks) < 1:
            raise ContractValidationError(
                "invalid_length", "tasks must be a non-empty array", field="tasks"
            )
        raw_materials = obj["materials"]
        if not isinstance(raw_materials, list):
            raise ContractValidationError(
                "invalid_type", "materials must be an array", field="materials"
            )
        completion_conditions: tuple[CompletionCondition, ...] | None = None
        if "completion_conditions" in obj:
            raw_conds = obj["completion_conditions"]
            if not isinstance(raw_conds, list) or len(raw_conds) < 1:
                raise ContractValidationError(
                    "invalid_length",
                    "completion_conditions must be a non-empty array",
                    field="completion_conditions",
                )
            completion_conditions = tuple(CompletionCondition.from_dict(item) for item in raw_conds)
        return cls(
            schema_version=schema_version,
            spec_id=_require_str(obj["spec_id"], field="spec_id", min_len=1, max_len=128),
            mode=_require_enum(ExecutionMode, obj["mode"], field="mode"),
            origin=ExecutionOrigin.from_dict(obj["origin"]),
            tasks=tuple(ExecutionTaskSpec.from_dict(item) for item in raw_tasks),
            materials=tuple(ResourceRef.from_dict(item) for item in raw_materials),
            limits=ExecutionLimits.from_dict(obj["limits"]),
            spec_digest=_require_digest(obj["spec_digest"], field="spec_digest"),
            completion_conditions=completion_conditions,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "spec_id": self.spec_id,
            "mode": self.mode.value,
            "origin": self.origin.to_dict(),
            "tasks": [task.to_dict() for task in self.tasks],
            "materials": [mat.to_dict() for mat in self.materials],
            "limits": self.limits.to_dict(),
            "spec_digest": self.spec_digest,
        }
        if self.completion_conditions is not None:
            out["completion_conditions"] = [cond.to_dict() for cond in self.completion_conditions]
        return out


# --- 4. AdvanceDecision ---


class AdvanceActionKind(StrEnum):
    RUN_STAGE = "run_stage"
    WAIT_FOR = "wait_for"
    ACCEPT = "accept"
    REWORK = "rework"
    CREATE_FOLLOWUPS = "create_followups"
    NEW_ATTEMPT = "new_attempt"
    ESCALATE = "escalate"
    FAIL = "fail"
    INTEGRATE = "integrate"
    DONE = "done"
    NOOP = "noop"


@dataclass(frozen=True, slots=True)
class CauseRef:
    kind: str
    id: str

    @classmethod
    def from_dict(cls, data: Any) -> CauseRef:
        obj = _as_object(data, required=frozenset({"kind", "id"}), context="CauseRef")
        return cls(
            kind=_require_str(obj["kind"], field="cause_ref.kind", min_len=1, max_len=64),
            id=_require_str(obj["id"], field="cause_ref.id", min_len=1, max_len=128),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "id": self.id}


@dataclass(frozen=True, slots=True)
class AdvanceDecision:
    schema_version: str
    task_key: str
    expected_state_version: int
    action: AdvanceActionKind
    advance_rule: str
    reason_codes: tuple[str, ...]
    cause_refs: tuple[CauseRef, ...]
    decided_at: str
    stage_id: str | None = None
    round_no: int | None = None
    blocking_code: str | None = None
    _has_stage_id: bool = False
    _has_round_no: bool = False
    _has_blocking_code: bool = False

    @classmethod
    def from_dict(cls, data: Any) -> AdvanceDecision:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "task_key",
                    "expected_state_version",
                    "action",
                    "advance_rule",
                    "reason_codes",
                    "cause_refs",
                    "decided_at",
                }
            ),
            optional=frozenset({"stage_id", "round_no", "blocking_code"}),
            context="AdvanceDecision",
        )
        schema_version = _require_schema_version(obj, context="AdvanceDecision")
        raw_refs = obj["cause_refs"]
        if not isinstance(raw_refs, list):
            raise ContractValidationError(
                "invalid_type", "cause_refs must be an array", field="cause_refs"
            )
        has_stage_id = "stage_id" in obj
        has_round_no = "round_no" in obj
        has_blocking_code = "blocking_code" in obj
        return cls(
            schema_version=schema_version,
            task_key=_require_str(obj["task_key"], field="task_key", min_len=1, max_len=128),
            expected_state_version=_require_int(
                obj["expected_state_version"], field="expected_state_version", minimum=0
            ),
            action=_require_enum(AdvanceActionKind, obj["action"], field="action"),
            advance_rule=_require_str(
                obj["advance_rule"], field="advance_rule", min_len=1, max_len=32
            ),
            stage_id=(
                _optional_nullable_str(obj["stage_id"], field="stage_id", min_len=1, max_len=128)
                if has_stage_id
                else None
            ),
            round_no=(
                _optional_nullable_int(obj["round_no"], field="round_no", minimum=1)
                if has_round_no
                else None
            ),
            reason_codes=_require_str_list(
                obj["reason_codes"], field="reason_codes", min_items=1, item_max_len=64
            ),
            blocking_code=(
                _optional_nullable_str(
                    obj["blocking_code"], field="blocking_code", min_len=1, max_len=64
                )
                if has_blocking_code
                else None
            ),
            cause_refs=tuple(CauseRef.from_dict(item) for item in raw_refs),
            decided_at=_require_str(
                obj["decided_at"], field="decided_at", pattern=_UTC_TIMESTAMP_RE
            ),
            _has_stage_id=has_stage_id,
            _has_round_no=has_round_no,
            _has_blocking_code=has_blocking_code,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "task_key": self.task_key,
            "expected_state_version": self.expected_state_version,
            "action": self.action.value,
            "advance_rule": self.advance_rule,
            "reason_codes": list(self.reason_codes),
            "cause_refs": [ref.to_dict() for ref in self.cause_refs],
            "decided_at": self.decided_at,
        }
        if self._has_stage_id or self.stage_id is not None:
            out["stage_id"] = self.stage_id
        if self._has_round_no or self.round_no is not None:
            out["round_no"] = self.round_no
        if self._has_blocking_code or self.blocking_code is not None:
            out["blocking_code"] = self.blocking_code
        return out


# --- 5. ContextDraft / ContextFinalization ---


class BudgetClass(StrEnum):
    CORE = "core"
    TASK = "task"
    SUPPORTING = "supporting"
    RETRIEVAL = "retrieval"


class HostInputKind(StrEnum):
    REPO_FILE = "repo_file"
    REPO_INSTRUCTIONS = "repo_instructions"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    GIT_DIFF = "git_diff"
    RESEARCH_QUERY = "research_query"


class HostReadStatus(StrEnum):
    OK = "ok"
    MISSING = "missing"
    DENIED = "denied"
    TRUNCATED = "truncated"
    OVERSIZED = "oversized"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class HostLimits:
    max_bytes: int
    max_work_paths: int

    @classmethod
    def from_dict(cls, data: Any) -> HostLimits:
        obj = _as_object(
            data, required=frozenset({"max_bytes", "max_work_paths"}), context="HostLimits"
        )
        return cls(
            max_bytes=_require_int(obj["max_bytes"], field="host_limits.max_bytes", minimum=0),
            max_work_paths=_require_int(
                obj["max_work_paths"], field="host_limits.max_work_paths", minimum=0
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"max_bytes": self.max_bytes, "max_work_paths": self.max_work_paths}


@dataclass(frozen=True, slots=True)
class DraftBlockMeta:
    ordinal: int
    block_type: str
    budget_class: BudgetClass
    mandatory: bool
    source_ref: str
    content_digest: str
    tokens_estimate: int

    @classmethod
    def from_dict(cls, data: Any) -> DraftBlockMeta:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "ordinal",
                    "block_type",
                    "budget_class",
                    "mandatory",
                    "source_ref",
                    "content_digest",
                    "tokens_estimate",
                }
            ),
            context="DraftBlockMeta",
        )
        return cls(
            ordinal=_require_int(obj["ordinal"], field="ordinal", minimum=0),
            block_type=_require_str(obj["block_type"], field="block_type", min_len=1, max_len=64),
            budget_class=_require_enum(BudgetClass, obj["budget_class"], field="budget_class"),
            mandatory=_require_bool(obj["mandatory"], field="mandatory"),
            source_ref=_require_str(obj["source_ref"], field="source_ref", min_len=1, max_len=256),
            content_digest=_require_digest(obj["content_digest"], field="content_digest"),
            tokens_estimate=_require_int(
                obj["tokens_estimate"], field="tokens_estimate", minimum=0
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "block_type": self.block_type,
            "budget_class": self.budget_class.value,
            "mandatory": self.mandatory,
            "source_ref": self.source_ref,
            "content_digest": self.content_digest,
            "tokens_estimate": self.tokens_estimate,
        }


@dataclass(frozen=True, slots=True)
class HostInputRequestSpec:
    request_id: str
    kind: HostInputKind
    mount: str
    path: str
    required: bool

    @classmethod
    def from_dict(cls, data: Any) -> HostInputRequestSpec:
        obj = _as_object(
            data,
            required=frozenset({"request_id", "kind", "mount", "path", "required"}),
            context="HostInputRequestSpec",
        )
        return cls(
            request_id=_require_str(obj["request_id"], field="request_id", min_len=1, max_len=128),
            kind=_require_enum(HostInputKind, obj["kind"], field="kind"),
            mount=_require_str(obj["mount"], field="mount", min_len=1, max_len=64),
            path=_require_str(obj["path"], field="path", min_len=1, max_len=256),
            required=_require_bool(obj["required"], field="required"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "kind": self.kind.value,
            "mount": self.mount,
            "path": self.path,
            "required": self.required,
        }


@dataclass(frozen=True, slots=True)
class HostBlockResult:
    request_id: str
    status: HostReadStatus
    resolved_path: str | None
    text_digest: str | None
    size_bytes: int | None
    tokens_estimate: int | None

    @classmethod
    def from_dict(cls, data: Any) -> HostBlockResult:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "request_id",
                    "status",
                    "resolved_path",
                    "text_digest",
                    "size_bytes",
                    "tokens_estimate",
                }
            ),
            context="HostBlockResult",
        )
        raw_digest = obj["text_digest"]
        text_digest = (
            None if raw_digest is None else _require_digest(raw_digest, field="text_digest")
        )
        return cls(
            request_id=_require_str(obj["request_id"], field="request_id", min_len=1, max_len=128),
            status=_require_enum(HostReadStatus, obj["status"], field="status"),
            resolved_path=_optional_nullable_str(
                obj["resolved_path"], field="resolved_path", min_len=1, max_len=256
            ),
            text_digest=text_digest,
            size_bytes=_optional_nullable_int(obj["size_bytes"], field="size_bytes", minimum=0),
            tokens_estimate=_optional_nullable_int(
                obj["tokens_estimate"], field="tokens_estimate", minimum=0
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "status": self.status.value,
            "resolved_path": self.resolved_path,
            "text_digest": self.text_digest,
            "size_bytes": self.size_bytes,
            "tokens_estimate": self.tokens_estimate,
        }


@dataclass(frozen=True, slots=True)
class ExcludedBlock:
    source_ref: str
    reason: str

    @classmethod
    def from_dict(cls, data: Any) -> ExcludedBlock:
        obj = _as_object(
            data, required=frozenset({"source_ref", "reason"}), context="ExcludedBlock"
        )
        return cls(
            source_ref=_require_str(obj["source_ref"], field="source_ref", min_len=1, max_len=256),
            reason=_require_str(obj["reason"], field="reason", min_len=1, max_len=64),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"source_ref": self.source_ref, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class ContextDraft:
    schema_version: str
    manifest_id: str
    estimator_id: str
    total_token_limit: int
    host_limits: HostLimits
    blocks: tuple[DraftBlockMeta, ...]
    host_inputs: tuple[HostInputRequestSpec, ...]
    draft_digest: str
    kind: Literal["context_draft"] = "context_draft"

    @classmethod
    def from_dict(cls, data: Any) -> ContextDraft:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "kind",
                    "manifest_id",
                    "estimator_id",
                    "total_token_limit",
                    "host_limits",
                    "blocks",
                    "host_inputs",
                    "draft_digest",
                }
            ),
            context="ContextDraft",
        )
        schema_version = _require_schema_version(obj, context="ContextDraft")
        if obj["kind"] != "context_draft":
            raise ContractValidationError(
                "invalid_const", "kind must be 'context_draft'", field="kind"
            )
        raw_blocks = obj["blocks"]
        raw_inputs = obj["host_inputs"]
        if not isinstance(raw_blocks, list):
            raise ContractValidationError("invalid_type", "blocks must be an array", field="blocks")
        if not isinstance(raw_inputs, list):
            raise ContractValidationError(
                "invalid_type", "host_inputs must be an array", field="host_inputs"
            )
        return cls(
            schema_version=schema_version,
            manifest_id=_require_str(
                obj["manifest_id"], field="manifest_id", min_len=1, max_len=128
            ),
            estimator_id=_require_str(
                obj["estimator_id"], field="estimator_id", min_len=1, max_len=128
            ),
            total_token_limit=_require_int(
                obj["total_token_limit"], field="total_token_limit", minimum=1
            ),
            host_limits=HostLimits.from_dict(obj["host_limits"]),
            blocks=tuple(DraftBlockMeta.from_dict(item) for item in raw_blocks),
            host_inputs=tuple(HostInputRequestSpec.from_dict(item) for item in raw_inputs),
            draft_digest=_require_digest(obj["draft_digest"], field="draft_digest"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "manifest_id": self.manifest_id,
            "estimator_id": self.estimator_id,
            "total_token_limit": self.total_token_limit,
            "host_limits": self.host_limits.to_dict(),
            "blocks": [b.to_dict() for b in self.blocks],
            "host_inputs": [h.to_dict() for h in self.host_inputs],
            "draft_digest": self.draft_digest,
        }


@dataclass(frozen=True, slots=True)
class ContextFinalization:
    schema_version: str
    manifest_id: str
    estimator_id: str
    draft_digest: str
    host_blocks: tuple[HostBlockResult, ...]
    included_refs: tuple[str, ...]
    excluded: tuple[ExcludedBlock, ...]
    total_tokens_estimate: int
    prompt_digest: str
    finalization_digest: str
    kind: Literal["context_finalization"] = "context_finalization"

    @classmethod
    def from_dict(cls, data: Any) -> ContextFinalization:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "kind",
                    "manifest_id",
                    "estimator_id",
                    "draft_digest",
                    "host_blocks",
                    "included_refs",
                    "excluded",
                    "total_tokens_estimate",
                    "prompt_digest",
                    "finalization_digest",
                }
            ),
            context="ContextFinalization",
        )
        schema_version = _require_schema_version(obj, context="ContextFinalization")
        if obj["kind"] != "context_finalization":
            raise ContractValidationError(
                "invalid_const", "kind must be 'context_finalization'", field="kind"
            )
        raw_host_blocks = obj["host_blocks"]
        raw_excluded = obj["excluded"]
        if not isinstance(raw_host_blocks, list):
            raise ContractValidationError(
                "invalid_type", "host_blocks must be an array", field="host_blocks"
            )
        if not isinstance(raw_excluded, list):
            raise ContractValidationError(
                "invalid_type", "excluded must be an array", field="excluded"
            )
        return cls(
            schema_version=schema_version,
            manifest_id=_require_str(
                obj["manifest_id"], field="manifest_id", min_len=1, max_len=128
            ),
            estimator_id=_require_str(
                obj["estimator_id"], field="estimator_id", min_len=1, max_len=128
            ),
            draft_digest=_require_digest(obj["draft_digest"], field="draft_digest"),
            host_blocks=tuple(HostBlockResult.from_dict(item) for item in raw_host_blocks),
            included_refs=_require_str_list(
                obj["included_refs"], field="included_refs", item_max_len=256
            ),
            excluded=tuple(ExcludedBlock.from_dict(item) for item in raw_excluded),
            total_tokens_estimate=_require_int(
                obj["total_tokens_estimate"], field="total_tokens_estimate", minimum=0
            ),
            prompt_digest=_require_digest(obj["prompt_digest"], field="prompt_digest"),
            finalization_digest=_require_digest(
                obj["finalization_digest"], field="finalization_digest"
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "manifest_id": self.manifest_id,
            "estimator_id": self.estimator_id,
            "draft_digest": self.draft_digest,
            "host_blocks": [hb.to_dict() for hb in self.host_blocks],
            "included_refs": list(self.included_refs),
            "excluded": [ex.to_dict() for ex in self.excluded],
            "total_tokens_estimate": self.total_tokens_estimate,
            "prompt_digest": self.prompt_digest,
            "finalization_digest": self.finalization_digest,
        }


type ContextDocument = ContextDraft | ContextFinalization


def parse_context_document(data: Any) -> ContextDocument:
    if not isinstance(data, Mapping):
        raise ContractValidationError("invalid_type", "ContextDocument must be a JSON object")
    kind = data.get("kind")
    if kind == "context_draft":
        return ContextDraft.from_dict(data)
    if kind == "context_finalization":
        return ContextFinalization.from_dict(data)
    raise ContractValidationError(
        "invalid_discriminator",
        f"ContextDocument.kind must be 'context_draft' or 'context_finalization', got {kind!r}",
        field="kind",
    )


# --- 6. ProviderWireEvent ---


class TextChannel(StrEnum):
    ASSISTANT = "assistant"
    REASONING = "reasoning"


class ToolCallStatus(StrEnum):
    OK = "ok"
    ERROR = "error"
    DENIED = "denied"


class CancelSignal(StrEnum):
    SIGINT = "SIGINT"
    SIGTERM = "SIGTERM"


class StopReason(StrEnum):
    END_TURN = "end_turn"
    MAX_TURNS = "max_turns"
    MAX_TOKENS = "max_tokens"
    STOP_SEQUENCE = "stop_sequence"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class SessionStartedEvent:
    schema_version: str
    seq: int
    at: str
    session_ref: str | None
    model: str | None
    runtime_version: str | None
    event_type: Literal["session_started"] = "session_started"

    @classmethod
    def from_dict(cls, data: Any) -> SessionStartedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "event_type",
                    "seq",
                    "at",
                    "session_ref",
                    "model",
                    "runtime_version",
                }
            ),
            context="SessionStartedEvent",
        )
        _require_const(obj, field="event_type", expected="session_started")
        return cls(
            schema_version=_require_schema_version(obj, context="SessionStartedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            session_ref=_optional_nullable_str(
                obj["session_ref"], field="session_ref", min_len=1, max_len=200
            ),
            model=_optional_nullable_str(obj["model"], field="model", min_len=1, max_len=128),
            runtime_version=_optional_nullable_str(
                obj["runtime_version"], field="runtime_version", min_len=1, max_len=128
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "session_ref": self.session_ref,
            "model": self.model,
            "runtime_version": self.runtime_version,
        }


@dataclass(frozen=True, slots=True)
class TextDeltaEvent:
    schema_version: str
    seq: int
    at: str
    channel: TextChannel
    text: str
    event_type: Literal["text_delta"] = "text_delta"

    @classmethod
    def from_dict(cls, data: Any) -> TextDeltaEvent:
        obj = _as_object(
            data,
            required=frozenset({"schema_version", "event_type", "seq", "at", "channel", "text"}),
            context="TextDeltaEvent",
        )
        _require_const(obj, field="event_type", expected="text_delta")
        return cls(
            schema_version=_require_schema_version(obj, context="TextDeltaEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            channel=_require_enum(TextChannel, obj["channel"], field="channel"),
            text=_require_str(obj["text"], field="text", min_len=0),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "channel": self.channel.value,
            "text": self.text,
        }


@dataclass(frozen=True, slots=True)
class ToolRequestedEvent:
    schema_version: str
    seq: int
    at: str
    call_id: str
    tool: str
    args_preview: str
    args_digest: str
    event_type: Literal["tool_requested"] = "tool_requested"

    @classmethod
    def from_dict(cls, data: Any) -> ToolRequestedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "event_type",
                    "seq",
                    "at",
                    "call_id",
                    "tool",
                    "args_preview",
                    "args_digest",
                }
            ),
            context="ToolRequestedEvent",
        )
        _require_const(obj, field="event_type", expected="tool_requested")
        return cls(
            schema_version=_require_schema_version(obj, context="ToolRequestedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            call_id=_require_str(obj["call_id"], field="call_id", min_len=1, max_len=200),
            tool=_require_str(obj["tool"], field="tool", min_len=1, max_len=200),
            args_preview=_require_str(
                obj["args_preview"], field="args_preview", min_len=0, max_len=500
            ),
            args_digest=_require_digest(obj["args_digest"], field="args_digest"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "call_id": self.call_id,
            "tool": self.tool,
            "args_preview": self.args_preview,
            "args_digest": self.args_digest,
        }


@dataclass(frozen=True, slots=True)
class ToolCompletedEvent:
    schema_version: str
    seq: int
    at: str
    call_id: str
    status: ToolCallStatus
    duration_ms: int | None
    event_type: Literal["tool_completed"] = "tool_completed"

    @classmethod
    def from_dict(cls, data: Any) -> ToolCompletedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {"schema_version", "event_type", "seq", "at", "call_id", "status", "duration_ms"}
            ),
            context="ToolCompletedEvent",
        )
        _require_const(obj, field="event_type", expected="tool_completed")
        return cls(
            schema_version=_require_schema_version(obj, context="ToolCompletedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            call_id=_require_str(obj["call_id"], field="call_id", min_len=1, max_len=200),
            status=_require_enum(ToolCallStatus, obj["status"], field="status"),
            duration_ms=_optional_nullable_int(obj["duration_ms"], field="duration_ms", minimum=0),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "call_id": self.call_id,
            "status": self.status.value,
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True, slots=True)
class UsageReportedEvent:
    schema_version: str
    seq: int
    at: str
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int | None
    cumulative: bool
    event_type: Literal["usage_reported"] = "usage_reported"

    @classmethod
    def from_dict(cls, data: Any) -> UsageReportedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "event_type",
                    "seq",
                    "at",
                    "input_tokens",
                    "output_tokens",
                    "cached_input_tokens",
                    "cumulative",
                }
            ),
            context="UsageReportedEvent",
        )
        _require_const(obj, field="event_type", expected="usage_reported")
        return cls(
            schema_version=_require_schema_version(obj, context="UsageReportedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            input_tokens=_require_int(obj["input_tokens"], field="input_tokens", minimum=0),
            output_tokens=_require_int(obj["output_tokens"], field="output_tokens", minimum=0),
            cached_input_tokens=_optional_nullable_int(
                obj["cached_input_tokens"], field="cached_input_tokens", minimum=0
            ),
            cumulative=_require_bool(obj["cumulative"], field="cumulative"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "cumulative": self.cumulative,
        }


@dataclass(frozen=True, slots=True)
class CheckpointAvailableEvent:
    schema_version: str
    seq: int
    at: str
    session_ref: str
    event_type: Literal["checkpoint_available"] = "checkpoint_available"

    @classmethod
    def from_dict(cls, data: Any) -> CheckpointAvailableEvent:
        obj = _as_object(
            data,
            required=frozenset({"schema_version", "event_type", "seq", "at", "session_ref"}),
            context="CheckpointAvailableEvent",
        )
        _require_const(obj, field="event_type", expected="checkpoint_available")
        return cls(
            schema_version=_require_schema_version(obj, context="CheckpointAvailableEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            session_ref=_require_str(
                obj["session_ref"], field="session_ref", min_len=1, max_len=200
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "session_ref": self.session_ref,
        }


@dataclass(frozen=True, slots=True)
class CancelIgnoredEvent:
    schema_version: str
    seq: int
    at: str
    signal: CancelSignal
    event_type: Literal["cancel_ignored"] = "cancel_ignored"

    @classmethod
    def from_dict(cls, data: Any) -> CancelIgnoredEvent:
        obj = _as_object(
            data,
            required=frozenset({"schema_version", "event_type", "seq", "at", "signal"}),
            context="CancelIgnoredEvent",
        )
        _require_const(obj, field="event_type", expected="cancel_ignored")
        return cls(
            schema_version=_require_schema_version(obj, context="CancelIgnoredEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            signal=_require_enum(CancelSignal, obj["signal"], field="signal"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "signal": self.signal.value,
        }


@dataclass(frozen=True, slots=True)
class SessionCompletedEvent:
    schema_version: str
    seq: int
    at: str
    stop_reason: StopReason
    final_text_digest: str
    event_type: Literal["session_completed"] = "session_completed"

    @classmethod
    def from_dict(cls, data: Any) -> SessionCompletedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {"schema_version", "event_type", "seq", "at", "stop_reason", "final_text_digest"}
            ),
            context="SessionCompletedEvent",
        )
        _require_const(obj, field="event_type", expected="session_completed")
        return cls(
            schema_version=_require_schema_version(obj, context="SessionCompletedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            stop_reason=_require_enum(StopReason, obj["stop_reason"], field="stop_reason"),
            final_text_digest=_require_digest(obj["final_text_digest"], field="final_text_digest"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "stop_reason": self.stop_reason.value,
            "final_text_digest": self.final_text_digest,
        }


@dataclass(frozen=True, slots=True)
class SessionFailedEvent:
    schema_version: str
    seq: int
    at: str
    error_code: ErrorCode
    message: str
    retryable: bool
    event_type: Literal["session_failed"] = "session_failed"

    @classmethod
    def from_dict(cls, data: Any) -> SessionFailedEvent:
        obj = _as_object(
            data,
            required=frozenset(
                {"schema_version", "event_type", "seq", "at", "error_code", "message", "retryable"}
            ),
            context="SessionFailedEvent",
        )
        _require_const(obj, field="event_type", expected="session_failed")
        return cls(
            schema_version=_require_schema_version(obj, context="SessionFailedEvent"),
            seq=_require_int(obj["seq"], field="seq", minimum=1),
            at=_require_str(obj["at"], field="at", pattern=_UTC_TIMESTAMP_RE),
            error_code=_require_enum(ErrorCode, obj["error_code"], field="error_code"),
            message=_require_str(obj["message"], field="message", min_len=1, max_len=1000),
            retryable=_require_bool(obj["retryable"], field="retryable"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "seq": self.seq,
            "at": self.at,
            "error_code": self.error_code.value,
            "message": self.message,
            "retryable": self.retryable,
        }


type ProviderWireEvent = (
    SessionStartedEvent
    | TextDeltaEvent
    | ToolRequestedEvent
    | ToolCompletedEvent
    | UsageReportedEvent
    | CheckpointAvailableEvent
    | CancelIgnoredEvent
    | SessionCompletedEvent
    | SessionFailedEvent
)


def parse_provider_wire_event(data: Any) -> ProviderWireEvent:
    if not isinstance(data, Mapping):
        raise ContractValidationError("invalid_type", "ProviderWireEvent must be a JSON object")
    event_type = data.get("event_type")
    if event_type == "session_started":
        return SessionStartedEvent.from_dict(data)
    if event_type == "text_delta":
        return TextDeltaEvent.from_dict(data)
    if event_type == "tool_requested":
        return ToolRequestedEvent.from_dict(data)
    if event_type == "tool_completed":
        return ToolCompletedEvent.from_dict(data)
    if event_type == "usage_reported":
        return UsageReportedEvent.from_dict(data)
    if event_type == "checkpoint_available":
        return CheckpointAvailableEvent.from_dict(data)
    if event_type == "cancel_ignored":
        return CancelIgnoredEvent.from_dict(data)
    if event_type == "session_completed":
        return SessionCompletedEvent.from_dict(data)
    if event_type == "session_failed":
        return SessionFailedEvent.from_dict(data)
    raise ContractValidationError(
        "invalid_discriminator",
        f"unsupported ProviderWireEvent.event_type: {event_type!r}",
        field="event_type",
    )


# --- 7. HookDecision ---


class HookMode(StrEnum):
    OFF = "off"
    WARN = "warn"
    STRICT = "strict"


class HookVerdict(StrEnum):
    NONE = "none"
    ALLOW = "allow"
    WARN = "warn"
    ASK = "ask"
    DENY = "deny"
    CONTEXT = "context"


@dataclass(frozen=True, slots=True)
class HookDecision:
    schema_version: str
    surface: str
    mode: HookMode
    verdict: HookVerdict
    reason_code: str | None
    user_message: str | None
    agent_message: str | None
    additional_context: str | None

    @classmethod
    def from_dict(cls, data: Any) -> HookDecision:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "surface",
                    "mode",
                    "verdict",
                    "reason_code",
                    "user_message",
                    "agent_message",
                    "additional_context",
                }
            ),
            context="HookDecision",
        )
        return cls(
            schema_version=_require_schema_version(obj, context="HookDecision"),
            surface=_require_str(obj["surface"], field="surface", min_len=1, max_len=64),
            mode=_require_enum(HookMode, obj["mode"], field="mode"),
            verdict=_require_enum(HookVerdict, obj["verdict"], field="verdict"),
            reason_code=_optional_nullable_str(
                obj["reason_code"], field="reason_code", min_len=1, max_len=64
            ),
            user_message=_optional_nullable_str(
                obj["user_message"], field="user_message", min_len=0, max_len=1000
            ),
            agent_message=_optional_nullable_str(
                obj["agent_message"], field="agent_message", min_len=0, max_len=1000
            ),
            additional_context=_optional_nullable_str(
                obj["additional_context"], field="additional_context", min_len=0, max_len=8000
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "surface": self.surface,
            "mode": self.mode.value,
            "verdict": self.verdict.value,
            "reason_code": self.reason_code,
            "user_message": self.user_message,
            "agent_message": self.agent_message,
            "additional_context": self.additional_context,
        }


# --- 8. SkillBundleManifest ---


@dataclass(frozen=True, slots=True)
class SkillBundleEntry:
    key: str
    version: str
    path: str
    digest: str
    license: str
    roles: tuple[str, ...]
    requires: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: Any) -> SkillBundleEntry:
        obj = _as_object(
            data,
            required=frozenset(
                {"key", "version", "path", "digest", "license", "roles", "requires"}
            ),
            context="SkillBundleEntry",
        )
        return cls(
            key=_require_str(obj["key"], field="key", pattern=_SKILL_KEY_RE),
            version=_require_str(obj["version"], field="version", pattern=_SEMVER_RE),
            path=_require_str(
                obj["path"], field="path", min_len=1, max_len=256, pattern=_SAFE_REL_PATH_RE
            ),
            digest=_require_digest(obj["digest"], field="digest"),
            license=_require_str(obj["license"], field="license", min_len=1, max_len=128),
            roles=_require_str_list(obj["roles"], field="roles", item_max_len=64),
            requires=_require_str_list(
                obj["requires"], field="requires", item_pattern=_SKILL_KEY_RE
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "version": self.version,
            "path": self.path,
            "digest": self.digest,
            "license": self.license,
            "roles": list(self.roles),
            "requires": list(self.requires),
        }


@dataclass(frozen=True, slots=True)
class SkillBundleManifest:
    schema_version: str
    bundle_id: str
    bundle_version: str
    publisher: str
    license: str
    archive_digest: str
    skills: tuple[SkillBundleEntry, ...]

    @classmethod
    def from_dict(cls, data: Any) -> SkillBundleManifest:
        obj = _as_object(
            data,
            required=frozenset(
                {
                    "schema_version",
                    "bundle_id",
                    "bundle_version",
                    "publisher",
                    "license",
                    "archive_digest",
                    "skills",
                }
            ),
            context="SkillBundleManifest",
        )
        schema_version = _require_schema_version(obj, context="SkillBundleManifest")
        raw_skills = obj["skills"]
        if not isinstance(raw_skills, list) or len(raw_skills) < 1:
            raise ContractValidationError(
                "invalid_length", "skills must be a non-empty array", field="skills"
            )
        return cls(
            schema_version=schema_version,
            bundle_id=_require_str(obj["bundle_id"], field="bundle_id", pattern=_BUNDLE_ID_RE),
            bundle_version=_require_str(
                obj["bundle_version"], field="bundle_version", pattern=_SEMVER_RE
            ),
            publisher=_require_str(obj["publisher"], field="publisher", min_len=1, max_len=128),
            license=_require_str(obj["license"], field="license", min_len=1, max_len=128),
            archive_digest=_require_digest(obj["archive_digest"], field="archive_digest"),
            skills=tuple(SkillBundleEntry.from_dict(item) for item in raw_skills),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "bundle_version": self.bundle_version,
            "publisher": self.publisher,
            "license": self.license,
            "archive_digest": self.archive_digest,
            "skills": [skill.to_dict() for skill in self.skills],
        }


type ContractDocument = (
    ResourceRef
    | ErrorEnvelope
    | ExecutionSpec
    | AdvanceDecision
    | ContextDraft
    | ContextFinalization
    | ProviderWireEvent
    | HookDecision
    | SkillBundleManifest
)


def parse_contract(schema_name: str, data: Any) -> ContractDocument:
    """Parse and strictly validate a v1 contract payload by schema filename."""
    normalized = schema_name if schema_name.endswith(".json") else f"{schema_name}.json"
    if normalized == "digest.schema.json":
        return ResourceRef.from_dict(data)
    if normalized == "error_code.schema.json":
        return ErrorEnvelope.from_dict(data)
    if normalized == "execution_spec.schema.json":
        return ExecutionSpec.from_dict(data)
    if normalized == "advance_decision.schema.json":
        return AdvanceDecision.from_dict(data)
    if normalized == "context_finalization.schema.json":
        return parse_context_document(data)
    if normalized == "provider_wire_event.schema.json":
        return parse_provider_wire_event(data)
    if normalized == "hook_decision.schema.json":
        return HookDecision.from_dict(data)
    if normalized == "skill_bundle_manifest.schema.json":
        return SkillBundleManifest.from_dict(data)
    raise ContractValidationError("unknown_schema", f"unknown v1 schema: {schema_name!r}")


__all__ = [
    "CONTRACT_SCHEMA_FILES",
    "SCHEMA_VERSION_V1",
    "AdvanceActionKind",
    "AdvanceDecision",
    "BudgetClass",
    "CancelIgnoredEvent",
    "CancelSignal",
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
    "ErrorDetailScalar",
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
    "parse_context_document",
    "parse_contract",
    "parse_provider_wire_event",
]
