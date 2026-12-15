"""Canonical JSON v1 serialization and SHA-256 digest helpers for ``academici/ai-core``."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1

type CanonicalScalar = None | bool | int | str
type CanonicalValue = CanonicalScalar | list["CanonicalValue"] | dict[str, "CanonicalValue"]


class CanonicalError(ValueError):
    """Raised when a value cannot be represented as canonical JSON v1."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


def is_valid_digest(value: object) -> bool:
    """Return True iff ``value`` is a valid lowercase ``sha256:<64 hex>`` digest string."""
    return isinstance(value, str) and DIGEST_PATTERN.fullmatch(value) is not None


def require_valid_digest(value: object, *, field: str = "digest") -> str:
    """Validate and return a canonical ``sha256:<64 hex>`` digest string."""
    if not isinstance(value, str) or DIGEST_PATTERN.fullmatch(value) is None:
        raise CanonicalError(
            "invalid_digest",
            f"{field} must match ^sha256:[0-9a-f]{{64}}$",
        )
    return value


def _check_unicode_scalar_string(value: str) -> str:
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise CanonicalError(
                "invalid_string",
                "canonical JSON strings must not contain lone UTF-16 surrogates",
            )
    return value


def _normalize_canonical_value(value: Any, *, depth: int = 0) -> CanonicalValue:
    if depth > 64:
        raise CanonicalError("max_depth_exceeded", "canonical JSON nesting exceeds 64 levels")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not (I64_MIN <= value <= I64_MAX):
            raise CanonicalError(
                "integer_out_of_range",
                f"canonical JSON integer {value} is outside signed 64-bit range",
            )
        return value
    if isinstance(value, float):
        raise CanonicalError(
            "float_not_allowed",
            "canonical JSON v1 forbids floating-point numbers",
        )
    if isinstance(value, str):
        return _check_unicode_scalar_string(value)
    if isinstance(value, Mapping):
        normalized: dict[str, CanonicalValue] = {}
        keys: list[str] = []
        for key in value:
            if not isinstance(key, str):
                raise CanonicalError(
                    "invalid_object_key",
                    "canonical JSON object keys must be strings",
                )
            keys.append(_check_unicode_scalar_string(key))
        for key in sorted(keys):
            normalized[key] = _normalize_canonical_value(value[key], depth=depth + 1)
        return normalized
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [_normalize_canonical_value(item, depth=depth + 1) for item in value]
    raise CanonicalError(
        "unsupported_type",
        f"unsupported value type for canonical JSON v1: {type(value).__name__}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise CanonicalError("duplicate_key", f"duplicate JSON object key: {key!r}")
        out[key] = val
    return out


def _reject_json_constant(token: str) -> Any:
    raise CanonicalError("invalid_json", f"non-standard JSON constant not allowed: {token}")


def parse_canonical_json(raw: str) -> CanonicalValue:
    """Parse a JSON string strictly and validate it as canonical JSON v1 data."""
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except CanonicalError:
        raise
    except json.JSONDecodeError as exc:
        raise CanonicalError("invalid_json", f"invalid JSON: {exc}") from exc
    return _normalize_canonical_value(parsed)


def canonical_json_str(value: Any) -> str:
    """Serialize ``value`` as compact, sorted-key UTF-8 canonical JSON v1 string."""
    normalized = _normalize_canonical_value(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize ``value`` as canonical JSON v1 UTF-8 bytes."""
    return canonical_json_str(value).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return ``sha256:<64 lowercase hex>`` for raw bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def sha256_text(text: str) -> str:
    """Return ``sha256:<64 lowercase hex>`` for UTF-8 encoded text."""
    _check_unicode_scalar_string(text)
    return sha256_bytes(text.encode("utf-8"))


def canonical_json_digest(value: Any) -> str:
    """Return ``sha256:<64 lowercase hex>`` of canonical JSON v1 UTF-8 bytes."""
    return sha256_bytes(canonical_json_bytes(value))


__all__ = [
    "DIGEST_PATTERN",
    "I64_MAX",
    "I64_MIN",
    "CanonicalError",
    "CanonicalScalar",
    "CanonicalValue",
    "canonical_json_bytes",
    "canonical_json_digest",
    "canonical_json_str",
    "is_valid_digest",
    "parse_canonical_json",
    "require_valid_digest",
    "sha256_bytes",
    "sha256_text",
]
