//! Typed v1 contract structs, enums, and strict schema-aligned validators for `academici/ai-core`.

use std::collections::BTreeMap;
use std::fmt;

use crate::SCHEMA_VERSION;
use crate::canonical::{JsonValue, is_valid_digest};

/// Complete list of v1 JSON Schema contract filenames shipped by `ai-core`.
pub const CONTRACT_SCHEMA_FILES: &[&str] = &[
    "digest.schema.json",
    "error_code.schema.json",
    "execution_spec.schema.json",
    "advance_decision.schema.json",
    "context_finalization.schema.json",
    "provider_wire_event.schema.json",
    "hook_decision.schema.json",
    "skill_bundle_manifest.schema.json",
];

/// Validation error returned when a payload violates v1 schema or semantic invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractError {
    /// Machine-readable error code aligned with Python `ContractValidationError.code`.
    pub code: &'static str,
    /// Optional offending field name.
    pub field: Option<String>,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl ContractError {
    fn new(code: &'static str, field: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            code,
            field: field.map(ToOwned::to_owned),
            message: message.into(),
        }
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(f, "{} ({field}): {}", self.code, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for ContractError {}

// --- Strict validation helpers ---

fn expect_object<'a>(
    value: &'a JsonValue,
    required: &[&str],
    optional: &[&str],
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ContractError> {
    let Some(map) = value.as_object() else {
        return Err(ContractError::new(
            "invalid_type",
            None,
            format!("{context} must be a JSON object"),
        ));
    };
    for key in map.keys() {
        let k = key.as_str();
        if !required.contains(&k) && !optional.contains(&k) {
            return Err(ContractError::new(
                "additional_properties",
                Some(k),
                format!("{context} contains unknown field: {k}"),
            ));
        }
    }
    for &req in required {
        if !map.contains_key(req) {
            return Err(ContractError::new(
                "missing_field",
                Some(req),
                format!("{context} is missing required field: {req}"),
            ));
        }
    }
    Ok(map)
}

fn get_required<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, ContractError> {
    map.get(key).ok_or_else(|| {
        ContractError::new(
            "missing_field",
            Some(key),
            format!("{context} is missing required field: {key}"),
        )
    })
}

fn require_schema_version(
    map: &BTreeMap<String, JsonValue>,
    context: &str,
) -> Result<String, ContractError> {
    let val = get_required(map, "schema_version", context)?;
    match val.as_str() {
        Some(v) if v == SCHEMA_VERSION => Ok(SCHEMA_VERSION.to_owned()),
        _ => Err(ContractError::new(
            "incompatible_schema_version",
            Some("schema_version"),
            format!("{context}.schema_version must be {SCHEMA_VERSION:?}"),
        )),
    }
}

fn require_str(
    val: &JsonValue,
    field: &str,
    min_len: usize,
    max_len: Option<usize>,
) -> Result<String, ContractError> {
    let Some(s) = val.as_str() else {
        return Err(ContractError::new(
            "invalid_type",
            Some(field),
            format!("{field} must be a string"),
        ));
    };
    let count = s.chars().count();
    if count < min_len {
        return Err(ContractError::new(
            "invalid_length",
            Some(field),
            format!("{field} length must be >= {min_len}"),
        ));
    }
    if let Some(max) = max_len
        && count > max
    {
        return Err(ContractError::new(
            "invalid_length",
            Some(field),
            format!("{field} length must be <= {max}"),
        ));
    }
    Ok(s.to_owned())
}

fn require_nullable_str(
    val: &JsonValue,
    field: &str,
    min_len: usize,
    max_len: Option<usize>,
) -> Result<Option<String>, ContractError> {
    if val.is_null() {
        return Ok(None);
    }
    require_str(val, field, min_len, max_len).map(Some)
}

fn require_int(val: &JsonValue, field: &str, min: i64) -> Result<i64, ContractError> {
    let Some(n) = val.as_i64() else {
        return Err(ContractError::new(
            "invalid_type",
            Some(field),
            format!("{field} must be an integer"),
        ));
    };
    if n < min {
        return Err(ContractError::new(
            "out_of_range",
            Some(field),
            format!("{field} must be >= {min}"),
        ));
    }
    Ok(n)
}

fn require_nullable_int(
    val: &JsonValue,
    field: &str,
    min: i64,
) -> Result<Option<i64>, ContractError> {
    if val.is_null() {
        return Ok(None);
    }
    require_int(val, field, min).map(Some)
}

fn require_bool(val: &JsonValue, field: &str) -> Result<bool, ContractError> {
    val.as_bool().ok_or_else(|| {
        ContractError::new(
            "invalid_type",
            Some(field),
            format!("{field} must be a boolean"),
        )
    })
}

fn require_digest(val: &JsonValue, field: &str) -> Result<String, ContractError> {
    let Some(s) = val.as_str() else {
        return Err(ContractError::new(
            "invalid_digest",
            Some(field),
            format!("{field} must be a sha256 digest string"),
        ));
    };
    if !is_valid_digest(s) {
        return Err(ContractError::new(
            "invalid_digest",
            Some(field),
            format!("{field} must match ^sha256:[0-9a-f]{{64}}$"),
        ));
    }
    Ok(s.to_owned())
}

fn require_str_list(
    val: &JsonValue,
    field: &str,
    min_items: usize,
    item_min_len: usize,
    item_max_len: Option<usize>,
) -> Result<Vec<String>, ContractError> {
    let Some(arr) = val.as_array() else {
        return Err(ContractError::new(
            "invalid_type",
            Some(field),
            format!("{field} must be an array"),
        ));
    };
    if arr.len() < min_items {
        return Err(ContractError::new(
            "invalid_length",
            Some(field),
            format!("{field} must contain at least {min_items} item(s)"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let item_field = format!("{field}[{idx}]");
        out.push(require_str(item, &item_field, item_min_len, item_max_len)?);
    }
    Ok(out)
}

/// Exact match for `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`.
fn is_valid_utc_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || b.last() != Some(&b'Z') {
        return false;
    }
    let prefix_ok = b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T'
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit);
    if !prefix_ok {
        return false;
    }
    let rest = &b[19..b.len() - 1];
    if rest.is_empty() {
        return true;
    }
    if rest[0] != b'.' {
        return false;
    }
    let frac = &rest[1..];
    (1..=9).contains(&frac.len()) && frac.iter().all(u8::is_ascii_digit)
}

/// Exact match for `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`.
fn is_valid_semver(s: &str) -> bool {
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    let Some(pat) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let nums_ok = !maj.is_empty()
        && !min.is_empty()
        && !pat.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
        && pat.bytes().all(|b| b.is_ascii_digit());
    if !nums_ok {
        return false;
    }
    match pre {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        }
    }
}

/// Exact match for `^[a-z0-9][a-z0-9-]{0,63}$`.
fn is_valid_skill_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Exact match for `^[a-z0-9][a-z0-9_-]{0,63}$`.
fn is_valid_bundle_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// Exact match for SafeRelativePath in `skill_bundle_manifest.schema.json`.
fn is_valid_safe_rel_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    for segment in s.split('/') {
        let b = segment.as_bytes();
        if b.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if !b
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return false;
        }
        // Reject leading ".." followed by nothing (already caught) or single "." followed by "." without suffix.
        if b[0] == b'.' && b.len() >= 2 && b[1] == b'.' && b.len() == 2 {
            return false;
        }
    }
    true
}

fn require_utc_timestamp(val: &JsonValue, field: &str) -> Result<String, ContractError> {
    let s = require_str(val, field, 20, Some(30))?;
    if !is_valid_utc_timestamp(&s) {
        return Err(ContractError::new(
            "invalid_format",
            Some(field),
            format!("{field} must be an RFC 3339 UTC timestamp"),
        ));
    }
    Ok(s)
}

// --- 1. Digest / ResourceRef ---

/// Kind of content-addressed resource referenced by [`ResourceRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Artifact,
    Blob,
    ContextManifest,
    ExecutionSpec,
    Prompt,
    SkillBundle,
    Skill,
    Profile,
}

impl ResourceKind {
    /// Parse from canonical wire string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "artifact" => Some(Self::Artifact),
            "blob" => Some(Self::Blob),
            "context_manifest" => Some(Self::ContextManifest),
            "execution_spec" => Some(Self::ExecutionSpec),
            "prompt" => Some(Self::Prompt),
            "skill_bundle" => Some(Self::SkillBundle),
            "skill" => Some(Self::Skill),
            "profile" => Some(Self::Profile),
            _ => None,
        }
    }

    /// Return canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::Blob => "blob",
            Self::ContextManifest => "context_manifest",
            Self::ExecutionSpec => "execution_spec",
            Self::Prompt => "prompt",
            Self::SkillBundle => "skill_bundle",
            Self::Skill => "skill",
            Self::Profile => "profile",
        }
    }
}

/// Immutable content-addressed resource reference (`schemas/v1/digest.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    pub schema_version: String,
    pub kind: ResourceKind,
    pub uri: String,
    pub digest: String,
    pub size_bytes: Option<i64>,
    pub media_type: Option<String>,
    pub version: Option<String>,
}

impl ResourceRef {
    /// Parse and validate from a [`JsonValue`].
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["schema_version", "kind", "uri", "digest"],
            &["size_bytes", "media_type", "version"],
            "ResourceRef",
        )?;
        let schema_version = require_schema_version(map, "ResourceRef")?;
        let kind_str = require_str(get_required(map, "kind", "ResourceRef")?, "kind", 1, None)?;
        let kind = ResourceKind::parse(&kind_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("kind"),
                format!("unknown kind: {kind_str}"),
            )
        })?;
        let uri = require_str(
            get_required(map, "uri", "ResourceRef")?,
            "uri",
            1,
            Some(512),
        )?;
        let digest = require_digest(get_required(map, "digest", "ResourceRef")?, "digest")?;
        let size_bytes = match map.get("size_bytes") {
            Some(v) => Some(require_int(v, "size_bytes", 0)?),
            None => None,
        };
        let media_type = match map.get("media_type") {
            Some(v) => Some(require_str(v, "media_type", 1, Some(128))?),
            None => None,
        };
        let version = match map.get("version") {
            Some(v) => Some(require_str(v, "version", 1, Some(64))?),
            None => None,
        };
        Ok(Self {
            schema_version,
            kind,
            uri,
            digest,
            size_bytes,
            media_type,
            version,
        })
    }

    /// Convert back to a canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String(self.kind.as_str().to_owned()),
        );
        map.insert("uri".to_owned(), JsonValue::String(self.uri.clone()));
        map.insert("digest".to_owned(), JsonValue::String(self.digest.clone()));
        if let Some(size) = self.size_bytes {
            map.insert("size_bytes".to_owned(), JsonValue::Int(size));
        }
        if let Some(mt) = &self.media_type {
            map.insert("media_type".to_owned(), JsonValue::String(mt.clone()));
        }
        if let Some(ver) = &self.version {
            map.insert("version".to_owned(), JsonValue::String(ver.clone()));
        }
        JsonValue::Object(map)
    }
}

// --- 2. ErrorCode / ErrorEnvelope ---

/// Cross-product error category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    Validation,
    Conflict,
    Precondition,
    Forbidden,
    Unauthenticated,
    NotFound,
    Capability,
    Backend,
    OutcomeUnknown,
    Waiting,
    Internal,
}

impl ErrorCategory {
    /// Parse from canonical wire string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "validation" => Some(Self::Validation),
            "conflict" => Some(Self::Conflict),
            "precondition" => Some(Self::Precondition),
            "forbidden" => Some(Self::Forbidden),
            "unauthenticated" => Some(Self::Unauthenticated),
            "not_found" => Some(Self::NotFound),
            "capability" => Some(Self::Capability),
            "backend" => Some(Self::Backend),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "waiting" => Some(Self::Waiting),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }

    /// Return canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Conflict => "conflict",
            Self::Precondition => "precondition",
            Self::Forbidden => "forbidden",
            Self::Unauthenticated => "unauthenticated",
            Self::NotFound => "not_found",
            Self::Capability => "capability",
            Self::Backend => "backend",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Waiting => "waiting",
            Self::Internal => "internal",
        }
    }
}

/// Shared cross-product error code subset (`schemas/v1/error_code.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    SchemaInvalid,
    InvalidReference,
    NotFound,
    VersionConflict,
    IdempotencyKeyReused,
    Unauthenticated,
    Forbidden,
    BlobDigestMismatch,
    ContextInputMissing,
    ContextManifestTampered,
    ContextOverBudget,
    PolicyDenied,
    WriteScopeViolation,
    LeaseLost,
    BudgetExhausted,
    ReworkLimitReached,
    CapabilityUnavailable,
    RuntimeTimeout,
    RuntimeCrashed,
    RateLimited,
    QuotaExhausted,
    SessionCancelled,
    CancelIgnored,
    OutcomeUnknown,
    HookBackendUnavailable,
    ExtensionDigestConflict,
    ExtensionIncompatible,
    BackendUnavailable,
    InternalError,
}

impl ErrorCode {
    /// Parse from canonical wire string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SCHEMA_INVALID" => Some(Self::SchemaInvalid),
            "INVALID_REFERENCE" => Some(Self::InvalidReference),
            "NOT_FOUND" => Some(Self::NotFound),
            "VERSION_CONFLICT" => Some(Self::VersionConflict),
            "IDEMPOTENCY_KEY_REUSED" => Some(Self::IdempotencyKeyReused),
            "UNAUTHENTICATED" => Some(Self::Unauthenticated),
            "FORBIDDEN" => Some(Self::Forbidden),
            "BLOB_DIGEST_MISMATCH" => Some(Self::BlobDigestMismatch),
            "CONTEXT_INPUT_MISSING" => Some(Self::ContextInputMissing),
            "CONTEXT_MANIFEST_TAMPERED" => Some(Self::ContextManifestTampered),
            "CONTEXT_OVER_BUDGET" => Some(Self::ContextOverBudget),
            "POLICY_DENIED" => Some(Self::PolicyDenied),
            "WRITE_SCOPE_VIOLATION" => Some(Self::WriteScopeViolation),
            "LEASE_LOST" => Some(Self::LeaseLost),
            "BUDGET_EXHAUSTED" => Some(Self::BudgetExhausted),
            "REWORK_LIMIT_REACHED" => Some(Self::ReworkLimitReached),
            "CAPABILITY_UNAVAILABLE" => Some(Self::CapabilityUnavailable),
            "RUNTIME_TIMEOUT" => Some(Self::RuntimeTimeout),
            "RUNTIME_CRASHED" => Some(Self::RuntimeCrashed),
            "RATE_LIMITED" => Some(Self::RateLimited),
            "QUOTA_EXHAUSTED" => Some(Self::QuotaExhausted),
            "SESSION_CANCELLED" => Some(Self::SessionCancelled),
            "CANCEL_IGNORED" => Some(Self::CancelIgnored),
            "OUTCOME_UNKNOWN" => Some(Self::OutcomeUnknown),
            "HOOK_BACKEND_UNAVAILABLE" => Some(Self::HookBackendUnavailable),
            "EXTENSION_DIGEST_CONFLICT" => Some(Self::ExtensionDigestConflict),
            "EXTENSION_INCOMPATIBLE" => Some(Self::ExtensionIncompatible),
            "BACKEND_UNAVAILABLE" => Some(Self::BackendUnavailable),
            "INTERNAL_ERROR" => Some(Self::InternalError),
            _ => None,
        }
    }

    /// Return canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaInvalid => "SCHEMA_INVALID",
            Self::InvalidReference => "INVALID_REFERENCE",
            Self::NotFound => "NOT_FOUND",
            Self::VersionConflict => "VERSION_CONFLICT",
            Self::IdempotencyKeyReused => "IDEMPOTENCY_KEY_REUSED",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::Forbidden => "FORBIDDEN",
            Self::BlobDigestMismatch => "BLOB_DIGEST_MISMATCH",
            Self::ContextInputMissing => "CONTEXT_INPUT_MISSING",
            Self::ContextManifestTampered => "CONTEXT_MANIFEST_TAMPERED",
            Self::ContextOverBudget => "CONTEXT_OVER_BUDGET",
            Self::PolicyDenied => "POLICY_DENIED",
            Self::WriteScopeViolation => "WRITE_SCOPE_VIOLATION",
            Self::LeaseLost => "LEASE_LOST",
            Self::BudgetExhausted => "BUDGET_EXHAUSTED",
            Self::ReworkLimitReached => "REWORK_LIMIT_REACHED",
            Self::CapabilityUnavailable => "CAPABILITY_UNAVAILABLE",
            Self::RuntimeTimeout => "RUNTIME_TIMEOUT",
            Self::RuntimeCrashed => "RUNTIME_CRASHED",
            Self::RateLimited => "RATE_LIMITED",
            Self::QuotaExhausted => "QUOTA_EXHAUSTED",
            Self::SessionCancelled => "SESSION_CANCELLED",
            Self::CancelIgnored => "CANCEL_IGNORED",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN",
            Self::HookBackendUnavailable => "HOOK_BACKEND_UNAVAILABLE",
            Self::ExtensionDigestConflict => "EXTENSION_DIGEST_CONFLICT",
            Self::ExtensionIncompatible => "EXTENSION_INCOMPATIBLE",
            Self::BackendUnavailable => "BACKEND_UNAVAILABLE",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

/// Scalar value allowed in [`ErrorEnvelope::details`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorDetailScalar {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
}

impl ErrorDetailScalar {
    fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(n) => JsonValue::Int(*n),
            Self::String(s) => JsonValue::String(s.clone()),
        }
    }
}

/// Structured cross-product error document (`schemas/v1/error_code.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEnvelope {
    pub schema_version: String,
    pub code: ErrorCode,
    pub category: ErrorCategory,
    pub message: String,
    pub retryable: bool,
    pub details: Option<BTreeMap<String, ErrorDetailScalar>>,
}

impl ErrorEnvelope {
    /// Parse and validate from a [`JsonValue`].
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["schema_version", "code", "category", "message", "retryable"],
            &["details"],
            "ErrorEnvelope",
        )?;
        let schema_version = require_schema_version(map, "ErrorEnvelope")?;
        let code_str = require_str(get_required(map, "code", "ErrorEnvelope")?, "code", 1, None)?;
        let code = ErrorCode::parse(&code_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("code"),
                format!("unknown code: {code_str}"),
            )
        })?;
        let cat_str = require_str(
            get_required(map, "category", "ErrorEnvelope")?,
            "category",
            1,
            None,
        )?;
        let category = ErrorCategory::parse(&cat_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("category"),
                format!("unknown category: {cat_str}"),
            )
        })?;
        let message = require_str(
            get_required(map, "message", "ErrorEnvelope")?,
            "message",
            1,
            Some(1000),
        )?;
        let retryable = require_bool(
            get_required(map, "retryable", "ErrorEnvelope")?,
            "retryable",
        )?;
        let details = match map.get("details") {
            None => None,
            Some(raw_details) => {
                let Some(dmap) = raw_details.as_object() else {
                    return Err(ContractError::new(
                        "invalid_type",
                        Some("details"),
                        "details must be a JSON object",
                    ));
                };
                let mut parsed = BTreeMap::new();
                for (k, v) in dmap {
                    let key_len = k.chars().count();
                    if key_len == 0 || key_len > 64 {
                        return Err(ContractError::new(
                            "invalid_length",
                            Some("details"),
                            "details key length must be in 1..=64",
                        ));
                    }
                    let scalar = match v {
                        JsonValue::Null => ErrorDetailScalar::Null,
                        JsonValue::Bool(b) => ErrorDetailScalar::Bool(*b),
                        JsonValue::Int(n) => ErrorDetailScalar::Int(*n),
                        JsonValue::String(s) => ErrorDetailScalar::String(s.clone()),
                        _ => {
                            return Err(ContractError::new(
                                "invalid_type",
                                Some(k),
                                format!("details.{k} must be string, integer, boolean, or null"),
                            ));
                        }
                    };
                    parsed.insert(k.clone(), scalar);
                }
                Some(parsed)
            }
        };
        Ok(Self {
            schema_version,
            code,
            category,
            message,
            retryable,
            details,
        })
    }

    /// Convert back to a canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "code".to_owned(),
            JsonValue::String(self.code.as_str().to_owned()),
        );
        map.insert(
            "category".to_owned(),
            JsonValue::String(self.category.as_str().to_owned()),
        );
        map.insert(
            "message".to_owned(),
            JsonValue::String(self.message.clone()),
        );
        map.insert("retryable".to_owned(), JsonValue::Bool(self.retryable));
        if let Some(details) = &self.details {
            let mut dmap = BTreeMap::new();
            for (k, v) in details {
                dmap.insert(k.clone(), v.to_json_value());
            }
            map.insert("details".to_owned(), JsonValue::Object(dmap));
        }
        JsonValue::Object(map)
    }
}

// --- 3. ExecutionSpec ---

/// Top-level execution mode for [`ExecutionSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    AdHoc,
    ReviewOnly,
    ResearchOnly,
    Workflow,
    PlanCompiled,
}

impl ExecutionMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ad_hoc" => Some(Self::AdHoc),
            "review_only" => Some(Self::ReviewOnly),
            "research_only" => Some(Self::ResearchOnly),
            "workflow" => Some(Self::Workflow),
            "plan_compiled" => Some(Self::PlanCompiled),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdHoc => "ad_hoc",
            Self::ReviewOnly => "review_only",
            Self::ResearchOnly => "research_only",
            Self::Workflow => "workflow",
            Self::PlanCompiled => "plan_compiled",
        }
    }
}

/// Origin source kind for audit attribution of an [`ExecutionSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginSource {
    OrchCli,
    PlannerAdhoc,
    PlannerRevision,
    Api,
}

impl OriginSource {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "orch_cli" => Some(Self::OrchCli),
            "planner_adhoc" => Some(Self::PlannerAdhoc),
            "planner_revision" => Some(Self::PlannerRevision),
            "api" => Some(Self::Api),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrchCli => "orch_cli",
            Self::PlannerAdhoc => "planner_adhoc",
            Self::PlannerRevision => "planner_revision",
            Self::Api => "api",
        }
    }
}

/// Audit origin reference of an [`ExecutionSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOrigin {
    pub source: OriginSource,
    pub ref_id: String,
    pub revision_digest: Option<String>,
}

impl ExecutionOrigin {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["source", "ref_id"],
            &["revision_digest"],
            "ExecutionOrigin",
        )?;
        let src_str = require_str(
            get_required(map, "source", "ExecutionOrigin")?,
            "origin.source",
            1,
            None,
        )?;
        let source = OriginSource::parse(&src_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("origin.source"),
                format!("unknown source: {src_str}"),
            )
        })?;
        let ref_id = require_str(
            get_required(map, "ref_id", "ExecutionOrigin")?,
            "origin.ref_id",
            1,
            Some(128),
        )?;
        let revision_digest = match map.get("revision_digest") {
            Some(v) => Some(require_digest(v, "origin.revision_digest")?),
            None => None,
        };
        Ok(Self {
            source,
            ref_id,
            revision_digest,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "source".to_owned(),
            JsonValue::String(self.source.as_str().to_owned()),
        );
        map.insert("ref_id".to_owned(), JsonValue::String(self.ref_id.clone()));
        if let Some(d) = &self.revision_digest {
            map.insert("revision_digest".to_owned(), JsonValue::String(d.clone()));
        }
        JsonValue::Object(map)
    }
}

/// Kind of a step inside an [`ExecutionTaskSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStepKind {
    Prepare,
    AgentStep,
    RunChecks,
    AgentReview,
    AcceptanceGate,
    Integrate,
}

impl ExecutionStepKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "prepare" => Some(Self::Prepare),
            "agent_step" => Some(Self::AgentStep),
            "run_checks" => Some(Self::RunChecks),
            "agent_review" => Some(Self::AgentReview),
            "acceptance_gate" => Some(Self::AcceptanceGate),
            "integrate" => Some(Self::Integrate),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::AgentStep => "agent_step",
            Self::RunChecks => "run_checks",
            Self::AgentReview => "agent_review",
            Self::AcceptanceGate => "acceptance_gate",
            Self::Integrate => "integrate",
        }
    }
}

/// Ordered or DAG step specification within a single [`ExecutionTaskSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionStepSpec {
    pub step_id: String,
    pub kind: ExecutionStepKind,
    pub depends_on: Vec<String>,
    pub profile: Option<String>,
    pub instruction_ref: Option<ResourceRef>,
    pub instruction_text: Option<String>,
    pub checks: Option<Vec<String>>,
    pub optional: Option<bool>,
}

impl ExecutionStepSpec {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["step_id", "kind", "depends_on"],
            &[
                "profile",
                "instruction_ref",
                "instruction_text",
                "checks",
                "optional",
            ],
            "ExecutionStepSpec",
        )?;
        let kind_str = require_str(
            get_required(map, "kind", "ExecutionStepSpec")?,
            "kind",
            1,
            None,
        )?;
        let kind = ExecutionStepKind::parse(&kind_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("kind"),
                format!("unknown step kind: {kind_str}"),
            )
        })?;
        Ok(Self {
            step_id: require_str(
                get_required(map, "step_id", "ExecutionStepSpec")?,
                "step_id",
                1,
                Some(128),
            )?,
            kind,
            depends_on: require_str_list(
                get_required(map, "depends_on", "ExecutionStepSpec")?,
                "depends_on",
                0,
                1,
                Some(128),
            )?,
            profile: match map.get("profile") {
                Some(v) => Some(require_str(v, "profile", 1, Some(128))?),
                None => None,
            },
            instruction_ref: match map.get("instruction_ref") {
                Some(v) => Some(ResourceRef::from_json_value(v)?),
                None => None,
            },
            instruction_text: match map.get("instruction_text") {
                Some(v) => Some(require_str(v, "instruction_text", 1, None)?),
                None => None,
            },
            checks: match map.get("checks") {
                Some(v) => Some(require_str_list(v, "checks", 0, 1, Some(128))?),
                None => None,
            },
            optional: match map.get("optional") {
                Some(v) => Some(require_bool(v, "optional")?),
                None => None,
            },
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "step_id".to_owned(),
            JsonValue::String(self.step_id.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String(self.kind.as_str().to_owned()),
        );
        map.insert(
            "depends_on".to_owned(),
            JsonValue::Array(
                self.depends_on
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        if let Some(profile) = &self.profile {
            map.insert("profile".to_owned(), JsonValue::String(profile.clone()));
        }
        if let Some(iref) = &self.instruction_ref {
            map.insert("instruction_ref".to_owned(), iref.to_json_value());
        }
        if let Some(itext) = &self.instruction_text {
            map.insert(
                "instruction_text".to_owned(),
                JsonValue::String(itext.clone()),
            );
        }
        if let Some(checks) = &self.checks {
            map.insert(
                "checks".to_owned(),
                JsonValue::Array(checks.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        if let Some(optional) = self.optional {
            map.insert("optional".to_owned(), JsonValue::Bool(optional));
        }
        JsonValue::Object(map)
    }
}

/// Kind of a completion condition for a task or execution run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionConditionKind {
    AllTasksSucceeded,
    AllStepsSucceeded,
    ChecksPassed,
    ReviewApproved,
    ManualApproval,
    ArtifactProduced,
}

impl CompletionConditionKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all_tasks_succeeded" => Some(Self::AllTasksSucceeded),
            "all_steps_succeeded" => Some(Self::AllStepsSucceeded),
            "checks_passed" => Some(Self::ChecksPassed),
            "review_approved" => Some(Self::ReviewApproved),
            "manual_approval" => Some(Self::ManualApproval),
            "artifact_produced" => Some(Self::ArtifactProduced),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllTasksSucceeded => "all_tasks_succeeded",
            Self::AllStepsSucceeded => "all_steps_succeeded",
            Self::ChecksPassed => "checks_passed",
            Self::ReviewApproved => "review_approved",
            Self::ManualApproval => "manual_approval",
            Self::ArtifactProduced => "artifact_produced",
        }
    }
}

/// Declarative completion condition carried inside [`ExecutionSpec`] or [`ExecutionTaskSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionCondition {
    pub condition_id: String,
    pub kind: CompletionConditionKind,
    pub required: bool,
    pub description: Option<String>,
    pub target: Option<String>,
}

impl CompletionCondition {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["condition_id", "kind", "required"],
            &["description", "target"],
            "CompletionCondition",
        )?;
        let kind_str = require_str(
            get_required(map, "kind", "CompletionCondition")?,
            "kind",
            1,
            None,
        )?;
        let kind = CompletionConditionKind::parse(&kind_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("kind"),
                format!("unknown completion condition kind: {kind_str}"),
            )
        })?;
        Ok(Self {
            condition_id: require_str(
                get_required(map, "condition_id", "CompletionCondition")?,
                "condition_id",
                1,
                Some(128),
            )?,
            kind,
            required: require_bool(
                get_required(map, "required", "CompletionCondition")?,
                "required",
            )?,
            description: match map.get("description") {
                Some(v) => Some(require_str(v, "description", 1, Some(500))?),
                None => None,
            },
            target: match map.get("target") {
                Some(v) => Some(require_str(v, "target", 1, Some(256))?),
                None => None,
            },
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "condition_id".to_owned(),
            JsonValue::String(self.condition_id.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String(self.kind.as_str().to_owned()),
        );
        map.insert("required".to_owned(), JsonValue::Bool(self.required));
        if let Some(description) = &self.description {
            map.insert(
                "description".to_owned(),
                JsonValue::String(description.clone()),
            );
        }
        if let Some(target) = &self.target {
            map.insert("target".to_owned(), JsonValue::String(target.clone()));
        }
        JsonValue::Object(map)
    }
}

/// Single task node inside an [`ExecutionSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTaskSpec {
    pub task_key: String,
    pub title: String,
    pub depends_on: Vec<String>,
    pub profile: String,
    pub instruction_ref: Option<ResourceRef>,
    pub instruction_text: Option<String>,
    pub write_scope: Vec<String>,
    pub checks: Vec<String>,
    pub review_required: bool,
    pub steps: Option<Vec<ExecutionStepSpec>>,
    pub completion_conditions: Option<Vec<CompletionCondition>>,
}

impl ExecutionTaskSpec {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "task_key",
                "title",
                "depends_on",
                "profile",
                "write_scope",
                "checks",
                "review_required",
            ],
            &[
                "instruction_ref",
                "instruction_text",
                "steps",
                "completion_conditions",
            ],
            "ExecutionTaskSpec",
        )?;
        if !map.contains_key("instruction_ref") && !map.contains_key("instruction_text") {
            return Err(ContractError::new(
                "missing_instruction",
                Some("instruction_text"),
                "ExecutionTaskSpec requires instruction_ref or instruction_text",
            ));
        }
        let steps = match map.get("steps") {
            Some(v) => {
                let raw_steps = v.as_array().ok_or_else(|| {
                    ContractError::new("invalid_type", Some("steps"), "steps must be an array")
                })?;
                if raw_steps.is_empty() {
                    return Err(ContractError::new(
                        "invalid_length",
                        Some("steps"),
                        "steps must contain at least 1 item",
                    ));
                }
                let mut parsed = Vec::with_capacity(raw_steps.len());
                for item in raw_steps {
                    parsed.push(ExecutionStepSpec::from_json_value(item)?);
                }
                Some(parsed)
            }
            None => None,
        };
        let completion_conditions = match map.get("completion_conditions") {
            Some(v) => {
                let raw_conds = v.as_array().ok_or_else(|| {
                    ContractError::new(
                        "invalid_type",
                        Some("completion_conditions"),
                        "completion_conditions must be an array",
                    )
                })?;
                if raw_conds.is_empty() {
                    return Err(ContractError::new(
                        "invalid_length",
                        Some("completion_conditions"),
                        "completion_conditions must contain at least 1 item",
                    ));
                }
                let mut parsed = Vec::with_capacity(raw_conds.len());
                for item in raw_conds {
                    parsed.push(CompletionCondition::from_json_value(item)?);
                }
                Some(parsed)
            }
            None => None,
        };
        Ok(Self {
            task_key: require_str(
                get_required(map, "task_key", "ExecutionTaskSpec")?,
                "task_key",
                1,
                Some(128),
            )?,
            title: require_str(
                get_required(map, "title", "ExecutionTaskSpec")?,
                "title",
                1,
                Some(256),
            )?,
            depends_on: require_str_list(
                get_required(map, "depends_on", "ExecutionTaskSpec")?,
                "depends_on",
                0,
                1,
                Some(128),
            )?,
            profile: require_str(
                get_required(map, "profile", "ExecutionTaskSpec")?,
                "profile",
                1,
                Some(128),
            )?,
            instruction_ref: match map.get("instruction_ref") {
                Some(v) => Some(ResourceRef::from_json_value(v)?),
                None => None,
            },
            instruction_text: match map.get("instruction_text") {
                Some(v) => Some(require_str(v, "instruction_text", 1, None)?),
                None => None,
            },
            write_scope: require_str_list(
                get_required(map, "write_scope", "ExecutionTaskSpec")?,
                "write_scope",
                0,
                1,
                Some(256),
            )?,
            checks: require_str_list(
                get_required(map, "checks", "ExecutionTaskSpec")?,
                "checks",
                0,
                1,
                Some(128),
            )?,
            review_required: require_bool(
                get_required(map, "review_required", "ExecutionTaskSpec")?,
                "review_required",
            )?,
            steps,
            completion_conditions,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "task_key".to_owned(),
            JsonValue::String(self.task_key.clone()),
        );
        map.insert("title".to_owned(), JsonValue::String(self.title.clone()));
        map.insert(
            "depends_on".to_owned(),
            JsonValue::Array(
                self.depends_on
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        map.insert(
            "profile".to_owned(),
            JsonValue::String(self.profile.clone()),
        );
        if let Some(iref) = &self.instruction_ref {
            map.insert("instruction_ref".to_owned(), iref.to_json_value());
        }
        if let Some(itext) = &self.instruction_text {
            map.insert(
                "instruction_text".to_owned(),
                JsonValue::String(itext.clone()),
            );
        }
        map.insert(
            "write_scope".to_owned(),
            JsonValue::Array(
                self.write_scope
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        map.insert(
            "checks".to_owned(),
            JsonValue::Array(self.checks.iter().cloned().map(JsonValue::String).collect()),
        );
        map.insert(
            "review_required".to_owned(),
            JsonValue::Bool(self.review_required),
        );
        if let Some(steps) = &self.steps {
            map.insert(
                "steps".to_owned(),
                JsonValue::Array(steps.iter().map(ExecutionStepSpec::to_json_value).collect()),
            );
        }
        if let Some(conds) = &self.completion_conditions {
            map.insert(
                "completion_conditions".to_owned(),
                JsonValue::Array(
                    conds
                        .iter()
                        .map(CompletionCondition::to_json_value)
                        .collect(),
                ),
            );
        }
        JsonValue::Object(map)
    }
}

/// Execution guard limits for an [`ExecutionSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionLimits {
    pub max_attempts: i64,
    pub max_rework_rounds: i64,
    pub max_review_rounds: i64,
    pub timeout_seconds: i64,
}

impl ExecutionLimits {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "max_attempts",
                "max_rework_rounds",
                "max_review_rounds",
                "timeout_seconds",
            ],
            &[],
            "ExecutionLimits",
        )?;
        Ok(Self {
            max_attempts: require_int(
                get_required(map, "max_attempts", "ExecutionLimits")?,
                "max_attempts",
                1,
            )?,
            max_rework_rounds: require_int(
                get_required(map, "max_rework_rounds", "ExecutionLimits")?,
                "max_rework_rounds",
                0,
            )?,
            max_review_rounds: require_int(
                get_required(map, "max_review_rounds", "ExecutionLimits")?,
                "max_review_rounds",
                0,
            )?,
            timeout_seconds: require_int(
                get_required(map, "timeout_seconds", "ExecutionLimits")?,
                "timeout_seconds",
                1,
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("max_attempts".to_owned(), JsonValue::Int(self.max_attempts));
        map.insert(
            "max_rework_rounds".to_owned(),
            JsonValue::Int(self.max_rework_rounds),
        );
        map.insert(
            "max_review_rounds".to_owned(),
            JsonValue::Int(self.max_review_rounds),
        );
        map.insert(
            "timeout_seconds".to_owned(),
            JsonValue::Int(self.timeout_seconds),
        );
        JsonValue::Object(map)
    }
}

/// Self-contained versioned execution specification (`schemas/v1/execution_spec.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionSpec {
    pub schema_version: String,
    pub spec_id: String,
    pub mode: ExecutionMode,
    pub origin: ExecutionOrigin,
    pub tasks: Vec<ExecutionTaskSpec>,
    pub materials: Vec<ResourceRef>,
    pub limits: ExecutionLimits,
    pub completion_conditions: Option<Vec<CompletionCondition>>,
    pub spec_digest: String,
}

impl ExecutionSpec {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "schema_version",
                "spec_id",
                "mode",
                "origin",
                "tasks",
                "materials",
                "limits",
                "spec_digest",
            ],
            &["completion_conditions"],
            "ExecutionSpec",
        )?;
        let schema_version = require_schema_version(map, "ExecutionSpec")?;
        let spec_id = require_str(
            get_required(map, "spec_id", "ExecutionSpec")?,
            "spec_id",
            1,
            Some(128),
        )?;
        let mode_str = require_str(get_required(map, "mode", "ExecutionSpec")?, "mode", 1, None)?;
        let mode = ExecutionMode::parse(&mode_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("mode"),
                format!("unknown mode: {mode_str}"),
            )
        })?;
        let origin =
            ExecutionOrigin::from_json_value(get_required(map, "origin", "ExecutionSpec")?)?;
        let raw_tasks = get_required(map, "tasks", "ExecutionSpec")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new("invalid_type", Some("tasks"), "tasks must be an array")
            })?;
        if raw_tasks.is_empty() {
            return Err(ContractError::new(
                "invalid_length",
                Some("tasks"),
                "tasks must contain at least 1 item",
            ));
        }
        let mut tasks = Vec::with_capacity(raw_tasks.len());
        for t in raw_tasks {
            tasks.push(ExecutionTaskSpec::from_json_value(t)?);
        }
        let raw_materials = get_required(map, "materials", "ExecutionSpec")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_type",
                    Some("materials"),
                    "materials must be an array",
                )
            })?;
        let mut materials = Vec::with_capacity(raw_materials.len());
        for m in raw_materials {
            materials.push(ResourceRef::from_json_value(m)?);
        }
        let limits =
            ExecutionLimits::from_json_value(get_required(map, "limits", "ExecutionSpec")?)?;
        let completion_conditions = match map.get("completion_conditions") {
            Some(v) => {
                let raw_conds = v.as_array().ok_or_else(|| {
                    ContractError::new(
                        "invalid_type",
                        Some("completion_conditions"),
                        "completion_conditions must be an array",
                    )
                })?;
                if raw_conds.is_empty() {
                    return Err(ContractError::new(
                        "invalid_length",
                        Some("completion_conditions"),
                        "completion_conditions must contain at least 1 item",
                    ));
                }
                let mut parsed = Vec::with_capacity(raw_conds.len());
                for item in raw_conds {
                    parsed.push(CompletionCondition::from_json_value(item)?);
                }
                Some(parsed)
            }
            None => None,
        };
        let spec_digest = require_digest(
            get_required(map, "spec_digest", "ExecutionSpec")?,
            "spec_digest",
        )?;
        Ok(Self {
            schema_version,
            spec_id,
            mode,
            origin,
            tasks,
            materials,
            limits,
            completion_conditions,
            spec_digest,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "spec_id".to_owned(),
            JsonValue::String(self.spec_id.clone()),
        );
        map.insert(
            "mode".to_owned(),
            JsonValue::String(self.mode.as_str().to_owned()),
        );
        map.insert("origin".to_owned(), self.origin.to_json_value());
        map.insert(
            "tasks".to_owned(),
            JsonValue::Array(
                self.tasks
                    .iter()
                    .map(ExecutionTaskSpec::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "materials".to_owned(),
            JsonValue::Array(
                self.materials
                    .iter()
                    .map(ResourceRef::to_json_value)
                    .collect(),
            ),
        );
        map.insert("limits".to_owned(), self.limits.to_json_value());
        if let Some(conds) = &self.completion_conditions {
            map.insert(
                "completion_conditions".to_owned(),
                JsonValue::Array(
                    conds
                        .iter()
                        .map(CompletionCondition::to_json_value)
                        .collect(),
                ),
            );
        }
        map.insert(
            "spec_digest".to_owned(),
            JsonValue::String(self.spec_digest.clone()),
        );
        JsonValue::Object(map)
    }
}

// --- 4. AdvanceDecision ---

/// Pure workflow transition action emitted by `orch-engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvanceActionKind {
    RunStage,
    WaitFor,
    Accept,
    Rework,
    CreateFollowups,
    NewAttempt,
    Escalate,
    Fail,
    Integrate,
    Done,
    Noop,
}

impl AdvanceActionKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "run_stage" => Some(Self::RunStage),
            "wait_for" => Some(Self::WaitFor),
            "accept" => Some(Self::Accept),
            "rework" => Some(Self::Rework),
            "create_followups" => Some(Self::CreateFollowups),
            "new_attempt" => Some(Self::NewAttempt),
            "escalate" => Some(Self::Escalate),
            "fail" => Some(Self::Fail),
            "integrate" => Some(Self::Integrate),
            "done" => Some(Self::Done),
            "noop" => Some(Self::Noop),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunStage => "run_stage",
            Self::WaitFor => "wait_for",
            Self::Accept => "accept",
            Self::Rework => "rework",
            Self::CreateFollowups => "create_followups",
            Self::NewAttempt => "new_attempt",
            Self::Escalate => "escalate",
            Self::Fail => "fail",
            Self::Integrate => "integrate",
            Self::Done => "done",
            Self::Noop => "noop",
        }
    }
}

/// Typed causal reference attached to an [`AdvanceDecision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CauseRef {
    pub kind: String,
    pub id: String,
}

impl CauseRef {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(value, &["kind", "id"], &[], "CauseRef")?;
        Ok(Self {
            kind: require_str(
                get_required(map, "kind", "CauseRef")?,
                "cause_ref.kind",
                1,
                Some(64),
            )?,
            id: require_str(
                get_required(map, "id", "CauseRef")?,
                "cause_ref.id",
                1,
                Some(128),
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("kind".to_owned(), JsonValue::String(self.kind.clone()));
        map.insert("id".to_owned(), JsonValue::String(self.id.clone()));
        JsonValue::Object(map)
    }
}

/// Deterministic workflow advance decision (`schemas/v1/advance_decision.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvanceDecision {
    pub schema_version: String,
    pub task_key: String,
    pub expected_state_version: i64,
    pub action: AdvanceActionKind,
    pub advance_rule: String,
    /// `None` = field omitted; `Some(None)` = explicit `null`; `Some(Some(s))` = string value.
    pub stage_id: Option<Option<String>>,
    /// `None` = field omitted; `Some(None)` = explicit `null`; `Some(Some(n))` = integer value.
    pub round_no: Option<Option<i64>>,
    pub reason_codes: Vec<String>,
    /// `None` = field omitted; `Some(None)` = explicit `null`; `Some(Some(s))` = string value.
    pub blocking_code: Option<Option<String>>,
    pub cause_refs: Vec<CauseRef>,
    pub decided_at: String,
}

impl AdvanceDecision {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "schema_version",
                "task_key",
                "expected_state_version",
                "action",
                "advance_rule",
                "reason_codes",
                "cause_refs",
                "decided_at",
            ],
            &["stage_id", "round_no", "blocking_code"],
            "AdvanceDecision",
        )?;
        let schema_version = require_schema_version(map, "AdvanceDecision")?;
        let action_str = require_str(
            get_required(map, "action", "AdvanceDecision")?,
            "action",
            1,
            None,
        )?;
        let action = AdvanceActionKind::parse(&action_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("action"),
                format!("unknown action: {action_str}"),
            )
        })?;
        let raw_refs = get_required(map, "cause_refs", "AdvanceDecision")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_type",
                    Some("cause_refs"),
                    "cause_refs must be an array",
                )
            })?;
        let mut cause_refs = Vec::with_capacity(raw_refs.len());
        for r in raw_refs {
            cause_refs.push(CauseRef::from_json_value(r)?);
        }
        let stage_id = match map.get("stage_id") {
            None => None,
            Some(v) => Some(require_nullable_str(v, "stage_id", 1, Some(128))?),
        };
        let round_no = match map.get("round_no") {
            None => None,
            Some(v) => Some(require_nullable_int(v, "round_no", 1)?),
        };
        let blocking_code = match map.get("blocking_code") {
            None => None,
            Some(v) => Some(require_nullable_str(v, "blocking_code", 1, Some(64))?),
        };
        Ok(Self {
            schema_version,
            task_key: require_str(
                get_required(map, "task_key", "AdvanceDecision")?,
                "task_key",
                1,
                Some(128),
            )?,
            expected_state_version: require_int(
                get_required(map, "expected_state_version", "AdvanceDecision")?,
                "expected_state_version",
                0,
            )?,
            action,
            advance_rule: require_str(
                get_required(map, "advance_rule", "AdvanceDecision")?,
                "advance_rule",
                1,
                Some(32),
            )?,
            stage_id,
            round_no,
            reason_codes: require_str_list(
                get_required(map, "reason_codes", "AdvanceDecision")?,
                "reason_codes",
                1,
                1,
                Some(64),
            )?,
            blocking_code,
            cause_refs,
            decided_at: require_utc_timestamp(
                get_required(map, "decided_at", "AdvanceDecision")?,
                "decided_at",
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "task_key".to_owned(),
            JsonValue::String(self.task_key.clone()),
        );
        map.insert(
            "expected_state_version".to_owned(),
            JsonValue::Int(self.expected_state_version),
        );
        map.insert(
            "action".to_owned(),
            JsonValue::String(self.action.as_str().to_owned()),
        );
        map.insert(
            "advance_rule".to_owned(),
            JsonValue::String(self.advance_rule.clone()),
        );
        if let Some(stage_opt) = &self.stage_id {
            map.insert(
                "stage_id".to_owned(),
                match stage_opt {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            );
        }
        if let Some(round_opt) = &self.round_no {
            map.insert(
                "round_no".to_owned(),
                match round_opt {
                    Some(n) => JsonValue::Int(*n),
                    None => JsonValue::Null,
                },
            );
        }
        map.insert(
            "reason_codes".to_owned(),
            JsonValue::Array(
                self.reason_codes
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        if let Some(block_opt) = &self.blocking_code {
            map.insert(
                "blocking_code".to_owned(),
                match block_opt {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            );
        }
        map.insert(
            "cause_refs".to_owned(),
            JsonValue::Array(
                self.cause_refs
                    .iter()
                    .map(CauseRef::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "decided_at".to_owned(),
            JsonValue::String(self.decided_at.clone()),
        );
        JsonValue::Object(map)
    }
}

// --- 5. ContextDraft / ContextFinalization ---

/// Context token budget class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetClass {
    Core,
    Task,
    Supporting,
    Retrieval,
}

impl BudgetClass {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "core" => Some(Self::Core),
            "task" => Some(Self::Task),
            "supporting" => Some(Self::Supporting),
            "retrieval" => Some(Self::Retrieval),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Task => "task",
            Self::Supporting => "supporting",
            Self::Retrieval => "retrieval",
        }
    }
}

/// Phase-B host input collection kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostInputKind {
    RepoFile,
    RepoInstructions,
    DependencyManifest,
    GitDiff,
    ResearchQuery,
}

impl HostInputKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "repo_file" => Some(Self::RepoFile),
            "repo_instructions" => Some(Self::RepoInstructions),
            "dependency_manifest" => Some(Self::DependencyManifest),
            "git_diff" => Some(Self::GitDiff),
            "research_query" => Some(Self::ResearchQuery),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RepoFile => "repo_file",
            Self::RepoInstructions => "repo_instructions",
            Self::DependencyManifest => "dependency_manifest",
            Self::GitDiff => "git_diff",
            Self::ResearchQuery => "research_query",
        }
    }
}

/// Outcome status of reading a Phase-B host input block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostReadStatus {
    Ok,
    Missing,
    Denied,
    Truncated,
    Oversized,
    Error,
}

impl HostReadStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "missing" => Some(Self::Missing),
            "denied" => Some(Self::Denied),
            "truncated" => Some(Self::Truncated),
            "oversized" => Some(Self::Oversized),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Denied => "denied",
            Self::Truncated => "truncated",
            Self::Oversized => "oversized",
            Self::Error => "error",
        }
    }
}

/// Frozen Phase-B host collection limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLimits {
    pub max_bytes: i64,
    pub max_work_paths: i64,
}

impl HostLimits {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(value, &["max_bytes", "max_work_paths"], &[], "HostLimits")?;
        Ok(Self {
            max_bytes: require_int(
                get_required(map, "max_bytes", "HostLimits")?,
                "host_limits.max_bytes",
                0,
            )?,
            max_work_paths: require_int(
                get_required(map, "max_work_paths", "HostLimits")?,
                "host_limits.max_work_paths",
                0,
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("max_bytes".to_owned(), JsonValue::Int(self.max_bytes));
        map.insert(
            "max_work_paths".to_owned(),
            JsonValue::Int(self.max_work_paths),
        );
        JsonValue::Object(map)
    }
}

/// Phase-A block metadata inside [`ContextDraft`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftBlockMeta {
    pub ordinal: i64,
    pub block_type: String,
    pub budget_class: BudgetClass,
    pub mandatory: bool,
    pub source_ref: String,
    pub content_digest: String,
    pub tokens_estimate: i64,
}

impl DraftBlockMeta {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "ordinal",
                "block_type",
                "budget_class",
                "mandatory",
                "source_ref",
                "content_digest",
                "tokens_estimate",
            ],
            &[],
            "DraftBlockMeta",
        )?;
        let bc_str = require_str(
            get_required(map, "budget_class", "DraftBlockMeta")?,
            "budget_class",
            1,
            None,
        )?;
        let budget_class = BudgetClass::parse(&bc_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("budget_class"),
                format!("unknown budget_class: {bc_str}"),
            )
        })?;
        Ok(Self {
            ordinal: require_int(
                get_required(map, "ordinal", "DraftBlockMeta")?,
                "ordinal",
                0,
            )?,
            block_type: require_str(
                get_required(map, "block_type", "DraftBlockMeta")?,
                "block_type",
                1,
                Some(64),
            )?,
            budget_class,
            mandatory: require_bool(
                get_required(map, "mandatory", "DraftBlockMeta")?,
                "mandatory",
            )?,
            source_ref: require_str(
                get_required(map, "source_ref", "DraftBlockMeta")?,
                "source_ref",
                1,
                Some(256),
            )?,
            content_digest: require_digest(
                get_required(map, "content_digest", "DraftBlockMeta")?,
                "content_digest",
            )?,
            tokens_estimate: require_int(
                get_required(map, "tokens_estimate", "DraftBlockMeta")?,
                "tokens_estimate",
                0,
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("ordinal".to_owned(), JsonValue::Int(self.ordinal));
        map.insert(
            "block_type".to_owned(),
            JsonValue::String(self.block_type.clone()),
        );
        map.insert(
            "budget_class".to_owned(),
            JsonValue::String(self.budget_class.as_str().to_owned()),
        );
        map.insert("mandatory".to_owned(), JsonValue::Bool(self.mandatory));
        map.insert(
            "source_ref".to_owned(),
            JsonValue::String(self.source_ref.clone()),
        );
        map.insert(
            "content_digest".to_owned(),
            JsonValue::String(self.content_digest.clone()),
        );
        map.insert(
            "tokens_estimate".to_owned(),
            JsonValue::Int(self.tokens_estimate),
        );
        JsonValue::Object(map)
    }
}

/// Phase-A host input request specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInputRequestSpec {
    pub request_id: String,
    pub kind: HostInputKind,
    pub mount: String,
    pub path: String,
    pub required: bool,
}

impl HostInputRequestSpec {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &["request_id", "kind", "mount", "path", "required"],
            &[],
            "HostInputRequestSpec",
        )?;
        let kind_str = require_str(
            get_required(map, "kind", "HostInputRequestSpec")?,
            "kind",
            1,
            None,
        )?;
        let kind = HostInputKind::parse(&kind_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("kind"),
                format!("unknown kind: {kind_str}"),
            )
        })?;
        Ok(Self {
            request_id: require_str(
                get_required(map, "request_id", "HostInputRequestSpec")?,
                "request_id",
                1,
                Some(128),
            )?,
            kind,
            mount: require_str(
                get_required(map, "mount", "HostInputRequestSpec")?,
                "mount",
                1,
                Some(64),
            )?,
            path: require_str(
                get_required(map, "path", "HostInputRequestSpec")?,
                "path",
                1,
                Some(256),
            )?,
            required: require_bool(
                get_required(map, "required", "HostInputRequestSpec")?,
                "required",
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "request_id".to_owned(),
            JsonValue::String(self.request_id.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String(self.kind.as_str().to_owned()),
        );
        map.insert("mount".to_owned(), JsonValue::String(self.mount.clone()));
        map.insert("path".to_owned(), JsonValue::String(self.path.clone()));
        map.insert("required".to_owned(), JsonValue::Bool(self.required));
        JsonValue::Object(map)
    }
}

/// Phase-B host block collection attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBlockResult {
    pub request_id: String,
    pub status: HostReadStatus,
    pub resolved_path: Option<String>,
    pub text_digest: Option<String>,
    pub size_bytes: Option<i64>,
    pub tokens_estimate: Option<i64>,
}

impl HostBlockResult {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "request_id",
                "status",
                "resolved_path",
                "text_digest",
                "size_bytes",
                "tokens_estimate",
            ],
            &[],
            "HostBlockResult",
        )?;
        let status_str = require_str(
            get_required(map, "status", "HostBlockResult")?,
            "status",
            1,
            None,
        )?;
        let status = HostReadStatus::parse(&status_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("status"),
                format!("unknown status: {status_str}"),
            )
        })?;
        let raw_digest = get_required(map, "text_digest", "HostBlockResult")?;
        let text_digest = if raw_digest.is_null() {
            None
        } else {
            Some(require_digest(raw_digest, "text_digest")?)
        };
        Ok(Self {
            request_id: require_str(
                get_required(map, "request_id", "HostBlockResult")?,
                "request_id",
                1,
                Some(128),
            )?,
            status,
            resolved_path: require_nullable_str(
                get_required(map, "resolved_path", "HostBlockResult")?,
                "resolved_path",
                1,
                Some(256),
            )?,
            text_digest,
            size_bytes: require_nullable_int(
                get_required(map, "size_bytes", "HostBlockResult")?,
                "size_bytes",
                0,
            )?,
            tokens_estimate: require_nullable_int(
                get_required(map, "tokens_estimate", "HostBlockResult")?,
                "tokens_estimate",
                0,
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "request_id".to_owned(),
            JsonValue::String(self.request_id.clone()),
        );
        map.insert(
            "status".to_owned(),
            JsonValue::String(self.status.as_str().to_owned()),
        );
        map.insert(
            "resolved_path".to_owned(),
            match &self.resolved_path {
                Some(p) => JsonValue::String(p.clone()),
                None => JsonValue::Null,
            },
        );
        map.insert(
            "text_digest".to_owned(),
            match &self.text_digest {
                Some(d) => JsonValue::String(d.clone()),
                None => JsonValue::Null,
            },
        );
        map.insert(
            "size_bytes".to_owned(),
            match self.size_bytes {
                Some(n) => JsonValue::Int(n),
                None => JsonValue::Null,
            },
        );
        map.insert(
            "tokens_estimate".to_owned(),
            match self.tokens_estimate {
                Some(n) => JsonValue::Int(n),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(map)
    }
}

/// Excluded context block entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedBlock {
    pub source_ref: String,
    pub reason: String,
}

impl ExcludedBlock {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(value, &["source_ref", "reason"], &[], "ExcludedBlock")?;
        Ok(Self {
            source_ref: require_str(
                get_required(map, "source_ref", "ExcludedBlock")?,
                "source_ref",
                1,
                Some(256),
            )?,
            reason: require_str(
                get_required(map, "reason", "ExcludedBlock")?,
                "reason",
                1,
                Some(64),
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "source_ref".to_owned(),
            JsonValue::String(self.source_ref.clone()),
        );
        map.insert("reason".to_owned(), JsonValue::String(self.reason.clone()));
        JsonValue::Object(map)
    }
}

/// Phase-A context draft (`schemas/v1/context_finalization.schema.json#/$defs/ContextDraft`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextDraft {
    pub schema_version: String,
    pub manifest_id: String,
    pub estimator_id: String,
    pub total_token_limit: i64,
    pub host_limits: HostLimits,
    pub blocks: Vec<DraftBlockMeta>,
    pub host_inputs: Vec<HostInputRequestSpec>,
    pub draft_digest: String,
}

impl ContextDraft {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "schema_version",
                "kind",
                "manifest_id",
                "estimator_id",
                "total_token_limit",
                "host_limits",
                "blocks",
                "host_inputs",
                "draft_digest",
            ],
            &[],
            "ContextDraft",
        )?;
        let schema_version = require_schema_version(map, "ContextDraft")?;
        if get_required(map, "kind", "ContextDraft")?.as_str() != Some("context_draft") {
            return Err(ContractError::new(
                "invalid_const",
                Some("kind"),
                "kind must be 'context_draft'",
            ));
        }
        let raw_blocks = get_required(map, "blocks", "ContextDraft")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new("invalid_type", Some("blocks"), "blocks must be an array")
            })?;
        let mut blocks = Vec::with_capacity(raw_blocks.len());
        for b in raw_blocks {
            blocks.push(DraftBlockMeta::from_json_value(b)?);
        }
        let raw_inputs = get_required(map, "host_inputs", "ContextDraft")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_type",
                    Some("host_inputs"),
                    "host_inputs must be an array",
                )
            })?;
        let mut host_inputs = Vec::with_capacity(raw_inputs.len());
        for h in raw_inputs {
            host_inputs.push(HostInputRequestSpec::from_json_value(h)?);
        }
        Ok(Self {
            schema_version,
            manifest_id: require_str(
                get_required(map, "manifest_id", "ContextDraft")?,
                "manifest_id",
                1,
                Some(128),
            )?,
            estimator_id: require_str(
                get_required(map, "estimator_id", "ContextDraft")?,
                "estimator_id",
                1,
                Some(128),
            )?,
            total_token_limit: require_int(
                get_required(map, "total_token_limit", "ContextDraft")?,
                "total_token_limit",
                1,
            )?,
            host_limits: HostLimits::from_json_value(get_required(
                map,
                "host_limits",
                "ContextDraft",
            )?)?,
            blocks,
            host_inputs,
            draft_digest: require_digest(
                get_required(map, "draft_digest", "ContextDraft")?,
                "draft_digest",
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String("context_draft".to_owned()),
        );
        map.insert(
            "manifest_id".to_owned(),
            JsonValue::String(self.manifest_id.clone()),
        );
        map.insert(
            "estimator_id".to_owned(),
            JsonValue::String(self.estimator_id.clone()),
        );
        map.insert(
            "total_token_limit".to_owned(),
            JsonValue::Int(self.total_token_limit),
        );
        map.insert("host_limits".to_owned(), self.host_limits.to_json_value());
        map.insert(
            "blocks".to_owned(),
            JsonValue::Array(
                self.blocks
                    .iter()
                    .map(DraftBlockMeta::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "host_inputs".to_owned(),
            JsonValue::Array(
                self.host_inputs
                    .iter()
                    .map(HostInputRequestSpec::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "draft_digest".to_owned(),
            JsonValue::String(self.draft_digest.clone()),
        );
        JsonValue::Object(map)
    }
}

/// Phase-B context finalization (`schemas/v1/context_finalization.schema.json#/$defs/ContextFinalization`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextFinalization {
    pub schema_version: String,
    pub manifest_id: String,
    pub estimator_id: String,
    pub draft_digest: String,
    pub host_blocks: Vec<HostBlockResult>,
    pub included_refs: Vec<String>,
    pub excluded: Vec<ExcludedBlock>,
    pub total_tokens_estimate: i64,
    pub prompt_digest: String,
    pub finalization_digest: String,
}

impl ContextFinalization {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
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
            ],
            &[],
            "ContextFinalization",
        )?;
        let schema_version = require_schema_version(map, "ContextFinalization")?;
        if get_required(map, "kind", "ContextFinalization")?.as_str()
            != Some("context_finalization")
        {
            return Err(ContractError::new(
                "invalid_const",
                Some("kind"),
                "kind must be 'context_finalization'",
            ));
        }
        let raw_hbs = get_required(map, "host_blocks", "ContextFinalization")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_type",
                    Some("host_blocks"),
                    "host_blocks must be an array",
                )
            })?;
        let mut host_blocks = Vec::with_capacity(raw_hbs.len());
        for hb in raw_hbs {
            host_blocks.push(HostBlockResult::from_json_value(hb)?);
        }
        let raw_ex = get_required(map, "excluded", "ContextFinalization")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_type",
                    Some("excluded"),
                    "excluded must be an array",
                )
            })?;
        let mut excluded = Vec::with_capacity(raw_ex.len());
        for ex in raw_ex {
            excluded.push(ExcludedBlock::from_json_value(ex)?);
        }
        Ok(Self {
            schema_version,
            manifest_id: require_str(
                get_required(map, "manifest_id", "ContextFinalization")?,
                "manifest_id",
                1,
                Some(128),
            )?,
            estimator_id: require_str(
                get_required(map, "estimator_id", "ContextFinalization")?,
                "estimator_id",
                1,
                Some(128),
            )?,
            draft_digest: require_digest(
                get_required(map, "draft_digest", "ContextFinalization")?,
                "draft_digest",
            )?,
            host_blocks,
            included_refs: require_str_list(
                get_required(map, "included_refs", "ContextFinalization")?,
                "included_refs",
                0,
                1,
                Some(256),
            )?,
            excluded,
            total_tokens_estimate: require_int(
                get_required(map, "total_tokens_estimate", "ContextFinalization")?,
                "total_tokens_estimate",
                0,
            )?,
            prompt_digest: require_digest(
                get_required(map, "prompt_digest", "ContextFinalization")?,
                "prompt_digest",
            )?,
            finalization_digest: require_digest(
                get_required(map, "finalization_digest", "ContextFinalization")?,
                "finalization_digest",
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "kind".to_owned(),
            JsonValue::String("context_finalization".to_owned()),
        );
        map.insert(
            "manifest_id".to_owned(),
            JsonValue::String(self.manifest_id.clone()),
        );
        map.insert(
            "estimator_id".to_owned(),
            JsonValue::String(self.estimator_id.clone()),
        );
        map.insert(
            "draft_digest".to_owned(),
            JsonValue::String(self.draft_digest.clone()),
        );
        map.insert(
            "host_blocks".to_owned(),
            JsonValue::Array(
                self.host_blocks
                    .iter()
                    .map(HostBlockResult::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "included_refs".to_owned(),
            JsonValue::Array(
                self.included_refs
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        map.insert(
            "excluded".to_owned(),
            JsonValue::Array(
                self.excluded
                    .iter()
                    .map(ExcludedBlock::to_json_value)
                    .collect(),
            ),
        );
        map.insert(
            "total_tokens_estimate".to_owned(),
            JsonValue::Int(self.total_tokens_estimate),
        );
        map.insert(
            "prompt_digest".to_owned(),
            JsonValue::String(self.prompt_digest.clone()),
        );
        map.insert(
            "finalization_digest".to_owned(),
            JsonValue::String(self.finalization_digest.clone()),
        );
        JsonValue::Object(map)
    }
}

/// Discriminated union of Phase-A [`ContextDraft`] and Phase-B [`ContextFinalization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextDocument {
    Draft(ContextDraft),
    Finalization(ContextFinalization),
}

impl ContextDocument {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let Some(map) = value.as_object() else {
            return Err(ContractError::new(
                "invalid_type",
                None,
                "ContextDocument must be a JSON object",
            ));
        };
        match map.get("kind").and_then(JsonValue::as_str) {
            Some("context_draft") => ContextDraft::from_json_value(value).map(Self::Draft),
            Some("context_finalization") => {
                ContextFinalization::from_json_value(value).map(Self::Finalization)
            }
            _ => Err(ContractError::new(
                "invalid_discriminator",
                Some("kind"),
                "ContextDocument.kind must be 'context_draft' or 'context_finalization'",
            )),
        }
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Draft(d) => d.to_json_value(),
            Self::Finalization(f) => f.to_json_value(),
        }
    }
}

// --- 6. ProviderWireEvent ---

/// Output channel for [`ProviderWireEvent::TextDelta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextChannel {
    Assistant,
    Reasoning,
}

impl TextChannel {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "assistant" => Some(Self::Assistant),
            "reasoning" => Some(Self::Reasoning),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assistant => "assistant",
            Self::Reasoning => "reasoning",
        }
    }
}

/// Tool completion status for [`ProviderWireEvent::ToolCompleted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallStatus {
    Ok,
    Error,
    Denied,
}

impl ToolCallStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "error" => Some(Self::Error),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Denied => "denied",
        }
    }
}

/// OS signal ignored by a provider process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelSignal {
    Sigint,
    Sigterm,
}

impl CancelSignal {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SIGINT" => Some(Self::Sigint),
            "SIGTERM" => Some(Self::Sigterm),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sigint => "SIGINT",
            Self::Sigterm => "SIGTERM",
        }
    }
}

/// Normalized terminal completion reason for a provider session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    EndTurn,
    MaxTurns,
    MaxTokens,
    StopSequence,
    Other,
}

impl StopReason {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "end_turn" => Some(Self::EndTurn),
            "max_turns" => Some(Self::MaxTurns),
            "max_tokens" => Some(Self::MaxTokens),
            "stop_sequence" => Some(Self::StopSequence),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EndTurn => "end_turn",
            Self::MaxTurns => "max_turns",
            Self::MaxTokens => "max_tokens",
            Self::StopSequence => "stop_sequence",
            Self::Other => "other",
        }
    }
}

/// Normalized provider session wire event (`schemas/v1/provider_wire_event.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderWireEvent {
    SessionStarted {
        schema_version: String,
        seq: i64,
        at: String,
        session_ref: Option<String>,
        model: Option<String>,
        runtime_version: Option<String>,
    },
    TextDelta {
        schema_version: String,
        seq: i64,
        at: String,
        channel: TextChannel,
        text: String,
    },
    ToolRequested {
        schema_version: String,
        seq: i64,
        at: String,
        call_id: String,
        tool: String,
        args_preview: String,
        args_digest: String,
    },
    ToolCompleted {
        schema_version: String,
        seq: i64,
        at: String,
        call_id: String,
        status: ToolCallStatus,
        duration_ms: Option<i64>,
    },
    UsageReported {
        schema_version: String,
        seq: i64,
        at: String,
        input_tokens: i64,
        output_tokens: i64,
        cached_input_tokens: Option<i64>,
        cumulative: bool,
    },
    CheckpointAvailable {
        schema_version: String,
        seq: i64,
        at: String,
        session_ref: String,
    },
    CancelIgnored {
        schema_version: String,
        seq: i64,
        at: String,
        signal: CancelSignal,
    },
    SessionCompleted {
        schema_version: String,
        seq: i64,
        at: String,
        stop_reason: StopReason,
        final_text_digest: String,
    },
    SessionFailed {
        schema_version: String,
        seq: i64,
        at: String,
        error_code: ErrorCode,
        message: String,
        retryable: bool,
    },
}

impl ProviderWireEvent {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let Some(outer) = value.as_object() else {
            return Err(ContractError::new(
                "invalid_type",
                None,
                "ProviderWireEvent must be a JSON object",
            ));
        };
        let event_type = outer
            .get("event_type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ContractError::new(
                    "invalid_discriminator",
                    Some("event_type"),
                    "ProviderWireEvent.event_type must be a known string variant",
                )
            })?;
        match event_type {
            "session_started" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "session_ref",
                        "model",
                        "runtime_version",
                    ],
                    &[],
                    "SessionStartedEvent",
                )?;
                Ok(Self::SessionStarted {
                    schema_version: require_schema_version(map, "SessionStartedEvent")?,
                    seq: require_int(get_required(map, "seq", "SessionStartedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "SessionStartedEvent")?,
                        "at",
                    )?,
                    session_ref: require_nullable_str(
                        get_required(map, "session_ref", "SessionStartedEvent")?,
                        "session_ref",
                        1,
                        Some(200),
                    )?,
                    model: require_nullable_str(
                        get_required(map, "model", "SessionStartedEvent")?,
                        "model",
                        1,
                        Some(128),
                    )?,
                    runtime_version: require_nullable_str(
                        get_required(map, "runtime_version", "SessionStartedEvent")?,
                        "runtime_version",
                        1,
                        Some(128),
                    )?,
                })
            }
            "text_delta" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "channel",
                        "text",
                    ],
                    &[],
                    "TextDeltaEvent",
                )?;
                let ch_str = require_str(
                    get_required(map, "channel", "TextDeltaEvent")?,
                    "channel",
                    1,
                    None,
                )?;
                let channel = TextChannel::parse(&ch_str).ok_or_else(|| {
                    ContractError::new(
                        "invalid_enum",
                        Some("channel"),
                        format!("unknown channel: {ch_str}"),
                    )
                })?;
                Ok(Self::TextDelta {
                    schema_version: require_schema_version(map, "TextDeltaEvent")?,
                    seq: require_int(get_required(map, "seq", "TextDeltaEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(get_required(map, "at", "TextDeltaEvent")?, "at")?,
                    channel,
                    text: require_str(
                        get_required(map, "text", "TextDeltaEvent")?,
                        "text",
                        0,
                        None,
                    )?,
                })
            }
            "tool_requested" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "call_id",
                        "tool",
                        "args_preview",
                        "args_digest",
                    ],
                    &[],
                    "ToolRequestedEvent",
                )?;
                Ok(Self::ToolRequested {
                    schema_version: require_schema_version(map, "ToolRequestedEvent")?,
                    seq: require_int(get_required(map, "seq", "ToolRequestedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "ToolRequestedEvent")?,
                        "at",
                    )?,
                    call_id: require_str(
                        get_required(map, "call_id", "ToolRequestedEvent")?,
                        "call_id",
                        1,
                        Some(200),
                    )?,
                    tool: require_str(
                        get_required(map, "tool", "ToolRequestedEvent")?,
                        "tool",
                        1,
                        Some(200),
                    )?,
                    args_preview: require_str(
                        get_required(map, "args_preview", "ToolRequestedEvent")?,
                        "args_preview",
                        0,
                        Some(500),
                    )?,
                    args_digest: require_digest(
                        get_required(map, "args_digest", "ToolRequestedEvent")?,
                        "args_digest",
                    )?,
                })
            }
            "tool_completed" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "call_id",
                        "status",
                        "duration_ms",
                    ],
                    &[],
                    "ToolCompletedEvent",
                )?;
                let st_str = require_str(
                    get_required(map, "status", "ToolCompletedEvent")?,
                    "status",
                    1,
                    None,
                )?;
                let status = ToolCallStatus::parse(&st_str).ok_or_else(|| {
                    ContractError::new(
                        "invalid_enum",
                        Some("status"),
                        format!("unknown status: {st_str}"),
                    )
                })?;
                Ok(Self::ToolCompleted {
                    schema_version: require_schema_version(map, "ToolCompletedEvent")?,
                    seq: require_int(get_required(map, "seq", "ToolCompletedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "ToolCompletedEvent")?,
                        "at",
                    )?,
                    call_id: require_str(
                        get_required(map, "call_id", "ToolCompletedEvent")?,
                        "call_id",
                        1,
                        Some(200),
                    )?,
                    status,
                    duration_ms: require_nullable_int(
                        get_required(map, "duration_ms", "ToolCompletedEvent")?,
                        "duration_ms",
                        0,
                    )?,
                })
            }
            "usage_reported" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "input_tokens",
                        "output_tokens",
                        "cached_input_tokens",
                        "cumulative",
                    ],
                    &[],
                    "UsageReportedEvent",
                )?;
                Ok(Self::UsageReported {
                    schema_version: require_schema_version(map, "UsageReportedEvent")?,
                    seq: require_int(get_required(map, "seq", "UsageReportedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "UsageReportedEvent")?,
                        "at",
                    )?,
                    input_tokens: require_int(
                        get_required(map, "input_tokens", "UsageReportedEvent")?,
                        "input_tokens",
                        0,
                    )?,
                    output_tokens: require_int(
                        get_required(map, "output_tokens", "UsageReportedEvent")?,
                        "output_tokens",
                        0,
                    )?,
                    cached_input_tokens: require_nullable_int(
                        get_required(map, "cached_input_tokens", "UsageReportedEvent")?,
                        "cached_input_tokens",
                        0,
                    )?,
                    cumulative: require_bool(
                        get_required(map, "cumulative", "UsageReportedEvent")?,
                        "cumulative",
                    )?,
                })
            }
            "checkpoint_available" => {
                let map = expect_object(
                    value,
                    &["schema_version", "event_type", "seq", "at", "session_ref"],
                    &[],
                    "CheckpointAvailableEvent",
                )?;
                Ok(Self::CheckpointAvailable {
                    schema_version: require_schema_version(map, "CheckpointAvailableEvent")?,
                    seq: require_int(
                        get_required(map, "seq", "CheckpointAvailableEvent")?,
                        "seq",
                        1,
                    )?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "CheckpointAvailableEvent")?,
                        "at",
                    )?,
                    session_ref: require_str(
                        get_required(map, "session_ref", "CheckpointAvailableEvent")?,
                        "session_ref",
                        1,
                        Some(200),
                    )?,
                })
            }
            "cancel_ignored" => {
                let map = expect_object(
                    value,
                    &["schema_version", "event_type", "seq", "at", "signal"],
                    &[],
                    "CancelIgnoredEvent",
                )?;
                let sig_str = require_str(
                    get_required(map, "signal", "CancelIgnoredEvent")?,
                    "signal",
                    1,
                    None,
                )?;
                let signal = CancelSignal::parse(&sig_str).ok_or_else(|| {
                    ContractError::new(
                        "invalid_enum",
                        Some("signal"),
                        format!("unknown signal: {sig_str}"),
                    )
                })?;
                Ok(Self::CancelIgnored {
                    schema_version: require_schema_version(map, "CancelIgnoredEvent")?,
                    seq: require_int(get_required(map, "seq", "CancelIgnoredEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "CancelIgnoredEvent")?,
                        "at",
                    )?,
                    signal,
                })
            }
            "session_completed" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "stop_reason",
                        "final_text_digest",
                    ],
                    &[],
                    "SessionCompletedEvent",
                )?;
                let sr_str = require_str(
                    get_required(map, "stop_reason", "SessionCompletedEvent")?,
                    "stop_reason",
                    1,
                    None,
                )?;
                let stop_reason = StopReason::parse(&sr_str).ok_or_else(|| {
                    ContractError::new(
                        "invalid_enum",
                        Some("stop_reason"),
                        format!("unknown stop_reason: {sr_str}"),
                    )
                })?;
                Ok(Self::SessionCompleted {
                    schema_version: require_schema_version(map, "SessionCompletedEvent")?,
                    seq: require_int(get_required(map, "seq", "SessionCompletedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "SessionCompletedEvent")?,
                        "at",
                    )?,
                    stop_reason,
                    final_text_digest: require_digest(
                        get_required(map, "final_text_digest", "SessionCompletedEvent")?,
                        "final_text_digest",
                    )?,
                })
            }
            "session_failed" => {
                let map = expect_object(
                    value,
                    &[
                        "schema_version",
                        "event_type",
                        "seq",
                        "at",
                        "error_code",
                        "message",
                        "retryable",
                    ],
                    &[],
                    "SessionFailedEvent",
                )?;
                let ec_str = require_str(
                    get_required(map, "error_code", "SessionFailedEvent")?,
                    "error_code",
                    1,
                    None,
                )?;
                let error_code = ErrorCode::parse(&ec_str).ok_or_else(|| {
                    ContractError::new(
                        "invalid_enum",
                        Some("error_code"),
                        format!("unknown error_code: {ec_str}"),
                    )
                })?;
                Ok(Self::SessionFailed {
                    schema_version: require_schema_version(map, "SessionFailedEvent")?,
                    seq: require_int(get_required(map, "seq", "SessionFailedEvent")?, "seq", 1)?,
                    at: require_utc_timestamp(
                        get_required(map, "at", "SessionFailedEvent")?,
                        "at",
                    )?,
                    error_code,
                    message: require_str(
                        get_required(map, "message", "SessionFailedEvent")?,
                        "message",
                        1,
                        Some(1000),
                    )?,
                    retryable: require_bool(
                        get_required(map, "retryable", "SessionFailedEvent")?,
                        "retryable",
                    )?,
                })
            }
            other => Err(ContractError::new(
                "invalid_discriminator",
                Some("event_type"),
                format!("unsupported ProviderWireEvent.event_type: {other}"),
            )),
        }
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        match self {
            Self::SessionStarted {
                schema_version,
                seq,
                at,
                session_ref,
                model,
                runtime_version,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("session_started".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "session_ref".to_owned(),
                    session_ref
                        .as_ref()
                        .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
                );
                map.insert(
                    "model".to_owned(),
                    model
                        .as_ref()
                        .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
                );
                map.insert(
                    "runtime_version".to_owned(),
                    runtime_version
                        .as_ref()
                        .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
                );
            }
            Self::TextDelta {
                schema_version,
                seq,
                at,
                channel,
                text,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("text_delta".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "channel".to_owned(),
                    JsonValue::String(channel.as_str().to_owned()),
                );
                map.insert("text".to_owned(), JsonValue::String(text.clone()));
            }
            Self::ToolRequested {
                schema_version,
                seq,
                at,
                call_id,
                tool,
                args_preview,
                args_digest,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("tool_requested".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert("call_id".to_owned(), JsonValue::String(call_id.clone()));
                map.insert("tool".to_owned(), JsonValue::String(tool.clone()));
                map.insert(
                    "args_preview".to_owned(),
                    JsonValue::String(args_preview.clone()),
                );
                map.insert(
                    "args_digest".to_owned(),
                    JsonValue::String(args_digest.clone()),
                );
            }
            Self::ToolCompleted {
                schema_version,
                seq,
                at,
                call_id,
                status,
                duration_ms,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("tool_completed".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert("call_id".to_owned(), JsonValue::String(call_id.clone()));
                map.insert(
                    "status".to_owned(),
                    JsonValue::String(status.as_str().to_owned()),
                );
                map.insert(
                    "duration_ms".to_owned(),
                    duration_ms.map_or(JsonValue::Null, JsonValue::Int),
                );
            }
            Self::UsageReported {
                schema_version,
                seq,
                at,
                input_tokens,
                output_tokens,
                cached_input_tokens,
                cumulative,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("usage_reported".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert("input_tokens".to_owned(), JsonValue::Int(*input_tokens));
                map.insert("output_tokens".to_owned(), JsonValue::Int(*output_tokens));
                map.insert(
                    "cached_input_tokens".to_owned(),
                    cached_input_tokens.map_or(JsonValue::Null, JsonValue::Int),
                );
                map.insert("cumulative".to_owned(), JsonValue::Bool(*cumulative));
            }
            Self::CheckpointAvailable {
                schema_version,
                seq,
                at,
                session_ref,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("checkpoint_available".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "session_ref".to_owned(),
                    JsonValue::String(session_ref.clone()),
                );
            }
            Self::CancelIgnored {
                schema_version,
                seq,
                at,
                signal,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("cancel_ignored".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "signal".to_owned(),
                    JsonValue::String(signal.as_str().to_owned()),
                );
            }
            Self::SessionCompleted {
                schema_version,
                seq,
                at,
                stop_reason,
                final_text_digest,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("session_completed".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "stop_reason".to_owned(),
                    JsonValue::String(stop_reason.as_str().to_owned()),
                );
                map.insert(
                    "final_text_digest".to_owned(),
                    JsonValue::String(final_text_digest.clone()),
                );
            }
            Self::SessionFailed {
                schema_version,
                seq,
                at,
                error_code,
                message,
                retryable,
            } => {
                map.insert(
                    "schema_version".to_owned(),
                    JsonValue::String(schema_version.clone()),
                );
                map.insert(
                    "event_type".to_owned(),
                    JsonValue::String("session_failed".to_owned()),
                );
                map.insert("seq".to_owned(), JsonValue::Int(*seq));
                map.insert("at".to_owned(), JsonValue::String(at.clone()));
                map.insert(
                    "error_code".to_owned(),
                    JsonValue::String(error_code.as_str().to_owned()),
                );
                map.insert("message".to_owned(), JsonValue::String(message.clone()));
                map.insert("retryable".to_owned(), JsonValue::Bool(*retryable));
            }
        }
        JsonValue::Object(map)
    }
}

// --- 7. HookDecision ---

/// Policy guard enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    Off,
    Warn,
    Strict,
}

impl HookMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Strict => "strict",
        }
    }
}

/// Hook evaluation verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookVerdict {
    None,
    Allow,
    Warn,
    Ask,
    Deny,
    Context,
}

impl HookVerdict {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "ask" => Some(Self::Ask),
            "deny" => Some(Self::Deny),
            "context" => Some(Self::Context),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Ask => "ask",
            Self::Deny => "deny",
            Self::Context => "context",
        }
    }
}

/// Policy/hook evaluation result (`schemas/v1/hook_decision.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDecision {
    pub schema_version: String,
    pub surface: String,
    pub mode: HookMode,
    pub verdict: HookVerdict,
    pub reason_code: Option<String>,
    pub user_message: Option<String>,
    pub agent_message: Option<String>,
    pub additional_context: Option<String>,
}

impl HookDecision {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "schema_version",
                "surface",
                "mode",
                "verdict",
                "reason_code",
                "user_message",
                "agent_message",
                "additional_context",
            ],
            &[],
            "HookDecision",
        )?;
        let schema_version = require_schema_version(map, "HookDecision")?;
        let mode_str = require_str(get_required(map, "mode", "HookDecision")?, "mode", 1, None)?;
        let mode = HookMode::parse(&mode_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("mode"),
                format!("unknown mode: {mode_str}"),
            )
        })?;
        let verdict_str = require_str(
            get_required(map, "verdict", "HookDecision")?,
            "verdict",
            1,
            None,
        )?;
        let verdict = HookVerdict::parse(&verdict_str).ok_or_else(|| {
            ContractError::new(
                "invalid_enum",
                Some("verdict"),
                format!("unknown verdict: {verdict_str}"),
            )
        })?;
        Ok(Self {
            schema_version,
            surface: require_str(
                get_required(map, "surface", "HookDecision")?,
                "surface",
                1,
                Some(64),
            )?,
            mode,
            verdict,
            reason_code: require_nullable_str(
                get_required(map, "reason_code", "HookDecision")?,
                "reason_code",
                1,
                Some(64),
            )?,
            user_message: require_nullable_str(
                get_required(map, "user_message", "HookDecision")?,
                "user_message",
                0,
                Some(1000),
            )?,
            agent_message: require_nullable_str(
                get_required(map, "agent_message", "HookDecision")?,
                "agent_message",
                0,
                Some(1000),
            )?,
            additional_context: require_nullable_str(
                get_required(map, "additional_context", "HookDecision")?,
                "additional_context",
                0,
                Some(8000),
            )?,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "surface".to_owned(),
            JsonValue::String(self.surface.clone()),
        );
        map.insert(
            "mode".to_owned(),
            JsonValue::String(self.mode.as_str().to_owned()),
        );
        map.insert(
            "verdict".to_owned(),
            JsonValue::String(self.verdict.as_str().to_owned()),
        );
        map.insert(
            "reason_code".to_owned(),
            self.reason_code
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        map.insert(
            "user_message".to_owned(),
            self.user_message
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        map.insert(
            "agent_message".to_owned(),
            self.agent_message
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        map.insert(
            "additional_context".to_owned(),
            self.additional_context
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        JsonValue::Object(map)
    }
}

// --- 8. SkillBundleManifest ---

/// Single content-addressed skill entry inside a [`SkillBundleManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillBundleEntry {
    pub key: String,
    pub version: String,
    pub path: String,
    pub digest: String,
    pub license: String,
    pub roles: Vec<String>,
    pub requires: Vec<String>,
}

impl SkillBundleEntry {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "key", "version", "path", "digest", "license", "roles", "requires",
            ],
            &[],
            "SkillBundleEntry",
        )?;
        let key = require_str(
            get_required(map, "key", "SkillBundleEntry")?,
            "key",
            1,
            Some(64),
        )?;
        if !is_valid_skill_key(&key) {
            return Err(ContractError::new(
                "invalid_format",
                Some("key"),
                "key must match ^[a-z0-9][a-z0-9-]{0,63}$",
            ));
        }
        let version = require_str(
            get_required(map, "version", "SkillBundleEntry")?,
            "version",
            5,
            None,
        )?;
        if !is_valid_semver(&version) {
            return Err(ContractError::new(
                "invalid_format",
                Some("version"),
                "version must be a valid SemVer string",
            ));
        }
        let path = require_str(
            get_required(map, "path", "SkillBundleEntry")?,
            "path",
            1,
            Some(256),
        )?;
        if !is_valid_safe_rel_path(&path) {
            return Err(ContractError::new(
                "invalid_format",
                Some("path"),
                "path must be a safe relative path without '..' or leading '/'",
            ));
        }
        let digest = require_digest(get_required(map, "digest", "SkillBundleEntry")?, "digest")?;
        let license = require_str(
            get_required(map, "license", "SkillBundleEntry")?,
            "license",
            1,
            Some(128),
        )?;
        let roles = require_str_list(
            get_required(map, "roles", "SkillBundleEntry")?,
            "roles",
            0,
            1,
            Some(64),
        )?;
        let requires = require_str_list(
            get_required(map, "requires", "SkillBundleEntry")?,
            "requires",
            0,
            1,
            Some(64),
        )?;
        for (idx, req_key) in requires.iter().enumerate() {
            if !is_valid_skill_key(req_key) {
                return Err(ContractError::new(
                    "invalid_format",
                    Some("requires"),
                    format!("requires[{idx}] must match ^[a-z0-9][a-z0-9-]{{0,63}}$"),
                ));
            }
        }
        Ok(Self {
            key,
            version,
            path,
            digest,
            license,
            roles,
            requires,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("key".to_owned(), JsonValue::String(self.key.clone()));
        map.insert(
            "version".to_owned(),
            JsonValue::String(self.version.clone()),
        );
        map.insert("path".to_owned(), JsonValue::String(self.path.clone()));
        map.insert("digest".to_owned(), JsonValue::String(self.digest.clone()));
        map.insert(
            "license".to_owned(),
            JsonValue::String(self.license.clone()),
        );
        map.insert(
            "roles".to_owned(),
            JsonValue::Array(self.roles.iter().cloned().map(JsonValue::String).collect()),
        );
        map.insert(
            "requires".to_owned(),
            JsonValue::Array(
                self.requires
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        JsonValue::Object(map)
    }
}

/// Content-addressed skill bundle manifest (`schemas/v1/skill_bundle_manifest.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillBundleManifest {
    pub schema_version: String,
    pub bundle_id: String,
    pub bundle_version: String,
    pub publisher: String,
    pub license: String,
    pub archive_digest: String,
    pub skills: Vec<SkillBundleEntry>,
}

impl SkillBundleManifest {
    pub fn from_json_value(value: &JsonValue) -> Result<Self, ContractError> {
        let map = expect_object(
            value,
            &[
                "schema_version",
                "bundle_id",
                "bundle_version",
                "publisher",
                "license",
                "archive_digest",
                "skills",
            ],
            &[],
            "SkillBundleManifest",
        )?;
        let schema_version = require_schema_version(map, "SkillBundleManifest")?;
        let bundle_id = require_str(
            get_required(map, "bundle_id", "SkillBundleManifest")?,
            "bundle_id",
            1,
            Some(64),
        )?;
        if !is_valid_bundle_id(&bundle_id) {
            return Err(ContractError::new(
                "invalid_format",
                Some("bundle_id"),
                "bundle_id must match ^[a-z0-9][a-z0-9_-]{0,63}$",
            ));
        }
        let bundle_version = require_str(
            get_required(map, "bundle_version", "SkillBundleManifest")?,
            "bundle_version",
            5,
            None,
        )?;
        if !is_valid_semver(&bundle_version) {
            return Err(ContractError::new(
                "invalid_format",
                Some("bundle_version"),
                "bundle_version must be a valid SemVer string",
            ));
        }
        let publisher = require_str(
            get_required(map, "publisher", "SkillBundleManifest")?,
            "publisher",
            1,
            Some(128),
        )?;
        let license = require_str(
            get_required(map, "license", "SkillBundleManifest")?,
            "license",
            1,
            Some(128),
        )?;
        let archive_digest = require_digest(
            get_required(map, "archive_digest", "SkillBundleManifest")?,
            "archive_digest",
        )?;
        let raw_skills = get_required(map, "skills", "SkillBundleManifest")?
            .as_array()
            .ok_or_else(|| {
                ContractError::new("invalid_type", Some("skills"), "skills must be an array")
            })?;
        if raw_skills.is_empty() {
            return Err(ContractError::new(
                "invalid_length",
                Some("skills"),
                "skills must contain at least 1 item",
            ));
        }
        let mut skills = Vec::with_capacity(raw_skills.len());
        for s in raw_skills {
            skills.push(SkillBundleEntry::from_json_value(s)?);
        }
        Ok(Self {
            schema_version,
            bundle_id,
            bundle_version,
            publisher,
            license,
            archive_digest,
            skills,
        })
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "bundle_id".to_owned(),
            JsonValue::String(self.bundle_id.clone()),
        );
        map.insert(
            "bundle_version".to_owned(),
            JsonValue::String(self.bundle_version.clone()),
        );
        map.insert(
            "publisher".to_owned(),
            JsonValue::String(self.publisher.clone()),
        );
        map.insert(
            "license".to_owned(),
            JsonValue::String(self.license.clone()),
        );
        map.insert(
            "archive_digest".to_owned(),
            JsonValue::String(self.archive_digest.clone()),
        );
        map.insert(
            "skills".to_owned(),
            JsonValue::Array(
                self.skills
                    .iter()
                    .map(SkillBundleEntry::to_json_value)
                    .collect(),
            ),
        );
        JsonValue::Object(map)
    }
}

// --- Unified Dispatcher ---

/// Tagged sum of every v1 contract document defined in `schemas/v1/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractDocument {
    ResourceRef(ResourceRef),
    ErrorEnvelope(ErrorEnvelope),
    ExecutionSpec(ExecutionSpec),
    AdvanceDecision(AdvanceDecision),
    Context(ContextDocument),
    ProviderWireEvent(ProviderWireEvent),
    HookDecision(HookDecision),
    SkillBundleManifest(SkillBundleManifest),
}

impl ContractDocument {
    /// Convert any parsed contract back to its canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        match self {
            Self::ResourceRef(v) => v.to_json_value(),
            Self::ErrorEnvelope(v) => v.to_json_value(),
            Self::ExecutionSpec(v) => v.to_json_value(),
            Self::AdvanceDecision(v) => v.to_json_value(),
            Self::Context(v) => v.to_json_value(),
            Self::ProviderWireEvent(v) => v.to_json_value(),
            Self::HookDecision(v) => v.to_json_value(),
            Self::SkillBundleManifest(v) => v.to_json_value(),
        }
    }
}

/// Parse and strictly validate a [`JsonValue`] against the named v1 contract schema.
pub fn parse_contract(
    schema_name: &str,
    value: &JsonValue,
) -> Result<ContractDocument, ContractError> {
    let normalized = schema_name.strip_suffix(".json").unwrap_or(schema_name);
    match normalized {
        "digest.schema" => ResourceRef::from_json_value(value).map(ContractDocument::ResourceRef),
        "error_code.schema" => {
            ErrorEnvelope::from_json_value(value).map(ContractDocument::ErrorEnvelope)
        }
        "execution_spec.schema" => {
            ExecutionSpec::from_json_value(value).map(ContractDocument::ExecutionSpec)
        }
        "advance_decision.schema" => {
            AdvanceDecision::from_json_value(value).map(ContractDocument::AdvanceDecision)
        }
        "context_finalization.schema" => {
            ContextDocument::from_json_value(value).map(ContractDocument::Context)
        }
        "provider_wire_event.schema" => {
            ProviderWireEvent::from_json_value(value).map(ContractDocument::ProviderWireEvent)
        }
        "hook_decision.schema" => {
            HookDecision::from_json_value(value).map(ContractDocument::HookDecision)
        }
        "skill_bundle_manifest.schema" => {
            SkillBundleManifest::from_json_value(value).map(ContractDocument::SkillBundleManifest)
        }
        _ => Err(ContractError::new(
            "unknown_schema",
            None,
            format!("unknown v1 schema: {schema_name}"),
        )),
    }
}
