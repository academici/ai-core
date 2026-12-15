//! Shared schema metadata and contract types for `academici/ai-core`.

/// Active schema version directory.
pub const SCHEMA_VERSION: &str = "v1";

/// JSON Schema Draft 2020-12 meta-schema dialect URI.
pub const SCHEMA_DIALECT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Return the active schema version identifier.
#[must_use]
pub const fn schema_version() -> &'static str {
    SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use super::{SCHEMA_DIALECT_2020_12, SCHEMA_VERSION, schema_version};

    #[test]
    fn metadata_constants_are_non_empty() {
        assert_eq!(schema_version(), SCHEMA_VERSION);
        assert!(SCHEMA_DIALECT_2020_12.contains("2020-12"));
    }
}
