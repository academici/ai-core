//! Shared schema metadata, canonical JSON v1 hasher, and contract types for `academici/ai-core`.

pub mod canonical;
pub mod contracts;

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
    use std::fs;
    use std::path::PathBuf;

    use crate::canonical::{
        CanonicalError, JsonValue, canonical_json_digest, canonical_json_string, is_valid_digest,
        parse_canonical_json, parse_json, sha256_digest,
    };
    use crate::contracts::{CONTRACT_SCHEMA_FILES, parse_contract};
    use crate::{SCHEMA_DIALECT_2020_12, SCHEMA_VERSION, schema_version};

    fn repo_root() -> Result<PathBuf, String> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        manifest_dir
            .parent()
            .map(PathBuf::from)
            .ok_or_else(|| "CARGO_MANIFEST_DIR has no parent".to_owned())
    }

    #[test]
    fn metadata_constants_are_non_empty() {
        assert_eq!(schema_version(), SCHEMA_VERSION);
        assert!(SCHEMA_DIALECT_2020_12.contains("2020-12"));
        assert_eq!(CONTRACT_SCHEMA_FILES.len(), 8);
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert!(is_valid_digest(
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        assert!(!is_valid_digest(
            "sha256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        ));
        assert!(!is_valid_digest("md5:d41d8cd98f00b204e9800998ecf8427e"));
    }

    #[test]
    fn all_eight_schemas_have_at_least_two_consumers() -> Result<(), String> {
        let root = repo_root()?;
        for filename in CONTRACT_SCHEMA_FILES {
            let path = root.join("schemas").join("v1").join(filename);
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let doc = parse_json(&raw).map_err(|e| format!("{filename}: {e}"))?;
            let obj = doc
                .as_object()
                .ok_or_else(|| format!("{filename} root must be object"))?;
            let consumers = obj
                .get("x-consumers")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| format!("{filename} missing x-consumers array"))?;
            if consumers.len() < 2 {
                return Err(format!(
                    "{filename} must declare >=2 independent consumers, found {}",
                    consumers.len()
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn parity_positive_vectors_match_byte_for_byte() -> Result<(), String> {
        let root = repo_root()?;
        let path = root.join("vectors").join("v1").join("parity_positive.json");
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let doc = parse_json(&raw).map_err(|e| format!("parse parity_positive.json: {e}"))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "parity_positive.json root must be object".to_owned())?;

        let canonical_vectors = obj
            .get("canonical_vectors")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing canonical_vectors".to_owned())?;
        assert!(!canonical_vectors.is_empty());

        for item in canonical_vectors {
            let entry = item
                .as_object()
                .ok_or_else(|| "canonical vector must be object".to_owned())?;
            let id = entry
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "canonical vector missing id".to_owned())?;
            let input = entry
                .get("input")
                .ok_or_else(|| format!("{id}: missing input"))?;
            let expected_json = entry
                .get("expected_canonical_json")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing expected_canonical_json"))?;
            let expected_digest = entry
                .get("expected_digest")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing expected_digest"))?;

            let actual_json = canonical_json_string(input).map_err(|e| format!("{id}: {e}"))?;
            let actual_digest = canonical_json_digest(input).map_err(|e| format!("{id}: {e}"))?;
            assert_eq!(
                actual_json, expected_json,
                "canonical JSON mismatch on {id}"
            );
            assert_eq!(actual_digest, expected_digest, "digest mismatch on {id}");
        }

        let contract_vectors = obj
            .get("contract_vectors")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing contract_vectors".to_owned())?;
        assert!(!contract_vectors.is_empty());

        for item in contract_vectors {
            let entry = item
                .as_object()
                .ok_or_else(|| "contract vector must be object".to_owned())?;
            let id = entry
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "contract vector missing id".to_owned())?;
            let schema = entry
                .get("schema")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing schema"))?;
            let payload = entry
                .get("payload")
                .ok_or_else(|| format!("{id}: missing payload"))?;
            let expected_json = entry
                .get("expected_canonical_json")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing expected_canonical_json"))?;
            let expected_digest = entry
                .get("expected_digest")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing expected_digest"))?;

            let parsed = parse_contract(schema, payload)
                .map_err(|e| format!("{id} ({schema}) rejected valid payload: {e}"))?;
            let roundtrip = parsed.to_json_value();
            let actual_json =
                canonical_json_string(&roundtrip).map_err(|e| format!("{id} serialize: {e}"))?;
            let actual_digest =
                canonical_json_digest(&roundtrip).map_err(|e| format!("{id} digest: {e}"))?;
            assert_eq!(
                actual_json, expected_json,
                "roundtrip canonical JSON mismatch on {id}"
            );
            assert_eq!(
                actual_digest, expected_digest,
                "roundtrip digest mismatch on {id}"
            );
        }
        Ok(())
    }

    #[test]
    fn parity_negative_vectors_are_rejected() -> Result<(), String> {
        let root = repo_root()?;
        let path = root.join("vectors").join("v1").join("parity_negative.json");
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let doc = parse_json(&raw).map_err(|e| format!("parse parity_negative.json: {e}"))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "parity_negative.json root must be object".to_owned())?;

        let canonical_neg = obj
            .get("canonical_negative_vectors")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing canonical_negative_vectors".to_owned())?;
        assert!(!canonical_neg.is_empty());

        for item in canonical_neg {
            let entry = item
                .as_object()
                .ok_or_else(|| "canonical negative vector must be object".to_owned())?;
            let id = entry
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing id".to_owned())?;
            let input_json = entry
                .get("input_json")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing input_json"))?;
            let expected_kind = entry
                .get("expected_error_kind")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing expected_error_kind"))?;

            match parse_canonical_json(input_json) {
                Ok(_) => {
                    return Err(format!(
                        "{id}: expected canonical error {expected_kind}, but succeeded"
                    ));
                }
                Err(err) => {
                    assert_eq!(
                        err.kind(),
                        expected_kind,
                        "canonical error kind mismatch on {id}: {err}"
                    );
                }
            }
        }

        let contract_neg = obj
            .get("contract_negative_vectors")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing contract_negative_vectors".to_owned())?;
        assert!(!contract_neg.is_empty());

        for item in contract_neg {
            let entry = item
                .as_object()
                .ok_or_else(|| "contract negative vector must be object".to_owned())?;
            let id = entry
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing id".to_owned())?;
            let schema = entry
                .get("schema")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("{id}: missing schema"))?;
            let payload = entry
                .get("payload")
                .ok_or_else(|| format!("{id}: missing payload"))?;

            if parse_contract(schema, payload).is_ok() {
                return Err(format!(
                    "{id} ({schema}): expected rejection, but payload was accepted"
                ));
            }
        }

        // Direct duplicate-key rejection check.
        assert!(matches!(
            parse_canonical_json("{\"a\":1,\"a\":2}"),
            Err(CanonicalError::DuplicateKey(_))
        ));

        Ok(())
    }
}
