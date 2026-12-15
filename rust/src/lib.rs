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
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use crate::canonical::{
        CanonicalError, JsonValue, canonical_json_digest, canonical_json_string, is_valid_digest,
        parse_canonical_json, parse_json, sha256_digest,
    };
    use crate::contracts::{
        CONTRACT_SCHEMA_FILES, CompletionConditionKind, ContractDocument, ExecutionStepKind,
        parse_contract,
    };
    use crate::{SCHEMA_DIALECT_2020_12, SCHEMA_VERSION, schema_version};

    const ALLOWED_CONSUMERS: [&str; 3] = ["orch", "planner", "skills"];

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
        assert!(!is_valid_digest(
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        ));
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
            let mut unique_consumers = BTreeSet::new();
            for item in consumers {
                let name = item
                    .as_str()
                    .ok_or_else(|| format!("{filename} x-consumers entry must be a string"))?;
                if !ALLOWED_CONSUMERS.contains(&name) {
                    return Err(format!(
                        "{filename} declares unknown or unconfirmed consumer {name:?}"
                    ));
                }
                if !unique_consumers.insert(name) {
                    return Err(format!("{filename} declares duplicate consumer {name:?}"));
                }
            }
            if unique_consumers.len() < 2 {
                return Err(format!(
                    "{filename} must declare >=2 independent consumers, found {}",
                    unique_consumers.len()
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

        // Direct duplicate-key, lone-surrogate, float-overflow, and non-standard constant checks.
        assert!(matches!(
            parse_canonical_json("{\"a\":1,\"a\":2}"),
            Err(CanonicalError::DuplicateKey(_))
        ));
        assert!(matches!(
            parse_canonical_json("{\"uri\":\"\\ud800\"}"),
            Err(CanonicalError::InvalidString(_))
        ));
        assert!(matches!(
            parse_canonical_json("{\"n\":1e400}"),
            Err(CanonicalError::FloatNotAllowed)
        ));
        assert!(matches!(
            parse_canonical_json("{\"n\":NaN}"),
            Err(CanonicalError::InvalidJson(_))
        ));

        Ok(())
    }

    #[test]
    fn execution_spec_preserves_multistep_task_and_completion_conditions() -> Result<(), String> {
        let root = repo_root()?;
        let path = root.join("vectors").join("v1").join("parity_positive.json");
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let doc = parse_json(&raw).map_err(|e| format!("parse parity_positive.json: {e}"))?;
        let vectors = doc
            .as_object()
            .and_then(|o| o.get("contract_vectors"))
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing contract_vectors".to_owned())?;

        let target = vectors
            .iter()
            .find(|v| {
                v.as_object()
                    .and_then(|o| o.get("id"))
                    .and_then(JsonValue::as_str)
                    == Some("execution-spec-plan-compiled")
            })
            .and_then(JsonValue::as_object)
            .ok_or_else(|| "missing execution-spec-plan-compiled vector".to_owned())?;
        let payload = target
            .get("payload")
            .ok_or_else(|| "missing payload".to_owned())?;

        let parsed = parse_contract("execution_spec.schema.json", payload)
            .map_err(|e| format!("parse execution-spec-plan-compiled failed: {e}"))?;
        let ContractDocument::ExecutionSpec(spec) = parsed else {
            return Err("expected ExecutionSpec variant".to_owned());
        };
        assert_eq!(spec.tasks.len(), 1);
        let task = &spec.tasks[0];
        assert_eq!(task.task_key, "T1");
        let steps = task
            .steps
            .as_ref()
            .ok_or_else(|| "expected task.steps to be present".to_owned())?;
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].step_id, "execute");
        assert_eq!(steps[0].kind, ExecutionStepKind::AgentStep);
        assert_eq!(steps[1].step_id, "review");
        assert_eq!(steps[1].kind, ExecutionStepKind::AgentReview);
        assert_eq!(steps[1].depends_on, vec!["execute".to_owned()]);

        let task_conds = task
            .completion_conditions
            .as_ref()
            .ok_or_else(|| "expected task.completion_conditions".to_owned())?;
        assert_eq!(task_conds.len(), 2);
        assert_eq!(task_conds[0].kind, CompletionConditionKind::ChecksPassed);
        assert_eq!(task_conds[1].kind, CompletionConditionKind::ReviewApproved);

        let run_conds = spec
            .completion_conditions
            .as_ref()
            .ok_or_else(|| "expected spec.completion_conditions".to_owned())?;
        assert_eq!(run_conds.len(), 2);
        assert_eq!(
            run_conds[0].kind,
            CompletionConditionKind::AllTasksSucceeded
        );
        assert_eq!(run_conds[1].kind, CompletionConditionKind::ArtifactProduced);

        Ok(())
    }
}
