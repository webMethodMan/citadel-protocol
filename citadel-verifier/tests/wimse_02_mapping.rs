use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct MappingFixture {
    cases: Vec<MappingCase>,
}

#[derive(Debug, Deserialize)]
struct MappingCase {
    test_id: String,
    mapping_id: Option<String>,
    mapping_version: Option<String>,
    mapping_source: Option<String>,
    expected_outcome: String,
    expected_reason: Option<String>,
}

fn evaluate_mapping(case: &MappingCase) -> (&'static str, Option<&'static str>) {
    let (Some(id), Some(version), Some(source)) = (
        case.mapping_id.as_deref(),
        case.mapping_version.as_deref(),
        case.mapping_source.as_deref(),
    ) else {
        return ("DENY", Some("missing_mapping_metadata"));
    };

    if id.trim().is_empty() || version.trim().is_empty() || source.trim().is_empty() {
        return ("DENY", Some("invalid_mapping_metadata"));
    }

    if source != "explicit_manifest" {
        return ("DENY", Some("untrusted_mapping_source"));
    }

    ("ALLOW", None)
}

#[test]
fn mapping_metadata_and_silent_failure_rules_enforce_fail_closed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let raw = fs::read_to_string(root.join("conformance/fixtures/mapping/mapping-metadata-cases.json"))
        .expect("read mapping-metadata-cases.json");
    let fixture: MappingFixture = serde_json::from_str(&raw).expect("parse mapping fixture");

    assert_eq!(fixture.cases.len(), 5);
    for case in &fixture.cases {
        let (outcome, reason) = evaluate_mapping(case);
        assert_eq!(outcome, case.expected_outcome, "case {}", case.test_id);
        assert_eq!(reason, case.expected_reason.as_deref(), "reason for {}", case.test_id);
    }
}
