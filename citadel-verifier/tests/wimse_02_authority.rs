use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct AuthorityFixture {
    records: Vec<AuthorityRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthorityRecord {
    test_id: String,
    expected_single_signer_outcome: String,
    expected_reason: Option<String>,
    signing_rules: Vec<SigningRule>,
}

#[derive(Debug, Deserialize)]
struct SigningRule {
    status: String,
    parsed: ParsedRule,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ParsedRule {
    Determined {
        #[allow(dead_code)]
        mode: String,
        min_signers: u32,
    },
    Undetermined {
        status: String,
    },
}

fn evaluate_single_signer(record: &AuthorityRecord) -> (&'static str, Option<&'static str>) {
    let current = record
        .signing_rules
        .iter()
        .find(|r| r.status == "current")
        .expect("current signing rule");

    match &current.parsed {
        ParsedRule::Undetermined { status } if status == "could_not_be_determined" => {
            ("DENY", Some("NOT_EVALUABLE"))
        }
        ParsedRule::Determined { min_signers, .. } if *min_signers > 1 => {
            ("DENY", Some("insufficient_root_authority"))
        }
        ParsedRule::Determined { min_signers, .. } if *min_signers == 1 => ("ALLOW", None),
        _ => ("DENY", Some("NOT_EVALUABLE")),
    }
}

#[test]
fn polkulab_no_authority_cases_enforce_fail_closed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let raw = fs::read_to_string(root.join("conformance/fixtures/authority/no-authority-cases.json"))
        .expect("read no-authority-cases.json");
    let fixture: AuthorityFixture = serde_json::from_str(&raw).expect("parse fixture");

    assert_eq!(fixture.records.len(), 5);
    for rec in &fixture.records {
        let (outcome, reason) = evaluate_single_signer(rec);
        assert_eq!(outcome, rec.expected_single_signer_outcome, "case {}", rec.test_id);
        assert_eq!(reason, rec.expected_reason.as_deref(), "reason for {}", rec.test_id);
    }
}
