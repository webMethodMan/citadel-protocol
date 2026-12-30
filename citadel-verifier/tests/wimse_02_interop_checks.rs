use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct InteropFixture {
    blockwave_w1_cases: Vec<BlockwaveCase>,
    reht_digest_rules: RehtDigestRules,
}

#[derive(Debug, Deserialize)]
struct BlockwaveCase {
    test_id: String,
    verdict: String,
    claims: Claims,
    expected_outcome: String,
    expected_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Claims {
    authorized_execution: bool,
}

#[derive(Debug, Deserialize)]
struct RehtDigestRules {
    interchangeable: bool,
    example_effect_digest_sha256: String,
}

fn evaluate_blockwave_w1(case: &BlockwaveCase) -> (&'static str, Option<&'static str>) {
    if case.verdict == "PASS" && case.claims.authorized_execution {
        ("ALLOW", None)
    } else if case.verdict == "PASS" && !case.claims.authorized_execution {
        ("DENY", Some("unauthorized_execution_claim"))
    } else {
        ("DENY", Some("verdict_not_pass"))
    }
}

#[test]
fn blockwave_w1_and_reht_rules_enforce_fail_closed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let raw = fs::read_to_string(root.join("conformance/fixtures/interop/blockwave-w1-and-reht-digest.json"))
        .expect("read blockwave-w1-and-reht-digest.json");
    let fixture: InteropFixture = serde_json::from_str(&raw).expect("parse interop fixture");

    for case in &fixture.blockwave_w1_cases {
        let (outcome, reason) = evaluate_blockwave_w1(case);
        assert_eq!(outcome, case.expected_outcome, "case {}", case.test_id);
        assert_eq!(reason, case.expected_reason.as_deref(), "reason for {}", case.test_id);
    }

    assert!(!fixture.reht_digest_rules.interchangeable);
    assert_eq!(fixture.reht_digest_rules.example_effect_digest_sha256.len(), 64);
}
