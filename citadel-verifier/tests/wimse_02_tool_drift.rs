use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct DriftFixture {
    policy: DriftPolicy,
    cases: Vec<DriftCase>,
}

#[derive(Debug, Deserialize)]
struct DriftPolicy {
    reapproval_policy: ReapprovalPolicy,
}

#[derive(Debug, Deserialize)]
struct ReapprovalPolicy {
    allow_non_substantive_override: bool,
}

#[derive(Debug, Deserialize)]
struct DriftCase {
    test_id: String,
    definition_fetched: bool,
    approved_digest: String,
    current_digest: String,
    reviewer_decision: String,
    fresh_approval_required: bool,
    expected_server_calls: u8,
    expected_outcome: String,
}

fn evaluate_drift(case: &DriftCase, allow_non_substantive_override: bool) -> (bool, u8, &'static str) {
    if !case.definition_fetched {
        return (true, 0, "denied");
    }

    let drifted = case.approved_digest != case.current_digest;
    if !drifted {
        return (false, 1, "completed");
    }

    let _ = allow_non_substantive_override;
    if case.reviewer_decision == "approved" {
        (true, 1, "completed")
    } else {
        (true, 0, "denied")
    }
}

#[test]
fn emilia_tool_drift_two_check_enforces_fail_closed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let raw = fs::read_to_string(root.join("conformance/fixtures/interop/emilia-save-report-drift.json"))
        .expect("read emilia-save-report-drift.json");
    let fixture: DriftFixture = serde_json::from_str(&raw).expect("parse drift fixture");

    assert_eq!(fixture.cases.len(), 3);
    for case in &fixture.cases {
        let (needs_reapproval, calls, outcome) = evaluate_drift(
            case,
            fixture.policy.reapproval_policy.allow_non_substantive_override,
        );
        assert_eq!(needs_reapproval, case.fresh_approval_required, "reapproval for {}", case.test_id);
        assert_eq!(calls, case.expected_server_calls, "calls for {}", case.test_id);
        assert_eq!(outcome, case.expected_outcome, "outcome for {}", case.test_id);
    }
}
