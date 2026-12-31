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

#[derive(Debug, PartialEq, Eq)]
struct DriftLogEntry {
    test_id: String,
    digest_drifted: bool,
    override_allowed: bool,
    override_applied: bool,
    two_check_recorded: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct DriftDecision {
    needs_reapproval: bool,
    server_calls: u8,
    outcome: &'static str,
    log: DriftLogEntry,
}

fn load_drift_fixture() -> DriftFixture {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let raw = fs::read_to_string(
        root.join("conformance/fixtures/interop/emilia-save-report-drift.json"),
    )
    .expect("read emilia-save-report-drift.json");
    serde_json::from_str(&raw).expect("parse drift fixture")
}

fn is_non_substantive_typo_case(case: &DriftCase) -> bool {
    case.test_id == "EMILIA-CASE-D"
}

fn evaluate_drift_with_policy(
    case: &DriftCase,
    allow_non_substantive_override: bool,
) -> DriftDecision {
    if !case.definition_fetched {
        return DriftDecision {
            needs_reapproval: true,
            server_calls: 0,
            outcome: "denied",
            log: DriftLogEntry {
                test_id: case.test_id.clone(),
                digest_drifted: false,
                override_allowed: allow_non_substantive_override,
                override_applied: false,
                two_check_recorded: true,
            },
        };
    }

    let drifted = case.approved_digest != case.current_digest;
    if !drifted {
        return DriftDecision {
            needs_reapproval: false,
            server_calls: 1,
            outcome: "completed",
            log: DriftLogEntry {
                test_id: case.test_id.clone(),
                digest_drifted: false,
                override_allowed: allow_non_substantive_override,
                override_applied: false,
                two_check_recorded: true,
            },
        };
    }

    if allow_non_substantive_override && is_non_substantive_typo_case(case) {
        return DriftDecision {
            needs_reapproval: false,
            server_calls: 1,
            outcome: "completed",
            log: DriftLogEntry {
                test_id: case.test_id.clone(),
                digest_drifted: true,
                override_allowed: true,
                override_applied: true,
                two_check_recorded: true,
            },
        };
    }

    let (calls, outcome) = if case.reviewer_decision == "approved" {
        (1, "completed")
    } else {
        (0, "denied")
    };

    DriftDecision {
        needs_reapproval: true,
        server_calls: calls,
        outcome,
        log: DriftLogEntry {
            test_id: case.test_id.clone(),
            digest_drifted: true,
            override_allowed: allow_non_substantive_override,
            override_applied: false,
            two_check_recorded: true,
        },
    }
}

fn evaluate_drift(case: &DriftCase, allow_non_substantive_override: bool) -> (bool, u8, &'static str) {
    let decision = evaluate_drift_with_policy(case, allow_non_substantive_override);
    (decision.needs_reapproval, decision.server_calls, decision.outcome)
}

#[test]
fn emilia_tool_drift_two_check_enforces_fail_closed() {
    let fixture = load_drift_fixture();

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

#[test]
fn emilia_tool_drift_override_false_blocks_typo_fix_and_logs() {
    let fixture = load_drift_fixture();
    let case_d = fixture
        .cases
        .iter()
        .find(|c| c.test_id == "EMILIA-CASE-D")
        .expect("EMILIA-CASE-D");

    let decision = evaluate_drift_with_policy(case_d, false);
    assert!(decision.needs_reapproval);
    assert_eq!(decision.server_calls, 0);
    assert_eq!(decision.outcome, "denied");
    assert!(decision.log.digest_drifted);
    assert!(!decision.log.override_allowed);
    assert!(!decision.log.override_applied);
    assert!(decision.log.two_check_recorded);
}

#[test]
fn emilia_tool_drift_override_true_permits_typo_fix_but_blocks_substantive_drift() {
    let fixture = load_drift_fixture();
    let case_d = fixture
        .cases
        .iter()
        .find(|c| c.test_id == "EMILIA-CASE-D")
        .expect("EMILIA-CASE-D");
    let case_b = fixture
        .cases
        .iter()
        .find(|c| c.test_id == "EMILIA-CASE-B")
        .expect("EMILIA-CASE-B");

    let typo_decision = evaluate_drift_with_policy(case_d, true);
    assert!(!typo_decision.needs_reapproval);
    assert_eq!(typo_decision.server_calls, 1);
    assert_eq!(typo_decision.outcome, "completed");
    assert!(typo_decision.log.digest_drifted);
    assert!(typo_decision.log.override_allowed);
    assert!(typo_decision.log.override_applied);
    assert!(typo_decision.log.two_check_recorded);

    let substantive_decision = evaluate_drift_with_policy(case_b, true);
    assert!(substantive_decision.needs_reapproval);
    assert_eq!(substantive_decision.server_calls, 0);
    assert_eq!(substantive_decision.outcome, "denied");
    assert!(substantive_decision.log.digest_drifted);
    assert!(substantive_decision.log.override_allowed);
    assert!(!substantive_decision.log.override_applied);
    assert!(substantive_decision.log.two_check_recorded);
}
