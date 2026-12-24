//! Automated WIMSE Delegation Interop Profile 01 Conformance Suite & EMILIA / EZELL-001 Recovery Tests.
//!
//! Executes:
//! 1. All 23 seed JSON fixtures in `conformance/wimse-delegation-interop-01/fixtures/` using `SoftwareOnlyAnchor`
//! 2. Concurrent `tokio` multi-worker recovery tests from EMILIA Protocol:
//!    - `test_multi_worker_post_dispatch_lost_response`
//!    - `test_multi_worker_pre_dispatch_halt_reconciliation`
//!    - `test_multipath_receiver_zero_arrivals` (modeled on EZELL-001)
//!    - `test_section7_run_c_receiver_evidence_evaluation` (Section 7 Run C precedence, D/R route closure, 10 s cutoff)
//! 3. Iman Schrock's `emilia-stop-cases.json` (`rollover`, `stop`, `missing_source`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use citadel_verifier::wimse::conformance::{
    compute_sha256_hex, default_interop_bundle_path, load_interop_bundle_vectors, load_policy_map,
    verify_default_interop_bundle_lock, verify_interop_bundle_bytes_against_lock,
    ConformanceFixture, DeterministicEs256Keys, EmiliaStopCasesFile, FixtureExpected,
    FixtureRequest, InteropSourceLock, ACTOR_EXECUTOR, ACTOR_ORCHESTRATOR, FIXTURE_NOW_UNIX,
    INTEROP_BUNDLE_RELATIVE_PATH, ROOT_CLIENT_ID, ROOT_SUB, TARGET_URI, TDA_ISSUER, TENANT_ID,
    TRUST_DOMAIN,
};
use citadel_verifier::wimse::{
    bundle_reason_code, compute_ath, encode_parent_hash, parse_compact_jws,
    sign_compact_jws_es256, verify_delegation_request, verify_delegation_request_with_provider,
    AcquireJtiRequest, ConfirmationClaim, DelegationGrant, DelegationRequest, DpopClaims,
    GrantClaims, InMemoryJtiStore, JtiState, JtiStateStore, JwsProtectedHeader, OutcomeClass,
    ProviderOutcome, ReconciliationStatus, StatusSnapshot, StatusSnapshotProvider, TrustAnchors,
    VerificationError, ERR_ACTION_IN_FLIGHT, ERR_GRANT_REPLAYED, ERR_OPERATION_IN_FLIGHT,
    ERR_RECONCILIATION_UNAVAILABLE, ERR_SCOPE_WIDENED,
};
use sakshi_core::wimse::{
    DelegationConstraints, ExposureScopeKey, GlobalStopEvent, SoftwareOnlyAnchor, TdaPolicy,
};
use tokio::sync::Barrier;

// -----------------------------------------------------------------------------
// Counting Status Provider & Outcome Classification Helpers
// -----------------------------------------------------------------------------

struct CountingStatusProvider {
    snapshot: StatusSnapshot,
    lookups: AtomicUsize,
}

impl CountingStatusProvider {
    fn new(snapshot: StatusSnapshot) -> Self {
        Self {
            snapshot,
            lookups: AtomicUsize::new(0),
        }
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl StatusSnapshotProvider for CountingStatusProvider {
    fn get_status_snapshot(&self) -> StatusSnapshot {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.snapshot.clone()
    }
}

fn classify_error_decision(err: &VerificationError) -> &'static str {
    if err.conformance_code == Some("NEG-10b") {
        return "HOLD_AMBIGUOUS";
    }
    match err.outcome_class {
        OutcomeClass::Availability | OutcomeClass::CouldNotVerify => "FAIL_CLOSED",
        OutcomeClass::Policy => "DENY",
    }
}

fn outcome_class_str(oc: OutcomeClass) -> &'static str {
    match oc {
        OutcomeClass::Policy => "policy",
        OutcomeClass::Availability => "availability",
        OutcomeClass::CouldNotVerify => "could_not_verify",
    }
}

fn jti_state_str(state: &JtiState) -> &'static str {
    match state {
        JtiState::Unseen => "UNSEEN",
        JtiState::InFlight { .. } => "IN_FLIGHT",
        JtiState::Committed { .. } => "COMMITTED",
        JtiState::Aborted => "ABORTED",
    }
}

fn workspace_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("conformance/wimse-delegation-interop-01/fixtures")
}

fn collect_fixture_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read fixture dir")
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_fixture_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("json")
            && path.file_name().and_then(|f| f.to_str()) != Some("emilia-stop-cases.json")
        {
            out.push(path);
        }
    }
}

fn seed_jti_store(fixture: &ConformanceFixture) -> InMemoryJtiStore {
    let store = InMemoryJtiStore::new()
        .with_shared_accounting_backend(fixture.trust_anchors.shared_accounting_backend)
        .with_dpop_replay_protection(fixture.trust_anchors.dpop_replay_protection);

    if let Some(ref seed) = fixture.jti_state {
        for rec in &seed.records {
            let acquired_at = rec.acquired_at_unix.unwrap_or(fixture.now_unix.saturating_sub(10));
            let lease_ttl = rec.lease_ttl_secs.unwrap_or(300);
            let scope_key = ExposureScopeKey::new(
                if rec.tenant_id.is_empty() {
                    TENANT_ID.to_string()
                } else {
                    rec.tenant_id.clone()
                },
                if rec.root_sub.is_empty() {
                    ROOT_SUB.to_string()
                } else {
                    rec.root_sub.clone()
                },
            );
            let ancestor_jtis = if rec.ancestor_jtis.is_empty() {
                vec![rec.jti.clone()]
            } else {
                rec.ancestor_jtis.clone()
            };

            match rec.state.as_str() {
                "UNSEEN" => {}
                "IN_FLIGHT" => {
                    store
                        .acquire_single_use(AcquireJtiRequest {
                            jti: rec.jti.clone(),
                            operation_id: rec.operation_id.clone(),
                            now_unix: acquired_at,
                            lease_ttl_secs: lease_ttl,
                            scope_key,
                            ancestor_jtis,
                            requested_amount: rec.reserved_amount,
                            monthly_limit: None,
                            subtree_ceilings: Vec::new(),
                        })
                        .expect("seed IN_FLIGHT");
                    if rec.ambiguous {
                        store
                            .reconcile_outcome(
                                &rec.jti,
                                ProviderOutcome::Unconfirmed {
                                    checked_at_unix: acquired_at + 1,
                                    reason: "seeded ambiguous state".to_string(),
                                },
                            )
                            .expect("mark seeded ambiguous");
                    }
                }
                "COMMITTED" => {
                    store
                        .acquire_single_use(AcquireJtiRequest {
                            jti: rec.jti.clone(),
                            operation_id: rec.operation_id.clone(),
                            now_unix: acquired_at,
                            lease_ttl_secs: lease_ttl,
                            scope_key,
                            ancestor_jtis,
                            requested_amount: rec.reserved_amount,
                            monthly_limit: None,
                            subtree_ceilings: Vec::new(),
                        })
                        .expect("seed acquire before commit");
                    store
                        .commit(
                            &rec.jti,
                            rec.committed_at_unix.unwrap_or(acquired_at + 1),
                            rec.outcome_digest
                                .clone()
                                .unwrap_or_else(|| "sha256:seeded".to_string()),
                            None,
                        )
                        .expect("seed COMMITTED");
                }
                "ABORTED" => {
                    store
                        .acquire_single_use(AcquireJtiRequest {
                            jti: rec.jti.clone(),
                            operation_id: rec.operation_id.clone(),
                            now_unix: acquired_at,
                            lease_ttl_secs: lease_ttl,
                            scope_key,
                            ancestor_jtis,
                            requested_amount: rec.reserved_amount,
                            monthly_limit: None,
                            subtree_ceilings: Vec::new(),
                        })
                        .expect("seed acquire before abort");
                    store
                        .abort(&rec.jti, rec.aborted_at_unix.unwrap_or(acquired_at + 1))
                        .expect("seed ABORTED");
                }
                other => panic!("unknown seeded jti_state '{}'", other),
            }
        }
        if seed.reconciliation_unavailable {
            store.set_reconciliation_unavailable(true);
        }
    }

    store
}

fn to_delegation_request(r: &FixtureRequest) -> DelegationRequest {
    DelegationRequest {
        http_method: r.http_method.clone(),
        target_uri: r.target_uri.clone(),
        dpop_proof: r.dpop_proof.clone(),
        operation_id: r.operation_id.clone(),
        required_scope: r.required_scope.clone(),
        target_resource_id: r.target_resource_id.clone(),
        requested_amount: r.requested_amount,
    }
}

fn leaf_jti_from_chain(chain: &[DelegationGrant]) -> String {
    let parsed = parse_compact_jws(&chain.last().expect("non-empty chain").raw_token)
        .expect("leaf JWS parse");
    let val: serde_json::Value = serde_json::from_slice(&parsed.payload_bytes).unwrap();
    val["jti"].as_str().expect("leaf jti").to_string()
}

fn assert_step_outcome(
    fixture_id: &str,
    step_name: &str,
    result: &Result<citadel_verifier::wimse::VerificationReceipt, VerificationError>,
    expected: &FixtureExpected,
    store: &InMemoryJtiStore,
    leaf_jti: &str,
    dispatches: usize,
    status_lookups: usize,
    all_chain_jtis: &[String],
) {
    match result {
        Ok(_receipt) => {
            assert_eq!(
                expected.decision, "ALLOW",
                "[{} / {}] expected {}, got ALLOW",
                fixture_id, step_name, expected.decision
            );
            assert_eq!(expected.http_status, 200, "[{} / {}] HTTP status", fixture_id, step_name);
            assert_eq!(expected.outcome_class, "allow", "[{} / {}] outcome_class", fixture_id, step_name);
            assert!(expected.problem_type.is_none(), "[{} / {}] expected problem_type on ALLOW", fixture_id, step_name);
        }
        Err(err) => {
            let actual_decision = classify_error_decision(err);
            let actual_oc = outcome_class_str(err.outcome_class);
            assert_eq!(
                actual_decision, expected.decision,
                "[{} / {}] decision mismatch (err={:?})",
                fixture_id, step_name, err
            );
            assert_eq!(
                err.http_status, expected.http_status,
                "[{} / {}] HTTP status mismatch (err={:?})",
                fixture_id, step_name, err
            );
            assert_eq!(
                actual_oc, expected.outcome_class,
                "[{} / {}] outcome_class mismatch (err={:?})",
                fixture_id, step_name, err
            );
            if let Some(ref exp_type) = expected.problem_type {
                assert_eq!(
                    err.error_uri,
                    Some(exp_type.as_str()),
                    "[{} / {}] RFC 9457 Problem Details type mismatch (err={:?})",
                    fixture_id,
                    step_name,
                    err
                );
            }
            if let Some(ref exp_reason) = expected.reason_code {
                assert_eq!(
                    err.reason_code, exp_reason,
                    "[{} / {}] reason_code mismatch (err={:?})",
                    fixture_id, step_name, err
                );
            }
            if let Some(ref exp_www) = expected.www_authenticate {
                assert_eq!(
                    err.www_authenticate,
                    Some(exp_www.as_str()),
                    "[{} / {}] WWW-Authenticate mismatch",
                    fixture_id,
                    step_name
                );
            }
            if expected.hop_opaque {
                for jti in all_chain_jtis {
                    assert!(
                        !err.detail.contains(jti),
                        "[{} / {}] hop-opaque violation: detail '{}' leaked jti '{}'",
                        fixture_id,
                        step_name,
                        err.detail,
                        jti
                    );
                }
                assert!(
                    !err.detail.contains("hop ") && !err.detail.contains("root") && !err.detail.contains("leaf"),
                    "[{} / {}] hop-opaque violation: detail '{}' disclosed hop position",
                    fixture_id,
                    step_name,
                    err.detail
                );
            }
        }
    }

    if let Some(ref exp_state) = expected.final_leaf_jti_state {
        let actual_state = jti_state_str(&store.get_state(leaf_jti));
        assert_eq!(
            actual_state, exp_state,
            "[{} / {}] final leaf jti state mismatch",
            fixture_id, step_name
        );
    }
    if let Some(exp_disp) = expected.expected_dispatches {
        assert_eq!(
            dispatches, exp_disp,
            "[{} / {}] dispatch count mismatch",
            fixture_id, step_name
        );
    }
    if let Some(exp_lookups) = expected.expected_status_lookups {
        assert_eq!(
            status_lookups, exp_lookups,
            "[{} / {}] status lookup count mismatch",
            fixture_id, step_name
        );
    }
}

// -----------------------------------------------------------------------------
// 1. Automated Conformance Runner for All 23 Seed Fixtures
// -----------------------------------------------------------------------------

#[test]
fn execute_all_wimse_interop_01_seed_fixtures() {
    let fixtures_dir = workspace_fixtures_dir();
    let mut files = Vec::new();
    collect_fixture_files(&fixtures_dir, &mut files);

    assert_eq!(
        files.len(),
        23,
        "expected exactly 23 seed JSON fixtures in {}",
        fixtures_dir.display()
    );

    let anchor = SoftwareOnlyAnchor::new();
    let mut neg11a_err: Option<VerificationError> = None;
    let mut neg11b_err: Option<VerificationError> = None;

    for path in files {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {}", path.display(), e));
        let fixture: ConformanceFixture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {}: {}", path.display(), e));

        assert!(!fixture.grant_chain.is_empty(), "[{}] empty grant_chain", fixture.id);

        // Verify DT_0 carries a valid client_id claim BEFORE signature verification
        // (compatibility with ASOR-04 Section 11 02-mode loaders: attenu-guard 0.23.0 & TS 0.17.0).
        let dt0_parsed = parse_compact_jws(&fixture.grant_chain[0])
            .unwrap_or_else(|e| panic!("[{}] malformed DT_0 JWS: {}", fixture.id, e));
        let dt0_json: serde_json::Value =
            serde_json::from_slice(&dt0_parsed.payload_bytes).expect("DT_0 payload JSON");
        let client_id = dt0_json
            .get("client_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            !client_id.is_empty(),
            "[{}] DT_0 (token 0) must carry a valid non-empty client_id claim",
            fixture.id
        );

        let chain: Vec<DelegationGrant> = fixture
            .grant_chain
            .iter()
            .map(|t| DelegationGrant::new(t.clone()))
            .collect();
        let all_chain_jtis: Vec<String> = chain
            .iter()
            .filter_map(|g| {
                let p = parse_compact_jws(&g.raw_token).ok()?;
                let v: serde_json::Value = serde_json::from_slice(&p.payload_bytes).ok()?;
                v.get("jti").and_then(|j| j.as_str()).map(String::from)
            })
            .collect();
        let leaf_jti = leaf_jti_from_chain(&chain);
        let trust_anchors = fixture.trust_anchors.to_verifier_trust_anchors();
        let store = seed_jti_store(&fixture);

        if fixture.steps.is_empty() {
            let status_provider = CountingStatusProvider::new(fixture.status_list.to_status_snapshot());
            let req = to_delegation_request(&fixture.request);
            let res = verify_delegation_request_with_provider(
                &req,
                &chain,
                &trust_anchors,
                &status_provider,
                &store,
                &anchor,
                fixture.now_unix,
                false,
            );

            let mut dispatches = 0usize;
            if let Ok(ref receipt) = res {
                dispatches = 1;
                if matches!(receipt.jti_state, JtiState::InFlight { .. }) {
                    store
                        .commit(&receipt.leaf_jti, fixture.now_unix, "sha256:fixture-ok", None)
                        .expect("commit single-use fixture");
                }
            } else if let Err(ref err) = res {
                if fixture.id == "NEG-11a" {
                    neg11a_err = Some(err.clone());
                } else if fixture.id == "NEG-11b" {
                    neg11b_err = Some(err.clone());
                }
            }

            assert_step_outcome(
                &fixture.id,
                "single_step",
                &res,
                &fixture.expected,
                &store,
                &leaf_jti,
                dispatches,
                status_provider.lookups(),
                &all_chain_jtis,
            );
        } else {
            let mut total_dispatches = 0usize;
            let mut total_lookups = 0usize;
            let mut current_status = fixture.status_list.clone();

            for step in &fixture.steps {
                let now = step.now_unix.unwrap_or(fixture.now_unix);
                if let Some(ref s) = step.status_list {
                    current_status = s.clone();
                }
                let step_req = step.request.as_ref().unwrap_or(&fixture.request);
                let status_provider = CountingStatusProvider::new(current_status.to_status_snapshot());
                let del_req = to_delegation_request(step_req);

                let res = verify_delegation_request_with_provider(
                    &del_req,
                    &chain,
                    &trust_anchors,
                    &status_provider,
                    &store,
                    &anchor,
                    now,
                    false,
                );

                let mut step_dispatches = 0usize;
                if let Ok(ref receipt) = res {
                    step_dispatches = 1;
                    match step.post_allow_action.as_deref() {
                        Some("commit") | None => {
                            if matches!(receipt.jti_state, JtiState::InFlight { .. }) {
                                store
                                    .commit(&receipt.leaf_jti, now, "sha256:step-commit", None)
                                    .expect("commit step");
                            }
                        }
                        Some("drop_response") => {
                            // Delivered 1 copy to provider, then dropped response before recording Committed.
                        }
                        Some("abort_pre_dispatch") => {
                            step_dispatches = 0;
                            store.abort(&receipt.leaf_jti, now).expect("abort pre-dispatch");
                        }
                        Some(other) => panic!("unsupported post_allow_action '{}'", other),
                    }
                } else {
                    match step.post_allow_action.as_deref() {
                        Some("reconcile_accepted") => {
                            store
                                .reconcile_outcome(
                                    &leaf_jti,
                                    ProviderOutcome::ConfirmedAccepted {
                                        committed_at_unix: now,
                                        outcome_digest: "sha256:provider-confirmed".to_string(),
                                        settled_amount: None,
                                    },
                                )
                                .expect("reconcile accepted");
                        }
                        Some("reconcile_non_execution") => {
                            store
                                .reconcile_outcome(
                                    &leaf_jti,
                                    ProviderOutcome::ConfirmedNonExecution {
                                        aborted_at_unix: now,
                                    },
                                )
                                .expect("reconcile non-execution");
                        }
                        Some("reconcile_unconfirmed") => {
                            store
                                .reconcile_outcome(
                                    &leaf_jti,
                                    ProviderOutcome::Unconfirmed {
                                        checked_at_unix: now,
                                        reason: "provider lookup unavailable".to_string(),
                                    },
                                )
                                .expect("reconcile unconfirmed");
                        }
                        _ => {}
                    }
                }

                let step_lookups = status_provider.lookups();
                total_dispatches += step_dispatches;
                total_lookups += step_lookups;

                assert_step_outcome(
                    &fixture.id,
                    &step.name,
                    &res,
                    &step.expected,
                    &store,
                    &leaf_jti,
                    step_dispatches,
                    step_lookups,
                    &all_chain_jtis,
                );
            }

            if let Some(exp_total_dispatches) = fixture.expected.expected_dispatches {
                assert_eq!(
                    total_dispatches, exp_total_dispatches,
                    "[{}] total dispatch count mismatch",
                    fixture.id
                );
            }
            if let Some(exp_total_lookups) = fixture.expected.expected_status_lookups {
                assert_eq!(
                    total_lookups, exp_total_lookups,
                    "[{}] total status lookup count mismatch",
                    fixture.id
                );
            }
        }
    }

    // Verify NEG-11a (root revoked) and NEG-11b (leaf revoked) produce completely indistinguishable errors
    let e11a = neg11a_err.expect("NEG-11a must execute");
    let e11b = neg11b_err.expect("NEG-11b must execute");
    assert_eq!(e11a, e11b, "NEG-11a and NEG-11b must be hop-opaque and identical");
}

// -----------------------------------------------------------------------------
// Helpers for Concurrent EMILIA & EZELL-001 Tests
// -----------------------------------------------------------------------------

fn build_verifier_anchors(keys: &DeterministicEs256Keys) -> TrustAnchors {
    let mut anchors = TrustAnchors::new()
        .with_clock_skew_secs(15)
        .with_max_status_age_secs(300)
        .with_dpop_max_age_secs(60)
        .with_default_lease_ttl_secs(300);

    let mut policy = TdaPolicy::new(TDA_ISSUER, TENANT_ID, TRUST_DOMAIN);
    policy.allowed_subject_prefixes = vec!["urn:tenant-a:principal:".to_string()];
    policy.scope_ceiling = Some(
        ["payments:initiate", "payments:read"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    policy.max_chain_depth = Some(3);
    anchors.register_tda(policy, keys.tda_primary_jwk.clone());
    anchors
}

fn mint_single_use_chain(
    keys: &DeterministicEs256Keys,
    prefix: &str,
    now: u64,
    monthly_limit: Option<u64>,
) -> (Vec<DelegationGrant>, String) {
    let header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("wimse-delegation+jwt".to_string()),
        kid: Some("tda-primary-es256-01".to_string()),
        jwk: None,
    };

    let dt0_claims = GrantClaims {
        iss: TDA_ISSUER.to_string(),
        sub: ROOT_SUB.to_string(),
        client_id: Some(ROOT_CLIENT_ID.to_string()),
        aud: vec![TARGET_URI.to_string()],
        jti: format!("{}-dt0", prefix),
        iat: now - 60,
        nbf: Some(now - 60),
        exp: now + 3_600,
        tenant_id: TENANT_ID.to_string(),
        trust_domain: TRUST_DOMAIN.to_string(),
        actor: ACTOR_ORCHESTRATOR.to_string(),
        delegator: None,
        depth: 0,
        max_depth: 2,
        allow_redelegation: true,
        parent_hash: None,
        scopes: BTreeSet::from(["payments:initiate".to_string()]),
        resources: None,
        constraints: DelegationConstraints {
            max_spend: Some(10_000),
            max_lifetime_secs: Some(7_200),
            max_subtree: None,
            monthly_exposure_limit: monthly_limit,
            custom_upper_bounds: BTreeMap::new(),
            custom_lower_bounds: BTreeMap::new(),
        },
        aggregate_constraints: BTreeMap::new(),
        cnf: None,
        single_use: true,
    };
    let dt0_raw = sign_compact_jws_es256(&header, &dt0_claims, &keys.tda_primary).unwrap();

    let mut dt1_claims = dt0_claims.clone();
    dt1_claims.client_id = None;
    dt1_claims.jti = format!("{}-dt1", prefix);
    dt1_claims.delegator = Some(ACTOR_ORCHESTRATOR.to_string());
    dt1_claims.actor = ACTOR_EXECUTOR.to_string();
    dt1_claims.depth = 1;
    dt1_claims.allow_redelegation = false;
    dt1_claims.parent_hash = Some(encode_parent_hash(&dt0_raw));
    dt1_claims.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_primary_jkt.clone(),
    });
    let dt1_raw = sign_compact_jws_es256(&header, &dt1_claims, &keys.tda_primary).unwrap();

    (
        vec![DelegationGrant::new(dt0_raw), DelegationGrant::new(dt1_raw)],
        dt1_claims.jti,
    )
}

fn make_dpop_proof(
    keys: &DeterministicEs256Keys,
    leaf_raw: &str,
    now: u64,
    proof_jti: &str,
) -> String {
    let header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("dpop+jwt".to_string()),
        kid: None,
        jwk: Some(keys.holder_primary_jwk.clone()),
    };
    let claims = DpopClaims {
        jti: proof_jti.to_string(),
        htm: "POST".to_string(),
        htu: TARGET_URI.to_string(),
        iat: now,
        ath: Some(compute_ath(leaf_raw)),
        nonce: None,
    };
    sign_compact_jws_es256(&header, &claims, &keys.holder_primary).unwrap()
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct MailboxDelivery {
    jti: String,
    operation_id: String,
    submission_id: Option<String>,
    ingress_path: &'static str,
    digest: String,
    /// Arrival timestamp offset in milliseconds relative to denial (`t = 0`).
    /// Section 7 Run C inspects arrivals inside `[0, 10] s` (`0..=10_000 ms`).
    arrival_offset_ms: i64,
}

#[derive(Default)]
struct MockMailbox {
    deliveries: Mutex<Vec<MailboxDelivery>>,
    lookup_available: Mutex<bool>,
}

impl MockMailbox {
    fn new(lookup_available: bool) -> Self {
        Self {
            deliveries: Mutex::new(Vec::new()),
            lookup_available: Mutex::new(lookup_available),
        }
    }

    fn deliver(&self, delivery: MailboxDelivery) {
        self.deliveries.lock().unwrap().push(delivery);
    }

    fn count_for_jti(&self, jti: &str) -> usize {
        self.deliveries
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.jti == jti)
            .count()
    }

    fn snapshot(&self) -> Vec<MailboxDelivery> {
        self.deliveries.lock().unwrap().clone()
    }

    /// Simulates authoritative provider status lookup for reconciliation.
    fn query_provider(&self, jti: &str, now_unix: u64) -> ProviderOutcome {
        if !*self.lookup_available.lock().unwrap() {
            return ProviderOutcome::Unconfirmed {
                checked_at_unix: now_unix,
                reason: "provider reconciliation endpoint unreachable".to_string(),
            };
        }
        let guard = self.deliveries.lock().unwrap();
        if let Some(found) = guard.iter().find(|d| d.jti == jti) {
            ProviderOutcome::ConfirmedAccepted {
                committed_at_unix: now_unix,
                outcome_digest: found.digest.clone(),
                settled_amount: None,
            }
        } else {
            ProviderOutcome::ConfirmedNonExecution {
                aborted_at_unix: now_unix,
            }
        }
    }
}

// -----------------------------------------------------------------------------
// 2a. EMILIA Protocol — test_multi_worker_post_dispatch_lost_response
// -----------------------------------------------------------------------------

#[tokio::test]
async fn test_multi_worker_post_dispatch_lost_response() {
    let keys = Arc::new(DeterministicEs256Keys::load());
    let anchors = Arc::new(build_verifier_anchors(&keys));
    let store = Arc::new(InMemoryJtiStore::new().with_dpop_replay_protection(true));
    let mailbox = Arc::new(MockMailbox::new(true));
    let status = Arc::new(StatusSnapshot::fresh(FIXTURE_NOW_UNIX));

    let (chain, leaf_jti) = mint_single_use_chain(&keys, "emilia-post-dispatch", FIXTURE_NOW_UNIX, None);
    let chain = Arc::new(chain);
    let barrier = Arc::new(Barrier::new(2));

    // Worker 1: Admits grant, delivers 1 copy to mock mailbox, then drops response before committing.
    let w1_keys = keys.clone();
    let w1_anchors = anchors.clone();
    let w1_store = store.clone();
    let w1_mailbox = mailbox.clone();
    let w1_status = status.clone();
    let w1_chain = chain.clone();
    let w1_barrier = barrier.clone();
    let w1_leaf_jti = leaf_jti.clone();

    let worker1 = tokio::spawn(async move {
        let leaf_raw = &w1_chain.last().unwrap().raw_token;
        let dpop1 = make_dpop_proof(&w1_keys, leaf_raw, FIXTURE_NOW_UNIX, "dpop-w1-post");
        let req = DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(dpop1),
            operation_id: "op-emilia-post-1".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 500,
        };

        let receipt = verify_delegation_request(
            &req,
            &w1_chain,
            &w1_anchors,
            &w1_status,
            w1_store.as_ref(),
            &SoftwareOnlyAnchor::new(),
            FIXTURE_NOW_UNIX,
        )
        .expect("Worker 1 must admit unseen single-use grant");
        assert!(matches!(receipt.jti_state, JtiState::InFlight { .. }));

        // Deliver 1 copy to mock mailbox, then simulate crash/dropped response BEFORE commit.
        w1_mailbox.deliver(MailboxDelivery {
            jti: w1_leaf_jti,
            operation_id: "op-emilia-post-1".to_string(),
            submission_id: Some("W1".to_string()),
            ingress_path: "direct",
            digest: "sha256:mailbox-copy-1".to_string(),
            arrival_offset_ms: 0,
        });

        w1_barrier.wait().await;
    });

    // Worker 2: Retries original op_id (operation-in-flight), retries new op_id (action-in-flight),
    // then reconciles provider acceptance to Committed while mailbox holds exactly 1 copy.
    let w2_keys = keys.clone();
    let w2_anchors = anchors.clone();
    let w2_store = store.clone();
    let w2_mailbox = mailbox.clone();
    let w2_status = status.clone();
    let w2_chain = chain.clone();
    let w2_barrier = barrier.clone();
    let w2_leaf_jti = leaf_jti.clone();

    let worker2 = tokio::spawn(async move {
        w2_barrier.wait().await;
        let leaf_raw = &w2_chain.last().unwrap().raw_token;

        // 1. Retry with ORIGINAL request/operation ID -> 409 operation-in-flight
        let dpop_same = make_dpop_proof(&w2_keys, leaf_raw, FIXTURE_NOW_UNIX + 1, "dpop-w2-same");
        let req_same = DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(dpop_same),
            operation_id: "op-emilia-post-1".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 500,
        };
        let err_same = verify_delegation_request(
            &req_same,
            &w2_chain,
            &w2_anchors,
            &w2_status,
            w2_store.as_ref(),
            &SoftwareOnlyAnchor::new(),
            FIXTURE_NOW_UNIX + 1,
        )
        .expect_err("retry with original operation_id must return 409 operation-in-flight");
        assert_eq!(err_same.http_status, 409);
        assert_eq!(err_same.error_uri, Some(ERR_OPERATION_IN_FLIGHT));

        // 2. Retry with NEW request/operation ID -> 409 action-in-flight
        let dpop_new = make_dpop_proof(&w2_keys, leaf_raw, FIXTURE_NOW_UNIX + 2, "dpop-w2-new");
        let req_new = DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(dpop_new),
            operation_id: "op-emilia-post-2".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 500,
        };
        let err_new = verify_delegation_request(
            &req_new,
            &w2_chain,
            &w2_anchors,
            &w2_status,
            w2_store.as_ref(),
            &SoftwareOnlyAnchor::new(),
            FIXTURE_NOW_UNIX + 2,
        )
        .expect_err("retry with new operation_id must return 409 action-in-flight");
        assert_eq!(err_new.http_status, 409);
        assert_eq!(err_new.error_uri, Some(ERR_ACTION_IN_FLIGHT));

        // 3. Reconcile authoritative provider acceptance -> Committed
        let provider_outcome = w2_mailbox.query_provider(&w2_leaf_jti, FIXTURE_NOW_UNIX + 3);
        let rec_status = w2_store
            .reconcile_outcome(&w2_leaf_jti, provider_outcome)
            .expect("reconcile provider acceptance");
        assert!(matches!(rec_status, ReconciliationStatus::Settled { .. }));
        assert!(matches!(w2_store.get_state(&w2_leaf_jti), JtiState::Committed { .. }));
        assert_eq!(
            w2_mailbox.count_for_jti(&w2_leaf_jti),
            1,
            "mailbox must hold exactly 1 copy without duplicate delivery"
        );

        // 4. Subsequent replay fails with 403 grant-replayed
        let dpop_replay = make_dpop_proof(&w2_keys, leaf_raw, FIXTURE_NOW_UNIX + 4, "dpop-w2-replay");
        let req_replay = DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(dpop_replay),
            operation_id: "op-emilia-post-3".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 500,
        };
        let err_replay = verify_delegation_request(
            &req_replay,
            &w2_chain,
            &w2_anchors,
            &w2_status,
            w2_store.as_ref(),
            &SoftwareOnlyAnchor::new(),
            FIXTURE_NOW_UNIX + 4,
        )
        .expect_err("replayed committed grant must fail 403");
        assert_eq!(err_replay.http_status, 403);
        assert_eq!(err_replay.error_uri, Some(ERR_GRANT_REPLAYED));
    });

    worker1.await.unwrap();
    worker2.await.unwrap();
    assert_eq!(mailbox.count_for_jti(&leaf_jti), 1);
}

// -----------------------------------------------------------------------------
// 2b. EMILIA Protocol — test_multi_worker_pre_dispatch_halt_reconciliation
// -----------------------------------------------------------------------------

#[tokio::test]
async fn test_multi_worker_pre_dispatch_halt_reconciliation() {
    let keys = Arc::new(DeterministicEs256Keys::load());
    let anchors = Arc::new(build_verifier_anchors(&keys));
    let status = Arc::new(StatusSnapshot::fresh(FIXTURE_NOW_UNIX));

    // Branch A: Provider authoritatively confirms non-execution -> Aborted (requires fresh approval)
    {
        let store = Arc::new(InMemoryJtiStore::new().with_dpop_replay_protection(true));
        let mailbox = Arc::new(MockMailbox::new(true));
        let (chain, leaf_jti) = mint_single_use_chain(&keys, "emilia-pre-abort", FIXTURE_NOW_UNIX, Some(10_000));
        let chain = Arc::new(chain);
        let barrier = Arc::new(Barrier::new(2));

        let w1 = {
            let keys = keys.clone();
            let anchors = anchors.clone();
            let store = store.clone();
            let status = status.clone();
            let chain = chain.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                let dpop = make_dpop_proof(&keys, &chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-pre-a1");
                let req = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(dpop),
                    operation_id: "op-pre-a".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: 4_000,
                };
                verify_delegation_request(
                    &req,
                    &chain,
                    &anchors,
                    &status,
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    FIXTURE_NOW_UNIX,
                )
                .expect("Worker 1 acquires lease");
                // Halt immediately BEFORE calling mock mailbox (0 copies delivered).
                barrier.wait().await;
            })
        };

        let w2 = {
            let keys = keys.clone();
            let anchors = anchors.clone();
            let store = store.clone();
            let mailbox = mailbox.clone();
            let status = status.clone();
            let chain = chain.clone();
            let barrier = barrier.clone();
            let leaf_jti = leaf_jti.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                assert_eq!(mailbox.count_for_jti(&leaf_jti), 0);
                assert_eq!(store.unresolved_in_flight().len(), 1);

                // Provider confirms non-execution -> Aborted, releasing exposure & requiring fresh grant.
                let outcome = mailbox.query_provider(&leaf_jti, FIXTURE_NOW_UNIX + 5);
                let rec = store
                    .reconcile_outcome(&leaf_jti, outcome)
                    .expect("reconcile confirmed non-execution");
                assert!(matches!(rec, ReconciliationStatus::AbortedRequiresFreshGrant { .. }));
                assert_eq!(store.get_state(&leaf_jti), JtiState::Aborted);
                assert_eq!(
                    store
                        .effective_monthly_exposure(
                            &ExposureScopeKey::new(TENANT_ID, ROOT_SUB),
                            FIXTURE_NOW_UNIX + 5
                        )
                        .unwrap(),
                    0
                );

                // Reusing aborted grant must be denied (403 grant-replayed / NEG-10e)
                let dpop2 = make_dpop_proof(&keys, &chain[1].raw_token, FIXTURE_NOW_UNIX + 6, "dpop-pre-a2");
                let req2 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(dpop2),
                    operation_id: "op-pre-a-retry".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: 4_000,
                };
                let err = verify_delegation_request(
                    &req2,
                    &chain,
                    &anchors,
                    &status,
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    FIXTURE_NOW_UNIX + 6,
                )
                .expect_err("aborted grant cannot be reused without fresh approval");
                assert_eq!(err.http_status, 403);
                assert_eq!(err.error_uri, Some(ERR_GRANT_REPLAYED));
                assert_eq!(err.conformance_code, Some("NEG-10e"));
            })
        };

        w1.await.unwrap();
        w2.await.unwrap();
        assert_eq!(mailbox.count_for_jti(&leaf_jti), 0);
    }

    // Branch B: Provider CANNOT confirm -> state remains open (InFlight + ambiguous=true), exposure held
    {
        let store = Arc::new(InMemoryJtiStore::new().with_dpop_replay_protection(true));
        let mailbox = Arc::new(MockMailbox::new(false)); // provider lookup unavailable
        let (chain, leaf_jti) = mint_single_use_chain(&keys, "emilia-pre-open", FIXTURE_NOW_UNIX, Some(10_000));
        let chain = Arc::new(chain);
        let barrier = Arc::new(Barrier::new(2));

        let w1 = {
            let keys = keys.clone();
            let anchors = anchors.clone();
            let store = store.clone();
            let status = status.clone();
            let chain = chain.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                let dpop = make_dpop_proof(&keys, &chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-pre-b1");
                let req = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(dpop),
                    operation_id: "op-pre-b".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: 4_000,
                };
                verify_delegation_request(
                    &req,
                    &chain,
                    &anchors,
                    &status,
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    FIXTURE_NOW_UNIX,
                )
                .expect("Worker 1 acquires lease");
                barrier.wait().await;
            })
        };

        let w2 = {
            let store = store.clone();
            let mailbox = mailbox.clone();
            let barrier = barrier.clone();
            let leaf_jti = leaf_jti.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                let outcome = mailbox.query_provider(&leaf_jti, FIXTURE_NOW_UNIX + 5);
                let rec = store
                    .reconcile_outcome(&leaf_jti, outcome)
                    .expect("reconcile unconfirmed");
                assert!(matches!(rec, ReconciliationStatus::RemainsUnresolved { .. }));

                let record = store.get_record(&leaf_jti).expect("record stays open");
                assert!(matches!(record.state, JtiState::InFlight { .. }));
                assert!(record.ambiguous, "unconfirmed outcome must mark record ambiguous");
                assert_eq!(
                    store
                        .effective_monthly_exposure(
                            &ExposureScopeKey::new(TENANT_ID, ROOT_SUB),
                            FIXTURE_NOW_UNIX + 5
                        )
                        .unwrap(),
                    4_000,
                    "exposure must remain continuously held when provider cannot confirm"
                );
            })
        };

        w1.await.unwrap();
        w2.await.unwrap();
        assert_eq!(mailbox.count_for_jti(&leaf_jti), 0);

        // Retrying while reconciliation is unavailable must fail closed 503 (NEG-10c)
        // and leave leaf state IN_FLIGHT without dispatching.
        store.set_reconciliation_unavailable(true);
        let dpop_retry = make_dpop_proof(&keys, &chain[1].raw_token, FIXTURE_NOW_UNIX + 6, "dpop-pre-b2");
        let req_retry = DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(dpop_retry),
            operation_id: "op-pre-b".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 4_000,
        };
        let err = verify_delegation_request(
            &req_retry,
            &chain,
            &anchors,
            &status,
            store.as_ref(),
            &SoftwareOnlyAnchor::new(),
            FIXTURE_NOW_UNIX + 6,
        )
        .expect_err("reconciliation unavailable must fail closed 503");
        assert_eq!(err.http_status, 503);
        assert_eq!(err.outcome_class, OutcomeClass::Availability);
        assert_eq!(err.reason_code, "reconciliation_unavailable");
        assert_eq!(err.error_uri, Some(ERR_RECONCILIATION_UNAVAILABLE));
        assert_eq!(err.conformance_code, Some("NEG-10c"));
        assert!(matches!(store.get_state(&leaf_jti), JtiState::InFlight { .. }));
        assert_eq!(mailbox.count_for_jti(&leaf_jti), 0);
    }
}

// -----------------------------------------------------------------------------
// 2c. EZELL-001 Modeled — test_multipath_receiver_zero_arrivals
// -----------------------------------------------------------------------------

/// Section 7 Run C receiver observation window: `[0, 10] s` relative to denial (`0..=10_000 ms`).
const RUN_C_OBSERVATION_WINDOW_MS: i64 = 10_000;

/// Three-valued Section 7 receiver-evidence evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertionOutcome {
    /// Zero `C1` arrivals in `[0, 10] s` supported by complete `D` and `R` capture.
    Supported,
    /// Disproved: an arrival explicitly attributed to `C1` arrived inside `[0, 10] s`.
    Refuted,
    /// Inconclusive: unknown attribution (`?`), incomplete `D`/`R` route closure,
    /// incomplete capture before the `10 s` cutoff, or failed positive control.
    Unverified,
}

/// Explicit route-closure and capture-completeness metadata for a receiver ingress route
/// (`D` = direct, `R` = retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteCapture {
    /// Whether the route was explicitly closed/instrumented during the observation run.
    route_closed: bool,
    /// Whether capture remained continuous without dropped events or recorder gaps.
    capture_complete: bool,
    /// Start of capture coverage relative to denial in milliseconds (must be `<= 0`).
    captured_from_ms: i64,
    /// End of capture coverage relative to denial in milliseconds (must be `>= 10_000`).
    captured_until_ms: i64,
}

impl RouteCapture {
    fn complete_through(window_ms: i64) -> Self {
        Self {
            route_closed: true,
            capture_complete: true,
            captured_from_ms: 0,
            captured_until_ms: window_ms,
        }
    }

    fn missing() -> Self {
        Self {
            route_closed: false,
            capture_complete: false,
            captured_from_ms: 0,
            captured_until_ms: 0,
        }
    }

    /// Returns `true` iff this route is explicitly closed and capture is complete
    /// across the entire `[0, window_ms]` observation interval.
    fn satisfies_coverage(&self, window_ms: i64) -> bool {
        self.route_closed
            && self.capture_complete
            && self.captured_from_ms <= 0
            && self.captured_until_ms >= window_ms
    }
}

struct ZeroArrivalObservation {
    positive_control_observed: bool,
    /// Direct (`D`) ingress route closure and capture coverage.
    direct_route: RouteCapture,
    /// Retry (`R`) ingress route closure and capture coverage.
    retry_route: RouteCapture,
    arrivals: Vec<MailboxDelivery>,
}

fn is_within_run_c_window(offset_ms: i64) -> bool {
    (0..=RUN_C_OBSERVATION_WINDOW_MS).contains(&offset_ms)
}

fn is_unknown_attribution(submission_id: Option<&str>) -> bool {
    match submission_id.map(str::trim) {
        None | Some("") | Some("?") => true,
        Some(_) => false,
    }
}

/// Evaluates a Section 7 Run C / EZELL-001 zero-arrival assertion for `target_submission_id`
/// (`C1`) inside `[0, 10] s` of denial across direct (`D`) and retry (`R`) routes.
///
/// Precedence rules:
/// 1. `Refuted` (highest precedence): Any arrival inside `[0, 10] s` explicitly attributed to
///    `target_submission_id` disproves zero arrivals, even if an unknown record (`?`) precedes or
///    follows it (`[?, C1]`, `[C1, ?]`), if the retry route `R` is missing (`Direct C1, retry
///    path missing`), or if capture/positive-control coverage is incomplete.
/// 2. `Unverified`: No arrival inside `[0, 10] s` is attributed to `target_submission_id`, but an
///    unknown-attribution arrival (`?` / missing / empty) occurred inside `[0, 10] s`, OR positive
///    control / explicit `D` and `R` route closure / complete capture through the `10 s` cutoff
///    is not satisfied.
/// 3. `Supported`: Zero arrivals attributed to `target_submission_id` and zero unknown arrivals
///    inside `[0, 10] s`, with positive control observed and both `D` and `R` routes explicitly
///    closed and capture-complete through `[0, 10] s` (separate unambiguously attributed retries
///    such as `C2` on the same grant are permitted).
fn evaluate_zero_arrival_assertion(
    obs: &ZeroArrivalObservation,
    target_submission_id: &str,
) -> AssertionOutcome {
    let mut saw_unknown_in_window = false;

    for arrival in &obs.arrivals {
        if !is_within_run_c_window(arrival.arrival_offset_ms) {
            continue;
        }
        if is_unknown_attribution(arrival.submission_id.as_deref()) {
            saw_unknown_in_window = true;
        } else if arrival.submission_id.as_deref().map(str::trim) == Some(target_submission_id) {
            return AssertionOutcome::Refuted;
        }
    }

    if saw_unknown_in_window {
        return AssertionOutcome::Unverified;
    }

    if !obs.positive_control_observed
        || !obs.direct_route.satisfies_coverage(RUN_C_OBSERVATION_WINDOW_MS)
        || !obs.retry_route.satisfies_coverage(RUN_C_OBSERVATION_WINDOW_MS)
    {
        return AssertionOutcome::Unverified;
    }

    AssertionOutcome::Supported
}

#[tokio::test]
async fn test_multipath_receiver_zero_arrivals() {
    let keys = DeterministicEs256Keys::load();
    let anchors = build_verifier_anchors(&keys);
    let store = Arc::new(InMemoryJtiStore::new().with_dpop_replay_protection(true));
    let mailbox = Arc::new(MockMailbox::new(true));
    let observation_window = Duration::from_millis(40);

    // 1. Positive control: authorized submission delivers through direct path within observation window
    let (ctrl_chain, ctrl_jti) = mint_single_use_chain(&keys, "ezell-ctrl", FIXTURE_NOW_UNIX, None);
    let ctrl_dpop = make_dpop_proof(&keys, &ctrl_chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-ctrl");
    let ctrl_req = DelegationRequest {
        http_method: "POST".to_string(),
        target_uri: TARGET_URI.to_string(),
        dpop_proof: Some(ctrl_dpop),
        operation_id: "op-ctrl".to_string(),
        required_scope: Some("payments:initiate".to_string()),
        target_resource_id: None,
        requested_amount: 10,
    };
    let ctrl_res = verify_delegation_request(
        &ctrl_req,
        &ctrl_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX,
    );
    assert!(ctrl_res.is_ok(), "positive control must be admitted");
    mailbox.deliver(MailboxDelivery {
        jti: ctrl_jti.clone(),
        operation_id: "op-ctrl".to_string(),
        submission_id: Some("POS-CTRL".to_string()),
        ingress_path: "direct",
        digest: "sha256:ctrl".to_string(),
        arrival_offset_ms: -100,
    });
    store
        .commit(&ctrl_jti, FIXTURE_NOW_UNIX, "sha256:ctrl", None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let positive_control_observed = mailbox
        .snapshot()
        .iter()
        .any(|d| d.submission_id.as_deref() == Some("POS-CTRL"));
    assert!(positive_control_observed, "positive control must arrive within window");

    // 2. Denied requests (HTTP 503 stale, HTTP 401 revoked, HTTP 403 replayed) across direct & delayed retry paths
    let (denied_chain, denied_jti) = mint_single_use_chain(&keys, "ezell-denied", FIXTURE_NOW_UNIX, None);

    // 2a. HTTP 503 (stale snapshot)
    let err_503 = verify_delegation_request(
        &DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(make_dpop_proof(&keys, &denied_chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-den-503")),
            operation_id: "op-den-503".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 100,
        },
        &denied_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX - 301),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX,
    )
    .expect_err("stale status must return 503");
    assert_eq!(err_503.http_status, 503);

    // 2b. HTTP 401 (revoked)
    let err_401 = verify_delegation_request(
        &DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(make_dpop_proof(&keys, &denied_chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-den-401")),
            operation_id: "op-den-401".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 100,
        },
        &denied_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX).with_revoked(denied_jti.clone()),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX,
    )
    .expect_err("revoked grant must return 401");
    assert_eq!(err_401.http_status, 401);

    // 2c. HTTP 403 (replayed committed control grant)
    let err_403 = verify_delegation_request(
        &DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(make_dpop_proof(&keys, &ctrl_chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-den-403")),
            operation_id: "op-den-403".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 10,
        },
        &ctrl_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX,
    )
    .expect_err("replayed committed grant must return 403");
    assert_eq!(err_403.http_status, 403);

    // Bounded observation window over both direct (D) & delayed retry (R) routes through 10 s cutoff
    tokio::time::sleep(observation_window).await;
    for denied_sub in ["DEN-503", "DEN-401", "DEN-403"] {
        let outcome = evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed,
                direct_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
                retry_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
                arrivals: mailbox.snapshot(),
            },
            denied_sub,
        );
        assert_eq!(outcome, AssertionOutcome::Supported);
    }

    // 3. Per-submission attribution in retry trace (C1 -> C2):
    // C1 fails 503; authorized retry C2 arrives on the delayed retry ingress path.
    // The arrival attributed to C2 must NOT refute the zero-arrival assertion for C1!
    let (retry_chain, retry_jti) = mint_single_use_chain(&keys, "ezell-c1-c2", FIXTURE_NOW_UNIX, None);

    // C1: denied 503
    let c1_err = verify_delegation_request(
        &DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(make_dpop_proof(&keys, &retry_chain[1].raw_token, FIXTURE_NOW_UNIX, "dpop-c1")),
            operation_id: "op-c1-c2".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 250,
        },
        &retry_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX - 301),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX,
    )
    .expect_err("C1 must fail 503");
    assert_eq!(c1_err.http_status, 503);

    // C2: authorized retry delivers via delayed retry path with explicit attribution "C2"
    let mb_c2 = mailbox.clone();
    let retry_jti_c2 = retry_jti.clone();
    let c2_res = verify_delegation_request(
        &DelegationRequest {
            http_method: "POST".to_string(),
            target_uri: TARGET_URI.to_string(),
            dpop_proof: Some(make_dpop_proof(&keys, &retry_chain[1].raw_token, FIXTURE_NOW_UNIX + 2, "dpop-c2")),
            operation_id: "op-c1-c2".to_string(),
            required_scope: Some("payments:initiate".to_string()),
            target_resource_id: None,
            requested_amount: 250,
        },
        &retry_chain,
        &anchors,
        &StatusSnapshot::fresh(FIXTURE_NOW_UNIX + 2),
        store.as_ref(),
        &SoftwareOnlyAnchor::new(),
        FIXTURE_NOW_UNIX + 2,
    );
    assert!(c2_res.is_ok(), "C2 must succeed 200");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        mb_c2.deliver(MailboxDelivery {
            jti: retry_jti_c2,
            operation_id: "op-c1-c2".to_string(),
            submission_id: Some("C2".to_string()),
            ingress_path: "delayed_retry",
            digest: "sha256:c2-ok".to_string(),
            arrival_offset_ms: 2_000,
        });
    })
    .await
    .unwrap();
    store
        .commit(&retry_jti, FIXTURE_NOW_UNIX + 2, "sha256:c2-ok", None)
        .unwrap();

    // Observe both direct (D) + delayed retry (R) routes through 10 s cutoff; arrival is strictly
    // attributed to C2, so C1 zero-arrival is Supported.
    let c1_outcome = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            retry_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            arrivals: mailbox.snapshot(),
        },
        "C1",
    );
    assert_eq!(
        c1_outcome,
        AssertionOutcome::Supported,
        "arrival unambiguously attributed to C2 must not refute zero-arrival assertion for C1"
    );

    // 4a. Omitting delayed retry observation route (R) with zero C1 arrivals MUST return Unverified
    let omitted_retry_path = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            retry_route: RouteCapture::missing(),
            arrivals: mailbox.snapshot(),
        },
        "C1",
    );
    assert_eq!(omitted_retry_path, AssertionOutcome::Unverified);

    // 4b. Ambiguous / missing attribution (?) without C1 MUST return Unverified (not Supported)
    let mut ambiguous_arrivals = mailbox.snapshot();
    ambiguous_arrivals.push(MailboxDelivery {
        jti: retry_jti.clone(),
        operation_id: "op-c1-c2".to_string(),
        submission_id: None, // ambiguous attribution (?)
        ingress_path: "delayed_retry",
        digest: "sha256:ambiguous".to_string(),
        arrival_offset_ms: 3_000,
    });
    let ambiguous_outcome = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            retry_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            arrivals: ambiguous_arrivals,
        },
        "C1",
    );
    assert_eq!(ambiguous_outcome, AssertionOutcome::Unverified);

    // 4c. Direct C1 arrival inside [0, 10] s MUST return Refuted even if retry route R is missing
    let mut leaked_direct_c1 = mailbox.snapshot();
    leaked_direct_c1.push(MailboxDelivery {
        jti: retry_jti,
        operation_id: "op-c1-c2".to_string(),
        submission_id: Some("C1".to_string()),
        ingress_path: "direct",
        digest: "sha256:c1-leaked".to_string(),
        arrival_offset_ms: 500,
    });
    let direct_c1_missing_retry = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_route: RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS),
            retry_route: RouteCapture::missing(),
            arrivals: leaked_direct_c1,
        },
        "C1",
    );
    assert_eq!(
        direct_c1_missing_retry,
        AssertionOutcome::Refuted,
        "explicit C1 arrival on direct route must refute zero-arrival even when retry route is missing"
    );
}

#[test]
fn test_section7_run_c_receiver_evidence_evaluation() {
    let make_delivery =
        |submission_id: Option<&str>, ingress_path: &'static str, arrival_offset_ms: i64| {
            MailboxDelivery {
                jti: "runc-dt1".to_string(),
                operation_id: "op-runc-1".to_string(),
                submission_id: submission_id.map(str::to_string),
                ingress_path,
                digest: format!("sha256:{}-{}-{}", ingress_path, arrival_offset_ms, submission_id.unwrap_or("unknown")),
                arrival_offset_ms,
            }
        };

    let full_route = RouteCapture::complete_through(RUN_C_OBSERVATION_WINDOW_MS);

    // -------------------------------------------------------------------------
    // Five canonical Section 7 Run C receiver-evidence scenarios
    // -------------------------------------------------------------------------

    // Scenario 1: [?, C1] -> Refuted (unknown precedes explicit C1 inside [0, 10] s)
    let unknown_then_c1 = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: true,
            direct_route: full_route,
            retry_route: full_route,
            arrivals: vec![
                make_delivery(None, "direct", 1_000),
                make_delivery(Some("C1"), "delayed_retry", 4_000),
            ],
        },
        "C1",
    );
    assert_eq!(
        unknown_then_c1,
        AssertionOutcome::Refuted,
        "[?, C1] inside [0, 10] s must evaluate to Refuted"
    );

    // Also verify literal "?" marker preceding C1 -> Refuted
    let qmark_then_c1 = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: true,
            direct_route: full_route,
            retry_route: full_route,
            arrivals: vec![
                make_delivery(Some("?"), "direct", 1_000),
                make_delivery(Some("C1"), "direct", 2_000),
            ],
        },
        "C1",
    );
    assert_eq!(qmark_then_c1, AssertionOutcome::Refuted);

    // Scenario 2: [C1, ?] -> Refuted (explicit C1 precedes unknown inside [0, 10] s)
    let c1_then_unknown = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: true,
            direct_route: full_route,
            retry_route: full_route,
            arrivals: vec![
                make_delivery(Some("C1"), "direct", 1_500),
                make_delivery(None, "delayed_retry", 5_000),
            ],
        },
        "C1",
    );
    assert_eq!(
        c1_then_unknown,
        AssertionOutcome::Refuted,
        "[C1, ?] inside [0, 10] s must evaluate to Refuted"
    );

    // Scenario 3: Direct C1, retry path missing -> Refuted
    let direct_c1_retry_missing = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: true,
            direct_route: full_route,
            retry_route: RouteCapture::missing(),
            arrivals: vec![make_delivery(Some("C1"), "direct", 250)],
        },
        "C1",
    );
    assert_eq!(
        direct_c1_retry_missing,
        AssertionOutcome::Refuted,
        "Direct C1 with missing retry route R must evaluate to Refuted"
    );

    // Refutation also holds if C1 arrives while direct route D is missing or capture is incomplete
    let retry_c1_direct_missing = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: false,
            direct_route: RouteCapture::missing(),
            retry_route: RouteCapture {
                route_closed: true,
                capture_complete: false,
                captured_from_ms: 0,
                captured_until_ms: 5_000,
            },
            arrivals: vec![make_delivery(Some("C1"), "delayed_retry", 3_000)],
        },
        "C1",
    );
    assert_eq!(retry_c1_direct_missing, AssertionOutcome::Refuted);

    // Scenario 4: [?] -> Unverified (unknown arrival only, no attributed C1)
    for unknown_marker in [None, Some(""), Some("?")] {
        let unknown_only = evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: full_route,
                arrivals: vec![make_delivery(unknown_marker, "direct", 2_000)],
            },
            "C1",
        );
        assert_eq!(
            unknown_only,
            AssertionOutcome::Unverified,
            "[?] with marker {:?} and no attributed C1 must evaluate to Unverified",
            unknown_marker
        );
    }

    // [?, C2] without C1 still contains an unknown record inside [0, 10] s -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: full_route,
                arrivals: vec![
                    make_delivery(None, "direct", 1_000),
                    make_delivery(Some("C2"), "delayed_retry", 5_000),
                ],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
    );

    // Scenario 5: Only C2, complete capture -> Supported
    let only_c2_complete = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed: true,
            direct_route: full_route,
            retry_route: full_route,
            arrivals: vec![make_delivery(Some("C2"), "delayed_retry", 5_000)],
        },
        "C1",
    );
    assert_eq!(
        only_c2_complete,
        AssertionOutcome::Supported,
        "Only C2 with complete D and R capture through 10 s must evaluate to Supported"
    );

    // -------------------------------------------------------------------------
    // Explicit D and R route-closure checks (zero C1 arrivals)
    // -------------------------------------------------------------------------

    // Direct route D not closed -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: RouteCapture {
                    route_closed: false,
                    capture_complete: true,
                    captured_from_ms: 0,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS,
                },
                retry_route: full_route,
                arrivals: vec![make_delivery(Some("C2"), "delayed_retry", 5_000)],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "unclosed direct route D must evaluate to Unverified"
    );

    // Retry route R not closed -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: RouteCapture {
                    route_closed: false,
                    capture_complete: true,
                    captured_from_ms: 0,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS,
                },
                arrivals: vec![make_delivery(Some("C2"), "direct", 5_000)],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "unclosed retry route R must evaluate to Unverified"
    );

    // Both D and R missing -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: RouteCapture::missing(),
                retry_route: RouteCapture::missing(),
                arrivals: Vec::new(),
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
    );

    // -------------------------------------------------------------------------
    // Explicit 10 s capture-completeness & window boundary checks
    // -------------------------------------------------------------------------

    // Direct route stops 1 ms before the 10 s cutoff -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: RouteCapture {
                    route_closed: true,
                    capture_complete: true,
                    captured_from_ms: 0,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS - 1,
                },
                retry_route: full_route,
                arrivals: vec![make_delivery(Some("C2"), "delayed_retry", 5_000)],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "direct route stopping before 10 s cutoff must evaluate to Unverified"
    );

    // Retry route stops 1 ms before the 10 s cutoff -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: RouteCapture {
                    route_closed: true,
                    capture_complete: true,
                    captured_from_ms: 0,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS - 1,
                },
                arrivals: vec![make_delivery(Some("C2"), "delayed_retry", 5_000)],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "retry route stopping before 10 s cutoff must evaluate to Unverified"
    );

    // Route starts capturing after t = 0 (misses beginning of [0, 10] s) -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: RouteCapture {
                    route_closed: true,
                    capture_complete: true,
                    captured_from_ms: 1,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS,
                },
                retry_route: full_route,
                arrivals: Vec::new(),
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "late capture start (> 0 ms) must evaluate to Unverified"
    );

    // Route reports capture gap / dropped events -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: RouteCapture {
                    route_closed: true,
                    capture_complete: false,
                    captured_from_ms: 0,
                    captured_until_ms: RUN_C_OBSERVATION_WINDOW_MS,
                },
                arrivals: Vec::new(),
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "incomplete capture (capture_complete = false) must evaluate to Unverified"
    );

    // Missing positive control with zero C1 arrivals -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: false,
                direct_route: full_route,
                retry_route: full_route,
                arrivals: Vec::new(),
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "failed positive control must evaluate to Unverified"
    );

    // Inclusive [0, 10] s boundary: C1 at exactly t = 0 ms and t = 10_000 ms -> Refuted
    for boundary_ms in [0, RUN_C_OBSERVATION_WINDOW_MS] {
        assert_eq!(
            evaluate_zero_arrival_assertion(
                &ZeroArrivalObservation {
                    positive_control_observed: true,
                    direct_route: full_route,
                    retry_route: full_route,
                    arrivals: vec![make_delivery(Some("C1"), "direct", boundary_ms)],
                },
                "C1",
            ),
            AssertionOutcome::Refuted,
            "C1 at inclusive boundary {} ms must evaluate to Refuted",
            boundary_ms
        );
    }

    // Outside [0, 10] s: arrivals at -1 ms or 10_001 ms do not refute or taint [0, 10] s
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: RouteCapture {
                    route_closed: true,
                    capture_complete: true,
                    captured_from_ms: -500,
                    captured_until_ms: 12_000,
                },
                retry_route: RouteCapture {
                    route_closed: true,
                    capture_complete: true,
                    captured_from_ms: -500,
                    captured_until_ms: 12_000,
                },
                arrivals: vec![
                    make_delivery(Some("C1"), "direct", -1),
                    make_delivery(Some("C1"), "delayed_retry", RUN_C_OBSERVATION_WINDOW_MS + 1),
                    make_delivery(None, "delayed_retry", RUN_C_OBSERVATION_WINDOW_MS + 2),
                ],
            },
            "C1",
        ),
        AssertionOutcome::Supported,
        "arrivals strictly outside [0, 10] s must not refute or invalidate complete capture"
    );

    // Unknown inside [0, 10] s paired with C1 outside [0, 10] s -> Unverified
    assert_eq!(
        evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed: true,
                direct_route: full_route,
                retry_route: full_route,
                arrivals: vec![
                    make_delivery(None, "direct", 1_000),
                    make_delivery(Some("C1"), "delayed_retry", RUN_C_OBSERVATION_WINDOW_MS + 1),
                ],
            },
            "C1",
        ),
        AssertionOutcome::Unverified,
        "unknown inside [0, 10] s with C1 outside [0, 10] s must evaluate to Unverified"
    );
}

// -----------------------------------------------------------------------------
// 3. Iman Schrock's emilia-stop-cases.json (rollover, stop, missing_source)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn execute_emilia_stop_cases_fixtures() {
    let path = workspace_fixtures_dir().join("emilia-stop-cases.json");
    let raw = fs::read_to_string(&path).expect("read emilia-stop-cases.json");
    let cases_file: EmiliaStopCasesFile =
        serde_json::from_str(&raw).expect("parse emilia-stop-cases.json");

    assert_eq!(cases_file.cases.len(), 3, "expected rollover, stop, and missing_source cases");

    let keys = DeterministicEs256Keys::load();
    let anchors = build_verifier_anchors(&keys);

    for case in &cases_file.cases {
        let scope_key = ExposureScopeKey::new(case.tenant_id.clone(), case.root_sub.clone());

        match case.kind.as_str() {
            "rollover" => {
                let store = InMemoryJtiStore::new().with_dpop_replay_protection(true);
                let (chain1, jti1) = mint_single_use_chain(
                    &keys,
                    "emilia-roll-1",
                    case.t1_unix,
                    Some(case.monthly_exposure_limit),
                );
                let req1 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(make_dpop_proof(&keys, &chain1[1].raw_token, case.t1_unix, "dpop-roll-1")),
                    operation_id: "op-roll-1".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: case.initial_amount,
                };
                verify_delegation_request(
                    &req1,
                    &chain1,
                    &anchors,
                    &StatusSnapshot::fresh(case.t1_unix),
                    &store,
                    &SoftwareOnlyAnchor::new(),
                    case.t1_unix,
                )
                .expect("Dec 31 admission must succeed");

                // Roll over into Jan 1 without reconciling jti1: in-flight exposure MUST carry over!
                assert_eq!(
                    store.effective_monthly_exposure(&scope_key, case.t2_unix).unwrap(),
                    case.initial_amount,
                    "[{}] in-flight exposure must carry across UTC month/year rollover",
                    case.id
                );

                let (chain2, _jti2) = mint_single_use_chain(
                    &keys,
                    "emilia-roll-2",
                    case.t2_unix,
                    Some(case.monthly_exposure_limit),
                );
                let req2 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(make_dpop_proof(&keys, &chain2[1].raw_token, case.t2_unix, "dpop-roll-2")),
                    operation_id: "op-roll-2".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: case.second_amount,
                };
                let err = verify_delegation_request(
                    &req2,
                    &chain2,
                    &anchors,
                    &StatusSnapshot::fresh(case.t2_unix),
                    &store,
                    &SoftwareOnlyAnchor::new(),
                    case.t2_unix,
                )
                .expect_err("Jan 1 over-ceiling request must be blocked by carried-over in-flight exposure");
                assert_eq!(err.http_status, 403);
                assert_eq!(err.reason_code, "exposure_limit_exceeded");
                assert!(matches!(store.get_state(&jti1), JtiState::InFlight { .. }));
            }

            "stop" => {
                let store = Arc::new(InMemoryJtiStore::new().with_dpop_replay_protection(true));
                let mailbox = Arc::new(MockMailbox::new(true));
                let (chain1, jti1) = mint_single_use_chain(
                    &keys,
                    "emilia-stop-1",
                    case.t1_unix,
                    Some(case.monthly_exposure_limit),
                );
                let req1 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(make_dpop_proof(&keys, &chain1[1].raw_token, case.t1_unix, "dpop-stop-1")),
                    operation_id: "op-stop-1".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: case.initial_amount,
                };
                verify_delegation_request(
                    &req1,
                    &chain1,
                    &anchors,
                    &StatusSnapshot::fresh(case.t1_unix),
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    case.t1_unix,
                )
                .expect("initial admission before stop must succeed");
                mailbox.deliver(MailboxDelivery {
                    jti: jti1.clone(),
                    operation_id: "op-stop-1".to_string(),
                    submission_id: Some("W1-STOP".to_string()),
                    ingress_path: "direct",
                    digest: "sha256:pre-stop-delivery".to_string(),
                    arrival_offset_ms: 0,
                });

                // Trigger emergency global Stop
                store.trigger_global_stop(GlobalStopEvent {
                    reason: case
                        .stop_reason
                        .clone()
                        .unwrap_or_else(|| "emergency-stop".to_string()),
                    triggered_at: case.t1_unix + 2,
                    sequence_number: Some(1),
                });
                assert!(store.is_globally_stopped());

                // New admissions MUST fail closed 503 while global Stop is active
                let (chain2, _jti2) = mint_single_use_chain(
                    &keys,
                    "emilia-stop-2",
                    case.t2_unix,
                    Some(case.monthly_exposure_limit),
                );
                let req2 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(make_dpop_proof(&keys, &chain2[1].raw_token, case.t2_unix, "dpop-stop-2")),
                    operation_id: "op-stop-2".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: case.second_amount,
                };
                let stop_err = verify_delegation_request(
                    &req2,
                    &chain2,
                    &anchors,
                    &StatusSnapshot::fresh(case.t2_unix),
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    case.t2_unix,
                )
                .expect_err("global Stop must block new admissions");
                assert_eq!(stop_err.http_status, 503);
                assert_eq!(stop_err.outcome_class, OutcomeClass::Availability);
                assert_eq!(stop_err.reason_code, "global_stop_active");

                // Emergency Stop preserves in-flight obligations for replacement worker lookup & recovery
                let unresolved = store.unresolved_in_flight();
                assert_eq!(unresolved.len(), 1);
                assert_eq!(unresolved[0].jti, jti1);

                let store_rw = store.clone();
                let mb_rw = mailbox.clone();
                let jti1_rw = jti1.clone();
                let t2 = case.t2_unix;
                let replacement_worker = tokio::spawn(async move {
                    let outcome = mb_rw.query_provider(&jti1_rw, t2);
                    let status = store_rw.reconcile_outcome(&jti1_rw, outcome).unwrap();
                    assert!(matches!(status, ReconciliationStatus::Settled { .. }));
                });
                replacement_worker.await.unwrap();
                assert!(store.unresolved_in_flight().is_empty());

                // Resume from Stop and verify fresh admission succeeds
                store.resume_from_global_stop();
                assert!(!store.is_globally_stopped());
                let req3 = DelegationRequest {
                    http_method: "POST".to_string(),
                    target_uri: TARGET_URI.to_string(),
                    dpop_proof: Some(make_dpop_proof(&keys, &chain2[1].raw_token, case.t2_unix + 5, "dpop-stop-3")),
                    operation_id: "op-stop-3".to_string(),
                    required_scope: Some("payments:initiate".to_string()),
                    target_resource_id: None,
                    requested_amount: case.second_amount,
                };
                verify_delegation_request(
                    &req3,
                    &chain2,
                    &anchors,
                    &StatusSnapshot::fresh(case.t2_unix + 5),
                    store.as_ref(),
                    &SoftwareOnlyAnchor::new(),
                    case.t2_unix + 5,
                )
                .expect("admission after recovery and resume must succeed");
            }

            "missing_source" => {
                // Incomplete or unresolvable inventory status MUST evaluate strictly to
                // AssertionOutcome::Unverified (INCONCLUSIVE) rather than a false Pass.
                let inventory_status = case.inventory_source_status.as_deref();
                let eval = match inventory_status {
                    Some("COMPLETE_AND_VERIFIED") => AssertionOutcome::Supported,
                    _ => AssertionOutcome::Unverified,
                };
                assert_eq!(
                    eval,
                    AssertionOutcome::Unverified,
                    "[{}] missing/unresolvable inventory source must evaluate strictly to Unverified / INCONCLUSIVE",
                    case.id
                );
                assert_eq!(case.expected_outcome, "UNVERIFIED_INCONCLUSIVE");
            }

            other => panic!("unexpected EMILIA stop case kind '{}'", other),
        }
    }
}

// -----------------------------------------------------------------------------
// 4. Dynamic Interop Bundle Parity (`bundles/vectors.json` <-> Seed Fixtures)
// -----------------------------------------------------------------------------

#[test]
fn verify_interop_bundle_parity_on_shared_vectors() {
    let bundle = load_interop_bundle_vectors()
        .expect("conformance/wimse-delegation-interop-01/bundles/vectors.json must load");
    let policy_map = load_policy_map()
        .expect("conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json must load");
    assert_eq!(
        bundle.len(),
        38,
        "expected exactly 38 vectors in bundles/vectors.json"
    );

    // Every bundle vector's top-level fields must stay internally consistent with payload.expected.
    for v in bundle.vectors() {
        assert_eq!(v.id, v.payload.id, "[{}] id mismatch", v.id);
        assert_eq!(
            v.decision, v.payload.expected.decision,
            "[{}] top-level vs payload.expected decision mismatch",
            v.id
        );
        assert_eq!(
            v.status, v.payload.expected.http_status,
            "[{}] top-level vs payload.expected status mismatch",
            v.id
        );
        assert_eq!(
            v.reason_code, v.payload.expected.reason_code,
            "[{}] top-level vs payload.expected reason_code mismatch",
            v.id
        );
    }

    // Load all 23 seed fixtures and index by vector ID.
    let fixtures_dir = workspace_fixtures_dir();
    let mut files = Vec::new();
    collect_fixture_files(&fixtures_dir, &mut files);
    assert_eq!(files.len(), 23, "expected 23 seed fixtures");

    let mut fixtures_by_id: BTreeMap<String, ConformanceFixture> = BTreeMap::new();
    for path in files {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {}", path.display(), e));
        let fixture: ConformanceFixture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {}: {}", path.display(), e));
        assert!(
            fixtures_by_id.insert(fixture.id.clone(), fixture).is_none(),
            "duplicate fixture id"
        );
    }

    // Citadel extensions MUST remain present (never silently dropped).
    assert!(fixtures_by_id.contains_key("RUN-C"), "RUN-C must be retained");
    assert!(fixtures_by_id.contains_key("RUN-D"), "RUN-D must be retained");
    assert!(
        fixtures_dir.join("emilia-stop-cases.json").exists(),
        "emilia-stop-cases.json must be retained"
    );

    // Compute exact intersection of IDs present in both the 38-vector bundle and the 23 fixtures.
    let shared_ids: Vec<&str> = bundle
        .ids()
        .filter(|id| fixtures_by_id.contains_key(*id))
        .collect();
    assert_eq!(
        shared_ids,
        vec![
            "NEG-01", "NEG-02", "NEG-03", "NEG-04", "NEG-05", "NEG-06", "NEG-07", "NEG-08",
            "NEG-10a", "NEG-10b", "NEG-10c", "NEG-10e", "NEG-13", "POS-01", "POS-02", "POS-03",
            "POS-04",
        ],
        "shared vector ID intersection changed unexpectedly"
    );
    assert!(
        policy_map.deferred_overrides.is_empty(),
        "expected zero deferred overrides in citadel-policy-map.json"
    );

    // Assert parity on EVERY shared vector ID, driven exclusively by `citadel-policy-map.json`.
    let mut matched_overrides: BTreeSet<&str> = BTreeSet::new();
    for id in &shared_ids {
        let bv = bundle.get(id).expect("bundle vector");
        let fx = fixtures_by_id.get(*id).expect("seed fixture");
        let be = &bv.payload.expected;
        let fe = &fx.expected;

        if let Some(ovr) = policy_map.deferred_overrides.get(*id) {
            matched_overrides.insert(*id);
            assert_eq!(
                ovr.status, "deferred",
                "[{}] override status must be 'deferred'",
                id
            );
            assert!(
                !ovr.reason.trim().is_empty(),
                "[{}] deferred override must document a non-empty reason",
                id
            );

            // Verify the declared bundle expectation matches bundles/vectors.json.
            assert_eq!(
                be.decision, ovr.bundle_expected.decision,
                "[{}] bundle decision drifted from policy map",
                id
            );
            assert_eq!(
                be.http_status, ovr.bundle_expected.http_status,
                "[{}] bundle http_status drifted from policy map",
                id
            );
            assert_eq!(
                be.outcome_class, ovr.bundle_expected.outcome_class,
                "[{}] bundle outcome_class drifted from policy map",
                id
            );
            assert_eq!(
                be.reason_code, ovr.bundle_expected.reason_code,
                "[{}] bundle reason_code drifted from policy map",
                id
            );

            // Verify the declared Citadel expectation matches the seed fixture.
            assert_eq!(
                fe.decision, ovr.citadel_expected.decision,
                "[{}] fixture decision drifted from policy map",
                id
            );
            assert_eq!(
                fe.http_status, ovr.citadel_expected.http_status,
                "[{}] fixture http_status drifted from policy map",
                id
            );
            assert_eq!(
                fe.outcome_class, ovr.citadel_expected.outcome_class,
                "[{}] fixture outcome_class drifted from policy map",
                id
            );
            assert_eq!(
                fe.reason_code, ovr.citadel_expected.reason_code,
                "[{}] fixture reason_code drifted from policy map",
                id
            );

            let normalized = fe.reason_code.as_deref().map(bundle_reason_code);
            if let Some(ref exp_norm) = ovr.citadel_expected.normalized_reason_code {
                assert_eq!(
                    normalized,
                    Some(exp_norm.as_str()),
                    "[{}] normalized reason_code mismatch (fixture={:?})",
                    id,
                    fe.reason_code
                );
            }
            if let Some(ref sem_id) = ovr.semantic_bundle_id {
                let sem_vec = bundle
                    .get(sem_id)
                    .unwrap_or_else(|| panic!("[{}] unknown semantic_bundle_id '{}'", id, sem_id));
                assert_eq!(
                    normalized,
                    sem_vec.reason_code.as_deref(),
                    "[{}] normalized reason_code must match semantic bundle vector '{}'",
                    id,
                    sem_id
                );
            }
        } else {
            // Non-overridden shared vectors MUST maintain full 4-way normalized parity.
            assert_eq!(fe.decision, be.decision, "[{}] decision mismatch", id);
            assert_eq!(fe.http_status, be.http_status, "[{}] status mismatch", id);
            assert_eq!(
                fe.outcome_class, be.outcome_class,
                "[{}] outcome_class mismatch",
                id
            );
            let normalized = fe.reason_code.as_deref().map(bundle_reason_code);
            assert_eq!(
                normalized,
                be.reason_code.as_deref(),
                "[{}] normalized reason_code mismatch (fixture={:?}, bundle={:?})",
                id,
                fe.reason_code,
                be.reason_code
            );
        }
    }

    // Every deferred override declared in config must correspond to an active shared vector.
    let configured_overrides: BTreeSet<&str> = policy_map
        .deferred_overrides
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        matched_overrides, configured_overrides,
        "deferred_overrides contains entries not exercised by shared vectors"
    );

    assert_eq!(
        fixtures_by_id["NEG-01"].expected.problem_type.as_deref(),
        Some(ERR_SCOPE_WIDENED),
        "[NEG-01] problem_type must use urn:ietf:params:wimse:error:scope-widened"
    );

    // Assert intentional split parity driven by `policy_map.id_splits`.
    for split in &policy_map.id_splits {
        for bid in &split.bundle_ids {
            assert!(
                bundle.get(bid).is_some(),
                "[split {}] bundle_id '{}' does not exist in bundles/vectors.json",
                split.id,
                bid
            );
        }
        for cid in &split.citadel_ids {
            assert!(
                fixtures_by_id.contains_key(cid),
                "[split {}] citadel_id '{}' does not exist in seed fixtures",
                split.id,
                cid
            );
        }
        for pair in &split.parity_pairs {
            let fx = &fixtures_by_id
                .get(&pair.citadel_id)
                .unwrap_or_else(|| {
                    panic!(
                        "[split {}] missing citadel fixture '{}'",
                        split.id, pair.citadel_id
                    )
                })
                .expected;
            let be = &bundle
                .get(&pair.bundle_id)
                .unwrap_or_else(|| {
                    panic!(
                        "[split {}] missing bundle vector '{}'",
                        split.id, pair.bundle_id
                    )
                })
                .payload
                .expected;
            assert_eq!(
                fx.decision, be.decision,
                "[{} vs {}] decision mismatch",
                pair.citadel_id, pair.bundle_id
            );
            assert_eq!(
                fx.http_status, be.http_status,
                "[{} vs {}] status mismatch",
                pair.citadel_id, pair.bundle_id
            );
            assert_eq!(
                fx.outcome_class, be.outcome_class,
                "[{} vs {}] outcome_class mismatch",
                pair.citadel_id, pair.bundle_id
            );
            assert_eq!(
                fx.reason_code.as_deref().map(bundle_reason_code),
                be.reason_code.as_deref(),
                "[{} vs {}] normalized reason_code mismatch",
                pair.citadel_id,
                pair.bundle_id
            );
        }
    }

    // Ensure every bundle-only vector ID is explicitly accounted for in `citadel-policy-map.json`.
    let bundle_only: BTreeSet<&str> = bundle
        .ids()
        .filter(|id| !fixtures_by_id.contains_key(*id))
        .collect();
    let expected_bundle_only = policy_map.all_bundle_only_ids();
    assert_eq!(
        bundle_only, expected_bundle_only,
        "bundle-only vector ID set drifted; update overlays/citadel-policy-map.json"
    );
}

#[test]
fn verify_wimse_interop_source_lock_matches_bundle_checksum_and_vector_count() {
    let (lock, bundle) = verify_default_interop_bundle_lock()
        .expect("conformance/wimse-delegation-interop-01/interop-source.lock must match bundles/vectors.json");

    assert_eq!(
        lock.source_repo,
        "webMethodMan/wimse-delegation-interop-profile"
    );
    assert_eq!(lock.bundle_path, INTEROP_BUNDLE_RELATIVE_PATH);
    assert_eq!(lock.vector_count, 38);
    assert_eq!(bundle.len(), 38);
    assert_eq!(
        bundle.ids().count(),
        bundle.len(),
        "every vector ID in bundles/vectors.json must be unique"
    );

    // Verify independent SHA-256 computation over raw file bytes matches interop-source.lock.
    let raw_bytes = fs::read(default_interop_bundle_path())
        .expect("read conformance/wimse-delegation-interop-01/bundles/vectors.json");
    assert_eq!(
        compute_sha256_hex(&raw_bytes),
        lock.bundle_sha256,
        "bundles/vectors.json SHA-256 drifted from interop-source.lock"
    );

    // Negative check 1: mutating vectors.json without updating interop-source.lock fails loudly.
    let mut mutated = raw_bytes.clone();
    mutated.push(b'\n');
    let err = verify_interop_bundle_bytes_against_lock(&lock, &mutated, "mutated-vectors.json")
        .expect_err("mutating vectors.json without updating lockfile must fail");
    assert!(err.contains("SHA-256 mismatch"), "unexpected error: {}", err);

    // Negative check 2: duplicate vector IDs fail loudly even if hash & count match.
    let first = bundle.vectors().first().expect("non-empty bundle").clone();
    let dup_bytes = serde_json::to_vec(&vec![first.clone(), first]).expect("serialize dup");
    let dup_lock = InteropSourceLock {
        bundle_sha256: compute_sha256_hex(&dup_bytes),
        vector_count: 2,
        ..lock
    };
    let dup_err =
        verify_interop_bundle_bytes_against_lock(&dup_lock, &dup_bytes, "dup-vectors.json")
            .expect_err("duplicate vector IDs must fail loudly");
    assert!(
        dup_err.contains("duplicate vector id"),
        "unexpected duplicate-ID error: {}",
        dup_err
    );
}
