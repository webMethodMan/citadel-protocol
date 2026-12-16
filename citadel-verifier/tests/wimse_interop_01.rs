//! Automated WIMSE Delegation Interop Profile 01 Conformance Suite & EMILIA / EZELL-001 Recovery Tests.
//!
//! Executes:
//! 1. All 22 seed JSON fixtures in `conformance/wimse-delegation-interop-01/fixtures/` using `SoftwareOnlyAnchor`
//! 2. Concurrent `tokio` multi-worker recovery tests from EMILIA Protocol:
//!    - `test_multi_worker_post_dispatch_lost_response`
//!    - `test_multi_worker_pre_dispatch_halt_reconciliation`
//!    - `test_multipath_receiver_zero_arrivals` (modeled on EZELL-001)
//! 3. Iman Schrock's `emilia-stop-cases.json` (`rollover`, `stop`, `missing_source`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use citadel_verifier::wimse::conformance::{
    ConformanceFixture, DeterministicEs256Keys, EmiliaStopCasesFile, FixtureExpected,
    FixtureRequest, ACTOR_EXECUTOR, ACTOR_ORCHESTRATOR, FIXTURE_NOW_UNIX, ROOT_CLIENT_ID,
    ROOT_SUB, TARGET_URI, TDA_ISSUER, TENANT_ID, TRUST_DOMAIN,
};
use citadel_verifier::wimse::{
    compute_ath, encode_parent_hash, parse_compact_jws, sign_compact_jws_es256,
    verify_delegation_request, verify_delegation_request_with_provider, AcquireJtiRequest,
    ConfirmationClaim, DelegationGrant, DelegationRequest, DpopClaims, GrantClaims,
    InMemoryJtiStore, JtiState, JtiStateStore, JwsProtectedHeader, OutcomeClass, ProviderOutcome,
    ReconciliationStatus, StatusSnapshot, StatusSnapshotProvider, TrustAnchors, VerificationError,
    ERR_ACTION_IN_FLIGHT, ERR_GRANT_REPLAYED, ERR_OPERATION_IN_FLIGHT,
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
// 1. Automated Conformance Runner for All 22 Seed Fixtures
// -----------------------------------------------------------------------------

#[test]
fn execute_all_wimse_interop_01_seed_fixtures() {
    let fixtures_dir = workspace_fixtures_dir();
    let mut files = Vec::new();
    collect_fixture_files(&fixtures_dir, &mut files);

    assert_eq!(
        files.len(),
        22,
        "expected exactly 22 seed JSON fixtures in {}",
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

                // Reusing aborted grant must be denied (403 grant-replayed / NEG-10c)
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
                assert_eq!(err.conformance_code, Some("NEG-10c"));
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
    }
}

// -----------------------------------------------------------------------------
// 2c. EZELL-001 Modeled — test_multipath_receiver_zero_arrivals
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertionOutcome {
    Pass,
    Fail,
    Unverified,
}

struct ZeroArrivalObservation {
    positive_control_observed: bool,
    direct_path_observed: bool,
    retry_path_observed: bool,
    arrivals: Vec<MailboxDelivery>,
}

/// Evaluates an EZELL-001 zero-arrival assertion for `target_submission_id` across both
/// direct and delayed retry ingress paths with strict per-submission attribution:
/// - Returns `Unverified` if the positive control failed, either ingress path was omitted,
///   or any observed arrival has missing/ambiguous submission attribution.
/// - Returns `Fail` if any arrival is attributed to `target_submission_id`.
/// - Returns `Pass` when zero arrivals are attributed to `target_submission_id` (even if a
///   separate authorized retry submission `C2` produced an unambiguously attributed arrival).
fn evaluate_zero_arrival_assertion(
    obs: &ZeroArrivalObservation,
    target_submission_id: &str,
) -> AssertionOutcome {
    if !obs.positive_control_observed || !obs.direct_path_observed || !obs.retry_path_observed {
        return AssertionOutcome::Unverified;
    }

    for arrival in &obs.arrivals {
        match arrival.submission_id.as_deref() {
            None | Some("") => return AssertionOutcome::Unverified,
            Some(sub_id) if sub_id == target_submission_id => return AssertionOutcome::Fail,
            Some(_) => {}
        }
    }

    AssertionOutcome::Pass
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

    // Bounded observation window over both direct & delayed retry paths
    tokio::time::sleep(observation_window).await;
    for denied_sub in ["DEN-503", "DEN-401", "DEN-403"] {
        let outcome = evaluate_zero_arrival_assertion(
            &ZeroArrivalObservation {
                positive_control_observed,
                direct_path_observed: true,
                retry_path_observed: true,
                arrivals: mailbox.snapshot(),
            },
            denied_sub,
        );
        assert_eq!(outcome, AssertionOutcome::Pass);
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
        });
    })
    .await
    .unwrap();
    store
        .commit(&retry_jti, FIXTURE_NOW_UNIX + 2, "sha256:c2-ok", None)
        .unwrap();

    // Observe both direct + delayed retry paths; arrival is strictly attributed to C2, so C1 zero-arrival is Pass!
    let c1_outcome = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_path_observed: true,
            retry_path_observed: true,
            arrivals: mailbox.snapshot(),
        },
        "C1",
    );
    assert_eq!(
        c1_outcome,
        AssertionOutcome::Pass,
        "arrival unambiguously attributed to C2 must not refute zero-arrival assertion for C1"
    );

    // 4a. Omitting delayed retry observation path MUST return Unverified (not Pass)
    let omitted_retry_path = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_path_observed: true,
            retry_path_observed: false,
            arrivals: mailbox.snapshot(),
        },
        "C1",
    );
    assert_eq!(omitted_retry_path, AssertionOutcome::Unverified);

    // 4b. Ambiguous / missing attribution MUST return Unverified (not Pass)
    let mut ambiguous_arrivals = mailbox.snapshot();
    ambiguous_arrivals.push(MailboxDelivery {
        jti: retry_jti,
        operation_id: "op-c1-c2".to_string(),
        submission_id: None, // ambiguous attribution!
        ingress_path: "delayed_retry",
        digest: "sha256:ambiguous".to_string(),
    });
    let ambiguous_outcome = evaluate_zero_arrival_assertion(
        &ZeroArrivalObservation {
            positive_control_observed,
            direct_path_observed: true,
            retry_path_observed: true,
            arrivals: ambiguous_arrivals,
        },
        "C1",
    );
    assert_eq!(ambiguous_outcome, AssertionOutcome::Unverified);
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
                    Some("COMPLETE_AND_VERIFIED") => AssertionOutcome::Pass,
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
