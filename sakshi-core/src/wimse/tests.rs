use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use ed25519_dalek::{Signer, SigningKey};

use crate::provider::MockProvider;
use crate::types::Mrtd;
use crate::SiliconProvider;

use super::*;

const NOW_DEC_31: u64 = 1_798_761_595; // 2026-12-31T23:59:55Z
const NOW_JAN_01: u64 = 1_798_761_605; // 2027-01-01T00:00:05Z

fn scopes(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| String::from(*s)).collect()
}

fn default_registry() -> TdaRegistry {
    let mut reg = TdaRegistry::new();
    let mut policy = TdaPolicy::new(
        "https://tda.tenant-a.example",
        "tenant-a",
        "tenant-a.example",
    );
    policy
        .allowed_subject_prefixes
        .push(String::from("urn:tenant-a:principal:"));
    policy.scope_ceiling = Some(scopes(&[
        "payments:initiate",
        "payments:read",
        "ledger:read",
    ]));
    reg.register(policy);
    reg
}

fn root_claims() -> DelegationClaims {
    DelegationClaims {
        iss: String::from("https://tda.tenant-a.example"),
        sub: String::from("urn:tenant-a:principal:alice"),
        aud: vec![String::from("mcp://payments"), String::from("mcp://ledger")],
        jti: String::from("dt-0"),
        iat: NOW_DEC_31 - 100,
        nbf: Some(NOW_DEC_31 - 100),
        exp: NOW_JAN_01 + 3_600,
        tenant_id: String::from("tenant-a"),
        trust_domain: String::from("tenant-a.example"),
        actor: String::from("spiffe://tenant-a.example/agent/orchestrator"),
        delegator: None,
        depth: 0,
        max_depth: 3,
        allow_redelegation: true,
        parent_hash: None,
        scopes: scopes(&["payments:initiate", "payments:read", "ledger:read"]),
        resources: Some(scopes(&["acct:1001", "acct:1002"])),
        constraints: DelegationConstraints {
            max_spend: Some(5_000),
            max_lifetime_secs: Some(7_200),
            max_subtree: None,
            monthly_exposure_limit: Some(10_000),
            custom_upper_bounds: alloc::collections::BTreeMap::from([(
                String::from("max_retries"),
                5,
            )]),
            custom_lower_bounds: alloc::collections::BTreeMap::from([(
                String::from("min_assurance"),
                2,
            )]),
        },
    }
}

fn child_claims(parent: &DelegationToken, jti: &str, actor: &str) -> DelegationClaims {
    let mut c = parent.claims.clone();
    c.jti = String::from(jti);
    c.delegator = Some(parent.claims.actor.clone());
    c.actor = String::from(actor);
    c.depth = parent.claims.depth + 1;
    c.parent_hash = Some(parent.digest());
    c.iat = parent.claims.iat + 10;
    c.nbf = Some(parent.claims.effective_nbf() + 10);
    c.exp = parent.claims.exp - 60;
    c
}

#[test]
fn valid_three_hop_attenuated_chain_succeeds_software_only() {
    let verifier = WimseChainVerifier::new(default_registry());

    let dt0 = DelegationToken::from_canonical_claims(root_claims());

    let mut c1 = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/planner");
    c1.scopes = scopes(&["payments:initiate", "payments:read"]);
    c1.aud = vec![String::from("mcp://payments")];
    c1.resources = Some(scopes(&["acct:1001"]));
    c1.max_depth = 2;
    c1.constraints.max_spend = Some(4_000);
    c1.constraints
        .custom_upper_bounds
        .insert(String::from("max_retries"), 3);
    c1.constraints
        .custom_lower_bounds
        .insert(String::from("min_assurance"), 3);
    let dt1 = DelegationToken::from_canonical_claims(c1);

    let mut c2 = child_claims(&dt1, "dt-2", "spiffe://tenant-a.example/agent/executor");
    c2.scopes = scopes(&["payments:initiate"]);
    c2.allow_redelegation = false;
    c2.constraints.max_spend = Some(2_500);
    let dt2 = DelegationToken::from_canonical_claims(c2);

    let verified = verifier
        .verify_chain(&[dt0, dt1, dt2], NOW_DEC_31, Some("payments:initiate"))
        .expect("valid 3-hop chain should verify");

    assert_eq!(verified.root_sub, "urn:tenant-a:principal:alice");
    assert_eq!(verified.depth, 2);
    assert_eq!(verified.leaf_jti, "dt-2");
    assert_eq!(
        verified.anchor_outcomes,
        vec![
            AnchorVerificationOutcome::SoftwareOnly,
            AnchorVerificationOutcome::SoftwareOnly,
            AnchorVerificationOutcome::SoftwareOnly,
        ]
    );
}

#[test]
fn dt0_sub_byte_for_byte_continuity_rejects_case_or_byte_mutation() {
    let verifier = WimseChainVerifier::new(default_registry());
    let dt0 = DelegationToken::from_canonical_claims(root_claims());

    let mut c1 = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/worker");
    // Case mutation only — MUST fail strict byte-for-byte continuity.
    c1.sub = String::from("urn:tenant-a:principal:Alice");
    let dt1 = DelegationToken::from_canonical_claims(c1);

    let err = verifier
        .verify_chain(&[dt0, dt1], NOW_DEC_31, None)
        .unwrap_err();
    assert!(matches!(
        err,
        WimseError::SubjectContinuityViolation { hop: 1, .. }
    ));
}

#[test]
fn tda_tenant_and_domain_bounds_enforced() {
    let verifier = WimseChainVerifier::new(default_registry());

    // 1. Untrusted TDA
    let mut bad_iss = root_claims();
    bad_iss.iss = String::from("https://rogue-tda.evil");
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_iss)], NOW_DEC_31, None),
        Err(WimseError::UntrustedTda { hop: 0, .. })
    ));

    // 2. Tenant outside TDA bounds
    let mut bad_tenant = root_claims();
    bad_tenant.tenant_id = String::from("tenant-b");
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_tenant)], NOW_DEC_31, None),
        Err(WimseError::TenantBoundaryViolation { hop: 0, .. })
    ));

    // 3. Trust domain outside TDA bounds
    let mut bad_domain = root_claims();
    bad_domain.trust_domain = String::from("other.example");
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_domain)], NOW_DEC_31, None),
        Err(WimseError::DomainBoundaryViolation { hop: 0, .. })
    ));

    // 4. SPIFFE actor URI outside TDA trust domain bounds
    let mut bad_actor = root_claims();
    bad_actor.actor = String::from("spiffe://rogue.example/agent/hijack");
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_actor)], NOW_DEC_31, None),
        Err(WimseError::DomainBoundaryViolation { hop: 0, .. })
    ));

    // 5. Subject prefix outside TDA bounds
    let mut bad_sub = root_claims();
    bad_sub.sub = String::from("urn:tenant-b:principal:bob");
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_sub)], NOW_DEC_31, None),
        Err(WimseError::SubjectDomainBoundaryViolation { hop: 0, .. })
    ));

    // 6. TDA scope ceiling exceeded
    let mut bad_scope = root_claims();
    bad_scope.scopes.insert(String::from("admin:root"));
    assert!(matches!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_scope)], NOW_DEC_31, None),
        Err(WimseError::TdaScopeCeilingExceeded { hop: 0, .. })
    ));
}

#[test]
fn parent_hash_chain_checks_detect_root_hash_missing_and_tampering() {
    let verifier = WimseChainVerifier::new(default_registry());

    // Root with parent_hash -> rejected
    let mut bad_root = root_claims();
    bad_root.parent_hash = Some([0x11; 32]);
    assert_eq!(
        verifier.verify_chain(&[DelegationToken::from_canonical_claims(bad_root)], NOW_DEC_31, None),
        Err(WimseError::RootHasParentHash)
    );

    // Child missing parent_hash -> rejected
    let dt0 = DelegationToken::from_canonical_claims(root_claims());
    let mut missing = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    missing.parent_hash = None;
    assert_eq!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(missing)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::MissingParentHash { hop: 1 })
    );

    // Tampered parent raw_bytes breaks child's parent_hash -> rejected
    let dt1 = DelegationToken::from_canonical_claims(child_claims(
        &dt0,
        "dt-1",
        "spiffe://tenant-a.example/agent/w1",
    ));
    let mut tampered_dt0 = dt0.clone();
    tampered_dt0.raw_bytes.push(0x00);
    assert!(matches!(
        verifier.verify_chain(&[tampered_dt0, dt1], NOW_DEC_31, None),
        Err(WimseError::ParentHashMismatch { hop: 1, .. })
    ));
}

#[test]
fn monotonic_attenuation_rejects_all_escalations() {
    let verifier = WimseChainVerifier::new(default_registry());
    let dt0 = DelegationToken::from_canonical_claims(root_claims());

    // Scope escalation
    let mut c = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    c.scopes = scopes(&["payments:read"]);
    let mut c_esc = c.clone();
    // Wait: root has ledger:read, test against a child with narrower scope first
    let dt1 = DelegationToken::from_canonical_claims(c);
    let mut c2 = child_claims(&dt1, "dt-2", "spiffe://tenant-a.example/agent/w2");
    c2.scopes.insert(String::from("payments:initiate")); // dt1 did not have this!
    assert!(matches!(
        verifier.verify_chain(
            &[dt0.clone(), dt1.clone(), DelegationToken::from_canonical_claims(c2)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::ScopeEscalation { hop: 2, .. })
    ));

    // Expiration escalation
    c_esc.exp = dt0.claims.exp + 1;
    assert!(matches!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(c_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::ExpirationEscalation { hop: 1, .. })
    ));

    // Not-before backdating
    let mut nbf_esc = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    nbf_esc.nbf = Some(dt0.claims.effective_nbf() - 1);
    assert!(matches!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(nbf_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::NotBeforeEscalation { hop: 1, .. })
    ));

    // Resource widening (Some -> None)
    let mut res_esc = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    res_esc.resources = None;
    assert_eq!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(res_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::ResourceEscalation { hop: 1 })
    );

    // Numeric max_spend increase
    let mut spend_esc = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    spend_esc.constraints.max_spend = Some(5_001);
    assert!(matches!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(spend_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::ConstraintEscalation { hop: 1, .. })
    ));

    // Numeric custom lower bound decrease
    let mut lower_esc = child_claims(&dt0, "dt-1", "spiffe://tenant-a.example/agent/w1");
    lower_esc
        .constraints
        .custom_lower_bounds
        .insert(String::from("min_assurance"), 1);
    assert!(matches!(
        verifier.verify_chain(
            &[dt0.clone(), DelegationToken::from_canonical_claims(lower_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::ConstraintEscalation { hop: 1, .. })
    ));
}

#[test]
fn max_depth_and_allow_redelegation_enforced() {
    let verifier = WimseChainVerifier::new(default_registry());

    // allow_redelegation = false on DT_0 blocks DT_1 even though max_depth == 3
    let mut r = root_claims();
    r.allow_redelegation = false;
    let dt0 = DelegationToken::from_canonical_claims(r);
    assert!(verifier
        .verify_chain(&[dt0.clone()], NOW_DEC_31, None)
        .is_ok());

    let dt1 = DelegationToken::from_canonical_claims(child_claims(
        &dt0,
        "dt-1",
        "spiffe://tenant-a.example/agent/w1",
    ));
    assert_eq!(
        verifier.verify_chain(&[dt0, dt1], NOW_DEC_31, None),
        Err(WimseError::RedelegationForbidden { hop: 1 })
    );

    // max_depth = 1 allows DT_0 -> DT_1, rejects DT_2
    let mut r_depth = root_claims();
    r_depth.max_depth = 1;
    let dt0 = DelegationToken::from_canonical_claims(r_depth);
    let dt1 = DelegationToken::from_canonical_claims(child_claims(
        &dt0,
        "dt-1",
        "spiffe://tenant-a.example/agent/w1",
    ));
    assert!(verifier
        .verify_chain(&[dt0.clone(), dt1.clone()], NOW_DEC_31, None)
        .is_ok());

    let dt2 = DelegationToken::from_canonical_claims(child_claims(
        &dt1,
        "dt-2",
        "spiffe://tenant-a.example/agent/w2",
    ));
    assert_eq!(
        verifier.verify_chain(&[dt0.clone(), dt1.clone(), dt2], NOW_DEC_31, None),
        Err(WimseError::MaxDepthExceeded {
            hop: 2,
            depth: 2,
            max_depth: 1,
        })
    );

    // Child escalating max_depth > parent.max_depth is rejected
    let mut c_esc = child_claims(&dt0, "dt-1-esc", "spiffe://tenant-a.example/agent/w1");
    c_esc.max_depth = 2;
    assert_eq!(
        verifier.verify_chain(
            &[dt0, DelegationToken::from_canonical_claims(c_esc)],
            NOW_DEC_31,
            None
        ),
        Err(WimseError::MaxDepthEscalation {
            hop: 1,
            parent_max_depth: 1,
            child_max_depth: 2,
        })
    );
}

#[test]
fn trait_gated_hardware_anchor_software_default_vs_silicon_provider() {
    // 1. Default SoftwareOnlyAnchor fails closed when hardware anchor is required by policy.
    let mut reg = default_registry();
    let mut policy = reg.get("https://tda.tenant-a.example").unwrap().clone();
    policy.require_hardware_anchor = true;
    reg.register(policy);

    let sw_verifier = WimseChainVerifier::new(reg.clone());
    assert!(!sw_verifier.hardware_verifier().supports_hardware_rot());
    let dt0 = DelegationToken::from_canonical_claims(root_claims());
    assert_eq!(
        sw_verifier.verify_chain(&[dt0.clone()], NOW_DEC_31, None),
        Err(WimseError::HardwareAnchorRequired { hop: 0 })
    );

    // 2. SiliconHardwareAnchor backed by MockProvider succeeds with valid bound report.
    let golden_mrtd = [0x42u8; 48];
    let provider = MockProvider::new(golden_mrtd);
    let digest = dt0.digest();
    let report = provider.get_report(digest).unwrap();
    let anchored_dt0 = dt0.clone().with_hardware_anchor(HardwareAnchorEvidence {
        measurement: golden_mrtd.to_vec(),
        tcb_svn: 1,
        report: report.to_vec(),
        expected_report_data: digest,
    });

    let hw_anchor = SiliconHardwareAnchor::new(provider, Some(Mrtd(golden_mrtd)), 1);
    let hw_verifier = WimseChainVerifier::with_hardware_verifier(
        reg.clone(),
        VerifierConfig::default(),
        hw_anchor,
    );
    assert!(hw_verifier.hardware_verifier().supports_hardware_rot());

    let verified = hw_verifier
        .verify_chain(&[anchored_dt0.clone()], NOW_DEC_31, None)
        .expect("hardware-anchored hop should verify");
    assert_eq!(
        verified.anchor_outcomes,
        vec![AnchorVerificationOutcome::HardwareAttested {
            vendor: "Citadel Simulated Silicon",
            measurement: golden_mrtd,
            tcb_svn: 1,
        }]
    );

    // 3. Wrong MRTD fails closed.
    let wrong_anchor =
        SiliconHardwareAnchor::new(MockProvider::new([0x99u8; 48]), Some(Mrtd(golden_mrtd)), 1);
    let wrong_verifier = WimseChainVerifier::with_hardware_verifier(
        reg,
        VerifierConfig::default(),
        wrong_anchor,
    );
    assert_eq!(
        wrong_verifier.verify_chain(&[anchored_dt0], NOW_DEC_31, None),
        Err(WimseError::HardwareAnchorVerificationFailed {
            hop: 0,
            reason: HardwareFailureReason::MeasurementMismatch,
        })
    );
}

#[cfg(feature = "hardware-rot")]
#[test]
fn tdx_hardware_anchor_verifies_intel_tdreport_layout_behind_hardware_rot() {
    let mut reg = default_registry();
    let mut policy = reg.get("https://tda.tenant-a.example").unwrap().clone();
    policy.require_hardware_anchor = true;
    reg.register(policy);

    let golden_mrtd = [0x7Au8; 48];
    let tcb_svn: u16 = 3;
    let dt0 = DelegationToken::from_canonical_claims(root_claims());
    let digest = dt0.digest();

    // Build synthetic 1024-byte Intel TDX TDREPORT with standard field offsets:
    // - reportdata: 128..160
    // - MRTD: 384..432
    // - TCB_SVN: 512..514 (little-endian)
    let mut tdreport = [0u8; 1024];
    tdreport[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 32].copy_from_slice(&digest);
    tdreport[384..432].copy_from_slice(&golden_mrtd);
    tdreport[512..514].copy_from_slice(&tcb_svn.to_le_bytes());

    let anchored = dt0.with_hardware_anchor(HardwareAnchorEvidence {
        measurement: golden_mrtd.to_vec(),
        tcb_svn,
        report: tdreport.to_vec(),
        expected_report_data: digest,
    });

    let tdx_verifier = WimseChainVerifier::with_hardware_verifier(
        reg,
        VerifierConfig::default(),
        TdxHardwareAnchor::new(Some(Mrtd(golden_mrtd)), 2),
    );
    let res = tdx_verifier
        .verify_chain(&[anchored], NOW_DEC_31, None)
        .expect("TDX hardware anchor should verify valid TDREPORT");
    assert_eq!(
        res.anchor_outcomes,
        vec![AnchorVerificationOutcome::HardwareAttested {
            vendor: "Intel TDX (Hardware)",
            measurement: golden_mrtd,
            tcb_svn: 3,
        }]
    );
}

#[test]
fn neg13_max_subtree_fails_closed_stateless_and_enforces_siblings_statefully() {
    let verifier = WimseChainVerifier::new(default_registry());

    let mut r = root_claims();
    r.constraints.max_subtree = Some(10_000);
    r.constraints.max_spend = Some(8_000);
    r.constraints.monthly_exposure_limit = None;
    let dt0 = DelegationToken::from_canonical_claims(r);

    let mut c_a = child_claims(&dt0, "dt-1-branch-a", "spiffe://tenant-a.example/agent/a");
    c_a.constraints.max_subtree = Some(8_000);
    let dt1_a = DelegationToken::from_canonical_claims(c_a);

    let mut c_b = child_claims(&dt0, "dt-1-branch-b", "spiffe://tenant-a.example/agent/b");
    c_b.constraints.max_subtree = Some(8_000);
    let dt1_b = DelegationToken::from_canonical_claims(c_b);

    // 1. Stateless verify_chain MUST fail closed with NEG-13.
    let err = verifier
        .verify_chain(&[dt0.clone(), dt1_a.clone()], NOW_DEC_31, None)
        .unwrap_err();
    assert_eq!(
        err,
        WimseError::Neg13UnsupportedMaxSubtree {
            hop: 0,
            limit: 10_000
        }
    );
    assert_eq!(err.conformance_code(), Some("NEG-13"));

    // 2. verify_and_admit without tracker ALSO fails closed with NEG-13.
    let err2 = verifier
        .verify_and_admit(
            &[dt0.clone(), dt1_a.clone()],
            NOW_DEC_31,
            "op-stateless",
            1_000,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err2.conformance_code(), Some("NEG-13"));

    // 3. Stateful tracker enforces aggregate max_subtree across parallel sibling branches.
    let mut tracker = ExposureTracker::new();
    verifier
        .verify_and_admit(
            &[dt0.clone(), dt1_a.clone()],
            NOW_DEC_31,
            "op-a-1",
            6_000,
            None,
            Some(&mut tracker),
        )
        .expect("branch A 6_000 within 10_000 root subtree ceiling");

    // Sibling branch B requesting 5_000 breaches DT_0's 10_000 max_subtree (6_000 + 5_000 > 10_000).
    let err_b = verifier
        .verify_and_admit(
            &[dt0.clone(), dt1_b.clone()],
            NOW_DEC_31,
            "op-b-over",
            5_000,
            None,
            Some(&mut tracker),
        )
        .unwrap_err();
    assert_eq!(
        err_b,
        WimseError::SubtreeBudgetExceeded {
            hop: 0,
            ancestor_jti: String::from("dt-0"),
            limit: 10_000,
            current_exposure: 6_000,
            requested: 5_000,
        }
    );

    // Sibling branch B requesting 4_000 fits exactly (6_000 + 4_000 == 10_000).
    verifier
        .verify_and_admit(
            &[dt0.clone(), dt1_b.clone()],
            NOW_DEC_31,
            "op-b-exact",
            4_000,
            None,
            Some(&mut tracker),
        )
        .expect("branch B 4_000 fits exact remaining subtree ceiling");

    // Branch A settles for 3_500 (actual < reserved 6_000) -> remaining subtree headroom is 2_500.
    tracker.settle("op-a-1", 3_500, NOW_DEC_31 + 1).unwrap();
    assert_eq!(tracker.effective_subtree_exposure("dt-0").unwrap(), 7_500);

    verifier
        .verify_and_admit(
            &[dt0, dt1_b],
            NOW_DEC_31 + 2,
            "op-b-followup",
            2_500,
            None,
            Some(&mut tracker),
        )
        .expect("reclaimed headroom after partial settlement should be reusable");
}

#[test]
fn year_month_utc_boundaries_and_leap_year() {
    assert_eq!(
        YearMonth::from_unix_secs(0),
        YearMonth {
            year: 1970,
            month: 1
        }
    );
    assert_eq!(
        YearMonth::from_unix_secs(1_798_761_599), // 2026-12-31T23:59:59Z
        YearMonth {
            year: 2026,
            month: 12
        }
    );
    assert_eq!(
        YearMonth::from_unix_secs(1_798_761_600), // 2027-01-01T00:00:00Z
        YearMonth {
            year: 2027,
            month: 1
        }
    );
    // 2028 is a leap year: 2028-02-29T12:00:00Z = 1_835_438_400
    assert_eq!(
        YearMonth::from_unix_secs(1_835_438_400),
        YearMonth {
            year: 2028,
            month: 2
        }
    );
    // 2028-03-01T00:00:00Z = 1_835_481_600
    assert_eq!(
        YearMonth::from_unix_secs(1_835_481_600),
        YearMonth {
            year: 2028,
            month: 3
        }
    );
}

#[test]
fn continuous_in_flight_exposure_persists_across_month_rollover_and_global_stop() {
    let verifier = WimseChainVerifier::new(default_registry());
    let mut r = root_claims();
    r.constraints.max_spend = Some(10_000);
    r.constraints.monthly_exposure_limit = Some(10_000);
    let dt0 = DelegationToken::from_canonical_claims(r);

    let scope = ExposureScopeKey::new("tenant-a", "urn:tenant-a:principal:alice");
    let mut tracker = ExposureTracker::new();

    // 1. Open IN_FLIGHT exposure of 7_000 just before midnight on Dec 31, 2026.
    let admitted = verifier
        .verify_and_admit(
            &[dt0.clone()],
            NOW_DEC_31,
            "op-dec-in-flight",
            7_000,
            Some("payments:initiate"),
            Some(&mut tracker),
        )
        .expect("initial Dec reservation should succeed");
    assert_eq!(
        admitted.reservation.as_ref().unwrap().opened_month,
        YearMonth {
            year: 2026,
            month: 12
        }
    );
    assert_eq!(
        tracker.effective_monthly_exposure(&scope, NOW_DEC_31).unwrap(),
        7_000
    );

    // 2. Trigger a global Stop event before month rollover.
    tracker.trigger_global_stop(GlobalStopEvent::new(
        "emergency-circuit-breaker",
        NOW_DEC_31 + 2,
        Some(42),
    ));
    assert!(tracker.is_globally_stopped());

    // Any new reservation fails closed immediately while stopped.
    let stop_err = verifier
        .verify_and_admit(
            &[dt0.clone()],
            NOW_DEC_31 + 3,
            "op-blocked-by-stop",
            1_000,
            None,
            Some(&mut tracker),
        )
        .unwrap_err();
    assert!(matches!(stop_err, WimseError::GlobalStopActive { .. }));

    // 3. Cross UTC month rollover into January 2027 WHILE still stopped:
    // IN_FLIGHT exposure MUST remain continuously tracked (7_000, NOT reset to 0).
    assert_eq!(tracker.in_flight_for_scope(&scope).unwrap(), 7_000);
    assert_eq!(
        tracker.effective_monthly_exposure(&scope, NOW_JAN_01).unwrap(),
        7_000
    );
    assert!(matches!(
        verifier.verify_and_admit(
            &[dt0.clone()],
            NOW_JAN_01,
            "op-still-stopped-jan",
            1_000,
            None,
            Some(&mut tracker),
        ),
        Err(WimseError::GlobalStopActive { .. })
    ));

    // 4. Resume from global Stop in January 2027:
    // Pre-stop Dec IN_FLIGHT (7_000) MUST still count against January's 10_000 monthly ceiling!
    tracker.resume_from_global_stop();
    assert!(!tracker.is_globally_stopped());

    let rollover_err = verifier
        .verify_and_admit(
            &[dt0.clone()],
            NOW_JAN_01 + 1,
            "op-jan-overflow",
            3_500,
            None,
            Some(&mut tracker),
        )
        .unwrap_err();
    assert_eq!(
        rollover_err,
        WimseError::MonthlyExposureExceeded {
            limit: 10_000,
            current_exposure: 7_000,
            requested: 3_500,
            month: YearMonth {
                year: 2027,
                month: 1
            },
        }
    );

    // Remaining headroom (3_000) IS admitted in January.
    verifier
        .verify_and_admit(
            &[dt0],
            NOW_JAN_01 + 2,
            "op-jan-within-headroom",
            3_000,
            None,
            Some(&mut tracker),
        )
        .expect("3_000 fits remaining headroom alongside carried-over 7_000 IN_FLIGHT");
    assert_eq!(
        tracker.effective_monthly_exposure(&scope, NOW_JAN_01 + 2).unwrap(),
        10_000
    );
    assert_eq!(tracker.in_flight_count(), 2);

    // 5. Trigger a second global Stop and verify operators can still settle & release (drain)
    // active IN_FLIGHT exposure while new admissions remain blocked.
    tracker.trigger_global_stop(GlobalStopEvent::new(
        "scheduled-drain",
        NOW_JAN_01 + 10,
        Some(43),
    ));
    assert_eq!(tracker.stop_history().len(), 2);

    let settled = tracker
        .settle("op-dec-in-flight", 6_500, NOW_JAN_01 + 15)
        .expect("settlement of pre-existing IN_FLIGHT must work during global Stop");
    assert_eq!(
        settled.status,
        ExposureStatus::Settled {
            settled_amount: 6_500,
            settled_at: NOW_JAN_01 + 15,
            settled_month: YearMonth {
                year: 2027,
                month: 1
            },
        }
    );

    let released = tracker
        .release("op-jan-within-headroom", NOW_JAN_01 + 20)
        .expect("release of pre-existing IN_FLIGHT must work during global Stop");
    assert_eq!(
        released.status,
        ExposureStatus::Released {
            released_at: NOW_JAN_01 + 20
        }
    );

    assert_eq!(tracker.in_flight_count(), 0);
    assert_eq!(tracker.total_in_flight().unwrap(), 0);
    assert_eq!(
        tracker.settled_in_month(
            &scope,
            YearMonth {
                year: 2027,
                month: 1
            }
        ),
        6_500
    );
    assert_eq!(
        tracker.settled_in_month(
            &scope,
            YearMonth {
                year: 2026,
                month: 12
            }
        ),
        0
    );
}

#[test]
fn ed25519_tda_signature_verification_and_cross_hop_tenant_continuity() {
    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut reg = TdaRegistry::new();
    let mut policy = TdaPolicy::new(
        "https://tda.tenant-a.example",
        "tenant-a",
        "tenant-a.example",
    );
    policy.allowed_tenants.insert(String::from("tenant-b"));
    policy.verifying_key = Some(verifying_key);
    reg.register(policy);

    let verifier = WimseChainVerifier::new(reg);

    let dt0_unsigned = DelegationToken::from_canonical_claims(root_claims());
    // Missing signature fails closed when TDA pins a verifying key.
    assert_eq!(
        verifier.verify_chain(&[dt0_unsigned.clone()], NOW_DEC_31, None),
        Err(WimseError::InvalidSignature { hop: 0 })
    );

    let sig0 = signing_key.sign(&dt0_unsigned.raw_bytes).to_bytes();
    let dt0 = dt0_unsigned.with_signature(sig0);
    assert!(verifier
        .verify_chain(&[dt0.clone()], NOW_DEC_31, None)
        .is_ok());

    // Cross-hop tenant jump fails TenantContinuityViolation even when TDA allows both tenants.
    let mut c1 = child_claims(&dt0, "dt-1-jump", "spiffe://tenant-a.example/agent/w1");
    c1.tenant_id = String::from("tenant-b");
    let dt1_unsigned = DelegationToken::from_canonical_claims(c1);
    let sig1 = signing_key.sign(&dt1_unsigned.raw_bytes).to_bytes();
    let dt1 = dt1_unsigned.with_signature(sig1);

    assert!(matches!(
        verifier.verify_chain(&[dt0, dt1], NOW_DEC_31, None),
        Err(WimseError::TenantContinuityViolation { hop: 1, .. })
    ));
}
