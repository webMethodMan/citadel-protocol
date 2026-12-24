use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use sakshi_core::provider::MockProvider;
use sakshi_core::types::Mrtd;
use sakshi_core::wimse::{
    AnchorVerificationOutcome, DelegationConstraints, ExposureScopeKey, GlobalStopEvent,
    HardwareAnchorEvidence, HardwareAnchorVerifier, SiliconHardwareAnchor, SoftwareOnlyAnchor,
    TdaPolicy, WimseError,
};
use sakshi_core::SiliconProvider;

use super::*;

const NOW_DEC_31: u64 = 1_798_761_595; // 2026-12-31T23:59:55Z
const NOW_JAN_01: u64 = 1_798_761_605; // 2027-01-01T00:00:05Z

const TDA_ISSUER: &str = "https://tda.tenant-a.example";
const TARGET_URI: &str = "https://payments.example.com/v1/transfers";

fn scopes(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

struct TestKeys {
    tda_kp: Ed25519KeyPair,
    tda_jwk: Jwk,
    holder_kp: Ed25519KeyPair,
    holder_jwk: Jwk,
    holder_jkt: String,
    other_kp: Ed25519KeyPair,
    other_jwk: Jwk,
}

impl TestKeys {
    fn generate() -> Self {
        let rng = SystemRandom::new();

        let tda_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let tda_kp = Ed25519KeyPair::from_pkcs8(tda_pkcs8.as_ref()).unwrap();
        let tda_pk: [u8; 32] = tda_kp.public_key().as_ref().try_into().unwrap();
        let tda_jwk = Jwk::from_ed25519_public_key(Some("tda-key-1".to_string()), &tda_pk);

        let holder_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let holder_kp = Ed25519KeyPair::from_pkcs8(holder_pkcs8.as_ref()).unwrap();
        let holder_pk: [u8; 32] = holder_kp.public_key().as_ref().try_into().unwrap();
        let holder_jwk = Jwk::from_ed25519_public_key(None, &holder_pk);
        let holder_jkt = holder_jwk.thumbprint_s256().unwrap();

        let other_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_kp = Ed25519KeyPair::from_pkcs8(other_pkcs8.as_ref()).unwrap();
        let other_pk: [u8; 32] = other_kp.public_key().as_ref().try_into().unwrap();
        let other_jwk = Jwk::from_ed25519_public_key(None, &other_pk);

        Self {
            tda_kp,
            tda_jwk,
            holder_kp,
            holder_jwk,
            holder_jkt,
            other_kp,
            other_jwk,
        }
    }
}

fn default_anchors(keys: &TestKeys) -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    let mut policy = TdaPolicy::new(TDA_ISSUER, "tenant-a", "tenant-a.example");
    policy
        .allowed_subject_prefixes
        .push("urn:tenant-a:principal:".to_string());
    policy.scope_ceiling = Some(scopes(&[
        "payments:initiate",
        "payments:read",
        "ledger:read",
    ]));
    anchors.register_tda(policy, keys.tda_jwk.clone());
    anchors
}

fn sign_grant(claims: &GrantClaims, kp: &Ed25519KeyPair, kid: Option<&str>) -> DelegationGrant {
    let header = JwsProtectedHeader {
        alg: "EdDSA".to_string(),
        typ: Some("wimse-dt+jwt".to_string()),
        kid: kid.map(ToString::to_string),
        jwk: None,
    };
    let raw = sign_compact_jws_ed25519(&header, claims, kp).unwrap();
    DelegationGrant::new(raw)
}

fn make_dpop(
    kp: &Ed25519KeyPair,
    jwk: &Jwk,
    htm: &str,
    htu: &str,
    iat: u64,
    leaf_raw_token: &str,
) -> String {
    let header = JwsProtectedHeader {
        alg: "EdDSA".to_string(),
        typ: Some("dpop+jwt".to_string()),
        kid: None,
        jwk: Some(jwk.clone()),
    };
    let claims = DpopClaims {
        jti: format!("dpop-{}", iat),
        htm: htm.to_string(),
        htu: htu.to_string(),
        iat,
        ath: Some(compute_ath(leaf_raw_token)),
        nonce: None,
    };
    sign_compact_jws_ed25519(&header, &claims, kp).unwrap()
}

fn root_grant_claims(now: u64) -> GrantClaims {
    GrantClaims {
        iss: TDA_ISSUER.to_string(),
        sub: "urn:tenant-a:principal:alice".to_string(),
        client_id: Some("spiffe://tenant-a.example/agent/orchestrator".to_string()),
        aud: vec![
            TARGET_URI.to_string(),
            "https://ledger.example.com/v1/entries".to_string(),
        ],
        jti: "dt-0".to_string(),
        iat: now - 100,
        nbf: Some(now - 100),
        exp: now + 3_600,
        tenant_id: "tenant-a".to_string(),
        trust_domain: "tenant-a.example".to_string(),
        actor: "spiffe://tenant-a.example/agent/orchestrator".to_string(),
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
            custom_upper_bounds: BTreeMap::new(),
            custom_lower_bounds: BTreeMap::new(),
        },
        aggregate_constraints: BTreeMap::new(),
        cnf: None,
        single_use: true,
    }
}

fn child_grant_claims(
    parent_claims: &GrantClaims,
    parent_grant: &DelegationGrant,
    jti: &str,
    actor: &str,
) -> GrantClaims {
    let mut c = parent_claims.clone();
    c.jti = jti.to_string();
    c.delegator = Some(parent_claims.actor.clone());
    c.actor = actor.to_string();
    c.depth = parent_claims.depth + 1;
    c.parent_hash = Some(encode_parent_hash(&parent_grant.raw_token));
    c.iat = parent_claims.iat + 10;
    c.nbf = Some(parent_claims.effective_nbf() + 10);
    c.exp = parent_claims.exp - 60;
    c
}

fn build_valid_three_hop_chain(keys: &TestKeys, now: u64) -> (DelegationChain, GrantClaims) {
    let c0 = root_grant_claims(now);
    let g0 = sign_grant(&c0, &keys.tda_kp, Some("tda-key-1"));

    let mut c1 = child_grant_claims(&c0, &g0, "dt-1", "spiffe://tenant-a.example/agent/planner");
    c1.aud = vec![TARGET_URI.to_string()];
    c1.scopes = scopes(&["payments:initiate", "payments:read"]);
    c1.resources = Some(scopes(&["acct:1001"]));
    c1.max_depth = 2;
    let g1 = sign_grant(&c1, &keys.tda_kp, Some("tda-key-1"));

    let mut c2 = child_grant_claims(&c1, &g1, "dt-2", "spiffe://tenant-a.example/agent/executor");
    c2.scopes = scopes(&["payments:initiate"]);
    c2.allow_redelegation = false;
    c2.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g2 = sign_grant(&c2, &keys.tda_kp, Some("tda-key-1"));

    (DelegationChain::new(vec![g0, g1, g2]), c2)
}

fn valid_request(keys: &TestKeys, leaf: &DelegationGrant, now: u64, op_id: &str) -> DelegationRequest {
    DelegationRequest {
        http_method: "POST".to_string(),
        target_uri: TARGET_URI.to_string(),
        dpop_proof: Some(make_dpop(
            &keys.holder_kp,
            &keys.holder_jwk,
            "POST",
            TARGET_URI,
            now,
            &leaf.raw_token,
        )),
        operation_id: op_id.to_string(),
        required_scope: Some("payments:initiate".to_string()),
        target_resource_id: Some("acct:1001".to_string()),
        requested_amount: 1_500,
    }
}

#[test]
fn valid_three_hop_delegation_request_succeeds_and_records_software_provenance() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let req = valid_request(&keys, chain.leaf().unwrap(), NOW_DEC_31, "op-1");
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31 - 10);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    let receipt = verify_delegation_request(
        &req,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .expect("valid 3-hop chain with DPoP should verify");

    assert_eq!(receipt.root_sub, "urn:tenant-a:principal:alice");
    assert_eq!(receipt.tenant_id, "tenant-a");
    assert_eq!(receipt.leaf_jti, "dt-2");
    assert_eq!(receipt.operation_id, "op-1");
    assert_eq!(receipt.depth, 2);
    assert_eq!(receipt.dpop_jkt, keys.holder_jkt);
    assert_eq!(receipt.dpop_ath, compute_ath(&chain.leaf().unwrap().raw_token));
    assert_eq!(receipt.status_age_secs, 10);
    assert_eq!(receipt.provenance, ProvenanceKind::Software);
    assert_eq!(
        receipt.jti_state,
        JtiState::InFlight {
            acquired_at_unix: NOW_DEC_31,
            lease_expires_at_unix: NOW_DEC_31 + 300,
        }
    );
}

#[test]
fn es256_grant_and_es256_dpop_verify_end_to_end() {
    let rng = SystemRandom::new();
    let tda_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let tda_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, tda_pkcs8.as_ref(), &rng)
            .unwrap();
    let tda_jwk = Jwk::from_p256_uncompressed_public_key(
        Some("tda-es256".to_string()),
        tda_kp.public_key().as_ref(),
    )
    .unwrap();

    let holder_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let holder_kp = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        holder_pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let holder_jwk =
        Jwk::from_p256_uncompressed_public_key(None, holder_kp.public_key().as_ref()).unwrap();
    let holder_jkt = holder_jwk.thumbprint_s256().unwrap();

    let mut anchors = TrustAnchors::new();
    anchors.register_tda(
        TdaPolicy::new(TDA_ISSUER, "tenant-a", "tenant-a.example"),
        tda_jwk,
    );

    let mut c0 = root_grant_claims(NOW_DEC_31);
    c0.aud = vec![TARGET_URI.to_string()];
    c0.cnf = Some(ConfirmationClaim { jkt: holder_jkt.clone() });

    let g0_header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("wimse-dt+jwt".to_string()),
        kid: Some("tda-es256".to_string()),
        jwk: None,
    };
    let g0_raw = sign_compact_jws_es256(&g0_header, &c0, &tda_kp).unwrap();
    let g0 = DelegationGrant::new(g0_raw.clone());

    let dpop_header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("dpop+jwt".to_string()),
        kid: None,
        jwk: Some(holder_jwk),
    };
    let dpop_claims = DpopClaims {
        jti: "dpop-es256-1".to_string(),
        htm: "POST".to_string(),
        htu: TARGET_URI.to_string(),
        iat: NOW_DEC_31,
        ath: Some(compute_ath(&g0_raw)),
        nonce: None,
    };
    let dpop_proof = sign_compact_jws_es256(&dpop_header, &dpop_claims, &holder_kp).unwrap();

    let req = DelegationRequest {
        http_method: "POST".to_string(),
        target_uri: TARGET_URI.to_string(),
        dpop_proof: Some(dpop_proof),
        operation_id: "op-es256".to_string(),
        required_scope: None,
        target_resource_id: None,
        requested_amount: 100,
    };

    let store = InMemoryJtiStore::new();
    let receipt = verify_delegation_request(
        &req,
        &[g0],
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31),
        &store,
        &SoftwareOnlyAnchor::new(),
        NOW_DEC_31,
    )
    .expect("ES256 grant and DPoP should succeed");
    assert_eq!(receipt.dpop_jkt, holder_jkt);
}

#[test]
fn neg08_untrusted_issuer_or_key_fails_closed_401() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Case 1: Grant signed by untrusted key (other_kp) under trusted issuer
    let mut c0 = root_grant_claims(NOW_DEC_31);
    c0.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g0_wrong_key = sign_grant(&c0, &keys.other_kp, Some("tda-key-1"));
    let req = valid_request(&keys, &g0_wrong_key, NOW_DEC_31, "op-bad-sig");

    let err = verify_delegation_request(
        &req,
        &[g0_wrong_key],
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.outcome_class, OutcomeClass::Policy);
    assert_eq!(err.conformance_code, Some("NEG-08"));

    // Case 2: Untrusted issuer not in trust_anchors.tda_jwks
    let mut c_evil = root_grant_claims(NOW_DEC_31);
    c_evil.iss = "https://rogue-tda.example".to_string();
    c_evil.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g_evil = sign_grant(&c_evil, &keys.tda_kp, Some("tda-key-1"));
    let req2 = valid_request(&keys, &g_evil, NOW_DEC_31, "op-evil-iss");

    let err2 = verify_delegation_request(
        &req2,
        &[g_evil],
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err2.http_status, 401);
    assert_eq!(err2.conformance_code, Some("NEG-08"));
}

#[test]
fn dt0_sub_byte_for_byte_continuity_and_tda_boundary_enforced() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    let c0 = root_grant_claims(NOW_DEC_31);
    let g0 = sign_grant(&c0, &keys.tda_kp, Some("tda-key-1"));

    // Mutate single character case in DT_1.sub ("alice" -> "Alice")
    let mut c1 = child_grant_claims(&c0, &g0, "dt-1", "spiffe://tenant-a.example/agent/exec");
    c1.sub = "urn:tenant-a:principal:Alice".to_string();
    c1.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g1 = sign_grant(&c1, &keys.tda_kp, Some("tda-key-1"));
    let req = valid_request(&keys, &g1, NOW_DEC_31, "op-sub-drift");

    let err = verify_delegation_request(
        &req,
        &[g0, g1],
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.reason_code, "subject_continuity_violation");
    assert_eq!(err.conformance_code, None);
}

#[test]
fn neg09_nbf_and_exp_with_configurable_skew_enforced() {
    let keys = TestKeys::generate();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Token valid for [1000, 2000)
    let mut c0 = root_grant_claims(1_500);
    c0.iat = 1_000;
    c0.nbf = Some(1_000);
    c0.exp = 2_000;
    c0.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g0 = sign_grant(&c0, &keys.tda_kp, Some("tda-key-1"));

    let anchors_no_skew = default_anchors(&keys).with_clock_skew_secs(0);
    let anchors_skew_5 = default_anchors(&keys).with_clock_skew_secs(5);

    // Premature at 999 with 0 skew -> 401 NEG-09
    let req_999 = valid_request(&keys, &g0, 999, "op-999");
    let err_premature = verify_delegation_request(
        &req_999,
        &[g0.clone()],
        &anchors_no_skew,
        &StatusSnapshot::fresh(999),
        &store,
        &anchor,
        999,
    )
    .unwrap_err();
    assert_eq!(err_premature.http_status, 401);
    assert_eq!(err_premature.conformance_code, Some("NEG-09"));
    assert_eq!(err_premature.reason_code, "token_not_yet_valid");

    // Premature at 994 with skew=5 (994 + 5 = 999 < 1000) -> 401 NEG-09
    let req_994 = valid_request(&keys, &g0, 994, "op-994");
    let err_skew_prem = verify_delegation_request(
        &req_994,
        &[g0.clone()],
        &anchors_skew_5,
        &StatusSnapshot::fresh(994),
        &store,
        &anchor,
        994,
    )
    .unwrap_err();
    assert_eq!(err_skew_prem.http_status, 401);
    assert_eq!(err_skew_prem.conformance_code, Some("NEG-09"));

    // Eligible at 995 with skew=5 (995 + 5 == 1000) -> succeeds!
    let req_995 = valid_request(&keys, &g0, 995, "op-995");
    verify_delegation_request(
        &req_995,
        &[g0.clone()],
        &anchors_skew_5,
        &StatusSnapshot::fresh(995),
        &InMemoryJtiStore::new(),
        &anchor,
        995,
    )
    .expect("nbf within clock skew should succeed");

    // Expired at 2000 with 0 skew -> 401 NEG-09
    let req_2000 = valid_request(&keys, &g0, 2_000, "op-2000");
    let err_exp = verify_delegation_request(
        &req_2000,
        &[g0.clone()],
        &anchors_no_skew,
        &StatusSnapshot::fresh(2_000),
        &store,
        &anchor,
        2_000,
    )
    .unwrap_err();
    assert_eq!(err_exp.http_status, 401);
    assert_eq!(err_exp.conformance_code, Some("NEG-09"));
    assert_eq!(err_exp.reason_code, "token_expired");

    // Eligible at 2004 with skew=5 (2004 < 2000 + 5) -> succeeds!
    let req_2004 = valid_request(&keys, &g0, 2_004, "op-2004");
    verify_delegation_request(
        &req_2004,
        &[g0.clone()],
        &anchors_skew_5,
        &StatusSnapshot::fresh(2_004),
        &InMemoryJtiStore::new(),
        &anchor,
        2_004,
    )
    .expect("exp within clock skew should succeed");

    // Expired at 2005 with skew=5 (2005 >= 2000 + 5) -> 401 NEG-09
    let req_2005 = valid_request(&keys, &g0, 2_005, "op-2005");
    let err_exp_skew = verify_delegation_request(
        &req_2005,
        &[g0],
        &anchors_skew_5,
        &StatusSnapshot::fresh(2_005),
        &store,
        &anchor,
        2_005,
    )
    .unwrap_err();
    assert_eq!(err_exp_skew.http_status, 401);
    assert_eq!(err_exp_skew.conformance_code, Some("NEG-09"));
    let _ = snapshot;
}

#[test]
fn neg05_target_uri_not_in_leaf_aud_rejects_403_and_normalizes_uri() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Target URI NOT in leaf aud -> HTTP 403 NEG-05
    let wrong_uri = "https://payments.example.com/v1/admin/drain";
    let mut req = valid_request(&keys, leaf, NOW_DEC_31, "op-wrong-aud");
    req.target_uri = wrong_uri.to_string();
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "POST",
        wrong_uri,
        NOW_DEC_31,
        &leaf.raw_token,
    ));

    let err = verify_delegation_request(
        &req,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 403);
    assert_eq!(err.outcome_class, OutcomeClass::Policy);
    assert_eq!(err.conformance_code, Some("NEG-05"));
    assert_eq!(err.reason_code, "audience_mismatch");
    // Must not have mutated jti store on 403 rejection
    assert_eq!(store.get_state("dt-2"), JtiState::Unseen);

    // Equivalent unnormalized URI (uppercase scheme/host, default :443, dot segment, query)
    // matches normalized htu and leaf aud!
    let mut req_norm = valid_request(&keys, leaf, NOW_DEC_31, "op-norm-uri");
    req_norm.target_uri = "HTTPS://PAYMENTS.EXAMPLE.COM:443/v1/./transfers?dry_run=true".to_string();
    req_norm.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "POST",
        "https://payments.example.com:443/v1/transfers",
        NOW_DEC_31,
        &leaf.raw_token,
    ));
    let receipt = verify_delegation_request(
        &req_norm,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .expect("normalized URI should match leaf aud and DPoP htu");
    assert_eq!(receipt.normalized_target_uri, TARGET_URI);
}

#[test]
fn neg06_and_neg07_dpop_validation_controls() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // 1. Missing DPoP header -> 401 NEG-06
    let mut req = valid_request(&keys, leaf, NOW_DEC_31, "op-dpop-1");
    req.dpop_proof = None;
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));

    // 2. Wrong typ (!= "dpop+jwt") -> 401 NEG-06
    let bad_typ_hdr = JwsProtectedHeader {
        alg: "EdDSA".to_string(),
        typ: Some("jwt".to_string()),
        kid: None,
        jwk: Some(keys.holder_jwk.clone()),
    };
    let dpop_claims = DpopClaims {
        jti: "dpop-bad-typ".to_string(),
        htm: "POST".to_string(),
        htu: TARGET_URI.to_string(),
        iat: NOW_DEC_31,
        ath: Some(compute_ath(&leaf.raw_token)),
        nonce: None,
    };
    req.dpop_proof = Some(sign_compact_jws_ed25519(&bad_typ_hdr, &dpop_claims, &keys.holder_kp).unwrap());
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));

    // 3. Wrong htm -> 401 NEG-06
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "GET",
        TARGET_URI,
        NOW_DEC_31,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));

    // 4. htu with query string (disallowed per RFC 9449 §4.2) -> 401 NEG-06
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "POST",
        "https://payments.example.com/v1/transfers?x=1",
        NOW_DEC_31,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));

    // 5. Stale DPoP iat -> 401 NEG-06
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "POST",
        TARGET_URI,
        NOW_DEC_31 - 61,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));

    // 6. Embedded DPoP JWK containing private key parameter `d` -> 401 NEG-06
    let mut leaked_jwk = keys.holder_jwk.clone();
    leaked_jwk.d = Some(serde_json::Value::String("secret-private-scalar".to_string()));
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &leaked_jwk,
        "POST",
        TARGET_URI,
        NOW_DEC_31,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));
    assert_eq!(err.reason_code, "dpop_private_jwk");

    // 7. Wrong DPoP holder key (jkt != leaf cnf.jkt) -> 401 NEG-06
    req.dpop_proof = Some(make_dpop(
        &keys.other_kp,
        &keys.other_jwk,
        "POST",
        TARGET_URI,
        NOW_DEC_31,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));
    assert_eq!(err.reason_code, "dpop_jkt_mismatch");

    // 7. Wrong ath (e.g., hash of parent token instead of leaf) -> 401 NEG-07
    req.dpop_proof = Some(make_dpop(
        &keys.holder_kp,
        &keys.holder_jwk,
        "POST",
        TARGET_URI,
        NOW_DEC_31,
        &chain.root().unwrap().raw_token,
    ));
    let err = verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-07"));
    assert_eq!(err.reason_code, "dpop_ath_mismatch");
}

#[test]
fn neg11_confirmed_revocation_of_any_hop_rejects_401_without_hop_disclosure() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let req = valid_request(&keys, chain.leaf().unwrap(), NOW_DEC_31, "op-rev");
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    let snap_root = StatusSnapshot::fresh(NOW_DEC_31 - 5).with_revoked("dt-0");
    let snap_mid = StatusSnapshot::fresh(NOW_DEC_31 - 5).with_revoked("dt-1");
    let snap_leaf = StatusSnapshot::fresh(NOW_DEC_31 - 5).with_revoked("dt-2");

    let err_root = verify_delegation_request(&req, &chain, &anchors, &snap_root, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    let err_mid = verify_delegation_request(&req, &chain, &anchors, &snap_mid, &store, &anchor, NOW_DEC_31)
        .unwrap_err();
    let err_leaf = verify_delegation_request(&req, &chain, &anchors, &snap_leaf, &store, &anchor, NOW_DEC_31)
        .unwrap_err();

    for err in [&err_root, &err_mid, &err_leaf] {
        assert_eq!(err.http_status, 401);
        assert_eq!(err.outcome_class, OutcomeClass::Policy);
        assert_eq!(err.reason_code, "revoked");
        assert_eq!(err.conformance_code, Some("NEG-11"));
        assert_eq!(err.www_authenticate, Some(r#"DPoP error="invalid_token""#));
    }

    // Zero hop disclosure: all three errors must be completely indistinguishable.
    assert_eq!(err_root, err_mid);
    assert_eq!(err_mid, err_leaf);
    assert!(!err_root.detail.contains("dt-0"));
    assert!(!err_root.detail.contains("root"));
    assert!(!err_root.detail.contains("leaf"));
}

#[test]
fn neg12_revocation_freshness_boundaries_and_cache_age_immutability() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys).with_max_status_age_secs(300);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let anchor = SoftwareOnlyAnchor::new();

    let resolved_at = NOW_DEC_31 - 300;
    let mut snapshot = StatusSnapshot::fresh(resolved_at);

    // Cache reads and failed refreshes MUST NOT reset resolved_at_unix!
    snapshot.record_cache_read(NOW_DEC_31 - 10);
    snapshot.record_failed_refresh(NOW_DEC_31 - 1);
    assert_eq!(snapshot.resolved_at_unix, resolved_at);

    // Age 299s -> eligible
    let now_299 = resolved_at + 299;
    let req_299 = valid_request(&keys, leaf, now_299, "op-299");
    let receipt_299 = verify_delegation_request(
        &req_299,
        &chain,
        &anchors,
        &snapshot,
        &InMemoryJtiStore::new(),
        &anchor,
        now_299,
    )
    .expect("age 299s must be eligible when max_status_age_secs=300");
    assert_eq!(receipt_299.status_age_secs, 299);

    // Age 300s -> eligible (inclusive upper bound)
    let now_300 = resolved_at + 300;
    let req_300 = valid_request(&keys, leaf, now_300, "op-300");
    let receipt_300 = verify_delegation_request(
        &req_300,
        &chain,
        &anchors,
        &snapshot,
        &InMemoryJtiStore::new(),
        &anchor,
        now_300,
    )
    .expect("age 300s must be eligible when max_status_age_secs=300");
    assert_eq!(receipt_300.status_age_secs, 300);

    // Age 301s -> fail-closed HTTP 503 Availability "revocation_stale" (NEG-12)
    let now_301 = resolved_at + 301;
    let req_301 = valid_request(&keys, leaf, now_301, "op-301");
    let err_301 = verify_delegation_request(
        &req_301,
        &chain,
        &anchors,
        &snapshot,
        &InMemoryJtiStore::new(),
        &anchor,
        now_301,
    )
    .unwrap_err();
    assert_eq!(err_301.http_status, 503);
    assert_eq!(err_301.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_301.reason_code, "revocation_stale");
    assert_eq!(err_301.conformance_code, Some("NEG-12"));

    // Negative age (now_unix < resolved_at_unix) -> fail-closed HTTP 503 (NEG-12)
    let future_snapshot = StatusSnapshot::fresh(NOW_DEC_31 + 1);
    let req_neg = valid_request(&keys, leaf, NOW_DEC_31, "op-neg");
    let err_neg = verify_delegation_request(
        &req_neg,
        &chain,
        &anchors,
        &future_snapshot,
        &InMemoryJtiStore::new(),
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err_neg.http_status, 503);
    assert_eq!(err_neg.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_neg.reason_code, "revocation_stale");
    assert_eq!(err_neg.conformance_code, Some("NEG-12"));

    // Successful refresh DOES advance resolved_at_unix and updates revocations
    let mut revoked = BTreeSet::new();
    revoked.insert("dt-1".to_string());
    snapshot.apply_successful_refresh(now_301, revoked);
    let err_after_refresh = verify_delegation_request(
        &req_301,
        &chain,
        &anchors,
        &snapshot,
        &InMemoryJtiStore::new(),
        &anchor,
        now_301,
    )
    .unwrap_err();
    assert_eq!(err_after_refresh.http_status, 401);
    assert_eq!(err_after_refresh.reason_code, "revoked");
    assert_eq!(err_after_refresh.conformance_code, Some("NEG-11"));
}

#[test]
fn nfr04_error_signaling_hygiene_checks_jti_only_after_signature_and_dpop_jkt() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Admit and commit dt-2
    let req = valid_request(&keys, leaf, NOW_DEC_31, "op-1");
    verify_delegation_request(&req, &chain, &anchors, &snapshot, &store, &anchor, NOW_DEC_31)
        .unwrap();
    store
        .commit("dt-2", NOW_DEC_31 + 2, "sha256:abcd", None)
        .unwrap();

    // Attacker replays committed dt-2 with WRONG DPoP holder key -> MUST get 401 NEG-06, NOT 403 grant-replayed!
    let mut bad_dpop_req = req.clone();
    bad_dpop_req.dpop_proof = Some(make_dpop(
        &keys.other_kp,
        &keys.other_jwk,
        "POST",
        TARGET_URI,
        NOW_DEC_31 + 5,
        &leaf.raw_token,
    ));
    let err = verify_delegation_request(
        &bad_dpop_req,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31 + 5,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(err.conformance_code, Some("NEG-06"));
    assert_ne!(err.error_uri, Some(ERR_GRANT_REPLAYED));

    // Attacker replays committed dt-2 with FORGED signature -> MUST get 401 NEG-08, NOT 403!
    let mut forged_chain = chain.clone();
    let last_idx = forged_chain.grants.len() - 1;
    forged_chain.grants[last_idx].raw_token.push('A');
    let err_forged = verify_delegation_request(
        &req,
        &forged_chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31 + 5,
    )
    .unwrap_err();
    assert_eq!(err_forged.http_status, 401);
    assert_eq!(err_forged.conformance_code, Some("NEG-08"));
}

#[test]
fn neg10a_and_neg10b_in_flight_conflicts_and_reconcile_accepted_to_committed() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // 1. First execution -> Unseen -> InFlight
    let req_op1 = valid_request(&keys, leaf, NOW_DEC_31, "op-1");
    let receipt = verify_delegation_request(
        &req_op1,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap();
    assert!(matches!(receipt.jti_state, JtiState::InFlight { .. }));

    // 2. Retry with SAME operation_id -> HTTP 409 operation-in-flight (NEG-10b)
    let err_same_op = verify_delegation_request(
        &req_op1,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31 + 1,
    )
    .unwrap_err();
    assert_eq!(err_same_op.http_status, 409);
    assert_eq!(err_same_op.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_same_op.error_uri, Some(ERR_OPERATION_IN_FLIGHT));
    assert_eq!(err_same_op.conformance_code, Some("NEG-10b"));

    // 3. New operation_id targeting SAME in-flight single-use action -> HTTP 409 action-in-flight (NEG-10b / NEG-10d)
    let req_op2 = valid_request(&keys, leaf, NOW_DEC_31 + 2, "op-2");
    let err_new_op = verify_delegation_request(
        &req_op2,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31 + 2,
    )
    .unwrap_err();
    assert_eq!(err_new_op.http_status, 409);
    assert_eq!(err_new_op.outcome_class, OutcomeClass::Policy);
    assert_eq!(err_new_op.error_uri, Some(ERR_ACTION_IN_FLIGHT));
    assert_eq!(err_new_op.conformance_code, Some("NEG-10b"));

    // 4. Provider confirms acceptance via reconcile_outcome -> Committed (NEG-10b)
    let reconciled = store
        .reconcile_outcome(
            "dt-2",
            ProviderOutcome::ConfirmedAccepted {
                committed_at_unix: NOW_DEC_31 + 3,
                outcome_digest: "sha256:settled-receipt-01".to_string(),
                settled_amount: Some(1_500),
            },
        )
        .unwrap();
    assert_eq!(
        reconciled,
        ReconciliationStatus::Settled {
            jti: "dt-2".to_string(),
            operation_id: "op-1".to_string(),
            committed_at_unix: NOW_DEC_31 + 3,
            outcome_digest: "sha256:settled-receipt-01".to_string(),
        }
    );

    // Subsequent status lookup by operation_id reports Committed (settled/sent without duplicate execution)
    let status = store.get_by_operation_id("op-1").unwrap();
    assert_eq!(
        status.state,
        JtiState::Committed {
            committed_at_unix: NOW_DEC_31 + 3,
            outcome_digest: "sha256:settled-receipt-01".to_string(),
        }
    );

    // 5. Replaying committed jti -> HTTP 403 grant-replayed (NEG-10a)
    let req_replay = valid_request(&keys, leaf, NOW_DEC_31 + 4, "op-3");
    let err_replay = verify_delegation_request(
        &req_replay,
        &chain,
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31 + 4,
    )
    .unwrap_err();
    assert_eq!(err_replay.http_status, 403);
    assert_eq!(err_replay.outcome_class, OutcomeClass::Policy);
    assert_eq!(err_replay.error_uri, Some(ERR_GRANT_REPLAYED));
    assert_eq!(err_replay.conformance_code, Some("NEG-10a"));
}

#[test]
fn neg10c_lost_response_unconfirmed_stays_ambiguous_and_non_execution_aborts_requiring_fresh_grant() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys).with_default_lease_ttl_secs(60);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Acquire dt-2 at NOW_DEC_31 (lease expires at NOW_DEC_31 + 60)
    let req1 = valid_request(&keys, leaf, NOW_DEC_31, "op-lost");
    verify_delegation_request(
        &req1,
        &chain,
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31),
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap();

    // Provider cannot confirm -> stays InFlight / Ambiguous without guessing
    let res_unconfirmed = store
        .reconcile_outcome(
            "dt-2",
            ProviderOutcome::Unconfirmed {
                checked_at_unix: NOW_DEC_31 + 70,
                reason: "provider 504 gateway timeout".to_string(),
            },
        )
        .unwrap();
    assert!(matches!(
        res_unconfirmed,
        ReconciliationStatus::RemainsUnresolved { .. }
    ));
    let rec = store.get_record("dt-2").unwrap();
    assert!(rec.ambiguous);
    assert!(matches!(rec.state, JtiState::InFlight { .. }));
    assert_eq!(store.unresolved_in_flight().len(), 1);

    // When provider reconciliation is unavailable, retry fails closed 503 reconciliation_unavailable (NEG-10c)
    // and leaves the leaf grant IN_FLIGHT.
    store.set_reconciliation_unavailable(true);
    let req_reconcile_unavail = valid_request(&keys, leaf, NOW_DEC_31 + 74, "op-lost");
    let err_reconcile = verify_delegation_request(
        &req_reconcile_unavail,
        &chain,
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31 + 74),
        &store,
        &anchor,
        NOW_DEC_31 + 74,
    )
    .unwrap_err();
    assert_eq!(err_reconcile.http_status, 503);
    assert_eq!(err_reconcile.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_reconcile.reason_code, "reconciliation_unavailable");
    assert_eq!(err_reconcile.error_uri, Some(ERR_RECONCILIATION_UNAVAILABLE));
    assert_eq!(err_reconcile.conformance_code, Some("NEG-10c"));
    assert!(matches!(store.get_state("dt-2"), JtiState::InFlight { .. }));
    store.set_reconciliation_unavailable(false);

    // Even AFTER lease expiry (now = NOW_DEC_31 + 75 > lease_expires), retry STILL gets 409 (no guessing!)
    let req_after_lease = valid_request(&keys, leaf, NOW_DEC_31 + 75, "op-lost");
    let err_still_open = verify_delegation_request(
        &req_after_lease,
        &chain,
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31 + 75),
        &store,
        &anchor,
        NOW_DEC_31 + 75,
    )
    .unwrap_err();
    assert_eq!(err_still_open.http_status, 409);
    assert_eq!(err_still_open.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_still_open.error_uri, Some(ERR_OPERATION_IN_FLIGHT));

    // Provider later authoritatively confirms non-execution -> Aborted & exposure released
    let res_aborted = store
        .reconcile_outcome(
            "dt-2",
            ProviderOutcome::ConfirmedNonExecution {
                aborted_at_unix: NOW_DEC_31 + 80,
            },
        )
        .unwrap();
    assert_eq!(
        res_aborted,
        ReconciliationStatus::AbortedRequiresFreshGrant {
            jti: "dt-2".to_string(),
            operation_id: "op-lost".to_string(),
            aborted_at_unix: Some(NOW_DEC_31 + 80),
        }
    );
    assert_eq!(store.get_state("dt-2"), JtiState::Aborted);
    assert_eq!(store.unresolved_in_flight().len(), 0);
    let scope = ExposureScopeKey::new("tenant-a", "urn:tenant-a:principal:alice");
    assert_eq!(
        store.effective_monthly_exposure(&scope, NOW_DEC_31 + 80).unwrap(),
        0
    );

    // Reusing the aborted jti fails closed (requires fresh grant/approval -> NEG-10e)
    let req_reuse = valid_request(&keys, leaf, NOW_DEC_31 + 85, "op-fresh");
    let err_aborted = verify_delegation_request(
        &req_reuse,
        &chain,
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31 + 85),
        &store,
        &anchor,
        NOW_DEC_31 + 85,
    )
    .unwrap_err();
    assert_eq!(err_aborted.http_status, 403);
    assert_eq!(err_aborted.reason_code, "grant_aborted");
    assert_eq!(err_aborted.conformance_code, Some("NEG-10e"));
}

#[test]
fn continuous_in_flight_exposure_persists_across_month_rollover_and_global_stop() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    // Grant A opened on 2026-12-31T23:59:55Z reserving 7,000 out of 10,000 monthly ceiling
    let mut c_a = root_grant_claims(NOW_DEC_31);
    c_a.jti = "dt-dec-a".to_string();
    c_a.aud = vec![TARGET_URI.to_string()];
    c_a.constraints.max_spend = Some(10_000);
    c_a.constraints.monthly_exposure_limit = Some(10_000);
    c_a.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g_a = sign_grant(&c_a, &keys.tda_kp, Some("tda-key-1"));
    let mut req_a = valid_request(&keys, &g_a, NOW_DEC_31, "op-dec-a");
    req_a.requested_amount = 7_000;

    verify_delegation_request(
        &req_a,
        &[g_a],
        &anchors,
        &StatusSnapshot::fresh(NOW_DEC_31),
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap();

    // Cross UTC calendar month rollover to 2027-01-01T00:00:05Z:
    // Unreconciled InFlight grant STILL counts 7,000 against Jan 2027 monthly ceiling!
    let scope = ExposureScopeKey::new("tenant-a", "urn:tenant-a:principal:alice");
    assert_eq!(
        store.effective_monthly_exposure(&scope, NOW_JAN_01).unwrap(),
        7_000
    );

    let mut c_b = c_a.clone();
    c_b.jti = "dt-jan-b".to_string();
    let g_b = sign_grant(&c_b, &keys.tda_kp, Some("tda-key-1"));
    let mut req_b = valid_request(&keys, &g_b, NOW_JAN_01, "op-jan-b");
    req_b.requested_amount = 4_000; // 7,000 + 4,000 = 11,000 > 10,000 -> MUST FAIL!

    let err_cap = verify_delegation_request(
        &req_b,
        &[g_b],
        &anchors,
        &StatusSnapshot::fresh(NOW_JAN_01),
        &store,
        &anchor,
        NOW_JAN_01,
    )
    .unwrap_err();
    assert_eq!(err_cap.http_status, 403);
    assert_eq!(err_cap.reason_code, "exposure_limit_exceeded");

    // Trigger global Stop: new grants fail closed, InFlight stays visible as unresolved!
    store.trigger_global_stop(GlobalStopEvent::new("emergency-stop", NOW_JAN_01 + 1, Some(42)));
    assert!(store.is_globally_stopped());
    assert_eq!(store.unresolved_in_flight().len(), 1);
    assert_eq!(store.unresolved_in_flight()[0].jti, "dt-dec-a");

    let mut c_c = c_a.clone();
    c_c.jti = "dt-jan-c".to_string();
    let g_c = sign_grant(&c_c, &keys.tda_kp, Some("tda-key-1"));
    let mut req_c = valid_request(&keys, &g_c, NOW_JAN_01 + 2, "op-jan-c");
    req_c.requested_amount = 1_000;

    let err_stop = verify_delegation_request(
        &req_c,
        &[g_c],
        &anchors,
        &StatusSnapshot::fresh(NOW_JAN_01 + 2),
        &store,
        &anchor,
        NOW_JAN_01 + 2,
    )
    .unwrap_err();
    assert_eq!(err_stop.http_status, 503);
    assert_eq!(err_stop.outcome_class, OutcomeClass::Availability);
    assert_eq!(err_stop.reason_code, "global_stop_active");

    // Reconciliation draining STILL works during global Stop!
    store
        .reconcile_outcome(
            "dt-dec-a",
            ProviderOutcome::ConfirmedNonExecution {
                aborted_at_unix: NOW_JAN_01 + 3,
            },
        )
        .unwrap();
    assert_eq!(store.unresolved_in_flight().len(), 0);
    assert_eq!(
        store.effective_monthly_exposure(&scope, NOW_JAN_01 + 3).unwrap(),
        0
    );
}

#[test]
fn hrot_hook_runs_after_dpop_and_records_hardware_tdx_provenance() {
    struct CountingAnchor {
        calls: Arc<AtomicUsize>,
    }
    impl HardwareAnchorVerifier for CountingAnchor {
        fn supports_hardware_rot(&self) -> bool {
            false
        }
        fn verify_anchor(
            &self,
            _hop: usize,
            _token_digest: &[u8; 32],
            _evidence: Option<&HardwareAnchorEvidence>,
            _require_hardware: bool,
        ) -> Result<AnchorVerificationOutcome, WimseError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(AnchorVerificationOutcome::SoftwareOnly)
        }
    }

    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let leaf = chain.leaf().unwrap();
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);

    // When DPoP fails, hardware_anchor MUST NOT be invoked (runs strictly after DPoP!)
    let calls = Arc::new(AtomicUsize::new(0));
    let spy = CountingAnchor {
        calls: calls.clone(),
    };
    let mut bad_req = valid_request(&keys, leaf, NOW_DEC_31, "op-no-dpop");
    bad_req.dpop_proof = None;
    let err = verify_delegation_request(
        &bad_req,
        &chain,
        &anchors,
        &snapshot,
        &InMemoryJtiStore::new(),
        &spy,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 401);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // With real SiliconHardwareAnchor<MockProvider> and bound evidence -> HardwareTdx provenance!
    let golden_mrtd = [0x42u8; 48];
    let provider = MockProvider::new(golden_mrtd);
    let hw_verifier = SiliconHardwareAnchor::new(provider, Some(Mrtd(golden_mrtd)), 1);

    let mut hw_chain = chain.clone();
    for grant in &mut hw_chain.grants {
        let digest = grant.digest();
        let report = MockProvider::new(golden_mrtd).get_report(digest).unwrap();
        grant.hardware_anchor = Some(HardwareAnchorEvidence {
            measurement: golden_mrtd.to_vec(),
            tcb_svn: 1,
            report: report.to_vec(),
            expected_report_data: digest,
        });
    }

    let anchors_hw = anchors.clone().with_require_hardware_anchor(true);
    let ok_req = valid_request(&keys, hw_chain.leaf().unwrap(), NOW_DEC_31, "op-hw");
    let receipt = verify_delegation_request(
        &ok_req,
        &hw_chain,
        &anchors_hw,
        &snapshot,
        &InMemoryJtiStore::new(),
        &hw_verifier,
        NOW_DEC_31,
    )
    .expect("hardware-anchored chain should verify");
    assert_eq!(receipt.provenance, ProvenanceKind::HardwareTdx);
    assert!(receipt
        .anchor_provenance
        .iter()
        .all(|h| matches!(h, HopAnchorSummary::Hardware { .. })));

    // SoftwareOnlyAnchor when require_hardware_anchor=true -> fails closed 401
    let err_sw = verify_delegation_request(
        &ok_req,
        &hw_chain,
        &anchors_hw,
        &snapshot,
        &InMemoryJtiStore::new(),
        &SoftwareOnlyAnchor::new(),
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err_sw.http_status, 401);
    assert_eq!(err_sw.reason_code, "hardware_anchor_failed");
}

#[test]
fn neg13_max_subtree_fails_closed_503_without_shared_backend_and_enforces_with_shared_backend() {
    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let anchor = SoftwareOnlyAnchor::new();

    // Root grant carries aggregate constraint max_subtree = 3000
    let mut c0 = root_grant_claims(NOW_DEC_31);
    c0.constraints.max_subtree = Some(3_000);
    let g0 = sign_grant(&c0, &keys.tda_kp, Some("tda-key-1"));

    let mut c1a = child_grant_claims(&c0, &g0, "dt-1a", "spiffe://tenant-a.example/agent/sib-a");
    c1a.aud = vec![TARGET_URI.to_string()];
    c1a.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g1a = sign_grant(&c1a, &keys.tda_kp, Some("tda-key-1"));

    let mut c1b = child_grant_claims(&c0, &g0, "dt-1b", "spiffe://tenant-a.example/agent/sib-b");
    c1b.aud = vec![TARGET_URI.to_string()];
    c1b.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g1b = sign_grant(&c1b, &keys.tda_kp, Some("tda-key-1"));

    // 1. Default single-node InMemoryJtiStore lacks shared accounting backend -> HTTP 503 CouldNotVerify NEG-13
    let stateless_store = InMemoryJtiStore::new();
    let mut req_a = valid_request(&keys, &g1a, NOW_DEC_31, "op-sib-a");
    req_a.requested_amount = 2_000;

    let err_neg13 = verify_delegation_request(
        &req_a,
        &[g0.clone(), g1a.clone()],
        &anchors,
        &snapshot,
        &stateless_store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err_neg13.http_status, 503);
    assert_eq!(err_neg13.outcome_class, OutcomeClass::CouldNotVerify);
    assert_eq!(err_neg13.error_uri, Some(ERR_UNENFORCEABLE_CONSTRAINT));
    assert_eq!(err_neg13.conformance_code, Some("NEG-13"));
    assert_eq!(stateless_store.get_state("dt-1a"), JtiState::Unseen);

    // 2. With active shared accounting backend -> sibling A (2000) succeeds, sibling B (1500) exceeds 3000!
    let shared_store = InMemoryJtiStore::new().with_shared_accounting_backend(true);
    verify_delegation_request(
        &req_a,
        &[g0.clone(), g1a],
        &anchors,
        &snapshot,
        &shared_store,
        &anchor,
        NOW_DEC_31,
    )
    .expect("sibling A within max_subtree=3000 should succeed");

    let mut req_b = valid_request(&keys, &g1b, NOW_DEC_31, "op-sib-b");
    req_b.requested_amount = 1_500;
    let err_subtree = verify_delegation_request(
        &req_b,
        &[g0, g1b],
        &anchors,
        &snapshot,
        &shared_store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err_subtree.http_status, 403);
    assert_eq!(err_subtree.reason_code, "subtree_budget_exceeded");
}

#[test]
fn in_memory_jti_store_is_thread_safe_under_concurrent_acquisition() {
    let keys = Arc::new(TestKeys::generate());
    let anchors = Arc::new(default_anchors(&keys));
    let (chain, _) = build_valid_three_hop_chain(&keys, NOW_DEC_31);
    let chain = Arc::new(chain);
    let snapshot = Arc::new(StatusSnapshot::fresh(NOW_DEC_31));
    let store = Arc::new(InMemoryJtiStore::new());

    let mut handles = Vec::new();
    for idx in 0..8 {
        let keys = keys.clone();
        let anchors = anchors.clone();
        let chain = chain.clone();
        let snapshot = snapshot.clone();
        let store = store.clone();
        handles.push(std::thread::spawn(move || {
            let req = valid_request(
                &keys,
                chain.leaf().unwrap(),
                NOW_DEC_31,
                &format!("op-thread-{}", idx),
            );
            verify_delegation_request(
                &req,
                &chain,
                &anchors,
                &snapshot,
                store.as_ref(),
                &SoftwareOnlyAnchor::new(),
                NOW_DEC_31,
            )
        }));
    }

    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => ok_count += 1,
            Err(e) => {
                assert_eq!(e.http_status, 409);
                assert_eq!(e.error_uri, Some(ERR_ACTION_IN_FLIGHT));
                conflict_count += 1;
            }
        }
    }

    assert_eq!(ok_count, 1, "exactly one thread must acquire the single-use jti");
    assert_eq!(conflict_count, 7);
}

#[test]
fn neg01_scope_widening_emits_scope_widened_and_keeps_compat_alias() {
    assert_eq!(ERR_SCOPE_WIDENED, "urn:ietf:params:wimse:error:scope-widened");
    assert_eq!(ERR_SCOPE_ESCALATION, ERR_SCOPE_WIDENED);

    let keys = TestKeys::generate();
    let anchors = default_anchors(&keys);
    let snapshot = StatusSnapshot::fresh(NOW_DEC_31);
    let store = InMemoryJtiStore::new();
    let anchor = SoftwareOnlyAnchor::new();

    let mut c0 = root_grant_claims(NOW_DEC_31);
    c0.scopes = scopes(&["payments:read"]);
    let g0 = sign_grant(&c0, &keys.tda_kp, Some("tda-key-1"));

    let mut c1 = child_grant_claims(&c0, &g0, "dt-1-widen", "spiffe://tenant-a.example/agent/exec");
    c1.scopes = scopes(&["payments:read", "payments:initiate"]);
    c1.cnf = Some(ConfirmationClaim {
        jkt: keys.holder_jkt.clone(),
    });
    let g1 = sign_grant(&c1, &keys.tda_kp, Some("tda-key-1"));
    let req = valid_request(&keys, &g1, NOW_DEC_31, "op-scope-widen");

    let err = verify_delegation_request(
        &req,
        &[g0, g1],
        &anchors,
        &snapshot,
        &store,
        &anchor,
        NOW_DEC_31,
    )
    .unwrap_err();
    assert_eq!(err.http_status, 403);
    assert_eq!(err.outcome_class, OutcomeClass::Policy);
    assert_eq!(err.reason_code, "scope_widened");
    assert_eq!(err.bundle_reason_code(), "scope_widened");
    assert_eq!(err.error_uri, Some(ERR_SCOPE_WIDENED));
    assert_eq!(err.conformance_code, Some("NEG-01"));
}

#[test]
fn dynamic_interop_bundle_loader_parses_38_vectors_and_looks_up_by_id() {
    let bundle = conformance::load_interop_bundle_vectors()
        .expect("bundles/vectors.json must load cleanly");
    assert_eq!(bundle.len(), 38);
    assert!(!bundle.is_empty());

    let neg01 = bundle.get("NEG-01").expect("NEG-01 must exist in bundle");
    assert_eq!(neg01.decision, "DENY");
    assert_eq!(neg01.status, 403);
    assert_eq!(neg01.reason_code.as_deref(), Some("scope_widened"));
    assert_eq!(neg01.payload.expected.outcome_class, "policy");

    let pos01 = bundle.get("POS-01").expect("POS-01 must exist in bundle");
    assert_eq!(pos01.decision, "ALLOW");
    assert_eq!(pos01.status, 200);
    assert_eq!(pos01.reason_code, None);

    let neg22d = bundle.get("NEG-22d").expect("NEG-22d must exist in bundle");
    assert_eq!(neg22d.status, 403);
    assert_eq!(neg22d.reason_code.as_deref(), Some("action_unauthorized"));

    assert!(bundle.get("DOES-NOT-EXIST").is_none());

    // Spot-check bundle_reason_code normalization
    assert_eq!(bundle_reason_code("scope_widened"), "scope_widened");
    assert_eq!(bundle_reason_code("scope_escalation"), "scope_widened");
    assert_eq!(bundle_reason_code("audience_mismatch"), "invalid_audience");
    assert_eq!(bundle_reason_code("dpop_jkt_mismatch"), "invalid_dpop");
    assert_eq!(bundle_reason_code("dpop_ath_mismatch"), "invalid_ath");
    assert_eq!(bundle_reason_code("untrusted_issuer"), "invalid_issuer");
    assert_eq!(bundle_reason_code("chain_integrity_violation"), "invalid_parent_hash");
    assert_eq!(bundle_reason_code("grant_aborted"), "reauth_required");
}

#[test]
fn citadel_policy_map_parses_cleanly_has_no_duplicate_keys_and_matches_bundle_ids() {
    let policy_path = conformance::default_policy_map_path();
    assert!(
        policy_path.exists(),
        "policy map file must exist at {}",
        policy_path.display()
    );

    let policy_map = conformance::load_policy_map()
        .expect("overlays/citadel-policy-map.json must parse cleanly with no duplicate keys");
    let bundle = conformance::load_interop_bundle_vectors()
        .expect("bundles/vectors.json must load cleanly");

    // Verify duplicate JSON object keys are rejected by the parser at any nesting level.
    let dup_reason_json = r#"{
        "schema_version": "1.0",
        "bundle_ref": "conformance/wimse-delegation-interop-01/bundles/vectors.json",
        "reason_code_map": { "audience_mismatch": "invalid_audience", "audience_mismatch": "invalid_dpop" },
        "id_splits": [],
        "deferred_overrides": {}
    }"#;
    let dup_err = conformance::parse_policy_map_json(dup_reason_json)
        .expect_err("duplicate key in reason_code_map must be rejected");
    assert!(
        dup_err.contains("duplicate JSON object key 'audience_mismatch'"),
        "unexpected duplicate-key error message: {}",
        dup_err
    );

    // All previously deferred overrides (NEG-02, NEG-03, NEG-04, NEG-10b, NEG-10c) are resolved.
    assert!(
        policy_map.deferred_overrides.is_empty(),
        "expected zero deferred overrides in citadel-policy-map.json, found {:?}",
        policy_map.deferred_overrides.keys().collect::<Vec<_>>()
    );
    for (id, ovr) in &policy_map.deferred_overrides {
        let bv = bundle.get(id).unwrap_or_else(|| {
            panic!(
                "deferred_overrides entry '{}' does not exist in bundles/vectors.json",
                id
            )
        });
        assert_eq!(
            ovr.status, "deferred",
            "[{}] deferred override status must be 'deferred'",
            id
        );
        assert!(
            !ovr.reason.trim().is_empty(),
            "[{}] deferred override reason must be non-empty",
            id
        );
        assert_eq!(ovr.bundle_expected.decision, bv.payload.expected.decision);
        assert_eq!(ovr.bundle_expected.http_status, bv.payload.expected.http_status);
        assert_eq!(
            ovr.bundle_expected.outcome_class,
            bv.payload.expected.outcome_class
        );
        assert_eq!(ovr.bundle_expected.reason_code, bv.payload.expected.reason_code);
        if let Some(ref sem_id) = ovr.semantic_bundle_id {
            assert!(
                bundle.get(sem_id).is_some(),
                "[{}] semantic_bundle_id '{}' does not exist in bundles/vectors.json",
                id,
                sem_id
            );
        }
    }

    // Every canonical target in reason_code_map must exist in bundles/vectors.json and match bundle_reason_code().
    let canonical_bundle_reasons: BTreeSet<&str> = bundle
        .vectors()
        .iter()
        .filter_map(|v| v.reason_code.as_deref())
        .collect();
    assert!(!policy_map.reason_code_map.is_empty());
    for (granular, canonical) in &policy_map.reason_code_map {
        assert!(
            canonical_bundle_reasons.contains(canonical.as_str()),
            "reason_code_map target '{}' (from '{}') is not a canonical reason_code in bundles/vectors.json",
            canonical,
            granular
        );
        assert_eq!(
            bundle_reason_code(granular),
            canonical.as_str(),
            "bundle_reason_code('{}') must reflect citadel-policy-map.json",
            granular
        );
    }
    assert_eq!(
        bundle_reason_code("unmapped_passthrough_code"),
        "unmapped_passthrough_code"
    );

    // Every bundle ID referenced in id_splits and bundle_only_ids must exist in bundles/vectors.json.
    for split in &policy_map.id_splits {
        for bid in &split.bundle_ids {
            assert!(
                bundle.get(bid).is_some(),
                "[split {}] bundle_id '{}' does not exist in bundles/vectors.json",
                split.id,
                bid
            );
        }
        for pair in &split.parity_pairs {
            assert!(
                bundle.get(&pair.bundle_id).is_some(),
                "[split {}] parity pair bundle_id '{}' does not exist in bundles/vectors.json",
                split.id,
                pair.bundle_id
            );
        }
    }
    for bid in &policy_map.bundle_only_ids {
        assert!(
            bundle.get(bid).is_some(),
            "bundle_only_ids entry '{}' does not exist in bundles/vectors.json",
            bid
        );
    }
}

#[test]
fn interop_source_lock_verifies_bundle_and_rejects_mutation_or_duplicate_ids() {
    let (lock, bundle) = conformance::verify_default_interop_bundle_lock()
        .expect("interop-source.lock must match bundles/vectors.json SHA-256 and vector_count");

    assert_eq!(
        lock.source_repo,
        "webMethodMan/wimse-delegation-interop-profile"
    );
    assert_eq!(lock.bundle_path, conformance::INTEROP_BUNDLE_RELATIVE_PATH);
    assert_eq!(lock.vector_count, 38);
    assert_eq!(bundle.len(), 38);
    assert_eq!(lock.pinned_ref, "draft-01");

    // Mutating vectors.json without updating interop-source.lock MUST fail loudly.
    let bundle_path = conformance::default_interop_bundle_path();
    let mut mutated_bytes = std::fs::read(&bundle_path).expect("read vectors.json bytes");
    mutated_bytes.push(b' ');
    let mutate_err = conformance::verify_interop_bundle_bytes_against_lock(
        &lock,
        &mutated_bytes,
        "mutated-vectors.json",
    )
    .expect_err("mutated bundle bytes must fail SHA-256 lock verification");
    assert!(
        mutate_err.contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {}",
        mutate_err
    );

    // Duplicate vector ID MUST fail loudly even if the lockfile digest matches the mutated bytes.
    let first_vec = bundle.vectors().first().expect("at least one vector");
    let dup_bytes = serde_json::to_vec(&vec![first_vec.clone(), first_vec.clone()])
        .expect("serialize duplicate vector bundle");
    let dup_lock = conformance::InteropSourceLock {
        bundle_sha256: conformance::compute_sha256_hex(&dup_bytes),
        vector_count: 2,
        ..lock.clone()
    };
    let dup_err = conformance::verify_interop_bundle_bytes_against_lock(
        &dup_lock,
        &dup_bytes,
        "duplicate-id-vectors.json",
    )
    .expect_err("duplicate vector IDs must fail loudly");
    assert!(
        dup_err.contains("duplicate vector id"),
        "expected duplicate vector id error, got: {}",
        dup_err
    );

    // Mismatched vector_count MUST fail loudly even if the lockfile digest matches.
    let raw_bytes = std::fs::read(&bundle_path).expect("read vectors.json bytes");
    let wrong_count_lock = conformance::InteropSourceLock {
        vector_count: lock.vector_count + 1,
        ..lock
    };
    let count_err = conformance::verify_interop_bundle_bytes_against_lock(
        &wrong_count_lock,
        &raw_bytes,
        "wrong-count-vectors.json",
    )
    .expect_err("vector_count mismatch must fail loudly");
    assert!(
        count_err.contains("vector_count mismatch"),
        "expected vector_count mismatch error, got: {}",
        count_err
    );
}
