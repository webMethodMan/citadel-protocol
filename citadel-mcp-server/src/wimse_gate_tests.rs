use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use citadel_a2a_connector::{A2AConnector, AuditOutcomeClass, Decision};
use citadel_verifier::wimse::{
    compute_ath, encode_parent_hash, sign_compact_jws_ed25519, sign_compact_jws_es256,
    AcquireJtiRequest, ConfirmationClaim, DpopClaims, GrantClaims, InMemoryJtiStore, JtiState,
    JtiStateStore, Jwk, JwsProtectedHeader, StatusSnapshot, ERR_ACTION_IN_FLIGHT,
    ERR_AUDIENCE_MISMATCH, ERR_BROKEN_CHAIN, ERR_DEPTH_EXCEEDED, ERR_DPOP_ATH_MISMATCH,
    ERR_GRANT_EXPIRED, ERR_GRANT_REPLAYED, ERR_GRANT_REVOKED, ERR_HARDWARE_ANCHOR_FAILED,
    ERR_INVALID_DPOP_PROOF, ERR_OPERATION_IN_FLIGHT, ERR_RECONCILIATION_UNAVAILABLE,
    ERR_REDELEGATION_DISALLOWED, ERR_REVOCATION_STALE, ERR_SCOPE_ESCALATION,
    ERR_SUBJECT_CONTINUITY, ERR_UNENFORCEABLE_CONSTRAINT, ERR_UNTRUSTED_ISSUER,
};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use sakshi_core::provider::MockProvider;
use sakshi_core::wimse::{
    compute_token_hash, DelegationConstraints, ExposureScopeKey, HardwareAnchorEvidence,
};
use sakshi_core::{
    DeterministicAirlock, Error, EvidenceError, Pramana, PramanaProvider, PramanaRepository,
    Sha3_256Hasher, SiliconProvider, SovereignEvent,
};
use tokio::net::TcpListener;

use crate::lang::en_us::EnglishLanguagePack;
use crate::mcp::{create_ephemeral_mtls_cert, McpTranslator};
use crate::policy::{CitadelConfig, JsonFilePolicy, RoutingMode, ToolPolicy, WimseTrustAnchorConfig};
use crate::transport::sse::build_router;
use crate::wimse_gate::{
    InMemoryAuditSink, ProblemDetails, ProtectedResourceMetadata, WimseGateState,
    MCP_PROTOCOL_VERSION_2026_07_28, PROBLEM_JSON_CONTENT_TYPE,
};
use crate::{AppState, ThresholdComparator};

const NOW: u64 = 1_780_000_000;
const TDA_ISSUER: &str = "https://tda.citadel.example";
const TENANT_ID: &str = "tenant-acme";
const TRUST_DOMAIN: &str = "citadel.example";
const ROOT_SUB: &str = "user:alice@acme.example";
const ACTOR_ROOT: &str = "spiffe://citadel.example/agent/orchestrator";
const ACTOR_LEAF: &str = "spiffe://citadel.example/agent/executor";

struct TestPramanaProvider;

#[async_trait]
impl PramanaProvider for TestPramanaProvider {
    async fn verify_pramana(&self, _id: &str, _p: &Pramana) -> Result<(), Error> {
        Ok(())
    }
    async fn notarize_pramana(&self, _p: &Pramana) -> Result<u64, Error> {
        Ok(42)
    }
    async fn verify_sakshi_integrity(&self, _m: &[u8; 48]) -> Result<(), Error> {
        Ok(())
    }
}

#[derive(Default)]
struct RecordingEvidenceRepo {
    events: Mutex<Vec<SovereignEvent>>,
}

impl RecordingEvidenceRepo {
    fn recorded(&self) -> Vec<SovereignEvent> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl PramanaRepository for RecordingEvidenceRepo {
    async fn append_evidence(&self, event: SovereignEvent) -> Result<u64, EvidenceError> {
        let mut guard = self.events.lock().unwrap();
        guard.push(event);
        Ok(guard.len() as u64)
    }
}

struct TestKeys {
    tda_es256: EcdsaKeyPair,
    tda_es256_jwk: Jwk,
    tda_ed25519: Ed25519KeyPair,
    tda_ed25519_jwk: Jwk,
    holder_es256: EcdsaKeyPair,
    holder_es256_jwk: Jwk,
    holder_es256_jkt: String,
    rogue_ed25519: Ed25519KeyPair,
}

impl TestKeys {
    fn generate() -> Self {
        let rng = SystemRandom::new();

        let tda_es256_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let tda_es256 = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            tda_es256_pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let tda_es256_jwk = Jwk::from_p256_uncompressed_public_key(
            Some("tda-es256-1".to_string()),
            tda_es256.public_key().as_ref(),
        )
        .unwrap();

        let tda_ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let tda_ed25519 = Ed25519KeyPair::from_pkcs8(tda_ed_pkcs8.as_ref()).unwrap();
        let tda_ed_pk: [u8; 32] = tda_ed25519.public_key().as_ref().try_into().unwrap();
        let tda_ed25519_jwk =
            Jwk::from_ed25519_public_key(Some("tda-ed-1".to_string()), &tda_ed_pk);

        let holder_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let holder_es256 = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            holder_pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let holder_es256_jwk = Jwk::from_p256_uncompressed_public_key(
            None,
            holder_es256.public_key().as_ref(),
        )
        .unwrap();
        let holder_es256_jkt = holder_es256_jwk.thumbprint_s256().unwrap();

        let rogue_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let rogue_ed25519 = Ed25519KeyPair::from_pkcs8(rogue_pkcs8.as_ref()).unwrap();

        Self {
            tda_es256,
            tda_es256_jwk,
            tda_ed25519,
            tda_ed25519_jwk,
            holder_es256,
            holder_es256_jwk,
            holder_es256_jkt,
            rogue_ed25519,
        }
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn sign_es256_grant(claims: &GrantClaims, kp: &EcdsaKeyPair, kid: &str) -> String {
    let header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("wimse-delegation+jwt".to_string()),
        kid: Some(kid.to_string()),
        jwk: None,
    };
    sign_compact_jws_es256(&header, claims, kp).unwrap()
}

fn sign_ed25519_grant(claims: &GrantClaims, kp: &Ed25519KeyPair, kid: &str) -> String {
    let header = JwsProtectedHeader {
        alg: "EdDSA".to_string(),
        typ: Some("wimse-delegation+jwt".to_string()),
        kid: Some(kid.to_string()),
        jwk: None,
    };
    sign_compact_jws_ed25519(&header, claims, kp).unwrap()
}

fn sign_es256_dpop(
    kp: &EcdsaKeyPair,
    jwk: &Jwk,
    htm: &str,
    htu: &str,
    leaf_token: &str,
    iat: u64,
    jti: &str,
) -> String {
    let header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("dpop+jwt".to_string()),
        kid: None,
        jwk: Some(jwk.clone()),
    };
    let claims = DpopClaims {
        jti: jti.to_string(),
        htm: htm.to_string(),
        htu: htu.to_string(),
        iat,
        ath: Some(compute_ath(leaf_token)),
        nonce: None,
    };
    sign_compact_jws_es256(&header, &claims, kp).unwrap()
}

fn build_test_config(
    keys: &TestKeys,
    resource_uri: &str,
    single_use_tools: BTreeSet<String>,
    require_hardware_rot: bool,
) -> CitadelConfig {
    let mut authorized_tools = HashMap::new();
    authorized_tools.insert(
        "attest".to_string(),
        ToolPolicy {
            hash: "bcc7930764b9b7a8b9bbd0161b568e869466d0c4efaee8006a56f3e8e6d82b69".to_string(),
            mode: RoutingMode::Notary,
            target_url: None,
        },
    );

    CitadelConfig {
        environment: "test".to_string(),
        provider: Some("mock".to_string()),
        golden_mrtd: Some(hex::encode([0x0du8; 48])),
        allowed_mrtds: vec![hex::encode([0x0du8; 48])],
        authorized_tools,
        a2a_url: None,
        spiffe_id: Some("spiffe://citadel.example/gateway/primary".to_string()),
        ve_threshold: Some(0.90),
        hiero_topic_id: None,
        hiero_vault_topic_id: None,
        hiero_gov_topic_id: None,
        resource_context: None,
        identity_context: None,
        wimse_trust_anchors: vec![WimseTrustAnchorConfig {
            issuer: TDA_ISSUER.to_string(),
            allowed_tenants: set(&[TENANT_ID]),
            allowed_trust_domains: set(&[TRUST_DOMAIN]),
            allowed_subject_prefixes: vec!["user:".to_string()],
            scope_ceiling: Some(set(&["tools:attest", "tools:read", "tools:write"])),
            max_chain_depth: Some(3),
            require_hardware_anchor: false,
            jwks: vec![keys.tda_es256_jwk.clone(), keys.tda_ed25519_jwk.clone()],
        }],
        max_status_age_secs: 300,
        clock_skew_secs: 15,
        single_use_tools,
        require_hardware_rot,
        dpop_max_age_secs: 60,
        default_lease_ttl_secs: 300,
        wimse_resource_uri: Some(resource_uri.to_string()),
    }
}

struct TestServer {
    base_url: String,
    resource_uri: String,
    state: Arc<AppState>,
    audit_sink: Arc<InMemoryAuditSink>,
    evidence_repo: Arc<RecordingEvidenceRepo>,
    jti_store: Arc<InMemoryJtiStore>,
}

async fn spawn_test_server(
    keys: &TestKeys,
    single_use_tools: BTreeSet<String>,
    require_hardware_rot: bool,
) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{}", addr);
    let resource_uri = format!("{}/mcp", base_url);

    let config = build_test_config(keys, &resource_uri, single_use_tools, require_hardware_rot);
    config.validate().unwrap();

    let audit_sink = Arc::new(InMemoryAuditSink::new());
    let evidence_repo = Arc::new(RecordingEvidenceRepo::default());
    let jti_store = Arc::new(InMemoryJtiStore::new());

    let mut gate = WimseGateState::from_config(&config);
    gate.jti_store = jti_store.clone();
    gate.audit_sink = Some(audit_sink.clone());
    gate.set_clock_override(Some(NOW));
    gate.update_status_snapshot(StatusSnapshot::fresh(NOW));

    let (identity_pem, cert_hash, spiffe_id) = create_ephemeral_mtls_cert().unwrap();
    let state = Arc::new(AppState {
        connector: Box::new(TestPramanaProvider),
        silicon: Box::new(MockProvider::new([0x0du8; 48])),
        hasher: Box::new(Sha3_256Hasher),
        translator: Box::new(McpTranslator),
        policy_engine: Box::new(DeterministicAirlock),
        comparator: Box::new(ThresholdComparator),
        evidence_repo: evidence_repo.clone(),
        lang_pack: Arc::new(EnglishLanguagePack),
        http_client: reqwest::Client::new(),
        token: tokio_util::sync::CancellationToken::new(),
        config,
        logic_mode: RoutingMode::Notary,
        ve_threshold: 0.90,
        telemetry_public_key: [0u8; 32],
        verbose: false,
        identity_pem,
        cert_hash,
        spiffe_id,
        wimse_gate: Arc::new(gate),
    });

    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    TestServer {
        base_url,
        resource_uri,
        state,
        audit_sink,
        evidence_repo,
        jti_store,
    }
}

fn valid_mcp_body(tool_name: &str, op_id: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "tool_name": tool_name,
            "telemetry": {
                "v_e_decay": 0.98,
                "authority_id": "tda-citadel",
                "integrity_hash": hex::encode([0x11u8; 32]),
                "signature": hex::encode([0x22u8; 64])
            },
            "arguments": {
                "operation_id": op_id
            }
        },
        "id": 1
    })
}

fn make_root_claims(resource_uri: &str, jti: &str) -> GrantClaims {
    GrantClaims {
        iss: TDA_ISSUER.to_string(),
        sub: ROOT_SUB.to_string(),
        client_id: Some(ACTOR_ROOT.to_string()),
        aud: vec![resource_uri.to_string()],
        jti: jti.to_string(),
        iat: NOW - 60,
        nbf: Some(NOW - 60),
        exp: NOW + 600,
        tenant_id: TENANT_ID.to_string(),
        trust_domain: TRUST_DOMAIN.to_string(),
        actor: ACTOR_ROOT.to_string(),
        delegator: None,
        depth: 0,
        max_depth: 2,
        allow_redelegation: true,
        parent_hash: None,
        scopes: set(&["tools:attest", "tools:read"]),
        resources: None,
        constraints: DelegationConstraints::default(),
        aggregate_constraints: Default::default(),
        cnf: None,
        single_use: true,
    }
}

fn make_leaf_claims(
    root_raw: &str,
    resource_uri: &str,
    jti: &str,
    jkt: &str,
    single_use: bool,
) -> GrantClaims {
    GrantClaims {
        iss: TDA_ISSUER.to_string(),
        sub: ROOT_SUB.to_string(),
        client_id: None,
        aud: vec![resource_uri.to_string()],
        jti: jti.to_string(),
        iat: NOW - 30,
        nbf: Some(NOW - 30),
        exp: NOW + 300,
        tenant_id: TENANT_ID.to_string(),
        trust_domain: TRUST_DOMAIN.to_string(),
        actor: ACTOR_LEAF.to_string(),
        delegator: Some(ACTOR_ROOT.to_string()),
        depth: 1,
        max_depth: 2,
        allow_redelegation: false,
        parent_hash: Some(encode_parent_hash(root_raw)),
        scopes: set(&["tools:attest"]),
        resources: None,
        constraints: DelegationConstraints::default(),
        aggregate_constraints: Default::default(),
        cnf: Some(ConfirmationClaim {
            jkt: jkt.to_string(),
        }),
        single_use,
    }
}

#[test]
fn existing_workspace_policy_json_parses_backward_compatibly() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let workspace_policy_path = format!("{}/../policy.json", manifest_dir);
    let policy = JsonFilePolicy::load_from_disk(&workspace_policy_path)
        .expect("existing workspace policy.json must parse without changes");

    assert!(!policy.config.has_wimse_trust_anchors());
    assert!(!policy.config.require_hardware_rot);
    assert_eq!(policy.config.max_status_age_secs, 300);
    assert_eq!(policy.config.clock_skew_secs, 0);
    assert!(policy.config.single_use_tools.is_empty());
}

#[test]
fn extended_wimse_policy_json_parses_and_rejects_private_key_jwk() {
    let keys = TestKeys::generate();
    let policy_json = serde_json::json!({
        "environment": "staging",
        "provider": "mock",
        "allowed_mrtds": [],
        "authorized_tools": {},
        "wimse_trust_anchors": [{
            "issuer": TDA_ISSUER,
            "allowed_tenants": [TENANT_ID],
            "allowed_trust_domains": [TRUST_DOMAIN],
            "jwks": [keys.tda_es256_jwk]
        }],
        "max_status_age_secs": 120,
        "clock_skew_secs": 10,
        "single_use_tools": ["wire_transfer", "attest"],
        "require_hardware_rot": true
    });

    let cfg: CitadelConfig = serde_json::from_value(policy_json).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.max_status_age_secs, 120);
    assert_eq!(cfg.clock_skew_secs, 10);
    assert!(cfg.require_hardware_rot);
    assert!(cfg.is_single_use_tool("wire_transfer"));
    let anchors = cfg.build_wimse_trust_anchors().unwrap();
    assert!(anchors.require_hardware_anchor);
    assert_eq!(anchors.clock_skew_secs, 10);
    assert_eq!(anchors.max_status_age_secs, 120);

    // Private key material in JWK must fail closed
    let mut bad_jwk = keys.tda_es256_jwk.clone();
    bad_jwk.d = Some(serde_json::json!("super-secret-private-scalar"));
    let bad_policy_json = serde_json::json!({
        "environment": "staging",
        "allowed_mrtds": [],
        "authorized_tools": {},
        "wimse_trust_anchors": [{
            "issuer": TDA_ISSUER,
            "allowed_tenants": [TENANT_ID],
            "allowed_trust_domains": [TRUST_DOMAIN],
            "jwks": [bad_jwk]
        }]
    });
    let bad_cfg: CitadelConfig = serde_json::from_value(bad_policy_json).unwrap();
    assert!(bad_cfg.validate().is_err());
}

#[tokio::test]
async fn rfc9728_protected_resource_metadata_endpoints_aligned_with_mcp_2026_07_28() {
    let keys = TestKeys::generate();
    let srv = spawn_test_server(&keys, BTreeSet::new(), false).await;
    let client = reqwest::Client::new();

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = client
            .get(format!("{}{}", srv.base_url, path))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let meta: ProtectedResourceMetadata = resp.json().await.unwrap();
        assert_eq!(meta.resource, srv.resource_uri);
        assert_eq!(meta.authorization_servers, vec![TDA_ISSUER.to_string()]);
        assert!(meta
            .dpop_signing_alg_values_supported
            .contains(&"ES256".to_string()));
        assert!(meta.dpop_bound_access_tokens_required);
        assert_eq!(meta.mcp_protocol_version, MCP_PROTOCOL_VERSION_2026_07_28);
    }
}

#[tokio::test]
async fn allow_executes_tool_commits_jti_with_sha256_digest_and_emits_audit_and_pramana() {
    let keys = TestKeys::generate();
    let srv = spawn_test_server(&keys, BTreeSet::new(), false).await;
    let client = reqwest::Client::new();

    let root_claims = make_root_claims(&srv.resource_uri, "jti-root-allow-1");
    // Root signed with EdDSA, leaf signed with ES256 — exercises multi-algorithm TDA JWKS verification
    let root_raw = sign_ed25519_grant(&root_claims, &keys.tda_ed25519, "tda-ed-1");
    let expected_parent_hash = encode_parent_hash(&root_raw);

    let leaf_claims = make_leaf_claims(
        &root_raw,
        &srv.resource_uri,
        "jti-leaf-allow-1",
        &keys.holder_es256_jkt,
        true,
    );
    let leaf_raw = sign_es256_grant(&leaf_claims, &keys.tda_es256, "tda-es256-1");
    let dpop = sign_es256_dpop(
        &keys.holder_es256,
        &keys.holder_es256_jwk,
        "POST",
        &srv.resource_uri,
        &leaf_raw,
        NOW,
        "dpop-allow-1",
    );

    let chain_hdr = serde_json::to_string(&vec![&root_raw, &leaf_raw]).unwrap();
    let resp = client
        .post(&srv.resource_uri)
        .header("Authorization", format!("DPoP {}", leaf_raw))
        .header("X-WIMSE-Delegation-Chain", chain_hdr)
        .header("DPoP", dpop)
        .header("X-Operation-Id", "op-allow-1")
        .json(&valid_mcp_body("attest", "op-allow-1"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let corr_id = resp
        .headers()
        .get("x-citadel-correlation-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body_bytes = resp.bytes().await.unwrap();
    let expected_digest = hex::encode(compute_token_hash(&body_bytes));

    let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(body_json.get("error").is_none());
    assert!(body_json.get("provenance").is_some());

    // Verify atomic jti transition to Committed with exact SHA-256 response digest
    match srv.jti_store.get_state("jti-leaf-allow-1") {
        JtiState::Committed {
            committed_at_unix,
            outcome_digest,
        } => {
            assert_eq!(committed_at_unix, NOW);
            assert_eq!(outcome_digest, expected_digest);
        }
        other => panic!("expected Committed jti state, got {:?}", other),
    }

    // Verify Section 4 structured JSON audit event
    let audits = srv.audit_sink.events();
    assert_eq!(audits.len(), 1);
    let ev = &audits[0];
    assert_eq!(ev.decision, Decision::Allow);
    assert_eq!(ev.outcome_class, AuditOutcomeClass::Allow);
    assert_eq!(ev.reason_code, "allow");
    assert_eq!(ev.http_status, 200);
    assert_eq!(ev.correlation_id, corr_id);
    assert_eq!(ev.jti_chain, vec!["jti-root-allow-1", "jti-leaf-allow-1"]);
    assert_eq!(ev.parent_hashes, vec![None, Some(expected_parent_hash)]);
    assert_eq!(ev.leaf_cnf_jkt.as_deref(), Some(keys.holder_es256_jkt.as_str()));
    assert_eq!(ev.iss.as_deref(), Some(TDA_ISSUER));
    assert_eq!(ev.response_digest.as_deref(), Some(expected_digest.as_str()));
    assert_eq!(
        ev.hardware_provenance
            .as_ref()
            .map(|p| p.provenance_kind.as_str()),
        Some("software")
    );

    // Verify compatibility with Hedera PramanaRepository and citadel-a2a-connector
    let recorded_ledger_events = srv.evidence_repo.recorded();
    assert!(!recorded_ledger_events.is_empty());
    let a2a = A2AConnector {
        peer_url: "127.0.0.1:50051".to_string(),
        spiffe_id: "spiffe://citadel.example/gateway/primary".to_string(),
        silicon: Box::new(MockProvider::new([0x0du8; 48])),
    };
    let (_seq, sov) = a2a.notarize_wimse_audit(ev, 0.98).await.unwrap();
    assert_eq!(sov.sankalpa_hash, ev.digest_sha256());
}

#[tokio::test]
async fn single_use_tools_policy_aborts_on_pre_commit_failure_and_blocks_reuse() {
    let keys = TestKeys::generate();
    let srv = spawn_test_server(&keys, set(&["Unauthorized_Single_Use_Tool"]), false).await;
    let client = reqwest::Client::new();

    // Grant sets single_use: false, but policy single_use_tools forces single-use enforcement
    let root_claims = make_root_claims(&srv.resource_uri, "jti-root-abort");
    let root_raw = sign_es256_grant(&root_claims, &keys.tda_es256, "tda-es256-1");
    let leaf_claims = make_leaf_claims(
        &root_raw,
        &srv.resource_uri,
        "jti-leaf-abort",
        &keys.holder_es256_jkt,
        false,
    );
    let leaf_raw = sign_es256_grant(&leaf_claims, &keys.tda_es256, "tda-es256-1");
    let dpop1 = sign_es256_dpop(
        &keys.holder_es256,
        &keys.holder_es256_jwk,
        "POST",
        &srv.resource_uri,
        &leaf_raw,
        NOW,
        "dpop-abort-1",
    );

    let chain_hdr = serde_json::to_string(&vec![&root_raw, &leaf_raw]).unwrap();
    let resp1 = client
        .post(&srv.resource_uri)
        .header("Authorization", format!("DPoP {}", leaf_raw))
        .header("X-WIMSE-Delegation-Chain", &chain_hdr)
        .header("DPoP", dpop1)
        .header("X-Operation-Id", "op-abort-1")
        .json(&valid_mcp_body("Unauthorized_Single_Use_Tool", "op-abort-1"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp1.status(), 200);
    let body1: serde_json::Value = resp1.json().await.unwrap();
    assert_eq!(body1["error"]["code"], -32001);

    // Pre-commit policy refusal must atomically transition jti to Aborted
    assert_eq!(srv.jti_store.get_state("jti-leaf-abort"), JtiState::Aborted);

    // Reusing the aborted grant must fail with NEG-10e (403 grant-replayed / reauth_required)
    let dpop2 = sign_es256_dpop(
        &keys.holder_es256,
        &keys.holder_es256_jwk,
        "POST",
        &srv.resource_uri,
        &leaf_raw,
        NOW,
        "dpop-abort-2",
    );
    let resp2 = client
        .post(&srv.resource_uri)
        .header("Authorization", format!("DPoP {}", leaf_raw))
        .header("X-WIMSE-Delegation-Chain", &chain_hdr)
        .header("DPoP", dpop2)
        .header("X-Operation-Id", "op-abort-2")
        .json(&valid_mcp_body("attest", "op-abort-2"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp2.status(), 403);
    assert_eq!(
        resp2.headers().get("content-type").unwrap().to_str().unwrap(),
        PROBLEM_JSON_CONTENT_TYPE
    );
    let prob: ProblemDetails = resp2.json().await.unwrap();
    assert_eq!(prob.problem_type, ERR_GRANT_REPLAYED);
    assert_eq!(prob.conformance_code.as_deref(), Some("NEG-10e"));
}

#[tokio::test]
async fn negative_conformance_neg01_through_neg13_problem_json_challenges_and_audit() {
    let keys = TestKeys::generate();
    let srv = spawn_test_server(&keys, BTreeSet::new(), false).await;
    let client = reqwest::Client::new();

    let send_req = |root: &str, leaf: &str, dpop: Option<String>, op_id: &str| {
        let chain_hdr = serde_json::to_string(&vec![root, leaf]).unwrap();
        let mut req = client
            .post(&srv.resource_uri)
            .header("Authorization", format!("DPoP {}", leaf))
            .header("X-WIMSE-Delegation-Chain", chain_hdr)
            .header("X-Operation-Id", op_id)
            .json(&valid_mcp_body("attest", op_id));
        if let Some(d) = dpop {
            req = req.header("DPoP", d);
        }
        req.send()
    };

    // Helper for 401 RFC 9449 + RFC 9728 WWW-Authenticate assertions
    let assert_401_challenge = |headers: &reqwest::header::HeaderMap, expected_prefix: &str| {
        let www = headers
            .get("www-authenticate")
            .expect("HTTP 401 must emit WWW-Authenticate")
            .to_str()
            .unwrap();
        assert!(
            www.starts_with(expected_prefix),
            "expected WWW-Authenticate starting with '{}', got '{}'",
            expected_prefix,
            www
        );
        assert!(
            www.contains("ES256"),
            "WWW-Authenticate must advertise ES256 in algs: {}",
            www
        );
        assert!(
            www.contains("resource_metadata="),
            "WWW-Authenticate must include RFC 9728 resource_metadata: {}",
            www
        );
    };

    // NEG-01: Scope escalation across hops -> 403 urn:ietf:params:wimse:error:scope-escalation
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg01-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg01-l", &keys.holder_es256_jkt, true);
        leaf_c.scopes = set(&["tools:attest", "tools:write"]); // escalated beyond root
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg01");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg01").await.unwrap();
        assert_eq!(resp.status(), 403);
        assert_eq!(resp.headers().get("content-type").unwrap(), PROBLEM_JSON_CONTENT_TYPE);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_SCOPE_ESCALATION);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-01"));
        assert_eq!(p.decision, Decision::Deny);
    }

    // NEG-02: Broken parent_hash link -> 403 urn:ietf:params:wimse:error:broken-chain
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg02-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg02-l", &keys.holder_es256_jkt, true);
        leaf_c.parent_hash = Some(hex::encode([0xAAu8; 32]));
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg02");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg02").await.unwrap();
        assert_eq!(resp.status(), 403);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_BROKEN_CHAIN);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-02"));
    }

    // NEG-03: Depth limit exceeded (depth > max_depth) -> 403 urn:ietf:params:wimse:error:depth-exceeded
    {
        let mut root_c = make_root_claims(&srv.resource_uri, "jti-neg03-r");
        root_c.max_depth = 0;
        root_c.allow_redelegation = true;
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg03-l", &keys.holder_es256_jkt, true);
        leaf_c.max_depth = 0;
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg03");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg03").await.unwrap();
        assert_eq!(resp.status(), 403);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_DEPTH_EXCEEDED);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-03"));
    }

    // NEG-04: Redelegation disallowed -> 403 urn:ietf:params:wimse:error:redelegation-disallowed
    {
        let mut root_c = make_root_claims(&srv.resource_uri, "jti-neg04-r");
        root_c.allow_redelegation = false;
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg04-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg04");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg04").await.unwrap();
        assert_eq!(resp.status(), 403);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_REDELEGATION_DISALLOWED);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-04"));
    }

    // Citadel extension: DT_0.sub continuity violation -> 401 urn:ietf:params:wimse:error:subject-continuity-violation
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-subcont-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-subcont-l", &keys.holder_es256_jkt, true);
        leaf_c.sub = "user:bob@acme.example".to_string();
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-subcont");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-subcont").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_token""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_SUBJECT_CONTINUITY);
        assert_eq!(p.conformance_code, None);
    }

    // NEG-05: Audience mismatch -> 403 urn:ietf:params:wimse:error:audience-mismatch
    {
        let mut root_c = make_root_claims("https://other.example/mcp", "jti-neg05-r");
        root_c.aud = vec!["https://other.example/mcp".to_string()];
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, "https://other.example/mcp", "jti-neg05-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg05");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg05").await.unwrap();
        assert_eq!(resp.status(), 403);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_AUDIENCE_MISMATCH);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-05"));
    }

    // NEG-06: Missing DPoP proof -> 401 urn:ietf:params:wimse:error:invalid-dpop-proof
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg06-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg06-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let resp = send_req(&root_raw, &leaf_raw, None, "op-neg06").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_dpop_proof""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_INVALID_DPOP_PROOF);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-06"));
    }

    // NEG-07: DPoP ath mismatch -> 401 urn:ietf:params:wimse:error:dpop-ath-mismatch
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg07-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg07-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, "wrong-token", NOW, "d-neg07");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg07").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_dpop_proof""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_DPOP_ATH_MISMATCH);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-07"));
    }

    // NEG-08: Forged / untrusted signature -> 401 urn:ietf:params:wimse:error:untrusted-issuer
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg08-r");
        let root_raw = sign_ed25519_grant(&root_c, &keys.rogue_ed25519, "rogue-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg08-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg08");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg08").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_token""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_UNTRUSTED_ISSUER);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-08"));
    }

    // NEG-09: Expired grant beyond clock_skew_secs -> 401 urn:ietf:params:wimse:error:grant-expired
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg09-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg09-l", &keys.holder_es256_jkt, true);
        leaf_c.iat = NOW - 120;
        leaf_c.nbf = Some(NOW - 120);
        leaf_c.exp = NOW - 20; // beyond clock_skew_secs = 15
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg09");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg09").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_token""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_GRANT_EXPIRED);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-09"));
    }

    // NEG-10a: Replayed committed single-use grant -> 403 urn:ietf:params:wimse:error:grant-replayed
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg10a-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg10a-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop1 = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-10a-1");
        let resp_ok = send_req(&root_raw, &leaf_raw, Some(dpop1), "op-10a-1").await.unwrap();
        assert_eq!(resp_ok.status(), 200);

        let dpop2 = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-10a-2");
        let resp_replay = send_req(&root_raw, &leaf_raw, Some(dpop2), "op-10a-2").await.unwrap();
        assert_eq!(resp_replay.status(), 403);
        let p: ProblemDetails = resp_replay.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_GRANT_REPLAYED);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-10a"));
    }

    // NEG-10b: Concurrent in-flight single-use grant (same op -> operation-in-flight; new op -> action-in-flight) -> 409 HOLD_AMBIGUOUS
    {
        let root_c = make_root_claims(&srv.resource_uri, "jti-neg10b-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg10b-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");

        // Pre-acquire InFlight lease to deterministically simulate concurrent execution
        srv.jti_store
            .acquire_single_use(AcquireJtiRequest {
                jti: "jti-neg10b-l".to_string(),
                operation_id: "op-10b-orig".to_string(),
                now_unix: NOW,
                lease_ttl_secs: 300,
                scope_key: ExposureScopeKey::new(TENANT_ID, ROOT_SUB),
                ancestor_jtis: vec!["jti-neg10b-r".to_string(), "jti-neg10b-l".to_string()],
                requested_amount: 0,
                monthly_limit: None,
                subtree_ceilings: Vec::new(),
            })
            .unwrap();

        let dpop_same = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-10b-1");
        let resp_same = send_req(&root_raw, &leaf_raw, Some(dpop_same), "op-10b-orig").await.unwrap();
        assert_eq!(resp_same.status(), 409);
        let p_same: ProblemDetails = resp_same.json().await.unwrap();
        assert_eq!(p_same.problem_type, ERR_OPERATION_IN_FLIGHT);
        assert_eq!(p_same.conformance_code.as_deref(), Some("NEG-10b"));
        assert_eq!(p_same.decision, Decision::HoldAmbiguous);
        assert_eq!(p_same.outcome_class, AuditOutcomeClass::Availability);

        let dpop_new = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-10b-2");
        let resp_new = send_req(&root_raw, &leaf_raw, Some(dpop_new), "op-10b-other").await.unwrap();
        assert_eq!(resp_new.status(), 409);
        let p_new: ProblemDetails = resp_new.json().await.unwrap();
        assert_eq!(p_new.problem_type, ERR_ACTION_IN_FLIGHT);
        assert_eq!(p_new.conformance_code.as_deref(), Some("NEG-10b"));
        assert_eq!(p_new.decision, Decision::HoldAmbiguous);
        assert_eq!(p_new.outcome_class, AuditOutcomeClass::Policy);

        // NEG-10c: Reconciliation unavailable while IN_FLIGHT -> 503 FAIL_CLOSED / availability
        srv.jti_store.set_reconciliation_unavailable(true);
        let dpop_10c = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-10c-1");
        let resp_10c = send_req(&root_raw, &leaf_raw, Some(dpop_10c), "op-10b-orig").await.unwrap();
        assert_eq!(resp_10c.status(), 503);
        let p_10c: ProblemDetails = resp_10c.json().await.unwrap();
        assert_eq!(p_10c.problem_type, ERR_RECONCILIATION_UNAVAILABLE);
        assert_eq!(p_10c.conformance_code.as_deref(), Some("NEG-10c"));
        assert_eq!(p_10c.decision, Decision::FailClosed);
        assert_eq!(p_10c.outcome_class, AuditOutcomeClass::Availability);
        srv.jti_store.set_reconciliation_unavailable(false);
    }

    // NEG-11: Confirmed revocation of root hop -> 401 urn:ietf:params:wimse:error:grant-revoked + RFC 9449/9728 WWW-Authenticate + hop-opaque detail
    {
        srv.state
            .wimse_gate
            .update_status_snapshot(StatusSnapshot::fresh(NOW).with_revoked("jti-neg11-r"));

        let root_c = make_root_claims(&srv.resource_uri, "jti-neg11-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg11-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg11");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg11").await.unwrap();
        assert_eq!(resp.status(), 401);
        assert_eq!(resp.headers().get("content-type").unwrap(), PROBLEM_JSON_CONTENT_TYPE);
        assert_401_challenge(resp.headers(), r#"DPoP error="invalid_token""#);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_GRANT_REVOKED);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-11"));
        assert!(!p.detail.contains("jti-neg11-r"), "NEG-11 detail must remain hop-opaque");
    }

    // NEG-12: Stale revocation snapshot (> max_status_age_secs) -> 503 FAIL_CLOSED / availability
    {
        srv.state
            .wimse_gate
            .update_status_snapshot(StatusSnapshot::fresh(NOW - 301));

        let root_c = make_root_claims(&srv.resource_uri, "jti-neg12-r");
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg12-l", &keys.holder_es256_jkt, true);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg12");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg12").await.unwrap();
        assert_eq!(resp.status(), 503);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_REVOCATION_STALE);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-12"));
        assert_eq!(p.decision, Decision::FailClosed);
        assert_eq!(p.outcome_class, AuditOutcomeClass::Availability);

        // Restore fresh snapshot for NEG-13
        srv.state
            .wimse_gate
            .update_status_snapshot(StatusSnapshot::fresh(NOW));
    }

    // NEG-13: max_subtree without shared accounting backend -> 503 FAIL_CLOSED / could_not_verify
    {
        let mut root_c = make_root_claims(&srv.resource_uri, "jti-neg13-r");
        root_c.constraints.max_subtree = Some(10_000);
        let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
        let mut leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-neg13-l", &keys.holder_es256_jkt, true);
        leaf_c.constraints.max_subtree = Some(5_000);
        let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
        let dpop = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-neg13");
        let resp = send_req(&root_raw, &leaf_raw, Some(dpop), "op-neg13").await.unwrap();
        assert_eq!(resp.status(), 503);
        let p: ProblemDetails = resp.json().await.unwrap();
        assert_eq!(p.problem_type, ERR_UNENFORCEABLE_CONSTRAINT);
        assert_eq!(p.conformance_code.as_deref(), Some("NEG-13"));
        assert_eq!(p.decision, Decision::FailClosed);
        assert_eq!(p.outcome_class, AuditOutcomeClass::CouldNotVerify);
    }

    // Verify audit events cover all 4 decision codes (ALLOW, DENY, HOLD_AMBIGUOUS, FAIL_CLOSED)
    // and all 4 outcome_classes (allow, policy, availability, could_not_verify)
    let events = srv.audit_sink.events();
    assert!(events.iter().any(|e| e.decision == Decision::Allow && e.outcome_class == AuditOutcomeClass::Allow));
    assert!(events.iter().any(|e| e.decision == Decision::Deny && e.outcome_class == AuditOutcomeClass::Policy));
    assert!(events.iter().any(|e| e.decision == Decision::HoldAmbiguous && e.outcome_class == AuditOutcomeClass::Availability));
    assert!(events.iter().any(|e| e.decision == Decision::FailClosed && e.outcome_class == AuditOutcomeClass::Availability));
    assert!(events.iter().any(|e| e.decision == Decision::FailClosed && e.outcome_class == AuditOutcomeClass::CouldNotVerify));
}

#[tokio::test]
async fn hardware_rot_enforces_anchor_and_records_provenance_tag() {
    let keys = TestKeys::generate();
    let srv = spawn_test_server(&keys, BTreeSet::new(), true).await;
    let client = reqwest::Client::new();

    let root_c = make_root_claims(&srv.resource_uri, "jti-hw-root");
    let root_raw = sign_es256_grant(&root_c, &keys.tda_es256, "tda-es256-1");
    let leaf_c = make_leaf_claims(&root_raw, &srv.resource_uri, "jti-hw-leaf", &keys.holder_es256_jkt, true);
    let leaf_raw = sign_es256_grant(&leaf_c, &keys.tda_es256, "tda-es256-1");
    let chain_hdr = serde_json::to_string(&vec![&root_raw, &leaf_raw]).unwrap();

    // 1. Missing hardware anchor must fail closed with 401 when require_hardware_rot = true
    let dpop1 = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-hw-1");
    let resp_fail = client
        .post(&srv.resource_uri)
        .header("Authorization", format!("DPoP {}", leaf_raw))
        .header("X-WIMSE-Delegation-Chain", &chain_hdr)
        .header("DPoP", dpop1)
        .header("X-Operation-Id", "op-hw-fail")
        .json(&valid_mcp_body("attest", "op-hw-fail"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_fail.status(), 401);
    let p: ProblemDetails = resp_fail.json().await.unwrap();
    assert_eq!(p.problem_type, ERR_HARDWARE_ANCHOR_FAILED);

    // 2. Valid hardware anchors bound to each hop's SHA-256 token digest succeed and emit HardwareTdx provenance tag
    let mock_provider = MockProvider::new([0x0du8; 48]);
    let mk_evidence = |raw: &str| {
        let digest = compute_token_hash(raw.as_bytes());
        let report = mock_provider.get_report(digest).unwrap();
        HardwareAnchorEvidence {
            measurement: vec![0x0du8; 48],
            tcb_svn: 0,
            report: report.to_vec(),
            expected_report_data: digest,
        }
    };
    let hw_anchors_json = serde_json::to_vec(&vec![
        Some(mk_evidence(&root_raw)),
        Some(mk_evidence(&leaf_raw)),
    ])
    .unwrap();
    let hw_header = URL_SAFE_NO_PAD.encode(hw_anchors_json);

    let dpop2 = sign_es256_dpop(&keys.holder_es256, &keys.holder_es256_jwk, "POST", &srv.resource_uri, &leaf_raw, NOW, "d-hw-2");
    let resp_ok = client
        .post(&srv.resource_uri)
        .header("Authorization", format!("DPoP {}", leaf_raw))
        .header("X-WIMSE-Delegation-Chain", &chain_hdr)
        .header("X-WIMSE-Hardware-Anchors", hw_header)
        .header("DPoP", dpop2)
        .header("X-Operation-Id", "op-hw-ok")
        .json(&valid_mcp_body("attest", "op-hw-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), 200);

    let last_audit = srv.audit_sink.events().last().unwrap().clone();
    assert_eq!(last_audit.decision, Decision::Allow);
    let hw_tag = last_audit
        .hardware_provenance
        .expect("hardware provenance tag must be populated");
    assert_eq!(hw_tag.provenance_kind, "hardware_tdx");
    assert!(hw_tag.vendor.is_some());
    assert_eq!(hw_tag.measurement_hex.as_deref(), Some(hex::encode([0x0du8; 48]).as_str()));
}
