//! Deterministic WIMSE Cross-Runtime Agentic Delegation verification engine.
//!
//! Builds on [`sakshi_core::wimse`] and exposes the pure deterministic entry point
//! [`verify_delegation_request`], enforcing:
//! - TDA JWKS signature verification & `DT_0.sub` byte-for-byte continuity (NEG-08)
//! - Skew-aware `nbf` / `exp` temporal checks (NEG-09)
//! - RFC 9449 DPoP proof-of-possession (`typ`, signature, `htm`, normalized `htu`, `iat`, `cnf.jkt`, `ath`) (NEG-06, NEG-07)
//! - Optional post-DPoP Hardware Root-of-Trust (`HardwareAnchorVerifier`) provenance hook (`Software` vs `HardwareTdx`)
//! - Section 3.5 revocation freshness & hop-opaque chain revocation (NEG-11, NEG-12)
//! - Leaf `aud` target resource URI membership (NEG-05)
//! - Fail-closed aggregate constraint enforcement (`max_subtree`) without shared accounting backend (NEG-13)
//! - Section 3.4 three-state single-use `jti` lifecycle, NFR-04 error signaling hygiene, continuous
//!   `InFlight` exposure tracking across month rollovers & global Stop, and lost-response
//!   reconciliation (NEG-10a, NEG-10b, NEG-10c).

pub mod conformance;
pub mod dpop;
pub mod jti;
pub mod jws;
pub mod revocation;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sakshi_core::wimse::{
    compute_token_hash, AnchorVerificationOutcome, DelegationClaims, DelegationConstraints,
    DelegationToken, ExposureScopeKey, HardwareAnchorEvidence, HardwareAnchorVerifier,
    SoftwareOnlyAnchor, SubtreeCeiling, TdaPolicy, TdaRegistry, VerifierConfig,
    WimseChainVerifier, WimseError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use dpop::{normalize_uri, verify_dpop_proof, DpopClaims, DpopFailure, VerifiedDpop};
pub use jti::{
    AcquireJtiRequest, InMemoryJtiStore, JtiAcquireError, JtiReconcileError, JtiRecord, JtiState,
    JtiStateStore, ProviderOutcome, ReconciliationStatus, ReserveMultiUseRequest,
};
pub use jws::{
    compute_ath, ct_eq_str, decode_b64url_no_pad, parse_compact_jws, sign_compact_jws_ed25519,
    sign_compact_jws_es256, verify_jws_signature, verify_jws_with_jwks, Jwk, JwkSet,
    JwsProtectedHeader, JwsError, ParsedJws, TdaJwks,
};
pub use revocation::{
    verify_revocation_status, RevocationFailure, StatusSnapshot, StatusSnapshotProvider,
};

/// WIMSE error URI for scope widening across hops (NEG-01).
pub const ERR_SCOPE_WIDENED: &str = "urn:ietf:params:wimse:error:scope-widened";
/// Compatibility alias for [`ERR_SCOPE_WIDENED`] retained for existing callers and unit tests.
pub const ERR_SCOPE_ESCALATION: &str = ERR_SCOPE_WIDENED;
/// WIMSE error URI for monotonic attenuation violations (NEG-01).
pub const ERR_ATTENUATION_VIOLATION: &str = "urn:ietf:params:wimse:error:attenuation-violation";
/// WIMSE error URI for broken parent_hash or chain integrity links (NEG-02).
pub const ERR_BROKEN_CHAIN: &str = "urn:ietf:params:wimse:error:broken-chain";
/// WIMSE error URI for delegation depth limit exceeded (NEG-03).
pub const ERR_DEPTH_EXCEEDED: &str = "urn:ietf:params:wimse:error:depth-exceeded";
/// WIMSE error URI for redelegation attempted when parent forbids redelegation (NEG-04).
pub const ERR_REDELEGATION_DISALLOWED: &str = "urn:ietf:params:wimse:error:redelegation-disallowed";
/// WIMSE error URI for DT_0.sub continuity or TDA boundary violations (Citadel extension).
pub const ERR_SUBJECT_CONTINUITY: &str = "urn:ietf:params:wimse:error:subject-continuity-violation";
/// WIMSE error URI for target resource URI not authorized in leaf `aud` (NEG-05).
pub const ERR_AUDIENCE_MISMATCH: &str = "urn:ietf:params:wimse:error:audience-mismatch";
/// WIMSE error URI for missing, malformed, or unbound DPoP proof (NEG-06).
pub const ERR_INVALID_DPOP_PROOF: &str = "urn:ietf:params:wimse:error:invalid-dpop-proof";
/// WIMSE error URI for DPoP `ath` hash mismatch (NEG-07).
pub const ERR_DPOP_ATH_MISMATCH: &str = "urn:ietf:params:wimse:error:dpop-ath-mismatch";
/// WIMSE error URI for untrusted TDA issuer or invalid grant JWS signature (NEG-08).
pub const ERR_UNTRUSTED_ISSUER: &str = "urn:ietf:params:wimse:error:untrusted-issuer";
/// WIMSE error URI for expired, premature, or malformed grant time window (NEG-09).
pub const ERR_GRANT_EXPIRED: &str = "urn:ietf:params:wimse:error:grant-expired";
/// WIMSE error URI for replayed committed (or non-reusable aborted) single-use grants (NEG-10a).
pub const ERR_GRANT_REPLAYED: &str = "urn:ietf:params:wimse:error:grant-replayed";
/// WIMSE error URI when retrying an already in-flight single-use grant with the same `operation_id` (NEG-10b).
pub const ERR_OPERATION_IN_FLIGHT: &str = "urn:ietf:params:wimse:error:operation-in-flight";
/// WIMSE error URI when a new `operation_id` targets an already in-flight single-use action (NEG-10b / NEG-10d).
pub const ERR_ACTION_IN_FLIGHT: &str = "urn:ietf:params:wimse:error:action-in-flight";
/// WIMSE error URI when pre-dispatch or in-flight outcome reconciliation is unavailable (NEG-10c).
pub const ERR_RECONCILIATION_UNAVAILABLE: &str =
    "urn:ietf:params:wimse:error:reconciliation-unavailable";
/// WIMSE error URI for confirmed revocation of any grant in the delegation chain (NEG-11).
pub const ERR_GRANT_REVOKED: &str = "urn:ietf:params:wimse:error:grant-revoked";
/// WIMSE error URI for stale or unavailable revocation status snapshot (NEG-12).
pub const ERR_REVOCATION_STALE: &str = "urn:ietf:params:wimse:error:revocation-status-stale";
/// WIMSE error URI when an aggregate constraint (e.g., `max_subtree`) cannot be verified without
/// an active shared accounting backend (NEG-13).
pub const ERR_UNENFORCEABLE_CONSTRAINT: &str =
    "urn:ietf:params:wimse:error:unenforceable-constraint";
/// WIMSE error URI when Hardware Root-of-Trust verification fails or is required.
pub const ERR_HARDWARE_ANCHOR_FAILED: &str = "urn:ietf:params:wimse:error:hardware-anchor-failed";
/// WIMSE error URI for insufficient leaf scope.
pub const ERR_INSUFFICIENT_SCOPE: &str = "urn:ietf:params:wimse:error:insufficient-scope";
/// WIMSE error URI for disallowed target resource identifier.
pub const ERR_RESOURCE_NOT_ALLOWED: &str = "urn:ietf:params:wimse:error:resource-not-allowed";
/// WIMSE error URI for spend or exposure ceiling violations.
pub const ERR_EXPOSURE_LIMIT_EXCEEDED: &str = "urn:ietf:params:wimse:error:exposure-limit-exceeded";
/// WIMSE error URI for active global Stop halts.
pub const ERR_GLOBAL_STOP_ACTIVE: &str = "urn:ietf:params:wimse:error:global-stop-active";
/// WIMSE error URI for state store unavailability.
pub const ERR_STORE_UNAVAILABLE: &str = "urn:ietf:params:wimse:error:store-unavailable";

const DPOP_INVALID_TOKEN_CHALLENGE: &str = r#"DPoP error="invalid_token""#;

fn default_true() -> bool {
    true
}

/// Normative error outcome classification for verification failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutcomeClass {
    /// Deterministic policy, authentication, authorization, or replay rejection.
    Policy,
    /// Availability failure (e.g., stale revocation snapshot, active global Stop, store outage).
    Availability,
    /// Verifier lacks required state/backend to verify an aggregate constraint (e.g., NEG-13).
    CouldNotVerify,
}

/// Provenance recorded in the verification receipt from the [`HardwareAnchorVerifier`] hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceKind {
    /// Verified on the default software-only path without hardware Root of Trust.
    Software,
    /// Verified with hardware Root-of-Trust attestation (e.g., Intel TDX).
    HardwareTdx,
}

/// Serializable per-hop summary of hardware anchor verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HopAnchorSummary {
    Software,
    Hardware {
        vendor: String,
        measurement_hex: String,
        tcb_svn: u16,
    },
}

/// Confirmation (`cnf`) claim binding a grant to a DPoP holder key thumbprint (RFC 9449 §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationClaim {
    pub jkt: String,
}

/// JSON claims payload inside a signed compact JWS WIMSE delegation grant (`DT_i`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantClaims {
    pub iss: String,
    pub sub: String,
    /// Optional OAuth 2.0 / ASOR-04 §11 `client_id` claim carried on `DT_0` for cross-loader
    /// compatibility (Python `attenu-guard` 0.23.0 and TypeScript 0.17.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub aud: Vec<String>,
    pub jti: String,
    pub iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    pub exp: u64,
    pub tenant_id: String,
    pub trust_domain: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegator: Option<String>,
    pub depth: u32,
    pub max_depth: u32,
    pub allow_redelegation: bool,
    /// Base64url (no pad) or 64-char hex SHA-256 hash of immediate parent grant's raw JWS bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_hash: Option<String>,
    #[serde(default)]
    pub scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<BTreeSet<String>>,
    #[serde(default)]
    pub constraints: DelegationConstraints,
    /// Optional additional named aggregate constraints requiring a shared accounting backend.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aggregate_constraints: BTreeMap<String, u64>,
    /// DPoP holder confirmation (`cnf.jkt`) required on the leaf grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<ConfirmationClaim>,
    /// Whether this grant uses Section 3.4 single-use `jti` lifecycle enforcement (defaults to `true`).
    #[serde(default = "default_true")]
    pub single_use: bool,
}

impl GrantClaims {
    pub fn effective_nbf(&self) -> u64 {
        self.nbf.unwrap_or(self.iat)
    }

    fn to_core_claims(&self) -> Result<DelegationClaims, String> {
        let parent_hash = match self.parent_hash.as_deref() {
            None => None,
            Some(encoded) => Some(decode_parent_hash(encoded)?),
        };

        Ok(DelegationClaims {
            iss: self.iss.clone(),
            sub: self.sub.clone(),
            aud: self.aud.clone(),
            jti: self.jti.clone(),
            iat: self.iat,
            nbf: self.nbf,
            exp: self.exp,
            tenant_id: self.tenant_id.clone(),
            trust_domain: self.trust_domain.clone(),
            actor: self.actor.clone(),
            delegator: self.delegator.clone(),
            depth: self.depth,
            max_depth: self.max_depth,
            allow_redelegation: self.allow_redelegation,
            parent_hash,
            scopes: self.scopes.clone(),
            resources: self.resources.clone(),
            constraints: self.constraints.clone(),
        })
    }
}

/// Computes the base64url-no-pad SHA-256 `parent_hash` of a parent grant's compact JWS token.
pub fn encode_parent_hash(parent_raw_token: &str) -> String {
    let digest = compute_token_hash(parent_raw_token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn decode_parent_hash(encoded: &str) -> Result<[u8; 32], String> {
    if encoded.len() == 64 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(encoded).map_err(|_| "invalid hex parent_hash".to_string())?;
        return bytes
            .try_into()
            .map_err(|_| "parent_hash must be 32 bytes".to_string());
    }
    let bytes = decode_b64url_no_pad(encoded)
        .map_err(|_| "invalid base64url parent_hash".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "parent_hash must decode to 32 bytes".to_string())
}

/// A single presented delegation grant (`DT_i`) in a WIMSE delegation chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationGrant {
    /// Compact JWS representation (`header.payload.signature`).
    pub raw_token: String,
    /// Optional Hardware Root-of-Trust evidence binding this hop's execution environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_anchor: Option<HardwareAnchorEvidence>,
}

impl DelegationGrant {
    pub fn new(raw_token: impl Into<String>) -> Self {
        Self {
            raw_token: raw_token.into(),
            hardware_anchor: None,
        }
    }

    pub fn with_hardware_anchor(mut self, evidence: HardwareAnchorEvidence) -> Self {
        self.hardware_anchor = Some(evidence);
        self
    }

    /// Computes the SHA-256 digest of `self.raw_token.as_bytes()`.
    pub fn digest(&self) -> [u8; 32] {
        compute_token_hash(self.raw_token.as_bytes())
    }
}

/// Ordered delegation chain `[DT_0, ..., DT_k]` from root to leaf.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationChain {
    pub grants: Vec<DelegationGrant>,
}

impl DelegationChain {
    pub fn new(grants: Vec<DelegationGrant>) -> Self {
        Self { grants }
    }

    pub fn root(&self) -> Option<&DelegationGrant> {
        self.grants.first()
    }

    pub fn leaf(&self) -> Option<&DelegationGrant> {
        self.grants.last()
    }
}

impl Deref for DelegationChain {
    type Target = [DelegationGrant];

    fn deref(&self) -> &Self::Target {
        &self.grants
    }
}

impl AsRef<[DelegationGrant]> for DelegationChain {
    fn as_ref(&self) -> &[DelegationGrant] {
        &self.grants
    }
}

/// Incoming HTTP/API request context bound to a WIMSE delegation chain and RFC 9449 DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationRequest {
    /// HTTP method (e.g., `"POST"`).
    pub http_method: String,
    /// Target resource URI (e.g., `"https://payments.example.com/v1/transfers"`).
    pub target_uri: String,
    /// RFC 9449 `DPoP` request header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_proof: Option<String>,
    /// Request/operation correlation identifier (Section 3.4).
    pub operation_id: String,
    /// Optional required scope enforced on the leaf grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<String>,
    /// Optional target resource identifier checked against leaf `resources` allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_resource_id: Option<String>,
    /// Requested monetary/exposure amount in integer minor units (defaults to `0`).
    #[serde(default)]
    pub requested_amount: u64,
}

/// Out-of-band verifier trust anchors and policy thresholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Out-of-band JWKS per Trusted Delegation Authority (TDA) issuer.
    pub tda_jwks: TdaJwks,
    /// Out-of-band TDA tenant, trust-domain, subject-prefix, and scope-ceiling policies.
    pub tda_registry: TdaRegistry,
    /// Configurable clock skew allowance (seconds) for `nbf`, `exp`, and DPoP `iat`.
    pub clock_skew_secs: u64,
    /// Inclusive maximum cache age (seconds) for revocation snapshots (`0 <= age <= max_status_age_secs`).
    pub max_status_age_secs: u64,
    /// Maximum age (seconds) of a DPoP proof's `iat` claim.
    pub dpop_max_age_secs: u64,
    /// Optional verifier-side hard cap on chain depth.
    pub max_chain_depth: Option<u32>,
    /// When `true`, every hop must pass hardware Root-of-Trust verification.
    pub require_hardware_anchor: bool,
    /// Lease duration (seconds) granted when transitioning a single-use `jti` to `InFlight`.
    pub default_lease_ttl_secs: u64,
}

impl Default for TrustAnchors {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustAnchors {
    pub fn new() -> Self {
        Self {
            tda_jwks: TdaJwks::new(),
            tda_registry: TdaRegistry::new(),
            clock_skew_secs: 0,
            max_status_age_secs: 300,
            dpop_max_age_secs: 60,
            max_chain_depth: None,
            require_hardware_anchor: false,
            default_lease_ttl_secs: 300,
        }
    }

    /// Registers both a TDA's policy bounds and its trusted signing JWK.
    pub fn register_tda(&mut self, policy: TdaPolicy, jwk: Jwk) {
        let issuer = policy.tda_id.clone();
        self.tda_registry.register(policy);
        self.tda_jwks.register_key(issuer, jwk);
    }

    pub fn with_clock_skew_secs(mut self, secs: u64) -> Self {
        self.clock_skew_secs = secs;
        self
    }

    pub fn with_max_status_age_secs(mut self, secs: u64) -> Self {
        self.max_status_age_secs = secs;
        self
    }

    pub fn with_dpop_max_age_secs(mut self, secs: u64) -> Self {
        self.dpop_max_age_secs = secs;
        self
    }

    pub fn with_require_hardware_anchor(mut self, require: bool) -> Self {
        self.require_hardware_anchor = require;
        self
    }

    pub fn with_default_lease_ttl_secs(mut self, secs: u64) -> Self {
        self.default_lease_ttl_secs = secs;
        self
    }
}

/// Structured fail-closed verification error carrying HTTP status, outcome class,
/// reason code, optional WIMSE error URI, optional DPoP `WWW-Authenticate` challenge,
/// and deterministic conformance identifier (`NEG-05` .. `NEG-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("HTTP {http_status} [{outcome_class:?}] {reason_code}: {detail}")]
pub struct VerificationError {
    pub http_status: u16,
    pub outcome_class: OutcomeClass,
    pub reason_code: &'static str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_uri: Option<&'static str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub www_authenticate: Option<&'static str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance_code: Option<&'static str>,
    pub detail: String,
}

impl VerificationError {
    pub fn bundle_reason_code(&self) -> &str {
        bundle_reason_code(self.reason_code)
    }

    fn unauthorized(
        reason_code: &'static str,
        error_uri: Option<&'static str>,
        www_authenticate: &'static str,
        conformance_code: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            http_status: 401,
            outcome_class: OutcomeClass::Policy,
            reason_code,
            error_uri,
            www_authenticate: Some(www_authenticate),
            conformance_code,
            detail: detail.into(),
        }
    }

    fn forbidden(
        reason_code: &'static str,
        error_uri: Option<&'static str>,
        conformance_code: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            http_status: 403,
            outcome_class: OutcomeClass::Policy,
            reason_code,
            error_uri,
            www_authenticate: None,
            conformance_code,
            detail: detail.into(),
        }
    }

    fn conflict(
        outcome_class: OutcomeClass,
        reason_code: &'static str,
        error_uri: &'static str,
        conformance_code: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            http_status: 409,
            outcome_class,
            reason_code,
            error_uri: Some(error_uri),
            www_authenticate: None,
            conformance_code,
            detail: detail.into(),
        }
    }

    fn service_unavailable(
        outcome_class: OutcomeClass,
        reason_code: &'static str,
        error_uri: Option<&'static str>,
        conformance_code: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            http_status: 503,
            outcome_class,
            reason_code,
            error_uri,
            www_authenticate: None,
            conformance_code,
            detail: detail.into(),
        }
    }
}

/// Deterministic verification receipt returned when all normative controls pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReceipt {
    /// Originating principal (`DT_0.sub`) verified byte-for-byte across all hops.
    pub root_sub: String,
    /// Continuous tenant identifier (`DT_0.tenant_id`).
    pub tenant_id: String,
    /// Executing leaf actor (`DT_k.actor`).
    pub leaf_actor: String,
    /// Leaf grant identifier (`DT_k.jti`).
    pub leaf_jti: String,
    /// Request/operation correlation identifier.
    pub operation_id: String,
    /// All token identifiers along `[DT_0, ..., DT_k]`.
    pub ancestor_jtis: Vec<String>,
    /// Ordered `parent_hash` links along `[DT_0, ..., DT_k]` (`None` for root `DT_0`).
    pub parent_hashes: Vec<Option<String>>,
    /// Issuer (`iss`) of the leaf grant (`DT_k.iss`).
    pub leaf_iss: String,
    /// Ordered issuer identifiers along `[DT_0, ..., DT_k]`.
    pub iss_chain: Vec<String>,
    /// Effective capability scopes granted by the leaf token.
    pub effective_scopes: BTreeSet<String>,
    /// Effective expiration timestamp (`DT_k.exp`).
    pub effective_exp: u64,
    /// Chain hop depth (`chain.len() - 1`).
    pub depth: u32,
    /// Normalized target resource URI verified against leaf `aud` and DPoP `htu`.
    pub normalized_target_uri: String,
    /// Verified RFC 7638 DPoP JWK thumbprint (`cnf.jkt`).
    pub dpop_jkt: String,
    /// Verified RFC 9449 `ath` hash of the presented leaf grant.
    pub dpop_ath: String,
    /// Verified revocation status snapshot age in seconds at `now_unix`.
    pub status_age_secs: u64,
    /// Recorded single-use `jti` state after admission.
    pub jti_state: JtiState,
    /// Provenance established by the [`HardwareAnchorVerifier`] hook (`Software` or `HardwareTdx`).
    pub provenance: ProvenanceKind,
    /// Per-hop hardware anchor outcomes.
    pub anchor_provenance: Vec<HopAnchorSummary>,
    /// Exposure amount reserved for this operation.
    pub exposure_reserved_amount: u64,
    /// Verification timestamp (`now_unix`).
    pub verified_at_unix: u64,
}

/// Best-effort audit correlation metadata extracted from a presented delegation chain,
/// usable even when verification fails before receipt construction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAuditMetadata {
    pub jti_chain: Vec<String>,
    pub parent_hashes: Vec<Option<String>>,
    pub leaf_cnf_jkt: Option<String>,
    pub leaf_iss: Option<String>,
    pub iss_chain: Vec<String>,
}

/// Extracts ordered `jti` chain, `parent_hash` links, leaf `cnf.jkt`, and `iss` from
/// presented compact JWS grants for Section 4 audit correlation (best-effort, non-authoritative).
pub fn extract_chain_audit_metadata(chain: &[DelegationGrant]) -> ChainAuditMetadata {
    let mut meta = ChainAuditMetadata::default();
    for grant in chain {
        if let Ok(parsed) = parse_compact_jws(&grant.raw_token) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&parsed.payload_bytes) {
                if let Some(jti) = val.get("jti").and_then(|v| v.as_str()) {
                    meta.jti_chain.push(jti.to_string());
                }
                let parent_hash = val
                    .get("parent_hash")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                meta.parent_hashes.push(parent_hash);
                if let Some(iss) = val.get("iss").and_then(|v| v.as_str()) {
                    meta.iss_chain.push(iss.to_string());
                    meta.leaf_iss = Some(iss.to_string());
                }
                if let Some(jkt) = val
                    .get("cnf")
                    .and_then(|c| c.get("jkt"))
                    .and_then(|v| v.as_str())
                {
                    meta.leaf_cnf_jkt = Some(jkt.to_string());
                }
            }
        }
    }
    meta
}

/// Pure, deterministic WIMSE delegation verification entry point.
///
/// Enforces all normative controls in strict security order (upholding NFR-04 error signaling hygiene):
/// 1. Grant JWS signature verification against `trust_anchors.tda_jwks` (NEG-08)
/// 2. Skew-aware `nbf`/`exp` temporal validation (NEG-09) and `sakshi_core::wimse` chain continuity
///    (`DT_0.sub` byte-for-byte, TDA tenant/domain bounds, `parent_hash`, monotonic attenuation)
/// 3. RFC 9449 DPoP proof-of-possession (`typ`, signature, `htm`, normalized `htu`, `iat`, `cnf.jkt`, `ath`) (NEG-06, NEG-07)
/// 4. Post-DPoP Hardware Root-of-Trust hook (`H: HardwareAnchorVerifier`) recording `Software` or `HardwareTdx`
/// 5. Section 3.5 revocation freshness (NEG-12) and hop-opaque chain revocation (NEG-11)
/// 6. Target resource URI membership in leaf `aud` (NEG-05), scope, resource, and `max_spend` checks
/// 7. Aggregate constraint enforceability (`max_subtree`) without shared accounting backend (NEG-13)
/// 8. Section 3.4 three-state single-use `jti` lifecycle & continuous exposure reservation (NEG-10a, NEG-10b, NEG-10c)
pub fn verify_delegation_request<S, H>(
    req: &DelegationRequest,
    chain: &[DelegationGrant],
    trust_anchors: &TrustAnchors,
    status_snapshot: &StatusSnapshot,
    jti_store: &S,
    hardware_anchor: &H,
    now_unix: u64,
) -> Result<VerificationReceipt, VerificationError>
where
    S: JtiStateStore + ?Sized,
    H: HardwareAnchorVerifier + ?Sized,
{
    verify_delegation_request_with_policy(
        req,
        chain,
        trust_anchors,
        status_snapshot,
        jti_store,
        hardware_anchor,
        now_unix,
        false,
    )
}

/// Same as [`verify_delegation_request`], with an explicit `force_single_use` policy override
/// (used by gateways enforcing `single_use_tools` policy even if a grant sets `single_use: false`).
#[allow(clippy::too_many_arguments)]
pub fn verify_delegation_request_with_policy<S, H>(
    req: &DelegationRequest,
    chain: &[DelegationGrant],
    trust_anchors: &TrustAnchors,
    status_snapshot: &StatusSnapshot,
    jti_store: &S,
    hardware_anchor: &H,
    now_unix: u64,
    force_single_use: bool,
) -> Result<VerificationReceipt, VerificationError>
where
    S: JtiStateStore + ?Sized,
    H: HardwareAnchorVerifier + ?Sized,
{
    verify_delegation_request_with_provider(
        req,
        chain,
        trust_anchors,
        status_snapshot,
        jti_store,
        hardware_anchor,
        now_unix,
        force_single_use,
    )
}

/// Same as [`verify_delegation_request_with_policy`], accepting a lazy [`StatusSnapshotProvider`]
/// that is invoked strictly at Stage 5 (never before Stage 3 DPoP proof & replay validation).
#[allow(clippy::too_many_arguments)]
pub fn verify_delegation_request_with_provider<S, H, P>(
    req: &DelegationRequest,
    chain: &[DelegationGrant],
    trust_anchors: &TrustAnchors,
    status_provider: &P,
    jti_store: &S,
    hardware_anchor: &H,
    now_unix: u64,
    force_single_use: bool,
) -> Result<VerificationReceipt, VerificationError>
where
    S: JtiStateStore + ?Sized,
    H: HardwareAnchorVerifier + ?Sized,
    P: StatusSnapshotProvider + ?Sized,
{
    if chain.is_empty() {
        return Err(VerificationError::unauthorized(
            "empty_chain",
            Some(ERR_UNTRUSTED_ISSUER),
            DPOP_INVALID_TOKEN_CHALLENGE,
            Some("NEG-08"),
            "delegation chain must not be empty",
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 1: Parse compact JWS grants & verify every signature against trust_anchors.tda_jwks (NEG-08)
    // -------------------------------------------------------------------------
    let mut decoded_claims: Vec<GrantClaims> = Vec::with_capacity(chain.len());
    let mut core_tokens: Vec<DelegationToken> = Vec::with_capacity(chain.len());

    for (hop, grant) in chain.iter().enumerate() {
        let parsed = parse_compact_jws(&grant.raw_token).map_err(|e| {
            VerificationError::unauthorized(
                "malformed_grant",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("malformed grant JWS at hop {}: {}", hop, e),
            )
        })?;

        let claims: GrantClaims = serde_json::from_slice(&parsed.payload_bytes).map_err(|_| {
            VerificationError::unauthorized(
                "malformed_grant",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("invalid grant claims JSON at hop {}", hop),
            )
        })?;

        let jwks = trust_anchors.tda_jwks.get(&claims.iss).ok_or_else(|| {
            VerificationError::unauthorized(
                "untrusted_issuer",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("untrusted TDA issuer '{}' at hop {}", claims.iss, hop),
            )
        })?;

        verify_jws_with_jwks(&parsed, jwks).map_err(|e| {
            VerificationError::unauthorized(
                "invalid_signature",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("grant signature verification failed at hop {}: {}", hop, e),
            )
        })?;

        if trust_anchors.tda_registry.get(&claims.iss).is_none() {
            return Err(VerificationError::unauthorized(
                "untrusted_issuer",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("TDA issuer '{}' missing from out-of-band policy registry", claims.iss),
            ));
        }

        let core_claims = claims.to_core_claims().map_err(|e| {
            VerificationError::unauthorized(
                "malformed_grant",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                format!("invalid grant claim encoding at hop {}: {}", hop, e),
            )
        })?;

        core_tokens.push(DelegationToken::new(
            core_claims,
            grant.raw_token.as_bytes().to_vec(),
        ));
        decoded_claims.push(claims);
    }

    // -------------------------------------------------------------------------
    // Stage 2: Skew-aware temporal checks (NEG-09) & sakshi_core::wimse chain continuity/attenuation
    // -------------------------------------------------------------------------
    let skew = trust_anchors.clock_skew_secs;
    let mut max_eff_nbf: u64 = 0;
    let mut min_exp: u64 = u64::MAX;

    for (hop, claims) in decoded_claims.iter().enumerate() {
        let eff_nbf = claims.effective_nbf();
        if claims.exp <= claims.iat || claims.exp <= eff_nbf {
            return Err(VerificationError::unauthorized(
                "invalid_time_window",
                Some(ERR_GRANT_EXPIRED),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-09"),
                format!("invalid temporal window at hop {}", hop),
            ));
        }
        if now_unix.saturating_add(skew) < eff_nbf {
            return Err(VerificationError::unauthorized(
                "token_not_yet_valid",
                Some(ERR_GRANT_EXPIRED),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-09"),
                format!(
                    "grant at hop {} not yet valid (now={} + skew={} < nbf={})",
                    hop, now_unix, skew, eff_nbf
                ),
            ));
        }
        if now_unix >= claims.exp.saturating_add(skew) {
            return Err(VerificationError::unauthorized(
                "token_expired",
                Some(ERR_GRANT_EXPIRED),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-09"),
                format!(
                    "grant at hop {} expired (now={} >= exp={} + skew={})",
                    hop, now_unix, claims.exp, skew
                ),
            ));
        }

        max_eff_nbf = max_eff_nbf.max(eff_nbf);
        min_exp = min_exp.min(claims.exp);
    }

    // Build structural TdaRegistry view for sakshi_core::wimse:
    // - Signatures were already verified against `trust_anchors.tda_jwks` in Stage 1.
    // - Hardware anchor verification is intentionally deferred to Stage 4 (after DPoP).
    let mut structural_registry = TdaRegistry::new();
    for claims in &decoded_claims {
        if let Some(policy) = trust_anchors.tda_registry.get(&claims.iss) {
            let mut structural = policy.clone();
            structural.verifying_key = None;
            structural.require_hardware_anchor = false;
            structural_registry.register(structural);
        }
    }

    let core_config = VerifierConfig {
        max_chain_depth: trust_anchors.max_chain_depth,
        require_signatures: false,
        require_hardware_anchor: false,
        fail_closed_without_exposure_tracker: false,
    };

    let core_verifier = WimseChainVerifier::with_hardware_verifier(
        structural_registry,
        core_config,
        SoftwareOnlyAnchor::new(),
    );

    // Pick an evaluation timestamp inside the skew-approved window so sakshi_core validates
    // exact continuity, parent_hash, TDA bounds, max_lifetime_secs, and monotonic attenuation.
    let eval_now = if max_eff_nbf < min_exp {
        now_unix.clamp(max_eff_nbf, min_exp - 1)
    } else {
        now_unix
    };

    match core_verifier.verify_chain(&core_tokens, eval_now, None) {
        Ok(_) => {}
        // `Neg13UnsupportedMaxSubtree` is returned ONLY after all core chain checks succeed;
        // defer NEG-13 evaluation to Stage 7 (after DPoP, HRoT, revocation, and audience).
        Err(WimseError::Neg13UnsupportedMaxSubtree { .. }) => {}
        Err(err) => return Err(map_core_chain_error(err)),
    }

    let root_claims = &decoded_claims[0];
    let leaf_claims = &decoded_claims[decoded_claims.len() - 1];
    let leaf_grant = &chain[chain.len() - 1];

    // -------------------------------------------------------------------------
    // Stage 3: RFC 9449 DPoP Proof-of-Possession (NEG-06 & NEG-07)
    // -------------------------------------------------------------------------
    let expected_cnf_jkt = leaf_claims.cnf.as_ref().map(|c| c.jkt.as_str());
    let verified_dpop = verify_dpop_proof(
        req.dpop_proof.as_deref(),
        &req.http_method,
        &req.target_uri,
        &leaf_grant.raw_token,
        expected_cnf_jkt,
        now_unix,
        trust_anchors.clock_skew_secs,
        trust_anchors.dpop_max_age_secs,
    )
    .map_err(|f| {
        let err_uri = if f.conformance_code == "NEG-07" {
            ERR_DPOP_ATH_MISMATCH
        } else {
            ERR_INVALID_DPOP_PROOF
        };
        VerificationError::unauthorized(
            f.reason_code,
            Some(err_uri),
            f.www_authenticate,
            Some(f.conformance_code),
            f.detail,
        )
    })?;

    // Stage 3b: Optional RFC 9449 DPoP proof `jti` replay protection — evaluated STRICTLY BEFORE
    // Stage 5 revocation status lookup and Stage 8 leaf grant `jti` acquisition so replayed proofs
    // fail closed at HTTP 401 without triggering a second status lookup or dispatch (Run D).
    let dpop_replay_ttl = trust_anchors
        .dpop_max_age_secs
        .saturating_add(trust_anchors.clock_skew_secs)
        .max(60);
    jti_store
        .record_dpop_proof_jti(&verified_dpop.proof_jti, now_unix, dpop_replay_ttl)
        .map_err(map_jti_acquire_error)?;

    // -------------------------------------------------------------------------
    // Stage 4: Optional HRoT Hook (invoked strictly AFTER DPoP holder verification)
    // -------------------------------------------------------------------------
    let mut anchor_summaries = Vec::with_capacity(chain.len());
    let mut leaf_is_hardware_attested = false;

    for (hop, (grant, claims)) in chain.iter().zip(decoded_claims.iter()).enumerate() {
        let token_digest = grant.digest();
        let tda_requires_hw = trust_anchors
            .tda_registry
            .get(&claims.iss)
            .map(|p| p.require_hardware_anchor)
            .unwrap_or(false);
        let require_hw = trust_anchors.require_hardware_anchor || tda_requires_hw;

        let outcome = hardware_anchor
            .verify_anchor(hop, &token_digest, grant.hardware_anchor.as_ref(), require_hw)
            .map_err(|e| {
                VerificationError::unauthorized(
                    "hardware_anchor_failed",
                    Some(ERR_HARDWARE_ANCHOR_FAILED),
                    DPOP_INVALID_TOKEN_CHALLENGE,
                    None,
                    format!("hardware Root-of-Trust verification failed at hop {}: {}", hop, e),
                )
            })?;

        let is_hw = matches!(outcome, AnchorVerificationOutcome::HardwareAttested { .. });
        if hop + 1 == chain.len() {
            leaf_is_hardware_attested = is_hw;
        }

        anchor_summaries.push(match outcome {
            AnchorVerificationOutcome::SoftwareOnly => HopAnchorSummary::Software,
            AnchorVerificationOutcome::HardwareAttested {
                vendor,
                measurement,
                tcb_svn,
            } => HopAnchorSummary::Hardware {
                vendor: vendor.to_string(),
                measurement_hex: hex::encode(measurement),
                tcb_svn,
            },
        });
    }

    let provenance = if leaf_is_hardware_attested {
        ProvenanceKind::HardwareTdx
    } else {
        ProvenanceKind::Software
    };

    // -------------------------------------------------------------------------
    // Stage 5: Revocation Freshness (NEG-12) & Confirmed Revocation (NEG-11)
    // -------------------------------------------------------------------------
    let status_snapshot = status_provider.get_status_snapshot();
    let chain_jtis: Vec<String> = decoded_claims.iter().map(|c| c.jti.clone()).collect();
    let status_age_secs = verify_revocation_status(
        &chain_jtis,
        &status_snapshot,
        now_unix,
        trust_anchors.max_status_age_secs,
    )
    .map_err(|failure| match failure {
        RevocationFailure::Stale {
            resolved_at_unix,
            now_unix,
            max_status_age_secs,
        } => VerificationError::service_unavailable(
            OutcomeClass::Availability,
            "revocation_stale",
            Some(ERR_REVOCATION_STALE),
            Some("NEG-12"),
            format!(
                "revocation status snapshot is stale or out of range (resolved_at={}, now={}, max_age={})",
                resolved_at_unix, now_unix, max_status_age_secs
            ),
        ),
        RevocationFailure::Revoked => VerificationError::unauthorized(
            "revoked",
            Some(ERR_GRANT_REVOKED),
            DPOP_INVALID_TOKEN_CHALLENGE,
            Some("NEG-11"),
            // Intentionally hop-opaque: never disclose whether root, intermediate, or leaf was revoked.
            "delegation grant chain revoked",
        ),
    })?;

    // -------------------------------------------------------------------------
    // Stage 6: Target Resource URI Membership in Leaf `aud` (NEG-05), Scope, Resource, & max_spend
    // -------------------------------------------------------------------------
    if !audience_contains_target(&leaf_claims.aud, &verified_dpop.normalized_htu) {
        return Err(VerificationError::forbidden(
            "audience_mismatch",
            Some(ERR_AUDIENCE_MISMATCH),
            Some("NEG-05"),
            "target resource URI is not authorized in leaf grant aud",
        ));
    }

    if let Some(required_scope) = req.required_scope.as_deref() {
        if !leaf_claims.scopes.contains(required_scope) {
            return Err(VerificationError::forbidden(
                "insufficient_scope",
                Some(ERR_INSUFFICIENT_SCOPE),
                None,
                format!("required scope '{}' not granted by leaf token", required_scope),
            ));
        }
    }

    if let Some(target_res) = req.target_resource_id.as_deref() {
        if let Some(allowed_res) = &leaf_claims.resources {
            if !allowed_res.contains(target_res) {
                return Err(VerificationError::forbidden(
                    "resource_not_allowed",
                    Some(ERR_RESOURCE_NOT_ALLOWED),
                    None,
                    format!("target resource '{}' not permitted by leaf grant", target_res),
                ));
            }
        }
    }

    if let Some(max_spend) = leaf_claims.constraints.max_spend {
        if req.requested_amount > max_spend {
            return Err(VerificationError::forbidden(
                "max_spend_exceeded",
                Some(ERR_EXPOSURE_LIMIT_EXCEEDED),
                None,
                format!(
                    "requested amount {} exceeds leaf max_spend {}",
                    req.requested_amount, max_spend
                ),
            ));
        }
    }

    // -------------------------------------------------------------------------
    // Stage 7: Aggregate Constraint Enforcement (NEG-13)
    // -------------------------------------------------------------------------
    let mut subtree_ceilings = Vec::new();
    let mut has_unsupported_aggregate = false;

    for (hop, claims) in decoded_claims.iter().enumerate() {
        if let Some(limit) = claims.constraints.max_subtree {
            subtree_ceilings.push(SubtreeCeiling {
                hop,
                ancestor_jti: claims.jti.clone(),
                limit,
            });
        }
        if !claims.aggregate_constraints.is_empty() {
            has_unsupported_aggregate = true;
        }
    }

    if (!subtree_ceilings.is_empty() && !jti_store.has_shared_accounting_backend())
        || has_unsupported_aggregate
    {
        return Err(VerificationError::service_unavailable(
            OutcomeClass::CouldNotVerify,
            "unenforceable_constraint",
            Some(ERR_UNENFORCEABLE_CONSTRAINT),
            Some("NEG-13"),
            "aggregate constraint (such as max_subtree) cannot be enforced without an active shared accounting backend",
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 8: Single-Use jti Lifecycle & Continuous Exposure Tracking (NFR-04, NEG-10a/b/c)
    // Checked STRICTLY AFTER signature, DPoP cnf.jkt holder verification, HRoT, revocation, & aud.
    // -------------------------------------------------------------------------
    let scope_key = ExposureScopeKey::new(root_claims.tenant_id.clone(), root_claims.sub.clone());

    let enforce_single_use = leaf_claims.single_use
        || force_single_use
        || jti_store.get_state(&leaf_claims.jti) != JtiState::Unseen;

    let jti_state = if enforce_single_use {
        jti_store
            .acquire_single_use(AcquireJtiRequest {
                jti: leaf_claims.jti.clone(),
                operation_id: req.operation_id.clone(),
                now_unix,
                lease_ttl_secs: trust_anchors.default_lease_ttl_secs,
                scope_key,
                ancestor_jtis: chain_jtis.clone(),
                requested_amount: req.requested_amount,
                monthly_limit: leaf_claims.constraints.monthly_exposure_limit,
                subtree_ceilings,
            })
            .map_err(map_jti_acquire_error)?
    } else {
        jti_store
            .reserve_multi_use(ReserveMultiUseRequest {
                leaf_jti: leaf_claims.jti.clone(),
                operation_id: req.operation_id.clone(),
                now_unix,
                scope_key,
                ancestor_jtis: chain_jtis.clone(),
                requested_amount: req.requested_amount,
                monthly_limit: leaf_claims.constraints.monthly_exposure_limit,
                subtree_ceilings,
            })
            .map_err(map_jti_acquire_error)?;
        JtiState::Unseen
    };

    let parent_hashes: Vec<Option<String>> = decoded_claims
        .iter()
        .map(|c| c.parent_hash.clone())
        .collect();
    let iss_chain: Vec<String> = decoded_claims.iter().map(|c| c.iss.clone()).collect();

    Ok(VerificationReceipt {
        root_sub: root_claims.sub.clone(),
        tenant_id: root_claims.tenant_id.clone(),
        leaf_actor: leaf_claims.actor.clone(),
        leaf_jti: leaf_claims.jti.clone(),
        operation_id: req.operation_id.clone(),
        ancestor_jtis: chain_jtis,
        parent_hashes,
        leaf_iss: leaf_claims.iss.clone(),
        iss_chain,
        effective_scopes: leaf_claims.scopes.clone(),
        effective_exp: leaf_claims.exp,
        depth: leaf_claims.depth,
        normalized_target_uri: verified_dpop.normalized_htu,
        dpop_jkt: verified_dpop.jkt,
        dpop_ath: verified_dpop.ath,
        status_age_secs,
        jti_state,
        provenance,
        anchor_provenance: anchor_summaries,
        exposure_reserved_amount: req.requested_amount,
        verified_at_unix: now_unix,
    })
}

fn audience_contains_target(aud_list: &[String], normalized_target_uri: &str) -> bool {
    aud_list.iter().any(|entry| {
        if entry == normalized_target_uri {
            return true;
        }
        match normalize_uri(entry, false) {
            Ok(norm) => norm == normalized_target_uri,
            Err(_) => false,
        }
    })
}

/// Maps Citadel's granular `VerificationError::reason_code` strings to the canonical
/// reason code taxonomy used by `conformance/wimse-delegation-interop-01/bundles/vectors.json`.
///
/// Normalization entries are loaded dynamically from
/// `conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json` via
/// [`conformance::load_policy_map`]. Granular verifier codes (such as `dpop_jkt_mismatch`,
/// `dpop_private_jwk`, `audience_mismatch`, and `untrusted_issuer`) remain preserved on
/// [`VerificationError::reason_code`] for diagnostics and existing unit tests, while this
/// helper normalizes them to the interop bundle vocabulary.
pub fn bundle_reason_code(reason_code: &str) -> &str {
    conformance::cached_policy_map().normalize_reason_code(reason_code)
}

fn map_core_chain_error(err: WimseError) -> VerificationError {
    match &err {
        WimseError::UntrustedTda { .. } | WimseError::InvalidSignature { .. } => {
            VerificationError::unauthorized(
                "untrusted_issuer",
                Some(ERR_UNTRUSTED_ISSUER),
                DPOP_INVALID_TOKEN_CHALLENGE,
                Some("NEG-08"),
                err.to_string(),
            )
        }
        WimseError::TokenExpired { .. } => VerificationError::unauthorized(
            "token_expired",
            Some(ERR_GRANT_EXPIRED),
            DPOP_INVALID_TOKEN_CHALLENGE,
            Some("NEG-09"),
            err.to_string(),
        ),
        WimseError::TokenNotYetValid { .. } => VerificationError::unauthorized(
            "token_not_yet_valid",
            Some(ERR_GRANT_EXPIRED),
            DPOP_INVALID_TOKEN_CHALLENGE,
            Some("NEG-09"),
            err.to_string(),
        ),
        WimseError::InvalidTimeWindow { .. } => VerificationError::unauthorized(
            "invalid_time_window",
            Some(ERR_GRANT_EXPIRED),
            DPOP_INVALID_TOKEN_CHALLENGE,
            Some("NEG-09"),
            err.to_string(),
        ),
        WimseError::SubjectContinuityViolation { .. } => VerificationError::unauthorized(
            "subject_continuity_violation",
            Some(ERR_SUBJECT_CONTINUITY),
            DPOP_INVALID_TOKEN_CHALLENGE,
            None,
            err.to_string(),
        ),
        WimseError::TenantContinuityViolation { .. }
        | WimseError::TenantBoundaryViolation { .. }
        | WimseError::DomainBoundaryViolation { .. }
        | WimseError::SubjectDomainBoundaryViolation { .. }
        | WimseError::TdaScopeCeilingExceeded { .. } => VerificationError::unauthorized(
            "tda_boundary_violation",
            Some(ERR_SUBJECT_CONTINUITY),
            DPOP_INVALID_TOKEN_CHALLENGE,
            None,
            err.to_string(),
        ),
        WimseError::RootHasParentHash
        | WimseError::MissingParentHash { .. }
        | WimseError::ParentHashMismatch { .. }
        | WimseError::DelegatorMismatch { .. }
        | WimseError::DuplicateTokenId { .. }
        | WimseError::MalformedToken { .. }
        | WimseError::EmptyChain => VerificationError::forbidden(
            "chain_integrity_violation",
            Some(ERR_BROKEN_CHAIN),
            Some("NEG-02"),
            err.to_string(),
        ),
        WimseError::MaxDepthExceeded { .. } | WimseError::InvalidDepth { .. } => {
            VerificationError::forbidden(
                "depth_exceeded",
                Some(ERR_DEPTH_EXCEEDED),
                Some("NEG-03"),
                err.to_string(),
            )
        }
        WimseError::RedelegationForbidden { .. } => VerificationError::forbidden(
            "redelegation_disallowed",
            Some(ERR_REDELEGATION_DISALLOWED),
            Some("NEG-04"),
            err.to_string(),
        ),
        WimseError::ScopeEscalation { .. } => VerificationError::forbidden(
            "scope_widened",
            Some(ERR_SCOPE_WIDENED),
            Some("NEG-01"),
            err.to_string(),
        ),
        WimseError::MaxDepthEscalation { .. }
        | WimseError::MaxLifetimeExceeded { .. }
        | WimseError::ExpirationEscalation { .. }
        | WimseError::NotBeforeEscalation { .. }
        | WimseError::AudienceEscalation { .. }
        | WimseError::ResourceEscalation { .. }
        | WimseError::ConstraintEscalation { .. } => VerificationError::forbidden(
            "attenuation_violation",
            Some(ERR_ATTENUATION_VIOLATION),
            Some("NEG-01"),
            err.to_string(),
        ),
        WimseError::MissingRequiredScope { .. } => VerificationError::forbidden(
            "insufficient_scope",
            Some(ERR_INSUFFICIENT_SCOPE),
            None,
            err.to_string(),
        ),
        WimseError::Neg13UnsupportedMaxSubtree { .. } => VerificationError::service_unavailable(
            OutcomeClass::CouldNotVerify,
            "unenforceable_constraint",
            Some(ERR_UNENFORCEABLE_CONSTRAINT),
            Some("NEG-13"),
            err.to_string(),
        ),
        _ => VerificationError::unauthorized(
            "chain_verification_failed",
            Some(ERR_BROKEN_CHAIN),
            DPOP_INVALID_TOKEN_CHALLENGE,
            None,
            err.to_string(),
        ),
    }
}

fn map_jti_acquire_error(err: JtiAcquireError) -> VerificationError {
    match err {
        JtiAcquireError::GrantReplayed { .. } => VerificationError::forbidden(
            "grant_replayed",
            Some(ERR_GRANT_REPLAYED),
            Some("NEG-10a"),
            err.to_string(),
        ),
        JtiAcquireError::GrantAborted { .. } => VerificationError::forbidden(
            "grant_aborted",
            Some(ERR_GRANT_REPLAYED),
            Some("NEG-10e"),
            err.to_string(),
        ),
        JtiAcquireError::OperationInFlight { .. } => VerificationError::conflict(
            OutcomeClass::Availability,
            "operation_in_flight",
            ERR_OPERATION_IN_FLIGHT,
            Some("NEG-10b"),
            err.to_string(),
        ),
        JtiAcquireError::ActionInFlight { .. } => VerificationError::conflict(
            OutcomeClass::Policy,
            "action_in_flight",
            ERR_ACTION_IN_FLIGHT,
            Some("NEG-10b"),
            err.to_string(),
        ),
        JtiAcquireError::ReconciliationUnavailable { .. } => VerificationError::service_unavailable(
            OutcomeClass::Availability,
            "reconciliation_unavailable",
            Some(ERR_RECONCILIATION_UNAVAILABLE),
            Some("NEG-10c"),
            err.to_string(),
        ),
        JtiAcquireError::GlobalStopActive { .. } => VerificationError::service_unavailable(
            OutcomeClass::Availability,
            "global_stop_active",
            Some(ERR_GLOBAL_STOP_ACTIVE),
            None,
            err.to_string(),
        ),
        JtiAcquireError::MonthlyExposureExceeded { .. } => VerificationError::forbidden(
            "exposure_limit_exceeded",
            Some(ERR_EXPOSURE_LIMIT_EXCEEDED),
            None,
            err.to_string(),
        ),
        JtiAcquireError::SubtreeBudgetExceeded { .. } => VerificationError::forbidden(
            "subtree_budget_exceeded",
            Some(ERR_EXPOSURE_LIMIT_EXCEEDED),
            None,
            err.to_string(),
        ),
        JtiAcquireError::InvalidOperationId => VerificationError {
            http_status: 400,
            outcome_class: OutcomeClass::Policy,
            reason_code: "invalid_operation_id",
            error_uri: None,
            www_authenticate: None,
            conformance_code: None,
            detail: err.to_string(),
        },
        JtiAcquireError::DpopProofReplayed { .. } => VerificationError::unauthorized(
            "dpop_replay",
            Some(ERR_INVALID_DPOP_PROOF),
            r#"DPoP error="invalid_dpop_proof""#,
            Some("NEG-06"),
            err.to_string(),
        ),
        JtiAcquireError::ExposureOverflow | JtiAcquireError::StoreUnavailable(_) => {
            VerificationError::service_unavailable(
                OutcomeClass::Availability,
                "jti_store_unavailable",
                Some(ERR_STORE_UNAVAILABLE),
                None,
                err.to_string(),
            )
        }
    }
}
