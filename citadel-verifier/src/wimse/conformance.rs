//! Deterministic WIMSE Delegation Interop Profile 01 conformance fixture model, generator,
//! and dynamic bundle loader.
//!
//! Uses fixed, test-only ES256 (P-256) keys (NEVER production keys) to generate all 23 seed
//! JSON fixtures under `conformance/wimse-delegation-interop-01/fixtures/` plus
//! `emilia-stop-cases.json`. Every `DT_0` (token 0) carries a valid `client_id` claim prior
//! to ES256 signing for cross-loader compatibility with ASOR-04 Section 11 02-mode loaders
//! (Python `attenu-guard` 0.23.0 and TypeScript 0.17.0).
//!
//! ## Interop Bundle Reconciliation Matrix (`bundles/vectors.json`, 38 vectors <-> 23 seed fixtures)
//!
//! Reason-code normalization and intentional ID splits are externalized in
//! `conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json`
//! and loaded dynamically via [`load_policy_map`]. All 17 shared IDs maintain full 4-way
//! normalized parity with zero deferred overrides.
//!
//! ### Shared IDs (17 present in both sets — 100% normalized parity)
//! - `POS-01` .. `POS-04`: `ALLOW / 200 / allow / reason_code=None` (exact parity; `POS-04`
//!   verifies inclusive `[0, max_status_age_secs]` at 299 s and 300 s).
//! - `NEG-01`: `DENY / 403 / policy / scope_widened` (`ERR_SCOPE_WIDENED`; exact parity).
//! - `NEG-02`: `DENY / 403 / policy` (`chain_integrity_violation` -> `invalid_parent_hash`).
//! - `NEG-03`: `DENY / 403 / policy / depth_exceeded` (exact parity).
//! - `NEG-04`: `DENY / 403 / policy / redelegation_disallowed` (exact parity; `DT_0.sub`
//!   continuity remains enforced in `citadel-verifier` and covered by unit/integration tests).
//! - `NEG-05`: `DENY / 403 / policy` (`audience_mismatch` -> `invalid_audience`).
//! - `NEG-06`: `DENY / 401 / policy` (`dpop_*` granular codes -> `invalid_dpop`).
//! - `NEG-07`: `DENY / 401 / policy` (`dpop_ath_mismatch` -> `invalid_ath`).
//! - `NEG-08`: `DENY / 401 / policy` (`untrusted_issuer` -> `invalid_issuer`).
//! - `NEG-10a`: `DENY / 403 / policy / grant_replayed` (exact parity).
//! - `NEG-10b`: `HOLD_AMBIGUOUS / 409 / availability / operation_in_flight` (exact parity).
//! - `NEG-10c`: `FAIL_CLOSED / 503 / availability / reconciliation_unavailable` (exact parity).
//! - `NEG-10e`: `DENY / 403 / policy` (`grant_aborted` -> `reauth_required`).
//! - `NEG-13`: `FAIL_CLOSED / 503 / could_not_verify / unenforceable_constraint` (exact parity).
//!
//! ### Intentional Splits
//! - `NEG-09` (Citadel) <-> `NEG-09a`, `NEG-09b`, `NEG-09c`, `NEG-09d` (bundle): seed fixture
//!   `NEG-09` covers `NEG-09a` (`token_expired`, 401); `neg09_nbf_and_exp_with_configurable_skew_enforced`
//!   also covers premature `nbf` (`NEG-09c`, `token_not_yet_valid`, 401) and skew bounds (`POS-05`).
//! - `NEG-11a`, `NEG-11b` (Citadel) <-> `NEG-11` (bundle): intentionally split into root-revoked
//!   and leaf-revoked fixtures to assert hop-opaque error indistinguishability; both match bundle
//!   `NEG-11` (`DENY / 401 / policy / revoked`).
//! - `NEG-12` (Citadel) <-> `NEG-12a`, `NEG-12b` (bundle): seed fixture `NEG-12` matches `NEG-12a`
//!   (`FAIL_CLOSED / 503 / availability / revocation_stale`, including failed refresh immutability).
//! - `NEG-10d` (bundle): `NEG-10d` (`action_conflict`, 409 / policy) corresponds to step 2 of
//!   Citadel `NEG-10b` (`action_in_flight`, 409 / policy).
//!
//! ### Bundle-Only IDs (not materialized as standalone seed fixtures)
//! - `NEG-15` .. `NEG-17`: HTTP `WIMSE-Delegation-Chain` framing / duplicate header / JSON hygiene (400).
//! - `NEG-18`: HTTP header size limit > 16,384 bytes (`FAIL_CLOSED / 431`).
//! - `NEG-19` .. `NEG-21`: ASOR-04 `authorization_details` validation and `path_prefix` translation (400/403).
//! - `NEG-22a` .. `NEG-22d`: Leaf action enforcement (`action_unauthorized`, 403; scope, resource,
//!   and spend limits enforced in `verify_delegation_request` Stage 6).
//! - `POS-05` .. `POS-06`: Clock skew tolerance and full leaf action-constraint satisfaction (200).
//!
//! ### Citadel Extension Fixtures Retained
//! - `RUN-C`, `RUN-D` (WIMSE-01-pilot two-step retry traces) and `emilia-stop-cases.json`
//!   (EMILIA Protocol UTC rollover, global Stop, and missing-source inconclusive evaluation).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use sakshi_core::wimse::{DelegationConstraints, TdaPolicy};
use serde::{Deserialize, Serialize};

use super::{
    compute_ath, encode_parent_hash, sign_compact_jws_es256, ConfirmationClaim, DpopClaims,
    GrantClaims, Jwk, JwkSet, JwsProtectedHeader, StatusSnapshot, TrustAnchors,
    ERR_ACTION_IN_FLIGHT, ERR_AUDIENCE_MISMATCH, ERR_BROKEN_CHAIN, ERR_DEPTH_EXCEEDED,
    ERR_DPOP_ATH_MISMATCH, ERR_GRANT_EXPIRED, ERR_GRANT_REPLAYED, ERR_GRANT_REVOKED,
    ERR_INVALID_DPOP_PROOF, ERR_OPERATION_IN_FLIGHT, ERR_RECONCILIATION_UNAVAILABLE,
    ERR_REDELEGATION_DISALLOWED, ERR_REVOCATION_STALE, ERR_SCOPE_WIDENED,
    ERR_UNENFORCEABLE_CONSTRAINT, ERR_UNTRUSTED_ISSUER,
};

pub const FIXTURE_NOW_UNIX: u64 = 1_780_000_000;
pub const TDA_ISSUER: &str = "https://tda.tenant-a.example";
pub const TDA_ROGUE_ISSUER: &str = "https://tda.rogue.example";
pub const TENANT_ID: &str = "tenant-a";
pub const TRUST_DOMAIN: &str = "tenant-a.example";
pub const ROOT_SUB: &str = "urn:tenant-a:principal:alice";
pub const ROOT_CLIENT_ID: &str = "spiffe://tenant-a.example/agent/orchestrator";
pub const ACTOR_ORCHESTRATOR: &str = "spiffe://tenant-a.example/agent/orchestrator";
pub const ACTOR_PLANNER: &str = "spiffe://tenant-a.example/agent/planner";
pub const ACTOR_EXECUTOR: &str = "spiffe://tenant-a.example/agent/executor";
pub const TARGET_URI: &str = "https://payments.tenant-a.example/v1/transfers";

/// Canonical 38-vector interop bundle path relative to the workspace root.
pub const INTEROP_BUNDLE_RELATIVE_PATH: &str =
    "conformance/wimse-delegation-interop-01/bundles/vectors.json";

/// Pinned interop bundle source manifest lockfile path relative to the workspace root.
pub const INTEROP_SOURCE_LOCK_RELATIVE_PATH: &str =
    "conformance/wimse-delegation-interop-01/interop-source.lock";

/// Citadel WIMSE policy overlay config path relative to the workspace root.
pub const POLICY_MAP_RELATIVE_PATH: &str =
    "conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json";

// -----------------------------------------------------------------------------
// Dynamic Interop Bundle Loader (`bundles/vectors.json`, 38 vectors)
// -----------------------------------------------------------------------------

/// Expected verifier outcome carried inside each entry of `bundles/vectors.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleExpected {
    pub decision: String,
    pub http_status: u16,
    pub outcome_class: String,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub downstream_invocations: Option<usize>,
    #[serde(default)]
    pub receiver_observation: Option<serde_json::Value>,
}

/// Inner payload of a vector entry from `conformance/wimse-delegation-interop-01/bundles/vectors.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVectorPayload {
    pub id: String,
    pub title: String,
    pub section_ref: String,
    pub binding: String,
    #[serde(default)]
    pub offline_mode: bool,
    pub now_unix: u64,
    pub expected: BundleExpected,
    #[serde(default)]
    pub trust_anchors: serde_json::Value,
    #[serde(default)]
    pub status_list: serde_json::Value,
    #[serde(default)]
    pub request: serde_json::Value,
    #[serde(default)]
    pub grant_chain: serde_json::Value,
    #[serde(default)]
    pub jti_state: Option<serde_json::Value>,
    #[serde(default)]
    pub retry_trace: Option<serde_json::Value>,
}

/// Top-level vector record parsed from `conformance/wimse-delegation-interop-01/bundles/vectors.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteropBundleVector {
    pub id: String,
    pub title: String,
    pub decision: String,
    pub status: u16,
    pub category: String,
    #[serde(default)]
    pub summary: String,
    pub reason: String,
    #[serde(default)]
    pub reason_code: Option<String>,
    pub sourcefile: String,
    pub payload: BundleVectorPayload,
}

/// Dynamically loaded interop conformance bundle with deterministic ordering and lookup by `id`.
#[derive(Debug, Clone)]
pub struct InteropBundle {
    vectors: Vec<InteropBundleVector>,
    by_id: BTreeMap<String, usize>,
}

impl InteropBundle {
    /// Returns the number of vectors loaded from the bundle.
    pub fn len(&self) -> usize {
        self.vectors.len()
    }

    /// Returns `true` if the bundle contains zero vectors.
    pub fn is_empty(&self) -> bool {
        self.vectors.is_empty()
    }

    /// Returns all parsed vectors in bundle order.
    pub fn vectors(&self) -> &[InteropBundleVector] {
        &self.vectors
    }

    /// Looks up a bundle vector by its conformance identifier (e.g. `"NEG-01"`, `"POS-01"`).
    pub fn get(&self, id: &str) -> Option<&InteropBundleVector> {
        self.by_id.get(id).and_then(|&idx| self.vectors.get(idx))
    }

    /// Returns an iterator over all vector IDs in sorted order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.by_id.keys().map(String::as_str)
    }

    /// Returns a map from vector `id` to its parsed [`InteropBundleVector`].
    pub fn by_id(&self) -> BTreeMap<&str, &InteropBundleVector> {
        self.by_id
            .iter()
            .map(|(k, &idx)| (k.as_str(), &self.vectors[idx]))
            .collect()
    }
}

/// Resolves the canonical path to `conformance/wimse-delegation-interop-01/bundles/vectors.json`
/// starting from `CARGO_MANIFEST_DIR` and walking up to the workspace root.
pub fn default_interop_bundle_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_candidate = manifest_dir
        .parent()
        .map(|p| p.join(INTEROP_BUNDLE_RELATIVE_PATH));
    if let Some(path) = workspace_candidate {
        if path.exists() {
            return path;
        }
    }
    manifest_dir.join(INTEROP_BUNDLE_RELATIVE_PATH)
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes` using `ring`.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    hex::encode(digest.as_ref())
}

/// Parses and indexes an interop bundle from raw JSON bytes, failing loudly on duplicate or empty vector IDs.
pub fn parse_interop_bundle_bytes(raw: &[u8], source_label: &str) -> Result<InteropBundle, String> {
    let vectors: Vec<InteropBundleVector> = serde_json::from_slice(raw)
        .map_err(|e| format!("failed to parse interop bundle {}: {}", source_label, e))?;

    let mut by_id = BTreeMap::new();
    for (idx, vec_entry) in vectors.iter().enumerate() {
        if vec_entry.id.trim().is_empty() {
            return Err(format!(
                "empty vector id at index {} in interop bundle {}",
                idx, source_label
            ));
        }
        if by_id.insert(vec_entry.id.clone(), idx).is_some() {
            return Err(format!(
                "duplicate vector id '{}' in interop bundle {}",
                vec_entry.id, source_label
            ));
        }
    }

    Ok(InteropBundle { vectors, by_id })
}

/// Loads and indexes an interop bundle JSON file from an explicit path.
pub fn load_interop_bundle_from(path: &Path) -> Result<InteropBundle, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read interop bundle {}: {}", path.display(), e))?;
    parse_interop_bundle_bytes(&raw, &path.display().to_string())
}

/// Dynamically loads the 38-vector interop bundle from
/// `conformance/wimse-delegation-interop-01/bundles/vectors.json` relative to the workspace root.
pub fn load_interop_bundle_vectors() -> Result<InteropBundle, String> {
    let path = default_interop_bundle_path();
    load_interop_bundle_from(&path)
}

// -----------------------------------------------------------------------------
// Pinned Interop Source Manifest Lock (`interop-source.lock`)
// -----------------------------------------------------------------------------

/// Pinned provenance and integrity manifest for `bundles/vectors.json`, stored at
/// `conformance/wimse-delegation-interop-01/interop-source.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteropSourceLock {
    pub source_repo: String,
    pub bundle_path: String,
    pub bundle_sha256: String,
    pub vector_count: usize,
    pub pinned_ref: String,
    #[serde(default)]
    pub pinned_commit: Option<String>,
    #[serde(default)]
    pub schema_version: Option<String>,
}

/// Resolves the canonical path to `conformance/wimse-delegation-interop-01/interop-source.lock`
/// starting from `CARGO_MANIFEST_DIR` and walking up to the workspace root.
pub fn default_interop_source_lock_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_candidate = manifest_dir
        .parent()
        .map(|p| p.join(INTEROP_SOURCE_LOCK_RELATIVE_PATH));
    if let Some(path) = workspace_candidate {
        if path.exists() {
            return path;
        }
    }
    manifest_dir.join(INTEROP_SOURCE_LOCK_RELATIVE_PATH)
}

/// Parses and validates an `interop-source.lock` JSON payload, rejecting duplicate keys and
/// malformed SHA-256 digests.
pub fn parse_interop_source_lock_json(raw: &str) -> Result<InteropSourceLock, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    serde::de::DeserializeSeed::deserialize(RejectDuplicateKeys, &mut de)
        .map_err(|e| format!("invalid interop-source.lock JSON: {}", e))?;
    de.end()
        .map_err(|e| format!("trailing characters in interop-source.lock JSON: {}", e))?;

    let lock: InteropSourceLock = serde_json::from_str(raw)
        .map_err(|e| format!("failed to deserialize interop-source.lock JSON: {}", e))?;

    if lock.source_repo.trim().is_empty() {
        return Err("interop-source.lock field 'source_repo' must not be empty".to_string());
    }
    if lock.bundle_path.trim().is_empty() {
        return Err("interop-source.lock field 'bundle_path' must not be empty".to_string());
    }
    if lock.pinned_ref.trim().is_empty() {
        return Err("interop-source.lock field 'pinned_ref' must not be empty".to_string());
    }
    if lock.bundle_sha256.len() != 64
        || !lock
            .bundle_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "interop-source.lock field 'bundle_sha256' must be 64 lowercase hex characters, got '{}'",
            lock.bundle_sha256
        ));
    }

    Ok(lock)
}

/// Loads and validates `interop-source.lock` from an explicit path.
pub fn load_interop_source_lock_from(path: &Path) -> Result<InteropSourceLock, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read interop-source.lock {}: {}", path.display(), e))?;
    parse_interop_source_lock_json(&raw)
        .map_err(|e| format!("failed to parse interop-source.lock {}: {}", path.display(), e))
}

/// Loads the workspace `conformance/wimse-delegation-interop-01/interop-source.lock`.
pub fn load_interop_source_lock() -> Result<InteropSourceLock, String> {
    let path = default_interop_source_lock_path();
    load_interop_source_lock_from(&path)
}

/// Verifies raw interop bundle bytes against a parsed [`InteropSourceLock`], checking exact
/// SHA-256 digest match, absence of duplicate vector IDs, and exact `vector_count` parity.
pub fn verify_interop_bundle_bytes_against_lock(
    lock: &InteropSourceLock,
    raw_bytes: &[u8],
    source_label: &str,
) -> Result<InteropBundle, String> {
    let actual_sha256 = compute_sha256_hex(raw_bytes);
    if actual_sha256 != lock.bundle_sha256 {
        return Err(format!(
            "interop bundle SHA-256 mismatch for {}: expected {} (from interop-source.lock), computed {}. Update interop-source.lock via sync-bundle.py if the bundle change is intentional.",
            source_label, lock.bundle_sha256, actual_sha256
        ));
    }

    let bundle = parse_interop_bundle_bytes(raw_bytes, source_label)?;
    if bundle.len() != lock.vector_count {
        return Err(format!(
            "interop bundle vector_count mismatch for {}: expected {} (from interop-source.lock), parsed {}",
            source_label,
            lock.vector_count,
            bundle.len()
        ));
    }

    Ok(bundle)
}

/// Loads `lock_path`, resolves its `bundle_path` relative to `workspace_root`, and verifies
/// exact SHA-256 digest, unique vector IDs, and `vector_count` match.
pub fn verify_interop_bundle_against_lock(
    lock_path: &Path,
    workspace_root: &Path,
) -> Result<(InteropSourceLock, InteropBundle), String> {
    let lock = load_interop_source_lock_from(lock_path)?;
    let rel = Path::new(&lock.bundle_path);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "interop-source.lock bundle_path '{}' must be a safe workspace-relative path",
            lock.bundle_path
        ));
    }

    let bundle_path = workspace_root.join(rel);
    let raw_bytes = fs::read(&bundle_path)
        .map_err(|e| format!("failed to read interop bundle {}: {}", bundle_path.display(), e))?;
    let bundle = verify_interop_bundle_bytes_against_lock(
        &lock,
        &raw_bytes,
        &bundle_path.display().to_string(),
    )?;
    Ok((lock, bundle))
}

/// Verifies the workspace's default `interop-source.lock` against `bundles/vectors.json`.
pub fn verify_default_interop_bundle_lock() -> Result<(InteropSourceLock, InteropBundle), String> {
    let lock_path = default_interop_source_lock_path();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .filter(|p| p.join(INTEROP_SOURCE_LOCK_RELATIVE_PATH).exists())
        .unwrap_or(&manifest_dir);
    verify_interop_bundle_against_lock(&lock_path, workspace_root)
}

// -----------------------------------------------------------------------------
// Dynamic Citadel Policy Map Loader (`overlays/citadel-policy-map.json`)
// -----------------------------------------------------------------------------

/// Expected outcome tuple declared inside a [`DeferredOverride`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOutcomeExpectation {
    pub decision: String,
    pub http_status: u16,
    pub outcome_class: String,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_reason_code: Option<String>,
}

/// Explicit declaration of a deferred deviation between Citadel and `bundles/vectors.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredOverride {
    pub bundle_expected: PolicyOutcomeExpectation,
    pub citadel_expected: PolicyOutcomeExpectation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_bundle_id: Option<String>,
    pub reason: String,
    pub status: String,
}

/// Pair of `(citadel_id, bundle_id)` asserted for 4-way normalized parity within an [`IdSplitMapping`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdSplitParityPair {
    pub citadel_id: String,
    pub bundle_id: String,
}

/// Explicit mapping documenting an intentional vector ID split between Citadel fixtures and the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdSplitMapping {
    pub id: String,
    pub citadel_ids: Vec<String>,
    pub bundle_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parity_pairs: Vec<IdSplitParityPair>,
    pub notes: String,
}

/// Externalized Citadel WIMSE policy overlay loaded from
/// `conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitadelPolicyMap {
    pub schema_version: String,
    pub bundle_ref: String,
    pub reason_code_map: BTreeMap<String, String>,
    pub id_splits: Vec<IdSplitMapping>,
    pub deferred_overrides: BTreeMap<String, DeferredOverride>,
    #[serde(default)]
    pub bundle_only_ids: Vec<String>,
}

impl CitadelPolicyMap {
    /// Normalizes a granular Citadel verifier `reason_code` to the canonical bundle vocabulary.
    /// Returns `reason_code` unchanged if no override mapping is configured.
    pub fn normalize_reason_code<'a>(&'a self, reason_code: &'a str) -> &'a str {
        self.reason_code_map
            .get(reason_code)
            .map(String::as_str)
            .unwrap_or(reason_code)
    }

    /// Returns the union of all bundle-only vector IDs accounted for across `id_splits` and
    /// `bundle_only_ids`.
    pub fn all_bundle_only_ids(&self) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        for split in &self.id_splits {
            for bid in &split.bundle_ids {
                out.insert(bid.as_str());
            }
        }
        for bid in &self.bundle_only_ids {
            out.insert(bid.as_str());
        }
        out
    }
}

struct RejectDuplicateKeys;

impl<'de> serde::de::DeserializeSeed<'de> for RejectDuplicateKeys {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(RejectDuplicateKeysVisitor)
    }
}

struct RejectDuplicateKeysVisitor;

impl<'de> serde::de::Visitor<'de> for RejectDuplicateKeysVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("valid JSON without duplicate object keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element_seed(RejectDuplicateKeys)?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key '{}'",
                    key
                )));
            }
            map.next_value_seed(RejectDuplicateKeys)?;
        }
        Ok(())
    }
}

/// Resolves the canonical path to `conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json`
/// starting from `CARGO_MANIFEST_DIR` and walking up to the workspace root.
pub fn default_policy_map_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_candidate = manifest_dir
        .parent()
        .map(|p| p.join(POLICY_MAP_RELATIVE_PATH));
    if let Some(path) = workspace_candidate {
        if path.exists() {
            return path;
        }
    }
    manifest_dir.join(POLICY_MAP_RELATIVE_PATH)
}

/// Parses and validates a Citadel policy map JSON string, rejecting any duplicate JSON object keys
/// as well as duplicate split or bundle-only identifiers.
pub fn parse_policy_map_json(raw: &str) -> Result<CitadelPolicyMap, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    serde::de::DeserializeSeed::deserialize(RejectDuplicateKeys, &mut de)
        .map_err(|e| format!("invalid policy map JSON: {}", e))?;
    de.end()
        .map_err(|e| format!("trailing characters in policy map JSON: {}", e))?;

    let policy_map: CitadelPolicyMap = serde_json::from_str(raw)
        .map_err(|e| format!("failed to deserialize policy map JSON: {}", e))?;

    let mut seen_splits = BTreeSet::new();
    for split in &policy_map.id_splits {
        if !seen_splits.insert(split.id.as_str()) {
            return Err(format!(
                "duplicate id_splits entry '{}'",
                split.id
            ));
        }
    }

    let mut seen_bundle_only = BTreeSet::new();
    for bid in &policy_map.bundle_only_ids {
        if !seen_bundle_only.insert(bid.as_str()) {
            return Err(format!("duplicate bundle_only_ids entry '{}'", bid));
        }
    }

    Ok(policy_map)
}

/// Loads and validates a Citadel policy map JSON file from an explicit path.
pub fn load_policy_map_from(path: &Path) -> Result<CitadelPolicyMap, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy map {}: {}", path.display(), e))?;
    parse_policy_map_json(&raw)
        .map_err(|e| format!("failed to parse policy map {}: {}", path.display(), e))
}

/// Dynamically loads the Citadel policy overlay config from
/// `conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json` relative to the
/// workspace root.
pub fn load_policy_map() -> Result<CitadelPolicyMap, String> {
    let path = default_policy_map_path();
    load_policy_map_from(&path)
}

static DEFAULT_POLICY_MAP: OnceLock<CitadelPolicyMap> = OnceLock::new();

pub(crate) fn cached_policy_map() -> &'static CitadelPolicyMap {
    DEFAULT_POLICY_MAP.get_or_init(|| {
        let path = default_policy_map_path();
        if path.exists() {
            load_policy_map_from(&path).unwrap_or_else(|e| {
                panic!(
                    "failed to load WIMSE policy map {}: {}",
                    path.display(),
                    e
                )
            })
        } else {
            parse_policy_map_json(include_str!(
                "../../../conformance/wimse-delegation-interop-01/overlays/citadel-policy-map.json"
            ))
            .expect("embedded citadel-policy-map.json must parse cleanly")
        }
    })
}

// -----------------------------------------------------------------------------
// Fixed deterministic ES256 (P-256) test-only PKCS#8 keys — NEVER USE IN PRODUCTION
// -----------------------------------------------------------------------------
const TEST_ONLY_ES256_PKCS8_TDA_PRIMARY: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    0x9a, 0xc4, 0x84, 0xf5, 0x0e, 0x68, 0x91, 0x89, 0x3c, 0x8a, 0x29, 0xff,
    0x3c, 0xe7, 0xdc, 0x8a, 0xea, 0xa3, 0x67, 0x93, 0xd5, 0x7f, 0x8b, 0xfd,
    0xfe, 0xcd, 0xf2, 0xa4, 0x11, 0xb4, 0x44, 0xb2, 0xa1, 0x44, 0x03, 0x42,
    0x00, 0x04, 0x57, 0x37, 0x25, 0xa5, 0x7b, 0xc9, 0x5d, 0xa3, 0x7a, 0xaf,
    0x1f, 0x64, 0x78, 0x0d, 0xc3, 0x56, 0xfc, 0x0d, 0xb7, 0x17, 0x9b, 0xb5,
    0x8b, 0x2b, 0x0a, 0xd9, 0x5c, 0x0a, 0x06, 0x42, 0xfa, 0x78, 0x9a, 0xbe,
    0xfc, 0xc0, 0x3f, 0x39, 0x1d, 0x63, 0xb7, 0xb6, 0x56, 0x91, 0xdd, 0x21,
    0x8a, 0x19, 0xb9, 0x3a, 0xf6, 0xfa, 0x52, 0x8f, 0xc1, 0x8d, 0xb3, 0x03,
    0xde, 0xf4, 0x2b, 0x66, 0x06, 0x5a,
];

const TEST_ONLY_ES256_PKCS8_TDA_ROGUE: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    0x6b, 0xf3, 0x27, 0x4a, 0xd6, 0x49, 0x26, 0x10, 0x50, 0xb8, 0x46, 0x3b,
    0xda, 0x79, 0xd6, 0x4d, 0x3f, 0xbc, 0xef, 0x34, 0xec, 0xab, 0x63, 0x07,
    0xd8, 0x89, 0xaf, 0xa0, 0x32, 0xc0, 0x36, 0x3c, 0xa1, 0x44, 0x03, 0x42,
    0x00, 0x04, 0xd8, 0xe7, 0xa3, 0x2d, 0xe5, 0xce, 0xd8, 0x26, 0x5f, 0x60,
    0xc2, 0x97, 0x22, 0xab, 0x65, 0x5b, 0x04, 0xde, 0x21, 0xc9, 0x62, 0x17,
    0x64, 0xa9, 0x2b, 0xfe, 0xf1, 0x1f, 0x60, 0xaa, 0xbb, 0x76, 0xcf, 0x59,
    0x2b, 0x89, 0xaf, 0xe1, 0x26, 0x8c, 0x17, 0xf0, 0x78, 0xb3, 0xf4, 0xae,
    0x65, 0xb3, 0x39, 0xcd, 0x65, 0xa8, 0xb0, 0x4d, 0x1e, 0xa3, 0xf5, 0xaf,
    0x31, 0x45, 0x7a, 0x4c, 0xc0, 0x2c,
];

const TEST_ONLY_ES256_PKCS8_HOLDER_PRIMARY: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    0xc0, 0x7e, 0x7b, 0x0b, 0x3b, 0x58, 0xdb, 0x0f, 0x1b, 0x5b, 0x6d, 0x72,
    0x05, 0x69, 0x40, 0x3f, 0xb6, 0xe5, 0xf6, 0x0d, 0x5a, 0xd6, 0xfe, 0x38,
    0x34, 0x8c, 0xf9, 0xb5, 0xb7, 0x8c, 0xbe, 0x93, 0xa1, 0x44, 0x03, 0x42,
    0x00, 0x04, 0x92, 0xd9, 0x0b, 0x44, 0x5d, 0x9f, 0x26, 0x2f, 0x81, 0xcd,
    0x3c, 0x70, 0x13, 0x6c, 0xe8, 0x78, 0xb0, 0x03, 0xe2, 0x4f, 0x19, 0xec,
    0x8c, 0x6d, 0x65, 0xbc, 0x3b, 0x53, 0xf0, 0x62, 0xac, 0xd2, 0x1c, 0xdf,
    0x3e, 0x56, 0x26, 0x47, 0xb8, 0xa7, 0xd6, 0x10, 0xe3, 0x1c, 0x69, 0x3a,
    0x43, 0x8b, 0x85, 0x33, 0x1f, 0xe2, 0x5f, 0x46, 0x9c, 0x73, 0x39, 0x59,
    0xf2, 0x91, 0x1c, 0x28, 0x7d, 0xd5,
];

const TEST_ONLY_ES256_PKCS8_HOLDER_WRONG: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    0x68, 0xf5, 0x6d, 0x36, 0x80, 0xad, 0x7a, 0xba, 0x83, 0xe4, 0x36, 0xca,
    0x06, 0x2e, 0x7c, 0x10, 0x47, 0x68, 0x62, 0xf3, 0xbe, 0x15, 0x3b, 0xd8,
    0x6a, 0x50, 0x2a, 0x4f, 0xe3, 0x8c, 0x32, 0x21, 0xa1, 0x44, 0x03, 0x42,
    0x00, 0x04, 0xf1, 0x88, 0x8d, 0xec, 0xa8, 0x29, 0x59, 0xf6, 0xa2, 0x38,
    0x85, 0x72, 0xd7, 0xae, 0xcb, 0x18, 0x81, 0x13, 0xa4, 0x31, 0x3f, 0xb6,
    0x3f, 0xa3, 0x5f, 0x23, 0x2b, 0x06, 0x1c, 0x7e, 0xf1, 0x75, 0xe9, 0xbf,
    0x29, 0xb8, 0xdb, 0x6c, 0x12, 0xc9, 0xbd, 0x0e, 0xd6, 0x66, 0xbf, 0x7a,
    0x2f, 0x0e, 0x4f, 0x92, 0x60, 0x47, 0xd3, 0x06, 0xde, 0x6c, 0xcb, 0x6b,
    0x8a, 0x49, 0x83, 0xc1, 0x02, 0x4e,
];

/// Fixed deterministic ES256 key bundle for conformance fixture generation and testing.
pub struct DeterministicEs256Keys {
    pub tda_primary: EcdsaKeyPair,
    pub tda_primary_jwk: Jwk,
    pub tda_rogue: EcdsaKeyPair,
    pub holder_primary: EcdsaKeyPair,
    pub holder_primary_jwk: Jwk,
    pub holder_primary_jkt: String,
    pub holder_wrong: EcdsaKeyPair,
    pub holder_wrong_jwk: Jwk,
}

impl DeterministicEs256Keys {
    pub fn load() -> Self {
        let rng = SystemRandom::new();
        let tda_primary = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            TEST_ONLY_ES256_PKCS8_TDA_PRIMARY,
            &rng,
        )
        .expect("fixed TDA primary ES256 test key");
        let tda_primary_jwk = Jwk::from_p256_uncompressed_public_key(
            Some("tda-primary-es256-01".to_string()),
            tda_primary.public_key().as_ref(),
        )
        .expect("TDA primary JWK");

        let tda_rogue = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            TEST_ONLY_ES256_PKCS8_TDA_ROGUE,
            &rng,
        )
        .expect("fixed TDA rogue ES256 test key");

        let holder_primary = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            TEST_ONLY_ES256_PKCS8_HOLDER_PRIMARY,
            &rng,
        )
        .expect("fixed holder primary ES256 test key");
        let holder_primary_jwk = Jwk::from_p256_uncompressed_public_key(
            None,
            holder_primary.public_key().as_ref(),
        )
        .expect("holder primary JWK");
        let holder_primary_jkt = holder_primary_jwk.thumbprint_s256().expect("jkt");

        let holder_wrong = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            TEST_ONLY_ES256_PKCS8_HOLDER_WRONG,
            &rng,
        )
        .expect("fixed holder wrong ES256 test key");
        let holder_wrong_jwk = Jwk::from_p256_uncompressed_public_key(
            None,
            holder_wrong.public_key().as_ref(),
        )
        .expect("holder wrong JWK");

        Self {
            tda_primary,
            tda_primary_jwk,
            tda_rogue,
            holder_primary,
            holder_primary_jwk,
            holder_primary_jkt,
            holder_wrong,
            holder_wrong_jwk,
        }
    }
}

// -----------------------------------------------------------------------------
// Schema-aligned Conformance Fixture Structures
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceFixture {
    pub id: String,
    pub title: String,
    pub section_ref: String,
    pub binding: String,
    pub now_unix: u64,
    pub trust_anchors: FixtureTrustAnchors,
    pub status_list: FixtureStatusSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti_state: Option<FixtureJtiSeed>,
    pub request: FixtureRequest,
    pub grant_chain: Vec<String>,
    pub expected: FixtureExpected,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<FixtureStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureTrustAnchors {
    pub tdas: Vec<FixtureTdaEntry>,
    pub clock_skew_secs: u64,
    pub max_status_age_secs: u64,
    #[serde(default = "default_dpop_max_age")]
    pub dpop_max_age_secs: u64,
    #[serde(default = "default_lease_ttl")]
    pub default_lease_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chain_depth: Option<u32>,
    #[serde(default)]
    pub require_hardware_anchor: bool,
    #[serde(default)]
    pub shared_accounting_backend: bool,
    #[serde(default = "default_true")]
    pub dpop_replay_protection: bool,
}

fn default_dpop_max_age() -> u64 {
    60
}
fn default_lease_ttl() -> u64 {
    300
}
fn default_true() -> bool {
    true
}

impl FixtureTrustAnchors {
    pub fn to_verifier_trust_anchors(&self) -> TrustAnchors {
        let mut anchors = TrustAnchors::new()
            .with_clock_skew_secs(self.clock_skew_secs)
            .with_max_status_age_secs(self.max_status_age_secs)
            .with_dpop_max_age_secs(self.dpop_max_age_secs)
            .with_require_hardware_anchor(self.require_hardware_anchor)
            .with_default_lease_ttl_secs(self.default_lease_ttl_secs);
        anchors.max_chain_depth = self.max_chain_depth;

        for tda in &self.tdas {
            let policy = TdaPolicy {
                tda_id: tda.tda_id.clone(),
                allowed_tenants: tda.allowed_tenants.iter().cloned().collect(),
                allowed_trust_domains: tda.allowed_trust_domains.iter().cloned().collect(),
                allowed_subject_prefixes: tda.allowed_subject_prefixes.clone(),
                scope_ceiling: tda
                    .scope_ceiling
                    .as_ref()
                    .map(|v| v.iter().cloned().collect()),
                max_chain_depth: tda.max_chain_depth,
                verifying_key: None,
                require_hardware_anchor: tda.require_hardware_anchor,
            };
            anchors.tda_registry.register(policy);
            anchors
                .tda_jwks
                .register_jwks(tda.tda_id.clone(), tda.jwks.clone());
        }
        anchors
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureTdaEntry {
    pub tda_id: String,
    pub allowed_tenants: Vec<String>,
    pub allowed_trust_domains: Vec<String>,
    #[serde(default)]
    pub allowed_subject_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_ceiling: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chain_depth: Option<u32>,
    #[serde(default)]
    pub require_hardware_anchor: bool,
    pub jwks: JwkSet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureStatusSnapshot {
    pub resolved_at_unix: u64,
    pub revoked_jtis: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_refresh_at_unix: Option<u64>,
}

impl FixtureStatusSnapshot {
    pub fn to_status_snapshot(&self) -> StatusSnapshot {
        let mut snap = StatusSnapshot::new(self.resolved_at_unix, self.revoked_jtis.clone());
        if let Some(failed_at) = self.last_failed_refresh_at_unix {
            snap.record_failed_refresh(failed_at);
        }
        snap
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureJtiSeed {
    pub records: Vec<FixtureJtiSeedRecord>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reconciliation_unavailable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureJtiSeedRecord {
    pub jti: String,
    pub operation_id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquired_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted_at_unix: Option<u64>,
    #[serde(default)]
    pub ambiguous: bool,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub root_sub: String,
    #[serde(default)]
    pub ancestor_jtis: Vec<String>,
    #[serde(default)]
    pub reserved_amount: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureRequest {
    pub http_method: String,
    pub target_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_proof: Option<String>,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_resource_id: Option<String>,
    #[serde(default)]
    pub requested_amount: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureExpected {
    pub decision: String,
    pub http_status: u16,
    pub outcome_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub www_authenticate: Option<String>,
    #[serde(default)]
    pub hop_opaque: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_leaf_jti_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_dispatches: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_status_lookups: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureStep {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_list: Option<FixtureStatusSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<FixtureRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_allow_action: Option<String>,
    pub expected: FixtureExpected,
}

// -----------------------------------------------------------------------------
// Iman Schrock's emilia-stop-cases.json Structures
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmiliaStopCasesFile {
    pub schema_version: String,
    pub source: String,
    pub cases: Vec<EmiliaStopCaseEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmiliaStopCaseEntry {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub tenant_id: String,
    pub root_sub: String,
    pub monthly_exposure_limit: u64,
    pub t1_unix: u64,
    pub t2_unix: u64,
    pub initial_amount: u64,
    pub second_amount: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_source_status: Option<String>,
    pub expected_outcome: String,
}

// -----------------------------------------------------------------------------
// Helper Builders
// -----------------------------------------------------------------------------

fn scopes(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn default_trust_anchors(keys: &DeterministicEs256Keys) -> FixtureTrustAnchors {
    FixtureTrustAnchors {
        tdas: vec![FixtureTdaEntry {
            tda_id: TDA_ISSUER.to_string(),
            allowed_tenants: vec![TENANT_ID.to_string()],
            allowed_trust_domains: vec![TRUST_DOMAIN.to_string()],
            allowed_subject_prefixes: vec!["urn:tenant-a:principal:".to_string()],
            scope_ceiling: Some(vec![
                "payments:initiate".to_string(),
                "payments:read".to_string(),
                "ledger:read".to_string(),
            ]),
            max_chain_depth: Some(3),
            require_hardware_anchor: false,
            jwks: JwkSet::with_keys(vec![keys.tda_primary_jwk.clone()]),
        }],
        clock_skew_secs: 15,
        max_status_age_secs: 300,
        dpop_max_age_secs: 60,
        default_lease_ttl_secs: 300,
        max_chain_depth: Some(3),
        require_hardware_anchor: false,
        shared_accounting_backend: false,
        dpop_replay_protection: true,
    }
}

fn sign_grant(claims: &GrantClaims, kp: &EcdsaKeyPair, kid: &str) -> String {
    let header = JwsProtectedHeader {
        alg: "ES256".to_string(),
        typ: Some("wimse-delegation+jwt".to_string()),
        kid: Some(kid.to_string()),
        jwk: None,
    };
    sign_compact_jws_es256(&header, claims, kp).expect("ES256 grant sign")
}

fn sign_dpop(
    kp: &EcdsaKeyPair,
    jwk: &Jwk,
    htm: &str,
    htu: &str,
    leaf_raw: &str,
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
        ath: Some(compute_ath(leaf_raw)),
        nonce: None,
    };
    sign_compact_jws_es256(&header, &claims, kp).expect("ES256 DPoP sign")
}

/// Builds a `DT_0` root grant containing a valid `client_id` claim before signing.
fn root_claims(jti: &str, now: u64) -> GrantClaims {
    GrantClaims {
        iss: TDA_ISSUER.to_string(),
        sub: ROOT_SUB.to_string(),
        client_id: Some(ROOT_CLIENT_ID.to_string()),
        aud: vec![
            TARGET_URI.to_string(),
            "https://ledger.tenant-a.example/v1/entries".to_string(),
        ],
        jti: jti.to_string(),
        iat: now - 120,
        nbf: Some(now - 120),
        exp: now + 3_600,
        tenant_id: TENANT_ID.to_string(),
        trust_domain: TRUST_DOMAIN.to_string(),
        actor: ACTOR_ORCHESTRATOR.to_string(),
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
            monthly_exposure_limit: None,
            custom_upper_bounds: BTreeMap::new(),
            custom_lower_bounds: BTreeMap::new(),
        },
        aggregate_constraints: BTreeMap::new(),
        cnf: None,
        single_use: true,
    }
}

fn child_claims(
    parent_claims: &GrantClaims,
    parent_raw: &str,
    jti: &str,
    actor: &str,
    cnf_jkt: Option<&str>,
    single_use: bool,
) -> GrantClaims {
    let mut c = parent_claims.clone();
    c.client_id = None;
    c.jti = jti.to_string();
    c.delegator = Some(parent_claims.actor.clone());
    c.actor = actor.to_string();
    c.depth = parent_claims.depth + 1;
    c.parent_hash = Some(encode_parent_hash(parent_raw));
    c.iat = parent_claims.iat + 10;
    c.nbf = Some(parent_claims.effective_nbf() + 10);
    c.exp = parent_claims.exp - 60;
    c.cnf = cnf_jkt.map(|jkt| ConfirmationClaim {
        jkt: jkt.to_string(),
    });
    c.single_use = single_use;
    c
}

fn fresh_status(now: u64) -> FixtureStatusSnapshot {
    FixtureStatusSnapshot {
        resolved_at_unix: now,
        revoked_jtis: Vec::new(),
        last_failed_refresh_at_unix: None,
    }
}

fn req(op_id: &str, dpop: Option<String>, amount: u64) -> FixtureRequest {
    FixtureRequest {
        http_method: "POST".to_string(),
        target_uri: TARGET_URI.to_string(),
        dpop_proof: dpop,
        operation_id: op_id.to_string(),
        required_scope: Some("payments:initiate".to_string()),
        target_resource_id: Some("acct:1001".to_string()),
        requested_amount: amount,
    }
}

fn build_2hop_valid(
    keys: &DeterministicEs256Keys,
    prefix: &str,
    single_use: bool,
) -> (Vec<String>, String, String, String) {
    let root_jti = format!("{}-dt0", prefix);
    let leaf_jti = format!("{}-dt1", prefix);
    let dt0_claims = root_claims(&root_jti, FIXTURE_NOW_UNIX);
    let dt0_raw = sign_grant(&dt0_claims, &keys.tda_primary, "tda-primary-es256-01");

    let mut dt1_claims = child_claims(
        &dt0_claims,
        &dt0_raw,
        &leaf_jti,
        ACTOR_EXECUTOR,
        Some(&keys.holder_primary_jkt),
        single_use,
    );
    dt1_claims.aud = vec![TARGET_URI.to_string()];
    dt1_claims.scopes = scopes(&["payments:initiate"]);
    dt1_claims.resources = Some(scopes(&["acct:1001"]));
    dt1_claims.allow_redelegation = false;
    let dt1_raw = sign_grant(&dt1_claims, &keys.tda_primary, "tda-primary-es256-01");

    (vec![dt0_raw, dt1_raw.clone()], root_jti, leaf_jti, dt1_raw)
}

/// Generates all 23 seed JSON fixtures plus `emilia-stop-cases.json` under `fixtures_dir`.
pub fn generate_all_fixtures(fixtures_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let keys = DeterministicEs256Keys::load();
    let pos_dir = fixtures_dir.join("positive");
    let neg_dir = fixtures_dir.join("negative");
    let retry_dir = fixtures_dir.join("retry");

    fs::create_dir_all(&pos_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&neg_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&retry_dir).map_err(|e| e.to_string())?;

    let mut fixtures: Vec<(PathBuf, ConformanceFixture)> = Vec::new();

    // -------------------------------------------------------------------------
    // POSITIVE FIXTURES (4)
    // -------------------------------------------------------------------------

    // 1. POS-01: 3-hop attenuated chain + ES256 DPoP
    {
        let dt0_c = root_claims("pos01-dt0", FIXTURE_NOW_UNIX);
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");

        let mut dt1_c = child_claims(&dt0_c, &dt0, "pos01-dt1", ACTOR_PLANNER, None, true);
        dt1_c.scopes = scopes(&["payments:initiate", "payments:read"]);
        dt1_c.constraints.max_spend = Some(2_500);
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");

        let mut dt2_c = child_claims(
            &dt1_c,
            &dt1,
            "pos01-dt2",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt2_c.aud = vec![TARGET_URI.to_string()];
        dt2_c.scopes = scopes(&["payments:initiate"]);
        dt2_c.resources = Some(scopes(&["acct:1001"]));
        dt2_c.constraints.max_spend = Some(1_000);
        dt2_c.allow_redelegation = false;
        let dt2 = sign_grant(&dt2_c, &keys.tda_primary, "tda-primary-es256-01");

        let dpop = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &dt2,
            FIXTURE_NOW_UNIX,
            "dpop-pos01-1",
        );

        fixtures.push((
            pos_dir.join("POS-01-attenuated-chain-dpop.json"),
            ConformanceFixture {
                id: "POS-01".to_string(),
                title: "Valid 3-hop attenuated ES256 delegation chain with DPoP binding".to_string(),
                section_ref: "Section 3.1-3.3".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-pos01-1", Some(dpop), 750),
                grant_chain: vec![dt0, dt1, dt2],
                expected: FixtureExpected {
                    decision: "ALLOW".to_string(),
                    http_status: 200,
                    outcome_class: "allow".to_string(),
                    problem_type: None,
                    reason_code: None,
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("COMMITTED".to_string()),
                    expected_dispatches: Some(1),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: Some("DT_0 includes client_id for ASOR-04 Section 11 02-mode loaders.".to_string()),
            },
        ));
    }

    // 2. POS-02: Single-use jti atomic acquire -> execute -> commit
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "pos02", true);
        let dpop = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX,
            "dpop-pos02-1",
        );
        fixtures.push((
            pos_dir.join("POS-02-single-use-jti-commit.json"),
            ConformanceFixture {
                id: "POS-02".to_string(),
                title: "Single-use grant acquires InFlight lease and commits with response digest".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-pos02-1", Some(dpop), 500),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "ALLOW".to_string(),
                    http_status: 200,
                    outcome_class: "allow".to_string(),
                    problem_type: None,
                    reason_code: None,
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("COMMITTED".to_string()),
                    expected_dispatches: Some(1),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 3. POS-03: Post-dispatch lost-response reconciliation
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "pos03", true);
        let dpop1 = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX,
            "dpop-pos03-p1",
        );
        let dpop2 = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX + 2,
            "dpop-pos03-p2",
        );
        let dpop3 = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX + 5,
            "dpop-pos03-p3",
        );

        let step1_req = req("op-pos03-1", Some(dpop1), 500);
        fixtures.push((
            pos_dir.join("POS-03-post-dispatch-lost-response-reconciliation.json"),
            ConformanceFixture {
                id: "POS-03".to_string(),
                title: "Post-dispatch lost response holds InFlight on retry then reconciles to Committed".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: step1_req.clone(),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "ALLOW".to_string(),
                    http_status: 200,
                    outcome_class: "allow".to_string(),
                    problem_type: None,
                    reason_code: None,
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("COMMITTED".to_string()),
                    expected_dispatches: Some(1),
                    expected_status_lookups: None,
                },
                steps: vec![
                    FixtureStep {
                        name: "initial_dispatch_drops_response".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX),
                        status_list: None,
                        request: Some(step1_req),
                        post_allow_action: Some("drop_response".to_string()),
                        expected: FixtureExpected {
                            decision: "ALLOW".to_string(),
                            http_status: 200,
                            outcome_class: "allow".to_string(),
                            problem_type: None,
                            reason_code: None,
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("IN_FLIGHT".to_string()),
                            expected_dispatches: Some(1),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "retry_same_op_returns_409_and_reconciles_provider_accepted".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX + 2),
                        status_list: None,
                        request: Some(req("op-pos03-1", Some(dpop2), 500)),
                        post_allow_action: Some("reconcile_accepted".to_string()),
                        expected: FixtureExpected {
                            decision: "HOLD_AMBIGUOUS".to_string(),
                            http_status: 409,
                            outcome_class: "availability".to_string(),
                            problem_type: Some(ERR_OPERATION_IN_FLIGHT.to_string()),
                            reason_code: Some("operation_in_flight".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("COMMITTED".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "post_reconciliation_replay_rejected_403".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX + 5),
                        status_list: None,
                        request: Some(req("op-pos03-2", Some(dpop3), 500)),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "DENY".to_string(),
                            http_status: 403,
                            outcome_class: "policy".to_string(),
                            problem_type: Some(ERR_GRANT_REPLAYED.to_string()),
                            reason_code: Some("grant_replayed".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("COMMITTED".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                ],
                notes: None,
            },
        ));
    }

    // 4. POS-04: Inclusive revocation cache boundary at 299s and 300s (max age 300s)
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "pos04", false);
        let snap_resolved = FIXTURE_NOW_UNIX - 299;
        let dpop_299 = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX,
            "dpop-pos04-299",
        );
        let dpop_300 = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX + 1,
            "dpop-pos04-300",
        );

        let step_299_req = req("op-pos04-299", Some(dpop_299), 100);
        fixtures.push((
            pos_dir.join("POS-04-inclusive-cache-boundary-299-300s.json"),
            ConformanceFixture {
                id: "POS-04".to_string(),
                title: "Inclusive revocation cache age boundary valid at 299s and 300s (max_status_age_secs=300)".to_string(),
                section_ref: "Section 3.5".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: FixtureStatusSnapshot {
                    resolved_at_unix: snap_resolved,
                    revoked_jtis: Vec::new(),
                    last_failed_refresh_at_unix: None,
                },
                jti_state: None,
                request: step_299_req.clone(),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "ALLOW".to_string(),
                    http_status: 200,
                    outcome_class: "allow".to_string(),
                    problem_type: None,
                    reason_code: None,
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: None,
                    expected_dispatches: Some(2),
                    expected_status_lookups: Some(2),
                },
                steps: vec![
                    FixtureStep {
                        name: "cache_age_299s_allowed".to_string(),
                        now_unix: Some(snap_resolved + 299),
                        status_list: None,
                        request: Some(step_299_req),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "ALLOW".to_string(),
                            http_status: 200,
                            outcome_class: "allow".to_string(),
                            problem_type: None,
                            reason_code: None,
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: None,
                            expected_dispatches: Some(1),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "cache_age_300s_inclusive_boundary_allowed".to_string(),
                        now_unix: Some(snap_resolved + 300),
                        status_list: None,
                        request: Some(req("op-pos04-300", Some(dpop_300), 100)),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "ALLOW".to_string(),
                            http_status: 200,
                            outcome_class: "allow".to_string(),
                            problem_type: None,
                            reason_code: None,
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: None,
                            expected_dispatches: Some(1),
                            expected_status_lookups: Some(1),
                        },
                    },
                ],
                notes: Some("Verifies 0 <= age <= max_status_age_secs is inclusive at 299s and 300s.".to_string()),
            },
        ));
    }

    // -------------------------------------------------------------------------
    // NEGATIVE FIXTURES (16)
    // -------------------------------------------------------------------------

    // 5. NEG-01: Scope widening
    {
        let mut dt0_c = root_claims("neg01-dt0", FIXTURE_NOW_UNIX);
        dt0_c.scopes = scopes(&["payments:read"]);
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg01-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt1_c.scopes = scopes(&["payments:read", "payments:initiate"]); // widened beyond parent!
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg01");

        fixtures.push((
            neg_dir.join("NEG-01-scope-widening.json"),
            ConformanceFixture {
                id: "NEG-01".to_string(),
                title: "Child delegation widens scopes beyond parent grant".to_string(),
                section_ref: "Section 3.2".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg01", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_SCOPE_WIDENED.to_string()),
                    reason_code: Some("scope_widened".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 6. NEG-02: Broken parent_hash chain link (403 Policy / chain_integrity_violation -> invalid_parent_hash)
    {
        let dt0_c = root_claims("neg02-dt0", FIXTURE_NOW_UNIX);
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg02-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt1_c.parent_hash = Some(hex::encode([0xAAu8; 32]));
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg02");

        fixtures.push((
            neg_dir.join("NEG-02-broken-parent-hash.json"),
            ConformanceFixture {
                id: "NEG-02".to_string(),
                title: "Child parent_hash does not match SHA-256 of immediate parent grant".to_string(),
                section_ref: "Section 2.2".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg02", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_BROKEN_CHAIN.to_string()),
                    reason_code: Some("chain_integrity_violation".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 7. NEG-03: Depth limit exceeded (depth > max_depth -> 403 Policy / depth_exceeded)
    {
        let mut dt0_c = root_claims("neg03-dt0", FIXTURE_NOW_UNIX);
        dt0_c.max_depth = 1;
        dt0_c.allow_redelegation = true;
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");

        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg03-dt1",
            ACTOR_PLANNER,
            None,
            true,
        );
        dt1_c.max_depth = 1;
        dt1_c.allow_redelegation = true;
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");

        let mut dt2_c = child_claims(
            &dt1_c,
            &dt1,
            "neg03-dt2",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt2_c.max_depth = 1;
        dt2_c.allow_redelegation = false;
        let dt2 = sign_grant(&dt2_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt2, FIXTURE_NOW_UNIX, "dpop-neg03");

        fixtures.push((
            neg_dir.join("NEG-03-depth-limit-exceeded.json"),
            ConformanceFixture {
                id: "NEG-03".to_string(),
                title: "Delegation chain depth exceeds max_depth limit".to_string(),
                section_ref: "Section 2.2".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg03", Some(dpop), 100),
                grant_chain: vec![dt0, dt1, dt2],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_DEPTH_EXCEEDED.to_string()),
                    reason_code: Some("depth_exceeded".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 8. NEG-04: Redelegation attempted when parent forbids redelegation (403 Policy / redelegation_disallowed)
    {
        let mut dt0_c = root_claims("neg04-dt0", FIXTURE_NOW_UNIX);
        dt0_c.allow_redelegation = false;
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg04-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg04");

        fixtures.push((
            neg_dir.join("NEG-04-redelegation-disallowed.json"),
            ConformanceFixture {
                id: "NEG-04".to_string(),
                title: "Redelegation attempted when parent forbids redelegation".to_string(),
                section_ref: "Section 2.2".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg04", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_REDELEGATION_DISALLOWED.to_string()),
                    reason_code: Some("redelegation_disallowed".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 9. NEG-05: Audience mismatch
    {
        let mut dt0_c = root_claims("neg05-dt0", FIXTURE_NOW_UNIX);
        dt0_c.aud = vec!["https://other.tenant-a.example/v1/read".to_string()];
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg05-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg05");

        fixtures.push((
            neg_dir.join("NEG-05-audience-mismatch.json"),
            ConformanceFixture {
                id: "NEG-05".to_string(),
                title: "Target resource URI is not present in leaf grant aud".to_string(),
                section_ref: "Section 3.3".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg05", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_AUDIENCE_MISMATCH.to_string()),
                    reason_code: Some("audience_mismatch".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 10. NEG-06: DPoP key thumbprint mismatch (wrong holder key)
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "neg06", true);
        let wrong_dpop = sign_dpop(
            &keys.holder_wrong,
            &keys.holder_wrong_jwk,
            "POST",
            TARGET_URI,
            &leaf,
            FIXTURE_NOW_UNIX,
            "dpop-neg06",
        );

        fixtures.push((
            neg_dir.join("NEG-06-dpop-invalid-proof.json"),
            ConformanceFixture {
                id: "NEG-06".to_string(),
                title: "DPoP proof signed by key whose RFC 7638 jkt does not match leaf cnf.jkt".to_string(),
                section_ref: "Section 3.3 / RFC 9449".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg06", Some(wrong_dpop), 100),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_INVALID_DPOP_PROOF.to_string()),
                    reason_code: Some("dpop_jkt_mismatch".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_token""#.to_string()),
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 11. NEG-07: DPoP ath mismatch
    {
        let (chain, _r, _l, _leaf) = build_2hop_valid(&keys, "neg07", true);
        let bad_ath_dpop = sign_dpop(
            &keys.holder_primary,
            &keys.holder_primary_jwk,
            "POST",
            TARGET_URI,
            "mismatched-leaf-token-bytes",
            FIXTURE_NOW_UNIX,
            "dpop-neg07",
        );

        fixtures.push((
            neg_dir.join("NEG-07-dpop-ath-mismatch.json"),
            ConformanceFixture {
                id: "NEG-07".to_string(),
                title: "DPoP proof ath hash does not match presented leaf delegation grant".to_string(),
                section_ref: "Section 3.3 / RFC 9449".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg07", Some(bad_ath_dpop), 100),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_DPOP_ATH_MISMATCH.to_string()),
                    reason_code: Some("dpop_ath_mismatch".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_dpop_proof""#.to_string()),
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 12. NEG-08: Untrusted TDA issuer / forged signature
    {
        let mut dt0_c = root_claims("neg08-dt0", FIXTURE_NOW_UNIX);
        dt0_c.iss = TDA_ROGUE_ISSUER.to_string();
        let dt0 = sign_grant(&dt0_c, &keys.tda_rogue, "tda-rogue-es256-01");
        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg08-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt1_c.iss = TDA_ISSUER.to_string();
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg08");

        fixtures.push((
            neg_dir.join("NEG-08-untrusted-issuer.json"),
            ConformanceFixture {
                id: "NEG-08".to_string(),
                title: "Root delegation grant issued by untrusted TDA issuer".to_string(),
                section_ref: "Section 3.1".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg08", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_UNTRUSTED_ISSUER.to_string()),
                    reason_code: Some("untrusted_issuer".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_token""#.to_string()),
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 13. NEG-09: Expired grant beyond clock_skew_secs
    {
        let dt0_c = root_claims("neg09-dt0", FIXTURE_NOW_UNIX);
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg09-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt1_c.iat = FIXTURE_NOW_UNIX - 200;
        dt1_c.nbf = Some(FIXTURE_NOW_UNIX - 200);
        dt1_c.exp = FIXTURE_NOW_UNIX - 30; // past clock_skew_secs = 15
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg09");

        fixtures.push((
            neg_dir.join("NEG-09-expired-grant.json"),
            ConformanceFixture {
                id: "NEG-09".to_string(),
                title: "Leaf delegation grant expired beyond configured clock skew".to_string(),
                section_ref: "Section 3.2".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg09", Some(dpop), 100),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_GRANT_EXPIRED.to_string()),
                    reason_code: Some("token_expired".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_token""#.to_string()),
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(0),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 14. NEG-10a: Committed single-use jti replay (403 urn:ietf:params:wimse:error:grant-replayed)
    {
        let (chain, root_jti, leaf_jti, leaf) = build_2hop_valid(&keys, "neg10a", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg10a");

        fixtures.push((
            neg_dir.join("NEG-10a-committed-jti-replay.json"),
            ConformanceFixture {
                id: "NEG-10a".to_string(),
                title: "Replay of already-committed single-use grant rejected 403".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: Some(FixtureJtiSeed {
                    records: vec![FixtureJtiSeedRecord {
                        jti: leaf_jti.clone(),
                        operation_id: "op-neg10a-original".to_string(),
                        state: "COMMITTED".to_string(),
                        acquired_at_unix: Some(FIXTURE_NOW_UNIX - 20),
                        lease_ttl_secs: Some(300),
                        committed_at_unix: Some(FIXTURE_NOW_UNIX - 10),
                        outcome_digest: Some("sha256:committed-prior-response".to_string()),
                        aborted_at_unix: None,
                        ambiguous: false,
                        tenant_id: TENANT_ID.to_string(),
                        root_sub: ROOT_SUB.to_string(),
                        ancestor_jtis: vec![root_jti, leaf_jti],
                        reserved_amount: 500,
                    }],
                    reconciliation_unavailable: false,
                }),
                request: req("op-neg10a-replay", Some(dpop), 500),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_GRANT_REPLAYED.to_string()),
                    reason_code: Some("grant_replayed".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("COMMITTED".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 15. NEG-10b: InFlight ambiguous retry (409 operation-in-flight & action-in-flight)
    {
        let (chain, root_jti, leaf_jti, leaf) = build_2hop_valid(&keys, "neg10b", true);
        let dpop_same = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg10b-same");
        let dpop_new = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX + 1, "dpop-neg10b-new");

        let same_op_req = req("op-neg10b-orig", Some(dpop_same), 500);
        fixtures.push((
            neg_dir.join("NEG-10b-inflight-ambiguous-retry.json"),
            ConformanceFixture {
                id: "NEG-10b".to_string(),
                title: "InFlight single-use grant retry returns 409 operation-in-flight (same op) and action-in-flight (new op)".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: Some(FixtureJtiSeed {
                    records: vec![FixtureJtiSeedRecord {
                        jti: leaf_jti.clone(),
                        operation_id: "op-neg10b-orig".to_string(),
                        state: "IN_FLIGHT".to_string(),
                        acquired_at_unix: Some(FIXTURE_NOW_UNIX - 5),
                        lease_ttl_secs: Some(300),
                        committed_at_unix: None,
                        outcome_digest: None,
                        aborted_at_unix: None,
                        ambiguous: true,
                        tenant_id: TENANT_ID.to_string(),
                        root_sub: ROOT_SUB.to_string(),
                        ancestor_jtis: vec![root_jti, leaf_jti],
                        reserved_amount: 500,
                    }],
                    reconciliation_unavailable: false,
                }),
                request: same_op_req.clone(),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "HOLD_AMBIGUOUS".to_string(),
                    http_status: 409,
                    outcome_class: "availability".to_string(),
                    problem_type: Some(ERR_OPERATION_IN_FLIGHT.to_string()),
                    reason_code: Some("operation_in_flight".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("IN_FLIGHT".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(2),
                },
                steps: vec![
                    FixtureStep {
                        name: "same_operation_id_returns_operation_in_flight".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX),
                        status_list: None,
                        request: Some(same_op_req),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "HOLD_AMBIGUOUS".to_string(),
                            http_status: 409,
                            outcome_class: "availability".to_string(),
                            problem_type: Some(ERR_OPERATION_IN_FLIGHT.to_string()),
                            reason_code: Some("operation_in_flight".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("IN_FLIGHT".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "new_operation_id_returns_action_in_flight".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX + 1),
                        status_list: None,
                        request: Some(req("op-neg10b-other", Some(dpop_new), 500)),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "HOLD_AMBIGUOUS".to_string(),
                            http_status: 409,
                            outcome_class: "policy".to_string(),
                            problem_type: Some(ERR_ACTION_IN_FLIGHT.to_string()),
                            reason_code: Some("action_in_flight".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("IN_FLIGHT".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                ],
                notes: None,
            },
        ));
    }

    // 16. NEG-10c: Unknown pre-dispatch / in-flight reconciliation unavailable -> 503 FAIL_CLOSED / availability
    {
        let (chain, root_jti, leaf_jti, leaf) = build_2hop_valid(&keys, "neg10c", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg10c-reconcile");

        fixtures.push((
            neg_dir.join("NEG-10c-reconciliation-unavailable.json"),
            ConformanceFixture {
                id: "NEG-10c".to_string(),
                title: "Unknown pre-dispatch reconciliation unavailable fails closed 503 while leaving leaf IN_FLIGHT".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: Some(FixtureJtiSeed {
                    records: vec![FixtureJtiSeedRecord {
                        jti: leaf_jti.clone(),
                        operation_id: "op-neg10c-orig".to_string(),
                        state: "IN_FLIGHT".to_string(),
                        acquired_at_unix: Some(FIXTURE_NOW_UNIX - 10),
                        lease_ttl_secs: Some(300),
                        committed_at_unix: None,
                        outcome_digest: None,
                        aborted_at_unix: None,
                        ambiguous: true,
                        tenant_id: TENANT_ID.to_string(),
                        root_sub: ROOT_SUB.to_string(),
                        ancestor_jtis: vec![root_jti, leaf_jti],
                        reserved_amount: 500,
                    }],
                    reconciliation_unavailable: true,
                }),
                request: req("op-neg10c-orig", Some(dpop), 500),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "FAIL_CLOSED".to_string(),
                    http_status: 503,
                    outcome_class: "availability".to_string(),
                    problem_type: Some(ERR_RECONCILIATION_UNAVAILABLE.to_string()),
                    reason_code: Some("reconciliation_unavailable".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("IN_FLIGHT".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 16b. NEG-10e: Pre-dispatch halt reconciliation -> confirmed ABORTED -> reuse rejected 403 (reauth_required)
    {
        let (chain, root_jti, leaf_jti, leaf) = build_2hop_valid(&keys, "neg10e", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg10e-reuse");

        fixtures.push((
            neg_dir.join("NEG-10e-aborted-reauth-required.json"),
            ConformanceFixture {
                id: "NEG-10e".to_string(),
                title: "Pre-dispatch halted grant reconciled to Aborted cannot be reused without fresh approval".to_string(),
                section_ref: "Section 3.4".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: Some(FixtureJtiSeed {
                    records: vec![FixtureJtiSeedRecord {
                        jti: leaf_jti.clone(),
                        operation_id: "op-neg10e-halted".to_string(),
                        state: "ABORTED".to_string(),
                        acquired_at_unix: Some(FIXTURE_NOW_UNIX - 10),
                        lease_ttl_secs: Some(300),
                        committed_at_unix: None,
                        outcome_digest: None,
                        aborted_at_unix: Some(FIXTURE_NOW_UNIX - 5),
                        ambiguous: false,
                        tenant_id: TENANT_ID.to_string(),
                        root_sub: ROOT_SUB.to_string(),
                        ancestor_jtis: vec![root_jti, leaf_jti],
                        reserved_amount: 500,
                    }],
                    reconciliation_unavailable: false,
                }),
                request: req("op-neg10e-retry", Some(dpop), 500),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 403,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_GRANT_REPLAYED.to_string()),
                    reason_code: Some("grant_aborted".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("ABORTED".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // 17. NEG-11a: Root or intermediate hop revoked (401 policy/revoked, hop-opaque)
    {
        let (chain, root_jti, _leaf_jti, leaf) = build_2hop_valid(&keys, "neg11a", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg11a");

        fixtures.push((
            neg_dir.join("NEG-11a-root-or-intermediate-revoked.json"),
            ConformanceFixture {
                id: "NEG-11a".to_string(),
                title: "Confirmed revocation of root grant rejects 401 without hop disclosure".to_string(),
                section_ref: "Section 3.5".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: FixtureStatusSnapshot {
                    resolved_at_unix: FIXTURE_NOW_UNIX,
                    revoked_jtis: vec![root_jti],
                    last_failed_refresh_at_unix: None,
                },
                jti_state: None,
                request: req("op-neg11a", Some(dpop), 100),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_GRANT_REVOKED.to_string()),
                    reason_code: Some("revoked".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_token""#.to_string()),
                    hop_opaque: true,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: Some("Response must be indistinguishable from NEG-11b (hop-opaque).".to_string()),
            },
        ));
    }

    // 18. NEG-11b: Refreshed leaf grant revoked (401 policy/revoked, hop-opaque)
    {
        let (chain, _root_jti, leaf_jti, leaf) = build_2hop_valid(&keys, "neg11b", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg11b");

        fixtures.push((
            neg_dir.join("NEG-11b-refreshed-leaf-revoked.json"),
            ConformanceFixture {
                id: "NEG-11b".to_string(),
                title: "Confirmed revocation of leaf grant after status refresh rejects 401 without hop disclosure".to_string(),
                section_ref: "Section 3.5".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: FixtureStatusSnapshot {
                    resolved_at_unix: FIXTURE_NOW_UNIX,
                    revoked_jtis: vec![leaf_jti],
                    last_failed_refresh_at_unix: None,
                },
                jti_state: None,
                request: req("op-neg11b", Some(dpop), 100),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_GRANT_REVOKED.to_string()),
                    reason_code: Some("revoked".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_token""#.to_string()),
                    hop_opaque: true,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: Some("Response must be indistinguishable from NEG-11a (hop-opaque).".to_string()),
            },
        ));
    }

    // 19. NEG-12: Stale status list at 301s (> 300s) with failed refresh (503 availability / revocation_stale)
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "neg12", true);
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-neg12");

        fixtures.push((
            neg_dir.join("NEG-12-stale-status-list.json"),
            ConformanceFixture {
                id: "NEG-12".to_string(),
                title: "Stale revocation status snapshot (301s > 300s) after failed refresh fails closed 503".to_string(),
                section_ref: "Section 3.5".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: FixtureStatusSnapshot {
                    resolved_at_unix: FIXTURE_NOW_UNIX - 301,
                    revoked_jtis: Vec::new(),
                    last_failed_refresh_at_unix: Some(FIXTURE_NOW_UNIX),
                },
                jti_state: None,
                request: req("op-neg12", Some(dpop), 100),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "FAIL_CLOSED".to_string(),
                    http_status: 503,
                    outcome_class: "availability".to_string(),
                    problem_type: Some(ERR_REVOCATION_STALE.to_string()),
                    reason_code: Some("revocation_stale".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: Some("Failed refresh attempt must not reset resolved_at_unix cache age.".to_string()),
            },
        ));
    }

    // 20. NEG-13: Offline unenforceable aggregate constraint max_subtree (503 could_not_verify / unenforceable_constraint)
    {
        let mut dt0_c = root_claims("neg13-dt0", FIXTURE_NOW_UNIX);
        dt0_c.constraints.max_subtree = Some(10_000);
        let dt0 = sign_grant(&dt0_c, &keys.tda_primary, "tda-primary-es256-01");
        let mut dt1_c = child_claims(
            &dt0_c,
            &dt0,
            "neg13-dt1",
            ACTOR_EXECUTOR,
            Some(&keys.holder_primary_jkt),
            true,
        );
        dt1_c.aud = vec![TARGET_URI.to_string()];
        dt1_c.scopes = scopes(&["payments:initiate"]);
        dt1_c.resources = Some(scopes(&["acct:1001"]));
        dt1_c.constraints.max_subtree = Some(5_000);
        let dt1 = sign_grant(&dt1_c, &keys.tda_primary, "tda-primary-es256-01");
        let dpop = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &dt1, FIXTURE_NOW_UNIX, "dpop-neg13");

        fixtures.push((
            neg_dir.join("NEG-13-offline-unenforceable-aggregate-constraint.json"),
            ConformanceFixture {
                id: "NEG-13".to_string(),
                title: "Offline verifier without shared accounting backend fails closed 503 on max_subtree".to_string(),
                section_ref: "Section 3.6".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: fresh_status(FIXTURE_NOW_UNIX),
                jti_state: None,
                request: req("op-neg13", Some(dpop), 250),
                grant_chain: vec![dt0, dt1],
                expected: FixtureExpected {
                    decision: "FAIL_CLOSED".to_string(),
                    http_status: 503,
                    outcome_class: "could_not_verify".to_string(),
                    problem_type: Some(ERR_UNENFORCEABLE_CONSTRAINT.to_string()),
                    reason_code: Some("unenforceable_constraint".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: Vec::new(),
                notes: None,
            },
        ));
    }

    // -------------------------------------------------------------------------
    // TWO-STEP RETRY TRACE FIXTURES (Mikhail Sergeev's WIMSE-01-pilot: Run C & Run D) (2 -> Total 22)
    // -------------------------------------------------------------------------

    // 21. RUN-C: 503 status outage with fresh proof P1 -> retry with fresh proof P2 -> 200 & single commit
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "runc", true);
        let dpop_p1 = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-runc-p1");
        let dpop_p2 = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX + 5, "dpop-runc-p2");

        let stale_snap = FixtureStatusSnapshot {
            resolved_at_unix: FIXTURE_NOW_UNIX - 301,
            revoked_jtis: Vec::new(),
            last_failed_refresh_at_unix: Some(FIXTURE_NOW_UNIX),
        };
        let fresh_snap = fresh_status(FIXTURE_NOW_UNIX + 5);

        let step1_req = req("op-runc-1", Some(dpop_p1), 500);
        let step2_req = req("op-runc-1", Some(dpop_p2), 500);

        fixtures.push((
            retry_dir.join("RUN-C-status-outage-fresh-proof-retry.json"),
            ConformanceFixture {
                id: "RUN-C".to_string(),
                title: "WIMSE-01-pilot Run C — 503 status outage with P1 then retry with fresh P2 succeeds 200 and commits leaf once".to_string(),
                section_ref: "WIMSE-01-pilot Run C / Section 3.4-3.5".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: stale_snap.clone(),
                jti_state: None,
                request: step1_req.clone(),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "ALLOW".to_string(),
                    http_status: 200,
                    outcome_class: "allow".to_string(),
                    problem_type: None,
                    reason_code: Some("allow".to_string()),
                    www_authenticate: None,
                    hop_opaque: false,
                    final_leaf_jti_state: Some("COMMITTED".to_string()),
                    expected_dispatches: Some(1),
                    expected_status_lookups: Some(2),
                },
                steps: vec![
                    FixtureStep {
                        name: "C1_status_outage_503_with_fresh_proof_P1".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX),
                        status_list: Some(stale_snap),
                        request: Some(step1_req),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "FAIL_CLOSED".to_string(),
                            http_status: 503,
                            outcome_class: "availability".to_string(),
                            problem_type: Some(ERR_REVOCATION_STALE.to_string()),
                            reason_code: Some("revocation_stale".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("UNSEEN".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "C2_retry_with_fresh_proof_P2_commits_once".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX + 5),
                        status_list: Some(fresh_snap),
                        request: Some(step2_req),
                        post_allow_action: Some("commit".to_string()),
                        expected: FixtureExpected {
                            decision: "ALLOW".to_string(),
                            http_status: 200,
                            outcome_class: "allow".to_string(),
                            problem_type: None,
                            reason_code: Some("allow".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("COMMITTED".to_string()),
                            expected_dispatches: Some(1),
                            expected_status_lookups: Some(1),
                        },
                    },
                ],
                notes: Some("Mikhail Sergeev WIMSE-01-pilot Run C: leaf stays UNSEEN on C1 (503) and commits exactly once on C2 (200).".to_string()),
            },
        ));
    }

    // 22. RUN-D: 503 status outage with P1 -> retry reusing P1 fails closed at DPoP jti replay (401) BEFORE any second status lookup or dispatch, leaving leaf UNSEEN
    {
        let (chain, _r, _l, leaf) = build_2hop_valid(&keys, "rund", true);
        let dpop_p1 = sign_dpop(&keys.holder_primary, &keys.holder_primary_jwk, "POST", TARGET_URI, &leaf, FIXTURE_NOW_UNIX, "dpop-rund-p1");

        let stale_snap = FixtureStatusSnapshot {
            resolved_at_unix: FIXTURE_NOW_UNIX - 301,
            revoked_jtis: Vec::new(),
            last_failed_refresh_at_unix: Some(FIXTURE_NOW_UNIX),
        };
        let fresh_snap = fresh_status(FIXTURE_NOW_UNIX + 5);

        let step1_req = req("op-rund-1", Some(dpop_p1.clone()), 500);
        let step2_req = req("op-rund-1", Some(dpop_p1), 500);

        fixtures.push((
            retry_dir.join("RUN-D-status-outage-replayed-proof-401.json"),
            ConformanceFixture {
                id: "RUN-D".to_string(),
                title: "WIMSE-01-pilot Run D — 503 status outage with P1 then retry reusing P1 fails 401 at DPoP replay before status lookup, leaving leaf UNSEEN".to_string(),
                section_ref: "WIMSE-01-pilot Run D / RFC 9449".to_string(),
                binding: "HTTP/MCP + RFC 9449 DPoP ES256".to_string(),
                now_unix: FIXTURE_NOW_UNIX,
                trust_anchors: default_trust_anchors(&keys),
                status_list: stale_snap.clone(),
                jti_state: None,
                request: step1_req.clone(),
                grant_chain: chain,
                expected: FixtureExpected {
                    decision: "DENY".to_string(),
                    http_status: 401,
                    outcome_class: "policy".to_string(),
                    problem_type: Some(ERR_INVALID_DPOP_PROOF.to_string()),
                    reason_code: Some("dpop_replay".to_string()),
                    www_authenticate: Some(r#"DPoP error="invalid_dpop_proof""#.to_string()),
                    hop_opaque: false,
                    final_leaf_jti_state: Some("UNSEEN".to_string()),
                    expected_dispatches: Some(0),
                    expected_status_lookups: Some(1),
                },
                steps: vec![
                    FixtureStep {
                        name: "D1_status_outage_503_with_proof_P1".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX),
                        status_list: Some(stale_snap),
                        request: Some(step1_req),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "FAIL_CLOSED".to_string(),
                            http_status: 503,
                            outcome_class: "availability".to_string(),
                            problem_type: Some(ERR_REVOCATION_STALE.to_string()),
                            reason_code: Some("revocation_stale".to_string()),
                            www_authenticate: None,
                            hop_opaque: false,
                            final_leaf_jti_state: Some("UNSEEN".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(1),
                        },
                    },
                    FixtureStep {
                        name: "D2_retry_reusing_P1_rejected_401_before_status_lookup".to_string(),
                        now_unix: Some(FIXTURE_NOW_UNIX + 5),
                        status_list: Some(fresh_snap),
                        request: Some(step2_req),
                        post_allow_action: None,
                        expected: FixtureExpected {
                            decision: "DENY".to_string(),
                            http_status: 401,
                            outcome_class: "policy".to_string(),
                            problem_type: Some(ERR_INVALID_DPOP_PROOF.to_string()),
                            reason_code: Some("dpop_replay".to_string()),
                            www_authenticate: Some(r#"DPoP error="invalid_dpop_proof""#.to_string()),
                            hop_opaque: false,
                            final_leaf_jti_state: Some("UNSEEN".to_string()),
                            expected_dispatches: Some(0),
                            expected_status_lookups: Some(0),
                        },
                    },
                ],
                notes: Some("Mikhail Sergeev WIMSE-01-pilot Run D: D2 fails at DPoP jti replay protection (401) before any second status lookup or dispatch, keeping leaf UNSEEN.".to_string()),
            },
        ));
    }

    assert_eq!(fixtures.len(), 23, "must generate exactly 23 seed fixtures");

    let mut written = Vec::with_capacity(fixtures.len() + 1);
    for (path, fixture) in fixtures {
        let json = serde_json::to_string_pretty(&fixture).map_err(|e| e.to_string())?;
        fs::write(&path, format!("{}\n", json)).map_err(|e| e.to_string())?;
        written.push(path);
    }

    // Write Iman Schrock's emilia-stop-cases.json
    let emilia_cases = EmiliaStopCasesFile {
        schema_version: "1.0".to_string(),
        source: "Iman Schrock — EMILIA Protocol Stop & Rollover Conformance Cases".to_string(),
        cases: vec![
            EmiliaStopCaseEntry {
                id: "EMILIA-ROLLOVER-01".to_string(),
                kind: "rollover".to_string(),
                title: "In-flight exposure carries across UTC calendar month/year rollover without resetting ceilings".to_string(),
                tenant_id: TENANT_ID.to_string(),
                root_sub: ROOT_SUB.to_string(),
                monthly_exposure_limit: 10_000,
                t1_unix: 1_767_225_300, // 2025-12-31T23:55:00Z
                t2_unix: 1_767_225_900, // 2026-01-01T00:05:00Z
                initial_amount: 8_000,
                second_amount: 3_000,
                stop_reason: None,
                inventory_source_status: None,
                expected_outcome: "ROLLOVER_CARRIES_EXPOSURE_AND_BLOCKS_OVER_LIMIT".to_string(),
            },
            EmiliaStopCaseEntry {
                id: "EMILIA-STOP-01".to_string(),
                kind: "stop".to_string(),
                title: "Emergency global Stop halts new admissions while preserving in-flight state for replacement worker lookup and recovery".to_string(),
                tenant_id: TENANT_ID.to_string(),
                root_sub: ROOT_SUB.to_string(),
                monthly_exposure_limit: 10_000,
                t1_unix: FIXTURE_NOW_UNIX,
                t2_unix: FIXTURE_NOW_UNIX + 10,
                initial_amount: 4_000,
                second_amount: 1_000,
                stop_reason: Some("emergency-halt-operator-trigger".to_string()),
                inventory_source_status: None,
                expected_outcome: "STOP_PRESERVES_IN_FLIGHT_AND_ALLOWS_RECOVERY".to_string(),
            },
            EmiliaStopCaseEntry {
                id: "EMILIA-MISSING-SOURCE-01".to_string(),
                kind: "missing_source".to_string(),
                title: "Incomplete or unresolvable inventory status evaluates strictly to UNVERIFIED / INCONCLUSIVE rather than false Pass".to_string(),
                tenant_id: TENANT_ID.to_string(),
                root_sub: ROOT_SUB.to_string(),
                monthly_exposure_limit: 10_000,
                t1_unix: FIXTURE_NOW_UNIX,
                t2_unix: FIXTURE_NOW_UNIX + 10,
                initial_amount: 4_000,
                second_amount: 0,
                stop_reason: None,
                inventory_source_status: Some("UNRESOLVABLE_INCOMPLETE_INVENTORY".to_string()),
                expected_outcome: "UNVERIFIED_INCONCLUSIVE".to_string(),
            },
        ],
    };

    let emilia_path = fixtures_dir.join("emilia-stop-cases.json");
    let emilia_json = serde_json::to_string_pretty(&emilia_cases).map_err(|e| e.to_string())?;
    fs::write(&emilia_path, format!("{}\n", emilia_json)).map_err(|e| e.to_string())?;
    written.push(emilia_path);

    Ok(written)
}
