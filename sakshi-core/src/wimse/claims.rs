use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::anchor::HardwareAnchorEvidence;
use super::WimseError;

/// Compute the SHA-256 digest of a delegation token's canonical wire bytes.
/// Used to verify `DT_i.parent_hash == sha256(DT_{i-1}.raw_bytes)`.
pub fn compute_token_hash(raw_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time 32-byte equality check to avoid timing side-channels on digest checks.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Extract the trust domain component from a SPIFFE ID (`spiffe://<trust-domain>/...`).
/// Returns `None` if `id` is not a well-formed SPIFFE URI.
pub fn extract_spiffe_trust_domain(id: &str) -> Option<&str> {
    let rest = id.strip_prefix("spiffe://")?;
    let domain = rest.split('/').next()?;
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

/// Attenuable numeric and aggregate constraints attached to a WIMSE delegation token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationConstraints {
    /// Maximum single-operation spend/budget ceiling (exact integer minor units).
    pub max_spend: Option<u64>,
    /// Maximum token lifetime in seconds (`exp - iat <= max_lifetime_secs`).
    pub max_lifetime_secs: Option<u64>,
    /// Aggregate ceiling summed across this token and its entire descendant subtree.
    ///
    /// Stateless/offline verifiers cannot verify cumulative consumption across sibling
    /// branches and MUST fail closed with NEG-13 unless a stateful subtree tracker is attached.
    pub max_subtree: Option<u64>,
    /// Rolling monthly exposure ceiling enforced continuously with `IN_FLIGHT` tracking.
    pub monthly_exposure_limit: Option<u64>,
    /// Additional named upper-bound numeric constraints (child must be `<=` parent).
    pub custom_upper_bounds: BTreeMap<String, u64>,
    /// Additional named lower-bound numeric constraints (child must be `>=` parent).
    pub custom_lower_bounds: BTreeMap<String, u64>,
}

impl DelegationConstraints {
    /// Verifies that `self` (child) monotonically attenuates `parent`.
    pub fn verify_attenuation_from(
        &self,
        parent: &Self,
        hop: usize,
    ) -> Result<(), WimseError> {
        check_optional_upper_bound("max_spend", parent.max_spend, self.max_spend, hop)?;
        check_optional_upper_bound(
            "max_lifetime_secs",
            parent.max_lifetime_secs,
            self.max_lifetime_secs,
            hop,
        )?;
        check_optional_upper_bound("max_subtree", parent.max_subtree, self.max_subtree, hop)?;
        check_optional_upper_bound(
            "monthly_exposure_limit",
            parent.monthly_exposure_limit,
            self.monthly_exposure_limit,
            hop,
        )?;

        for (key, &p_val) in &parent.custom_upper_bounds {
            match self.custom_upper_bounds.get(key) {
                None => {
                    return Err(WimseError::ConstraintEscalation {
                        hop,
                        constraint: key.clone(),
                    });
                }
                Some(&c_val) if c_val > p_val => {
                    return Err(WimseError::ConstraintEscalation {
                        hop,
                        constraint: key.clone(),
                    });
                }
                Some(_) => {}
            }
        }

        for (key, &p_val) in &parent.custom_lower_bounds {
            match self.custom_lower_bounds.get(key) {
                None => {
                    return Err(WimseError::ConstraintEscalation {
                        hop,
                        constraint: key.clone(),
                    });
                }
                Some(&c_val) if c_val < p_val => {
                    return Err(WimseError::ConstraintEscalation {
                        hop,
                        constraint: key.clone(),
                    });
                }
                Some(_) => {}
            }
        }

        Ok(())
    }
}

fn check_optional_upper_bound(
    name: &'static str,
    parent: Option<u64>,
    child: Option<u64>,
    hop: usize,
) -> Result<(), WimseError> {
    match (parent, child) {
        (Some(_), None) => Err(WimseError::ConstraintEscalation {
            hop,
            constraint: String::from(name),
        }),
        (Some(p), Some(c)) if c > p => Err(WimseError::ConstraintEscalation {
            hop,
            constraint: String::from(name),
        }),
        _ => Ok(()),
    }
}

/// Core `no_std + alloc` WIMSE delegation token claims (`DT_i`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationClaims {
    /// Issuer identifier of the Trusted Delegation Authority (TDA) that minted this token.
    pub iss: String,
    /// Subject (originating principal). Must match `DT_0.sub` byte-for-byte at every hop.
    pub sub: String,
    /// Target audience(s) authorized to accept this token.
    pub aud: Vec<String>,
    /// Unique token identifier (`jti`) used for replay, revocation, and exposure correlation.
    pub jti: String,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Optional not-before Unix timestamp (seconds). Defaults to `iat` when omitted.
    pub nbf: Option<u64>,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
    /// Tenant identifier bounded by TDA policy and held constant across the chain.
    pub tenant_id: String,
    /// Trust domain bounded by TDA policy (e.g., `"tenant-a.example"`).
    pub trust_domain: String,
    /// Workload identity (e.g., SPIFFE ID) of the actor/delegatee receiving this hop.
    pub actor: String,
    /// Optional workload identity of the delegator (`DT_{i-1}.actor` for `i > 0`).
    pub delegator: Option<String>,
    /// Current hop depth (`0` for root `DT_0`, strictly `parent.depth + 1` for `DT_i`).
    pub depth: u32,
    /// Maximum delegation depth permitted for this branch (monotonic: `child <= parent`).
    pub max_depth: u32,
    /// Whether the holder of this token may mint downstream child delegations.
    pub allow_redelegation: bool,
    /// SHA-256 digest of the immediate parent token's `raw_bytes` (`None` for `DT_0`).
    pub parent_hash: Option<[u8; 32]>,
    /// Authorized capability scopes (monotonic subset along chain).
    pub scopes: BTreeSet<String>,
    /// Optional target resource restriction set (`None` = unconstrained; `Some` = explicit allowlist).
    pub resources: Option<BTreeSet<String>>,
    /// Attenuable numeric, lifetime, subtree, and exposure constraints.
    pub constraints: DelegationConstraints,
}

impl DelegationClaims {
    /// Effective not-before timestamp (`nbf.unwrap_or(iat)`).
    pub fn effective_nbf(&self) -> u64 {
        self.nbf.unwrap_or(self.iat)
    }

    /// Deterministically serializes claims into canonical bytes for hashing/signing
    /// in `no_std + alloc` environments without external JSON/CBOR key-order ambiguity.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"sakshi.wimse.dt.v1|");
        write_len_prefixed(&mut out, self.iss.as_bytes());
        write_len_prefixed(&mut out, self.sub.as_bytes());
        write_u32(&mut out, self.aud.len() as u32);
        for a in &self.aud {
            write_len_prefixed(&mut out, a.as_bytes());
        }
        write_len_prefixed(&mut out, self.jti.as_bytes());
        write_u64(&mut out, self.iat);
        write_opt_u64(&mut out, self.nbf);
        write_u64(&mut out, self.exp);
        write_len_prefixed(&mut out, self.tenant_id.as_bytes());
        write_len_prefixed(&mut out, self.trust_domain.as_bytes());
        write_len_prefixed(&mut out, self.actor.as_bytes());
        match &self.delegator {
            Some(d) => {
                out.push(1);
                write_len_prefixed(&mut out, d.as_bytes());
            }
            None => out.push(0),
        }
        write_u32(&mut out, self.depth);
        write_u32(&mut out, self.max_depth);
        out.push(u8::from(self.allow_redelegation));
        match &self.parent_hash {
            Some(h) => {
                out.push(1);
                out.extend_from_slice(h);
            }
            None => out.push(0),
        }
        write_u32(&mut out, self.scopes.len() as u32);
        for s in &self.scopes {
            write_len_prefixed(&mut out, s.as_bytes());
        }
        match &self.resources {
            Some(res) => {
                out.push(1);
                write_u32(&mut out, res.len() as u32);
                for r in res {
                    write_len_prefixed(&mut out, r.as_bytes());
                }
            }
            None => out.push(0),
        }
        write_opt_u64(&mut out, self.constraints.max_spend);
        write_opt_u64(&mut out, self.constraints.max_lifetime_secs);
        write_opt_u64(&mut out, self.constraints.max_subtree);
        write_opt_u64(&mut out, self.constraints.monthly_exposure_limit);
        write_u32(&mut out, self.constraints.custom_upper_bounds.len() as u32);
        for (k, &v) in &self.constraints.custom_upper_bounds {
            write_len_prefixed(&mut out, k.as_bytes());
            write_u64(&mut out, v);
        }
        write_u32(&mut out, self.constraints.custom_lower_bounds.len() as u32);
        for (k, &v) in &self.constraints.custom_lower_bounds {
            write_len_prefixed(&mut out, k.as_bytes());
            write_u64(&mut out, v);
        }
        out
    }
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_opt_u64(buf: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            buf.push(1);
            write_u64(buf, x);
        }
        None => buf.push(0),
    }
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    write_u32(buf, bytes.len() as u32);
    buf.extend_from_slice(bytes);
}

mod opt_bytes_64 {
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(val: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(bytes) => serializer.serialize_some(serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let bytes: Vec<u8> = buf.into_vec();
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))?;
                Ok(Some(arr))
            }
        }
    }
}

/// A signed/serialized WIMSE Delegation Token (`DT_i`) in a delegation chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationToken {
    /// Decoded delegation claims.
    pub claims: DelegationClaims,
    /// Raw canonical wire bytes of the token (e.g., compact JWS / COSE / canonical bytes).
    /// Hashed with SHA-256 to check the child token's `parent_hash`.
    #[serde(with = "serde_bytes")]
    pub raw_bytes: Vec<u8>,
    /// Optional detached Ed25519 signature over `raw_bytes`.
    #[serde(default, with = "opt_bytes_64")]
    pub signature: Option<[u8; 64]>,
    /// Optional hardware Root-of-Trust evidence attesting the execution hop.
    pub hardware_anchor: Option<HardwareAnchorEvidence>,
}

impl DelegationToken {
    /// Creates a token from decoded claims and its exact wire representation.
    pub fn new(claims: DelegationClaims, raw_bytes: Vec<u8>) -> Self {
        Self {
            claims,
            raw_bytes,
            signature: None,
            hardware_anchor: None,
        }
    }

    /// Creates a token whose `raw_bytes` are derived from `claims.to_canonical_bytes()`.
    pub fn from_canonical_claims(claims: DelegationClaims) -> Self {
        let raw_bytes = claims.to_canonical_bytes();
        Self::new(claims, raw_bytes)
    }

    /// Computes the SHA-256 digest of `self.raw_bytes`.
    pub fn digest(&self) -> [u8; 32] {
        compute_token_hash(&self.raw_bytes)
    }

    /// Attaches an Ed25519 signature over `raw_bytes`.
    pub fn with_signature(mut self, signature: [u8; 64]) -> Self {
        self.signature = Some(signature);
        self
    }

    /// Attaches hardware Root-of-Trust evidence to this hop.
    pub fn with_hardware_anchor(mut self, evidence: HardwareAnchorEvidence) -> Self {
        self.hardware_anchor = Some(evidence);
        self
    }
}

/// Out-of-band Trusted Delegation Authority (TDA) trust policy entry.
///
/// Maintained strictly separate from workload identity stores per trust-anchor separation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdaPolicy {
    /// Exact TDA issuer identifier (`iss`).
    pub tda_id: String,
    /// Tenants this TDA is authorized to issue grants for.
    pub allowed_tenants: BTreeSet<String>,
    /// Trust domains this TDA is bounded to.
    pub allowed_trust_domains: BTreeSet<String>,
    /// Optional exact byte-prefix bounds for `DT_0.sub` (when non-empty, `DT_0.sub`
    /// MUST start with at least one allowed prefix).
    pub allowed_subject_prefixes: Vec<String>,
    /// Optional maximum scope ceiling this TDA is permitted to grant.
    pub scope_ceiling: Option<BTreeSet<String>>,
    /// Optional maximum chain depth permitted under this TDA.
    pub max_chain_depth: Option<u32>,
    /// Optional Ed25519 public verifying key for tokens minted by this TDA.
    pub verifying_key: Option<[u8; 32]>,
    /// Whether this TDA requires a hardware Root of Trust anchor on every hop.
    pub require_hardware_anchor: bool,
}

impl TdaPolicy {
    /// Creates a minimal TDA policy bounded to a single tenant and trust domain.
    pub fn new(tda_id: impl Into<String>, tenant: impl Into<String>, trust_domain: impl Into<String>) -> Self {
        let mut allowed_tenants = BTreeSet::new();
        allowed_tenants.insert(tenant.into());
        let mut allowed_trust_domains = BTreeSet::new();
        allowed_trust_domains.insert(trust_domain.into());
        Self {
            tda_id: tda_id.into(),
            allowed_tenants,
            allowed_trust_domains,
            allowed_subject_prefixes: Vec::new(),
            scope_ceiling: None,
            max_chain_depth: None,
            verifying_key: None,
            require_hardware_anchor: false,
        }
    }

    /// Validates whether `sub` satisfies this TDA's exact byte-prefix bounds (if configured).
    pub fn allows_subject(&self, sub: &str) -> bool {
        if self.allowed_subject_prefixes.is_empty() {
            return true;
        }
        let sub_bytes = sub.as_bytes();
        self.allowed_subject_prefixes
            .iter()
            .any(|prefix| sub_bytes.starts_with(prefix.as_bytes()))
    }
}

/// Explicit out-of-band registry of Trusted Delegation Authorities (TDAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdaRegistry {
    policies: BTreeMap<String, TdaPolicy>,
}

impl TdaRegistry {
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, policy: TdaPolicy) {
        self.policies.insert(policy.tda_id.clone(), policy);
    }

    pub fn get(&self, tda_id: &str) -> Option<&TdaPolicy> {
        self.policies.get(tda_id)
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }
}
