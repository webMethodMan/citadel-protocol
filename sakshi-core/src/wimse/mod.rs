//! `no_std + alloc` WIMSE Cross-Runtime Agentic Delegation verification & exposure accounting.
//!
//! Implements:
//! - WIMSE delegation token (`DT_0 .. DT_k`) claims and canonical hashing
//! - `DT_0.sub` byte-for-byte continuity (`DT_i.sub == DT_0.sub`) under TDA tenant/domain bounds
//! - `parent_hash` cryptographic chain integrity (`DT_i.parent_hash == sha256(DT_{i-1}.raw_bytes)`)
//! - Strict monotonic attenuation across temporal, scope, audience, resource, and numeric constraints
//! - `max_depth` and `allow_redelegation` enforcement
//! - Trait-gated [`HardwareAnchorVerifier`] ([`SoftwareOnlyAnchor`] default; `sakshi-tdx`-backed
//!   [`TdxHardwareAnchor`] behind the `hardware-rot` feature)
//! - Fail-closed `max_subtree` / NEG-13 handling in stateless verifiers and stateful subtree enforcement
//! - Continuous `IN_FLIGHT` exposure tracking across UTC month rollovers and global `Stop` events

pub mod anchor;
pub mod claims;
pub mod exposure;

#[cfg(test)]
mod tests;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use thiserror::Error;

pub use anchor::{
    AnchorVerificationOutcome, HardwareAnchorEvidence, HardwareAnchorVerifier,
    HardwareFailureReason, SiliconHardwareAnchor, SoftwareOnlyAnchor, TDX_REPORT_DATA_OFFSET,
};
#[cfg(feature = "hardware-rot")]
pub use anchor::TdxHardwareAnchor;
pub use claims::{
    compute_token_hash, ct_eq_32, extract_spiffe_trust_domain, DelegationClaims,
    DelegationConstraints, DelegationToken, TdaPolicy, TdaRegistry,
};
pub use exposure::{
    ExposureReservationReceipt, ExposureScopeKey, ExposureStatus, ExposureTracker,
    GlobalStopEvent, InFlightReservation, ReserveExposureRequest, SubtreeCeiling, YearMonth,
};

/// Verification and exposure accounting errors for WIMSE delegation chains.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WimseError {
    #[error("empty delegation chain")]
    EmptyChain,

    #[error("malformed delegation token at hop {hop}")]
    MalformedToken { hop: usize },

    #[error("duplicate token jti '{jti}' detected at hop {hop}")]
    DuplicateTokenId { hop: usize, jti: String },

    #[error("untrusted delegation authority '{issuer}' at hop {hop}")]
    UntrustedTda { hop: usize, issuer: String },

    #[error("invalid or missing Ed25519 signature at hop {hop}")]
    InvalidSignature { hop: usize },

    #[error("tenant '{tenant_id}' at hop {hop} violates TDA '{issuer}' bounds")]
    TenantBoundaryViolation {
        hop: usize,
        tenant_id: String,
        issuer: String,
    },

    #[error("trust domain '{trust_domain}' at hop {hop} violates TDA '{issuer}' bounds")]
    DomainBoundaryViolation {
        hop: usize,
        trust_domain: String,
        issuer: String,
    },

    #[error("subject '{sub}' at hop {hop} violates TDA '{issuer}' subject prefix bounds")]
    SubjectDomainBoundaryViolation {
        hop: usize,
        sub: String,
        issuer: String,
    },

    #[error("DT_{hop}.sub byte-for-byte continuity violation: expected root DT_0.sub '{root_sub}', got '{hop_sub}'")]
    SubjectContinuityViolation {
        hop: usize,
        root_sub: String,
        hop_sub: String,
    },

    #[error("tenant continuity violation at hop {hop}: expected '{root_tenant}', got '{hop_tenant}'")]
    TenantContinuityViolation {
        hop: usize,
        root_tenant: String,
        hop_tenant: String,
    },

    #[error("scope '{scope}' at hop {hop} exceeds TDA '{issuer}' scope ceiling")]
    TdaScopeCeilingExceeded {
        hop: usize,
        scope: String,
        issuer: String,
    },

    #[error("root token DT_0 must not carry a parent_hash")]
    RootHasParentHash,

    #[error("missing parent_hash at hop {hop}")]
    MissingParentHash { hop: usize },

    #[error("parent_hash mismatch at hop {hop}")]
    ParentHashMismatch {
        hop: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },

    #[error("delegator identity mismatch at hop {hop}")]
    DelegatorMismatch { hop: usize },

    #[error("invalid depth at hop {hop}: expected {expected}, got {actual}")]
    InvalidDepth {
        hop: usize,
        expected: u32,
        actual: u32,
    },

    #[error("max_depth exceeded at hop {hop}: depth {depth} > max_depth {max_depth}")]
    MaxDepthExceeded {
        hop: usize,
        depth: u32,
        max_depth: u32,
    },

    #[error("max_depth escalation at hop {hop}: child {child_max_depth} > parent {parent_max_depth}")]
    MaxDepthEscalation {
        hop: usize,
        parent_max_depth: u32,
        child_max_depth: u32,
    },

    #[error("redelegation forbidden by parent token before hop {hop}")]
    RedelegationForbidden { hop: usize },

    #[error("invalid temporal window at hop {hop}")]
    InvalidTimeWindow { hop: usize },

    #[error("token at hop {hop} not yet valid (now={now} < nbf={nbf})")]
    TokenNotYetValid { hop: usize, now: u64, nbf: u64 },

    #[error("token at hop {hop} expired (now={now} >= exp={exp})")]
    TokenExpired { hop: usize, now: u64, exp: u64 },

    #[error("token at hop {hop} lifetime {lifetime}s exceeds max_lifetime_secs {max_lifetime}s")]
    MaxLifetimeExceeded {
        hop: usize,
        lifetime: u64,
        max_lifetime: u64,
    },

    #[error("expiration escalation at hop {hop}: child exp {child_exp} > parent exp {parent_exp}")]
    ExpirationEscalation {
        hop: usize,
        parent_exp: u64,
        child_exp: u64,
    },

    #[error("not-before escalation at hop {hop}: child nbf {child_nbf} < parent nbf {parent_nbf}")]
    NotBeforeEscalation {
        hop: usize,
        parent_nbf: u64,
        child_nbf: u64,
    },

    #[error("scope escalation at hop {hop}: scope '{scope}' not granted by parent")]
    ScopeEscalation { hop: usize, scope: String },

    #[error("audience escalation at hop {hop}")]
    AudienceEscalation { hop: usize },

    #[error("resource escalation at hop {hop}")]
    ResourceEscalation { hop: usize },

    #[error("constraint '{constraint}' escalation at hop {hop}")]
    ConstraintEscalation { hop: usize, constraint: String },

    #[error("required scope '{scope}' not present on leaf token")]
    MissingRequiredScope { scope: String },

    #[error("hardware Root-of-Trust anchor required at hop {hop}, but verifier is software-only")]
    HardwareAnchorRequired { hop: usize },

    #[error("missing hardware Root-of-Trust evidence at hop {hop}")]
    MissingHardwareAnchor { hop: usize },

    #[error("hardware Root-of-Trust verification failed at hop {hop}: {reason:?}")]
    HardwareAnchorVerificationFailed {
        hop: usize,
        reason: HardwareFailureReason,
    },

    #[error("NEG-13 fail-closed: unsupported aggregate constraint 'max_subtree' ({limit}) at hop {hop} without stateful subtree tracker")]
    Neg13UnsupportedMaxSubtree { hop: usize, limit: u64 },

    #[error("single-operation spend {requested} exceeds max_spend {limit}")]
    MaxSpendExceeded { limit: u64, requested: u64 },

    #[error("stateful exposure tracker required to enforce monthly_exposure_limit")]
    ExposureTrackerRequired,

    #[error("global Stop active since {triggered_at}: {reason}")]
    GlobalStopActive { reason: String, triggered_at: u64 },

    #[error("monthly exposure limit {limit} exceeded for {month:?}: current={current_exposure}, requested={requested}")]
    MonthlyExposureExceeded {
        limit: u64,
        current_exposure: u64,
        requested: u64,
        month: YearMonth,
    },

    #[error("max_subtree ceiling {limit} exceeded for ancestor '{ancestor_jti}' (hop {hop}): current={current_exposure}, requested={requested}")]
    SubtreeBudgetExceeded {
        hop: usize,
        ancestor_jti: String,
        limit: u64,
        current_exposure: u64,
        requested: u64,
    },

    #[error("duplicate operation_id '{operation_id}'")]
    DuplicateOperationId { operation_id: String },

    #[error("unknown active operation_id '{operation_id}'")]
    UnknownOperationId { operation_id: String },

    #[error("arithmetic overflow during exposure accounting")]
    ExposureOverflow,
}

impl WimseError {
    /// Returns the deterministic negative conformance identifier (when applicable),
    /// such as `"NEG-13"` for unsupported `max_subtree` in stateless verification.
    pub fn conformance_code(&self) -> Option<&'static str> {
        match self {
            WimseError::Neg13UnsupportedMaxSubtree { .. } => Some("NEG-13"),
            _ => None,
        }
    }
}

/// Verifier configuration governing chain limits, signature enforcement, and fail-closed defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// Optional verifier-side hard cap on chain depth.
    pub max_chain_depth: Option<u32>,
    /// When `true`, every hop must carry a valid Ed25519 signature verified by its TDA key.
    pub require_signatures: bool,
    /// When `true`, every hop must pass hardware Root-of-Trust verification.
    pub require_hardware_anchor: bool,
    /// When `true` (default), `verify_and_admit` fails closed if a chain specifies
    /// `monthly_exposure_limit` without an attached [`ExposureTracker`].
    pub fail_closed_without_exposure_tracker: bool,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            max_chain_depth: None,
            require_signatures: false,
            require_hardware_anchor: false,
            fail_closed_without_exposure_tracker: true,
        }
    }
}

/// Verified summary of a validated WIMSE delegation chain `[DT_0, ..., DT_k]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedChain {
    /// Continuous originating principal (`DT_0.sub`).
    pub root_sub: String,
    /// Continuous tenant identifier (`DT_0.tenant_id`).
    pub tenant_id: String,
    /// Leaf actor identity (`DT_k.actor`).
    pub leaf_actor: String,
    /// Leaf token identifier (`DT_k.jti`).
    pub leaf_jti: String,
    /// All token identifiers from root `DT_0` to leaf `DT_k`.
    pub ancestor_jtis: Vec<String>,
    /// Effective scopes granted by the leaf token.
    pub effective_scopes: BTreeSet<String>,
    /// Effective expiration timestamp (`DT_k.exp`).
    pub effective_exp: u64,
    /// Number of delegation hops (`DT_k.depth`, i.e., `chain.len() - 1`).
    pub depth: u32,
    /// Per-hop hardware anchor verification outcomes.
    pub anchor_outcomes: Vec<AnchorVerificationOutcome>,
    /// Any `max_subtree` ceilings carried on hops in the chain.
    pub subtree_ceilings: Vec<SubtreeCeiling>,
    /// Effective `monthly_exposure_limit` on the leaf token.
    pub monthly_exposure_limit: Option<u64>,
    /// Effective `max_spend` on the leaf token.
    pub max_spend: Option<u64>,
}

/// Output of stateful verification + atomic `IN_FLIGHT` exposure reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedExecution {
    pub chain: VerifiedChain,
    pub reservation: Option<ExposureReservationReceipt>,
}

/// WIMSE delegation chain verifier parameterized by a trait-gated [`HardwareAnchorVerifier`].
///
/// Defaults to [`SoftwareOnlyAnchor`]. Enable `--features hardware-rot` and construct with
/// [`TdxHardwareAnchor`] (or any [`SiliconHardwareAnchor`]) to bind hops to hardware RoT.
pub struct WimseChainVerifier<H: HardwareAnchorVerifier = SoftwareOnlyAnchor> {
    tda_registry: TdaRegistry,
    config: VerifierConfig,
    hardware_verifier: H,
}

impl WimseChainVerifier<SoftwareOnlyAnchor> {
    /// Creates a verifier using the default [`SoftwareOnlyAnchor`].
    pub fn new(tda_registry: TdaRegistry) -> Self {
        Self {
            tda_registry,
            config: VerifierConfig::default(),
            hardware_verifier: SoftwareOnlyAnchor::new(),
        }
    }
}

impl<H: HardwareAnchorVerifier> WimseChainVerifier<H> {
    /// Creates a verifier with an explicit [`HardwareAnchorVerifier`] implementation and config.
    pub fn with_hardware_verifier(
        tda_registry: TdaRegistry,
        config: VerifierConfig,
        hardware_verifier: H,
    ) -> Self {
        Self {
            tda_registry,
            config,
            hardware_verifier,
        }
    }

    pub fn with_config(mut self, config: VerifierConfig) -> Self {
        self.config = config;
        self
    }

    pub fn hardware_verifier(&self) -> &H {
        &self.hardware_verifier
    }

    pub fn tda_registry(&self) -> &TdaRegistry {
        &self.tda_registry
    }

    /// Performs stateless verification of `[DT_0, ..., DT_k]`.
    ///
    /// **NEG-13 fail-closed guarantee:** If any hop carries `constraints.max_subtree`,
    /// stateless verification MUST fail closed with [`WimseError::Neg13UnsupportedMaxSubtree`]
    /// because an offline verifier cannot observe cumulative consumption across parallel siblings.
    pub fn verify_chain(
        &self,
        chain: &[DelegationToken],
        now: u64,
        required_scope: Option<&str>,
    ) -> Result<VerifiedChain, WimseError> {
        let verified = self.verify_chain_core(chain, now, required_scope)?;

        if let Some(first) = verified.subtree_ceilings.first() {
            return Err(WimseError::Neg13UnsupportedMaxSubtree {
                hop: first.hop,
                limit: first.limit,
            });
        }

        Ok(verified)
    }

    /// Verifies the delegation chain AND atomically checks & reserves `IN_FLIGHT` exposure
    /// when a stateful [`ExposureTracker`] is supplied.
    ///
    /// - If `tracker` is `None` and any hop specifies `max_subtree`, fails closed with
    ///   [`WimseError::Neg13UnsupportedMaxSubtree`] (NEG-13).
    /// - If `tracker` is `Some`, enforces global `Stop`, continuous `IN_FLIGHT` monthly exposure
    ///   across UTC month rollovers, and every ancestor's `max_subtree` ceiling across sibling branches.
    pub fn verify_and_admit(
        &self,
        chain: &[DelegationToken],
        now: u64,
        operation_id: impl Into<String>,
        requested_amount: u64,
        required_scope: Option<&str>,
        tracker: Option<&mut ExposureTracker>,
    ) -> Result<AdmittedExecution, WimseError> {
        let verified = self.verify_chain_core(chain, now, required_scope)?;

        if let Some(limit) = verified.max_spend {
            if requested_amount > limit {
                return Err(WimseError::MaxSpendExceeded {
                    limit,
                    requested: requested_amount,
                });
            }
        }

        let Some(tracker) = tracker else {
            if let Some(first) = verified.subtree_ceilings.first() {
                return Err(WimseError::Neg13UnsupportedMaxSubtree {
                    hop: first.hop,
                    limit: first.limit,
                });
            }
            if verified.monthly_exposure_limit.is_some()
                && self.config.fail_closed_without_exposure_tracker
            {
                return Err(WimseError::ExposureTrackerRequired);
            }
            return Ok(AdmittedExecution {
                chain: verified,
                reservation: None,
            });
        };

        let receipt = tracker.check_and_reserve(ReserveExposureRequest {
            operation_id: operation_id.into(),
            scope_key: ExposureScopeKey::new(
                verified.tenant_id.clone(),
                verified.root_sub.clone(),
            ),
            leaf_jti: verified.leaf_jti.clone(),
            ancestor_jtis: verified.ancestor_jtis.clone(),
            amount: requested_amount,
            now,
            monthly_limit: verified.monthly_exposure_limit,
            subtree_ceilings: verified.subtree_ceilings.clone(),
        })?;

        Ok(AdmittedExecution {
            chain: verified,
            reservation: Some(receipt),
        })
    }

    fn verify_chain_core(
        &self,
        chain: &[DelegationToken],
        now: u64,
        required_scope: Option<&str>,
    ) -> Result<VerifiedChain, WimseError> {
        if chain.is_empty() {
            return Err(WimseError::EmptyChain);
        }

        let mut seen_jtis = BTreeSet::new();
        let mut ancestor_jtis = Vec::with_capacity(chain.len());
        let mut anchor_outcomes = Vec::with_capacity(chain.len());
        let mut subtree_ceilings = Vec::new();

        let root_claims = &chain[0].claims;
        let root_sub_bytes = root_claims.sub.as_bytes();
        let root_tenant_bytes = root_claims.tenant_id.as_bytes();

        for (hop, token) in chain.iter().enumerate() {
            let claims = &token.claims;

            // Basic structural sanity checks.
            if token.raw_bytes.is_empty()
                || claims.iss.is_empty()
                || claims.sub.is_empty()
                || claims.jti.is_empty()
                || claims.tenant_id.is_empty()
                || claims.trust_domain.is_empty()
                || claims.actor.is_empty()
            {
                return Err(WimseError::MalformedToken { hop });
            }

            if !seen_jtis.insert(claims.jti.as_str()) {
                return Err(WimseError::DuplicateTokenId {
                    hop,
                    jti: claims.jti.clone(),
                });
            }

            // 1. Out-of-band TDA trust store lookup (trust-anchor separation).
            let tda = self
                .tda_registry
                .get(&claims.iss)
                .ok_or_else(|| WimseError::UntrustedTda {
                    hop,
                    issuer: claims.iss.clone(),
                })?;

            // 2. Cryptographic signature check when TDA pins a verifying key or config mandates it.
            if self.config.require_signatures || tda.verifying_key.is_some() {
                let pk_bytes = tda
                    .verifying_key
                    .ok_or(WimseError::InvalidSignature { hop })?;
                let sig_bytes = token
                    .signature
                    .ok_or(WimseError::InvalidSignature { hop })?;
                let vk = VerifyingKey::from_bytes(&pk_bytes)
                    .map_err(|_| WimseError::InvalidSignature { hop })?;
                let sig = Signature::from_bytes(&sig_bytes);
                vk.verify(&token.raw_bytes, &sig)
                    .map_err(|_| WimseError::InvalidSignature { hop })?;
            }

            // 3. TDA tenant & domain bounds + SPIFFE actor trust domain check.
            if !tda.allowed_tenants.contains(&claims.tenant_id) {
                return Err(WimseError::TenantBoundaryViolation {
                    hop,
                    tenant_id: claims.tenant_id.clone(),
                    issuer: claims.iss.clone(),
                });
            }
            if !tda.allowed_trust_domains.contains(&claims.trust_domain) {
                return Err(WimseError::DomainBoundaryViolation {
                    hop,
                    trust_domain: claims.trust_domain.clone(),
                    issuer: claims.iss.clone(),
                });
            }
            if let Some(actor_domain) = extract_spiffe_trust_domain(&claims.actor) {
                if !tda.allowed_trust_domains.contains(actor_domain) {
                    return Err(WimseError::DomainBoundaryViolation {
                        hop,
                        trust_domain: String::from(actor_domain),
                        issuer: claims.iss.clone(),
                    });
                }
            }
            if !tda.allows_subject(&claims.sub) {
                return Err(WimseError::SubjectDomainBoundaryViolation {
                    hop,
                    sub: claims.sub.clone(),
                    issuer: claims.iss.clone(),
                });
            }
            if let Some(ceiling) = &tda.scope_ceiling {
                for scope in &claims.scopes {
                    if !ceiling.contains(scope) {
                        return Err(WimseError::TdaScopeCeilingExceeded {
                            hop,
                            scope: scope.clone(),
                            issuer: claims.iss.clone(),
                        });
                    }
                }
            }

            // 4. DT_0.sub byte-for-byte continuity (DT_i.sub == DT_0.sub) and tenant continuity.
            if hop > 0 {
                if claims.sub.as_bytes() != root_sub_bytes {
                    return Err(WimseError::SubjectContinuityViolation {
                        hop,
                        root_sub: root_claims.sub.clone(),
                        hop_sub: claims.sub.clone(),
                    });
                }
                if claims.tenant_id.as_bytes() != root_tenant_bytes {
                    return Err(WimseError::TenantContinuityViolation {
                        hop,
                        root_tenant: root_claims.tenant_id.clone(),
                        hop_tenant: claims.tenant_id.clone(),
                    });
                }
            }

            // 5. Depth and max_depth checks.
            let expected_depth = hop as u32;
            if claims.depth != expected_depth {
                return Err(WimseError::InvalidDepth {
                    hop,
                    expected: expected_depth,
                    actual: claims.depth,
                });
            }
            if claims.depth > claims.max_depth {
                return Err(WimseError::MaxDepthExceeded {
                    hop,
                    depth: claims.depth,
                    max_depth: claims.max_depth,
                });
            }
            if let Some(tda_max) = tda.max_chain_depth {
                if claims.depth > tda_max {
                    return Err(WimseError::MaxDepthExceeded {
                        hop,
                        depth: claims.depth,
                        max_depth: tda_max,
                    });
                }
            }
            if let Some(cfg_max) = self.config.max_chain_depth {
                if claims.depth > cfg_max {
                    return Err(WimseError::MaxDepthExceeded {
                        hop,
                        depth: claims.depth,
                        max_depth: cfg_max,
                    });
                }
            }

            // 6. Temporal window & max_lifetime_secs checks.
            let eff_nbf = claims.effective_nbf();
            if claims.exp <= claims.iat || claims.exp <= eff_nbf {
                return Err(WimseError::InvalidTimeWindow { hop });
            }
            if now < eff_nbf {
                return Err(WimseError::TokenNotYetValid {
                    hop,
                    now,
                    nbf: eff_nbf,
                });
            }
            if now >= claims.exp {
                return Err(WimseError::TokenExpired {
                    hop,
                    now,
                    exp: claims.exp,
                });
            }
            if let Some(max_life) = claims.constraints.max_lifetime_secs {
                let lifetime = claims.exp - claims.iat;
                if lifetime > max_life {
                    return Err(WimseError::MaxLifetimeExceeded {
                        hop,
                        lifetime,
                        max_lifetime: max_life,
                    });
                }
            }

            // 7. parent_hash chain integrity, allow_redelegation, and monotonic attenuation.
            if hop == 0 {
                if claims.parent_hash.is_some() {
                    return Err(WimseError::RootHasParentHash);
                }
            } else {
                let parent_token = &chain[hop - 1];
                let parent_claims = &parent_token.claims;

                // Parent must explicitly permit redelegation.
                if !parent_claims.allow_redelegation {
                    return Err(WimseError::RedelegationForbidden { hop });
                }

                // Exact cryptographic parent_hash link check.
                let expected_hash = parent_token.digest();
                let actual_hash = claims
                    .parent_hash
                    .ok_or(WimseError::MissingParentHash { hop })?;
                if !ct_eq_32(&actual_hash, &expected_hash) {
                    return Err(WimseError::ParentHashMismatch {
                        hop,
                        expected: expected_hash,
                        actual: actual_hash,
                    });
                }

                // Optional delegator binding must match immediate parent actor.
                if let Some(ref delegator) = claims.delegator {
                    if delegator.as_bytes() != parent_claims.actor.as_bytes() {
                        return Err(WimseError::DelegatorMismatch { hop });
                    }
                }

                // Monotonic max_depth attenuation.
                if claims.max_depth > parent_claims.max_depth {
                    return Err(WimseError::MaxDepthEscalation {
                        hop,
                        parent_max_depth: parent_claims.max_depth,
                        child_max_depth: claims.max_depth,
                    });
                }

                // Monotonic temporal attenuation.
                if claims.exp > parent_claims.exp {
                    return Err(WimseError::ExpirationEscalation {
                        hop,
                        parent_exp: parent_claims.exp,
                        child_exp: claims.exp,
                    });
                }
                let parent_eff_nbf = parent_claims.effective_nbf();
                if eff_nbf < parent_eff_nbf {
                    return Err(WimseError::NotBeforeEscalation {
                        hop,
                        parent_nbf: parent_eff_nbf,
                        child_nbf: eff_nbf,
                    });
                }

                // Monotonic scope subset check.
                for scope in &claims.scopes {
                    if !parent_claims.scopes.contains(scope) {
                        return Err(WimseError::ScopeEscalation {
                            hop,
                            scope: scope.clone(),
                        });
                    }
                }

                // Monotonic audience subset check.
                if !parent_claims.aud.is_empty() {
                    if claims.aud.is_empty()
                        || claims
                            .aud
                            .iter()
                            .any(|a| !parent_claims.aud.iter().any(|p| p == a))
                    {
                        return Err(WimseError::AudienceEscalation { hop });
                    }
                }

                // Monotonic resource subset check.
                match (&parent_claims.resources, &claims.resources) {
                    (Some(_), None) => return Err(WimseError::ResourceEscalation { hop }),
                    (Some(p_res), Some(c_res)) if !c_res.is_subset(p_res) => {
                        return Err(WimseError::ResourceEscalation { hop });
                    }
                    _ => {}
                }

                // Monotonic numeric/budget/subtree/exposure constraint attenuation.
                claims
                    .constraints
                    .verify_attenuation_from(&parent_claims.constraints, hop)?;
            }

            // 8. Trait-gated HardwareAnchorVerifier check.
            let token_digest = token.digest();
            let require_hw = self.config.require_hardware_anchor || tda.require_hardware_anchor;
            let outcome = self.hardware_verifier.verify_anchor(
                hop,
                &token_digest,
                token.hardware_anchor.as_ref(),
                require_hw,
            )?;
            anchor_outcomes.push(outcome);

            if let Some(limit) = claims.constraints.max_subtree {
                subtree_ceilings.push(SubtreeCeiling {
                    hop,
                    ancestor_jti: claims.jti.clone(),
                    limit,
                });
            }

            ancestor_jtis.push(claims.jti.clone());
        }

        let leaf_claims = &chain[chain.len() - 1].claims;

        if let Some(req_scope) = required_scope {
            if !leaf_claims.scopes.contains(req_scope) {
                return Err(WimseError::MissingRequiredScope {
                    scope: String::from(req_scope),
                });
            }
        }

        Ok(VerifiedChain {
            root_sub: root_claims.sub.clone(),
            tenant_id: root_claims.tenant_id.clone(),
            leaf_actor: leaf_claims.actor.clone(),
            leaf_jti: leaf_claims.jti.clone(),
            ancestor_jtis,
            effective_scopes: leaf_claims.scopes.clone(),
            effective_exp: leaf_claims.exp,
            depth: leaf_claims.depth,
            anchor_outcomes,
            subtree_ceilings,
            monthly_exposure_limit: leaf_claims.constraints.monthly_exposure_limit,
            max_spend: leaf_claims.constraints.max_spend,
        })
    }
}
