use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use citadel_verifier::wimse::{Jwk, JwkSet, TrustAnchors};
use clap::ValueEnum;
use sakshi_core::{types::Mrtd, wimse::TdaPolicy, Error};

fn default_max_status_age_secs() -> u64 {
    300
}

fn default_dpop_max_age_secs() -> u64 {
    60
}

fn default_lease_ttl_secs() -> u64 {
    300
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Notary,
    Proxy,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ToolPolicy {
    pub hash: String,
    pub mode: RoutingMode,
    pub target_url: Option<String>,
}

/// Out-of-band WIMSE Trusted Delegation Authority (TDA) trust anchor configuration
/// loaded from `policy.json` / `citadel.toml`.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct WimseTrustAnchorConfig {
    /// Exact TDA issuer identifier (`iss`).
    pub issuer: String,
    /// Tenants this TDA is authorized to issue grants for.
    #[serde(default)]
    pub allowed_tenants: BTreeSet<String>,
    /// Trust domains this TDA is bounded to.
    #[serde(default)]
    pub allowed_trust_domains: BTreeSet<String>,
    /// Optional exact byte-prefix bounds for `DT_0.sub`.
    #[serde(default)]
    pub allowed_subject_prefixes: Vec<String>,
    /// Optional maximum scope ceiling this TDA is permitted to grant.
    #[serde(default)]
    pub scope_ceiling: Option<BTreeSet<String>>,
    /// Optional maximum chain depth permitted under this TDA.
    #[serde(default)]
    pub max_chain_depth: Option<u32>,
    /// Whether this TDA requires a hardware Root-of-Trust anchor on every hop.
    #[serde(default)]
    pub require_hardware_anchor: bool,
    /// Public verification keys (`Jwk`, e.g., `ES256` / `EdDSA`) trusted for this TDA.
    #[serde(default)]
    pub jwks: Vec<Jwk>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct CitadelConfig {
    pub environment: String, 
    pub provider: Option<String>,
    pub golden_mrtd: Option<String>,
    pub allowed_mrtds: Vec<String>,
    pub authorized_tools: HashMap<String, ToolPolicy>,
    pub a2a_url: Option<String>,
    pub spiffe_id: Option<String>,
    pub ve_threshold: Option<f64>,
    pub hiero_topic_id: Option<String>,
    pub hiero_vault_topic_id: Option<String>,
    pub hiero_gov_topic_id: Option<String>,
    pub resource_context: Option<String>,
    pub identity_context: Option<String>,

    // --- WIMSE Pre-Execution Admission Gate Configuration (backward-compatible) ---
    #[serde(default)]
    pub wimse_trust_anchors: Vec<WimseTrustAnchorConfig>,
    #[serde(default = "default_max_status_age_secs")]
    pub max_status_age_secs: u64,
    #[serde(default)]
    pub clock_skew_secs: u64,
    #[serde(default)]
    pub single_use_tools: BTreeSet<String>,
    #[serde(default)]
    pub require_hardware_rot: bool,
    #[serde(default = "default_dpop_max_age_secs")]
    pub dpop_max_age_secs: u64,
    #[serde(default = "default_lease_ttl_secs")]
    pub default_lease_ttl_secs: u64,
    #[serde(default)]
    pub wimse_resource_uri: Option<String>,
}

impl CitadelConfig {
    pub fn validate(&self) -> Result<(), Error> {
        // Validate all allowed MRTDs
        for mrtd_str in &self.allowed_mrtds {
            Mrtd::from_hex(mrtd_str)?;
        }
        if let Some(ref golden) = self.golden_mrtd {
            Mrtd::from_hex(golden)?;
        }
        // Validate WIMSE trust anchors (fail closed on malformed or private-key JWKs)
        let _ = self.build_wimse_trust_anchors()?;
        Ok(())
    }

    pub fn get_golden_mrtd(&self) -> Option<Mrtd> {
        self.golden_mrtd.as_ref()
            .and_then(|s| Mrtd::from_hex(s).ok())
    }

    /// Returns `true` if one or more WIMSE trust anchors are configured in policy.
    pub fn has_wimse_trust_anchors(&self) -> bool {
        !self.wimse_trust_anchors.is_empty()
    }

    /// Returns `true` if `tool_name` is explicitly marked as single-use in policy.
    pub fn is_single_use_tool(&self, tool_name: &str) -> bool {
        self.single_use_tools.contains(tool_name)
    }

    /// Compiles configured `wimse_trust_anchors` and timing/RoT thresholds into
    /// a `citadel_verifier::wimse::TrustAnchors` bundle.
    pub fn build_wimse_trust_anchors(&self) -> Result<TrustAnchors, Error> {
        let mut anchors = TrustAnchors::new()
            .with_clock_skew_secs(self.clock_skew_secs)
            .with_max_status_age_secs(self.max_status_age_secs)
            .with_dpop_max_age_secs(self.dpop_max_age_secs)
            .with_require_hardware_anchor(self.require_hardware_rot)
            .with_default_lease_ttl_secs(self.default_lease_ttl_secs);

        for entry in &self.wimse_trust_anchors {
            if entry.issuer.trim().is_empty() {
                return Err(Error::InitializationError);
            }
            for jwk in &entry.jwks {
                if jwk.has_private_key_material() {
                    return Err(Error::SecurityViolation);
                }
            }

            let policy = TdaPolicy {
                tda_id: entry.issuer.clone(),
                allowed_tenants: entry.allowed_tenants.clone(),
                allowed_trust_domains: entry.allowed_trust_domains.clone(),
                allowed_subject_prefixes: entry.allowed_subject_prefixes.clone(),
                scope_ceiling: entry.scope_ceiling.clone(),
                max_chain_depth: entry.max_chain_depth,
                verifying_key: None,
                require_hardware_anchor: entry.require_hardware_anchor,
            };

            anchors.tda_registry.register(policy);
            anchors
                .tda_jwks
                .register_jwks(entry.issuer.clone(), JwkSet::with_keys(entry.jwks.clone()));
        }

        Ok(anchors)
    }
}

pub struct JsonFilePolicy {
    pub config: CitadelConfig,
}

impl JsonFilePolicy {
    /// Loads policy with Fail-Secure Result pattern
    pub fn load_from_disk(path: &str) -> Result<Self, Error> {
        let file_content = fs::read_to_string(path)
            .map_err(|_| Error::InitializationError)?;
            
        let config: CitadelConfig = if path.ends_with(".toml") {
            toml::from_str(&file_content).map_err(|_| Error::InitializationError)?
        } else {
            serde_json::from_str(&file_content).map_err(|_| Error::InitializationError)?
        };
        
        config.validate()?;
            
        Ok(Self { config })
    }
}
