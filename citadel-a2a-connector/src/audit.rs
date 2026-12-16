use citadel_verifier::wimse::{HopAnchorSummary, OutcomeClass, ProvenanceKind};
use sakshi_core::wimse::compute_token_hash;
use sakshi_core::{LifecycleStage, Pramana, SovereignEvent};
use serde::{Deserialize, Serialize};

/// Normative WIMSE pre-execution admission decision (Section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    /// Request passed all verification and policy checks and may execute downstream.
    Allow,
    /// Deterministic policy, authentication, authorization, revocation, or replay refusal.
    Deny,
    /// Action is currently in flight or provider outcome could not be confirmed (`NEG-10b` / ambiguous).
    HoldAmbiguous,
    /// Verifier failed closed due to availability outage or unenforceable aggregate constraint (`NEG-12`, `NEG-13`, global stop).
    FailClosed,
}

/// Normative outcome class recorded in Section 4 audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcomeClass {
    Allow,
    Policy,
    Availability,
    CouldNotVerify,
}

impl From<OutcomeClass> for AuditOutcomeClass {
    fn from(value: OutcomeClass) -> Self {
        match value {
            OutcomeClass::Policy => AuditOutcomeClass::Policy,
            OutcomeClass::Availability => AuditOutcomeClass::Availability,
            OutcomeClass::CouldNotVerify => AuditOutcomeClass::CouldNotVerify,
        }
    }
}

/// Optional Hardware Root-of-Trust provenance tag produced by `HardwareAnchorVerifier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProvenanceTag {
    /// `"software"` or `"hardware_tdx"`.
    pub provenance_kind: String,
    /// Hardware TEE vendor name (e.g., `"Intel TDX"`), when hardware-attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Hex-encoded 48-byte MRTD / static measurement from the leaf hop, when hardware-attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement_hex: Option<String>,
    /// Minimum attested TCB SVN from the leaf hop, when hardware-attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_svn: Option<u16>,
    /// Ordered per-hop anchor verification summaries `[DT_0, ..., DT_k]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hop_anchors: Vec<HopAnchorSummary>,
}

impl HardwareProvenanceTag {
    pub fn from_receipt_provenance(
        kind: ProvenanceKind,
        hop_anchors: &[HopAnchorSummary],
    ) -> Self {
        let provenance_kind = match kind {
            ProvenanceKind::Software => "software".to_string(),
            ProvenanceKind::HardwareTdx => "hardware_tdx".to_string(),
        };

        let (vendor, measurement_hex, tcb_svn) = hop_anchors
            .last()
            .and_then(|summary| match summary {
                HopAnchorSummary::Software => None,
                HopAnchorSummary::Hardware {
                    vendor,
                    measurement_hex,
                    tcb_svn,
                } => Some((
                    Some(vendor.clone()),
                    Some(measurement_hex.clone()),
                    Some(*tcb_svn),
                )),
            })
            .unwrap_or((None, None, None));

        Self {
            provenance_kind,
            vendor,
            measurement_hex,
            tcb_svn,
            hop_anchors: hop_anchors.to_vec(),
        }
    }
}

/// Section 4 structured JSON audit & provenance correlation event emitted on every
/// `ALLOW`, `DENY`, `HOLD_AMBIGUOUS`, and `FAIL_CLOSED` admission outcome.
///
/// Designed for direct ingestion by `citadel-a2a-connector` and Hedera HCS Pramana
/// notarization (`PramanaRepository` / `SovereignEvent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WimseAuditEvent {
    /// Ordered grant identifiers `[DT_0.jti, ..., DT_k.jti]`.
    pub jti_chain: Vec<String>,
    /// Ordered cryptographic `parent_hash` links `[None, DT_1.parent_hash, ..., DT_k.parent_hash]`.
    pub parent_hashes: Vec<Option<String>>,
    /// Leaf grant RFC 9449 DPoP holder key thumbprint (`cnf.jkt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_cnf_jkt: Option<String>,
    /// Leaf grant TDA issuer (`iss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Ordered TDA issuers across the delegation chain `[DT_0.iss, ..., DT_k.iss]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iss_chain: Vec<String>,
    /// Normative decision code (`ALLOW`, `DENY`, `HOLD_AMBIGUOUS`, `FAIL_CLOSED`).
    pub decision: Decision,
    /// Normative outcome class (`allow`, `policy`, `availability`, `could_not_verify`).
    pub outcome_class: AuditOutcomeClass,
    /// Machine-readable reason code (e.g., `"allow"`, `"revoked"`, `"grant_replayed"`).
    pub reason_code: String,
    /// Optional conformance test identifier (`NEG-01` .. `NEG-13`, `NEG-10a`, `NEG-10b`, `NEG-10c`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance_code: Option<String>,
    /// HTTP status code associated with this admission outcome.
    pub http_status: u16,
    /// Outcome correlation ID tying the HTTP response, structured audit log, and Pramana ledger record.
    pub correlation_id: String,
    /// Optional `HardwareAnchorVerifier` provenance tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_provenance: Option<HardwareProvenanceTag>,
    /// Request/operation correlation identifier (`operation_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// MCP tool name targeted by this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Hex-encoded SHA-256 response digest recorded when a single-use grant transitions to `Committed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_digest: Option<String>,
    /// Unix timestamp (seconds) when the audit event was generated.
    pub timestamp_unix: u64,
}

impl WimseAuditEvent {
    /// Serializes this audit event to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Computes a deterministic 32-byte SHA-256 digest of the serialized audit event
    /// for ledger notarization and Pramana correlation.
    pub fn digest_sha256(&self) -> [u8; 32] {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        compute_token_hash(&bytes)
    }

    /// Converts this audit event into a Hedera/Hiero-compatible [`SovereignEvent`]
    /// suitable for [`sakshi_core::PramanaRepository::append_evidence`].
    pub fn to_sovereign_event(&self, spiffe_id: &str, ve_decay_rate: f64) -> SovereignEvent {
        let stage = match self.decision {
            Decision::Allow if self.response_digest.is_some() => {
                LifecycleStage::ExecutionCompletion
            }
            Decision::Allow => LifecycleStage::SankalpaIntent,
            Decision::Deny => LifecycleStage::AdmissibilityRefusal,
            Decision::HoldAmbiguous | Decision::FailClosed => LifecycleStage::SystemFailure,
        };

        let response_hash = self.response_digest.as_deref().and_then(|hex_str| {
            let bytes = hex::decode(hex_str).ok()?;
            let arr: [u8; 32] = bytes.try_into().ok()?;
            Some(arr)
        });

        let payload_json = self.to_json().ok();

        SovereignEvent {
            stage,
            sankalpa_hash: self.digest_sha256(),
            ve_decay_rate,
            spiffe_id: spiffe_id.to_string(),
            tdx_quote: None,
            response_hash,
            error_message: payload_json,
        }
    }

    /// Wraps this audit event into a [`Pramana`] payload compatible with
    /// `citadel-a2a-connector` and `PramanaProvider::notarize_pramana`.
    pub fn to_pramana(&self) -> Pramana {
        let report = serde_json::to_vec(self).unwrap_or_default();
        Pramana {
            report,
            ledger_hash: Some(self.digest_sha256()),
        }
    }
}
