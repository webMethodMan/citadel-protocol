//! WIMSE Pre-Execution Admission Gate, RFC 9457 `application/problem+json` error serialization,
//! RFC 9728 Protected Resource Metadata (MCP Revision `2026-07-28`), RFC 9449 `WWW-Authenticate`
//! challenges, single-use `jti` lifecycle management, and Section 4 structured JSON audit correlation.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use citadel_a2a_connector::{
    AuditOutcomeClass, Decision, HardwareProvenanceTag, WimseAuditEvent,
};
use citadel_verifier::wimse::{
    extract_chain_audit_metadata, verify_delegation_request_with_policy, DelegationGrant,
    DelegationRequest, InMemoryJtiStore, JtiState, JtiStateStore, OutcomeClass, ProviderOutcome,
    StatusSnapshot, TrustAnchors, VerificationError, VerificationReceipt,
    ERR_OPERATION_IN_FLIGHT,
};
use sakshi_core::wimse::{compute_token_hash, HardwareAnchorEvidence, HardwareAnchorVerifier, SoftwareOnlyAnchor};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::mcp::{McpRequest, McpResponse};
use crate::policy::CitadelConfig;

pub const MCP_PROTOCOL_VERSION_2026_07_28: &str = "2026-07-28";
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";
pub const SUPPORTED_DPOP_ALGS: &str = "ES256 EdDSA";

static CORRELATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Pluggable sink for structured Section 4 WIMSE audit events (in addition to `tracing` and Hedera Pramana).
pub trait WimseAuditSink: Send + Sync {
    fn record(&self, event: WimseAuditEvent);
}

/// Thread-safe in-memory audit sink for local inspection and conformance testing.
#[allow(dead_code)]
#[derive(Debug, Default)]
pub struct InMemoryAuditSink {
    events: Mutex<Vec<WimseAuditEvent>>,
}

#[allow(dead_code)]
impl InMemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<WimseAuditEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

impl WimseAuditSink for InMemoryAuditSink {
    fn record(&self, event: WimseAuditEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// Runtime state for the WIMSE pre-execution admission gate held inside `AppState`.
pub struct WimseGateState {
    pub trust_anchors: TrustAnchors,
    pub jti_store: Arc<dyn JtiStateStore>,
    pub status_snapshot: Arc<RwLock<StatusSnapshot>>,
    pub hardware_anchor: Arc<dyn HardwareAnchorVerifier>,
    pub audit_sink: Option<Arc<dyn WimseAuditSink>>,
    /// Optional fixed clock override (Unix seconds) for deterministic conformance tests.
    pub clock_override: Arc<RwLock<Option<u64>>>,
}

impl WimseGateState {
    pub fn from_config(config: &CitadelConfig) -> Self {
        let trust_anchors = config
            .build_wimse_trust_anchors()
            .unwrap_or_else(|_| TrustAnchors::new());
        let now = current_unix_secs();

        let hardware_anchor: Arc<dyn HardwareAnchorVerifier> = Self::default_hardware_anchor(config);

        Self {
            trust_anchors,
            jti_store: Arc::new(InMemoryJtiStore::new()),
            status_snapshot: Arc::new(RwLock::new(StatusSnapshot::fresh(now))),
            hardware_anchor,
            audit_sink: None,
            clock_override: Arc::new(RwLock::new(None)),
        }
    }

    fn default_hardware_anchor(config: &CitadelConfig) -> Arc<dyn HardwareAnchorVerifier> {
        if config.require_hardware_rot {
            if config.provider.as_deref() == Some("mock") {
                #[cfg(feature = "mock-hardware")]
                {
                    let mrtd = config
                        .get_golden_mrtd()
                        .unwrap_or(sakshi_core::types::Mrtd([0x0d; 48]));
                    return Arc::new(sakshi_core::wimse::SiliconHardwareAnchor::new(
                        sakshi_core::provider::MockProvider::new(*mrtd.as_ref()),
                        Some(mrtd),
                        0,
                    ));
                }
            }
            #[cfg(feature = "tdx")]
            {
                let golden = config.get_golden_mrtd();
                return Arc::new(sakshi_core::wimse::TdxHardwareAnchor::new(golden, 0));
            }
        }
        Arc::new(SoftwareOnlyAnchor::new())
    }

    pub fn now_unix(&self) -> u64 {
        if let Some(ts) = *self.clock_override.read().unwrap() {
            ts
        } else {
            current_unix_secs()
        }
    }

    #[allow(dead_code)]
    pub fn set_clock_override(&self, ts: Option<u64>) {
        *self.clock_override.write().unwrap() = ts;
    }

    #[allow(dead_code)]
    pub fn update_status_snapshot(&self, snapshot: StatusSnapshot) {
        *self.status_snapshot.write().unwrap() = snapshot;
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_correlation_id(now_unix: u64) -> String {
    let seq = CORRELATION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("citadel-wimse-{}-{:08x}", now_unix, seq)
}

/// RFC 9457 `application/problem+json` response body for WIMSE admission denials and holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub instance: String,
    pub decision: Decision,
    pub outcome_class: AuditOutcomeClass,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance_code: Option<String>,
    pub correlation_id: String,
}

/// RFC 9728 Protected Resource Metadata payload aligned with MCP Revision `2026-07-28`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    pub dpop_signing_alg_values_supported: Vec<String>,
    pub dpop_bound_access_tokens_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub resource_name: String,
    pub mcp_protocol_version: String,
}

/// Builds RFC 9728 Protected Resource Metadata from `CitadelConfig` and inbound request headers.
pub fn build_protected_resource_metadata(
    config: &CitadelConfig,
    headers: &HeaderMap,
) -> ProtectedResourceMetadata {
    let resource = resolve_target_uri(config, headers, "/mcp");
    let authorization_servers: Vec<String> = config
        .wimse_trust_anchors
        .iter()
        .map(|a| a.issuer.clone())
        .collect();

    let mut scopes = BTreeSet::new();
    for anchor in &config.wimse_trust_anchors {
        if let Some(ref ceiling) = anchor.scope_ceiling {
            for s in ceiling {
                scopes.insert(s.clone());
            }
        }
    }

    ProtectedResourceMetadata {
        resource,
        authorization_servers,
        bearer_methods_supported: vec!["header".to_string()],
        dpop_signing_alg_values_supported: vec!["ES256".to_string(), "EdDSA".to_string()],
        dpop_bound_access_tokens_required: true,
        scopes_supported: scopes.into_iter().collect(),
        resource_name: "Citadel MCP Gateway".to_string(),
        mcp_protocol_version: MCP_PROTOCOL_VERSION_2026_07_28.to_string(),
    }
}

/// Computes the canonical RFC 9728 Protected Resource Metadata URL advertised in `WWW-Authenticate`.
pub fn resolve_resource_metadata_url(config: &CitadelConfig, headers: &HeaderMap) -> String {
    let target = resolve_target_uri(config, headers, "/mcp");
    let origin = extract_origin(&target).unwrap_or_else(|| "http://127.0.0.1".to_string());
    format!("{}/.well-known/oauth-protected-resource", origin)
}

/// Resolves the canonical target resource URI (`htu`) for the inbound HTTP `/mcp` request.
pub fn resolve_target_uri(config: &CitadelConfig, headers: &HeaderMap, path: &str) -> String {
    if let Some(ref configured) = config.wimse_resource_uri {
        if !configured.trim().is_empty() {
            return configured.clone();
        }
    }

    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string());

    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let normalized_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };

    format!("{}://{}{}", scheme, host, normalized_path)
}

fn extract_origin(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme, authority))
}

/// Builds an RFC 9449 + RFC 9728 `WWW-Authenticate` challenge header value for HTTP 401 responses,
/// containing `resource_metadata` and supported `algs` including `ES256` (MCP Revision `2026-07-28`).
pub fn build_www_authenticate_challenge(
    base_challenge: &str,
    resource_metadata_url: &str,
) -> String {
    format!(
        r#"{}, algs="{}", resource_metadata="{}""#,
        base_challenge, SUPPORTED_DPOP_ALGS, resource_metadata_url
    )
}

/// Extracts inbound WIMSE credentials (delegation chain, DPoP proof, optional hardware anchors).
#[derive(Debug, Clone)]
pub struct ExtractedWimseCredentials {
    pub chain: Vec<DelegationGrant>,
    pub dpop_proof: Option<String>,
    pub has_any_wimse_header: bool,
}

pub fn extract_wimse_credentials(headers: &HeaderMap) -> ExtractedWimseCredentials {
    let dpop_proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let chain_header = headers
        .get("x-wimse-delegation-chain")
        .or_else(|| headers.get("wimse-delegation-chain"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let hw_anchor_header = headers
        .get("x-wimse-hardware-anchors")
        .or_else(|| headers.get("x-wimse-hardware-anchor"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let has_any_wimse_header = dpop_proof.is_some()
        || auth_header.is_some()
        || chain_header.is_some()
        || hw_anchor_header.is_some();

    let mut grants: Vec<DelegationGrant> = Vec::new();

    if let Some(ref raw_chain) = chain_header {
        if let Ok(parsed_grants) = serde_json::from_str::<Vec<DelegationGrant>>(raw_chain) {
            grants = parsed_grants;
        } else if let Ok(raw_tokens) = serde_json::from_str::<Vec<String>>(raw_chain) {
            grants = raw_tokens.into_iter().map(DelegationGrant::new).collect();
        } else {
            // Support comma-separated compact JWS tokens: "DT_0,DT_1,..."
            grants = raw_chain
                .split(',')
                .map(|part| part.trim())
                .filter(|part| !part.is_empty())
                .map(DelegationGrant::new)
                .collect();
        }
    }

    if let Some(ref auth) = auth_header {
        let token = auth
            .strip_prefix("DPoP ")
            .or_else(|| auth.strip_prefix("dpop "))
            .or_else(|| auth.strip_prefix("Bearer "))
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(leaf_token) = token {
            let already_present = grants
                .last()
                .map(|last| last.raw_token == leaf_token)
                .unwrap_or(false);
            if !already_present {
                grants.push(DelegationGrant::new(leaf_token));
            }
        }
    }

    if let Some(ref hw_raw) = hw_anchor_header {
        attach_hardware_anchors(&mut grants, hw_raw);
    }

    ExtractedWimseCredentials {
        chain: grants,
        dpop_proof,
        has_any_wimse_header,
    }
}

fn attach_hardware_anchors(grants: &mut [DelegationGrant], raw: &str) {
    if grants.is_empty() {
        return;
    }

    let decoded_str = if raw.starts_with('[') || raw.starts_with('{') {
        raw.to_string()
    } else if let Ok(bytes) = URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| STANDARD.decode(raw))
    {
        match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return,
        }
    } else {
        return;
    };

    if let Ok(per_hop) = serde_json::from_str::<Vec<Option<HardwareAnchorEvidence>>>(&decoded_str) {
        for (grant, ev_opt) in grants.iter_mut().zip(per_hop.into_iter()) {
            if let Some(ev) = ev_opt {
                grant.hardware_anchor = Some(ev);
            }
        }
    } else if let Ok(single) = serde_json::from_str::<HardwareAnchorEvidence>(&decoded_str) {
        if let Some(leaf) = grants.last_mut() {
            leaf.hardware_anchor = Some(single);
        }
    }
}

/// Extracts target tool name from an MCP JSON-RPC request.
pub fn extract_tool_name(req: &McpRequest) -> Option<String> {
    req.params
        .as_ref()
        .and_then(|p| p.tool_name.clone())
        .or_else(|| {
            req.params
                .as_ref()
                .and_then(|p| p.arguments.get("tool_name").and_then(|v| v.as_str()).map(String::from))
        })
        .or_else(|| {
            req.params
                .as_ref()
                .and_then(|p| p.arguments.get("name").and_then(|v| v.as_str()).map(String::from))
        })
}

/// Extracts the operation correlation identifier from headers or JSON-RPC request.
pub fn extract_operation_id(headers: &HeaderMap, req: &McpRequest, correlation_id: &str) -> String {
    if let Some(op) = headers
        .get("x-operation-id")
        .or_else(|| headers.get("idempotency-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return op.to_string();
    }

    if let Some(op) = req
        .params
        .as_ref()
        .and_then(|p| p.arguments.get("operation_id").and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return op.to_string();
    }

    if let Some(ref id) = req.id {
        let id_str = match id {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if !id_str.trim().is_empty() {
            return format!("mcp-req-{}", id_str);
        }
    }

    correlation_id.to_string()
}

/// Output of pre-execution WIMSE admission evaluation.
pub enum AdmissionOutcome {
    /// Gate did not apply (legacy policy without `wimse_trust_anchors` and no WIMSE headers present).
    BypassedLegacy,
    /// `Decision::Allow` — tool may execute; holds receipt and single-use lease context for post-execution transition.
    Allow {
        receipt: VerificationReceipt,
        correlation_id: String,
        single_use_active: bool,
        audit_event: WimseAuditEvent,
    },
    /// `Decision::Deny`, `Decision::HoldAmbiguous`, or `Decision::FailClosed` — do NOT dispatch tool.
    Rejected {
        problem: ProblemDetails,
        www_authenticate: Option<String>,
        audit_event: WimseAuditEvent,
    },
}

/// Evaluates the WIMSE pre-execution admission gate for an inbound HTTP/MCP request.
pub fn evaluate_admission(
    config: &CitadelConfig,
    gate: &WimseGateState,
    headers: &HeaderMap,
    http_method: &str,
    req: &McpRequest,
) -> AdmissionOutcome {
    // Standard MCP handshake (`initialize`) is not a tool invocation.
    if req.method == "initialize" {
        return AdmissionOutcome::BypassedLegacy;
    }

    let creds = extract_wimse_credentials(headers);

    // Backward compatibility: if policy.json configures no WIMSE trust anchors AND the caller
    // sent no WIMSE authorization/DPoP headers, allow existing legacy telemetry flows unchanged.
    if !config.has_wimse_trust_anchors() && !creds.has_any_wimse_header {
        return AdmissionOutcome::BypassedLegacy;
    }

    let now_unix = gate.now_unix();
    let correlation_id = next_correlation_id(now_unix);
    let tool_name = extract_tool_name(req).unwrap_or_else(|| "unknown".to_string());
    let operation_id = extract_operation_id(headers, req, &correlation_id);
    let target_uri = resolve_target_uri(config, headers, "/mcp");
    let resource_metadata_url = resolve_resource_metadata_url(config, headers);

    let required_scope = req
        .params
        .as_ref()
        .and_then(|p| p.arguments.get("required_scope").and_then(|v| v.as_str()))
        .map(String::from);

    let target_resource_id = req
        .params
        .as_ref()
        .and_then(|p| p.arguments.get("target_resource_id").and_then(|v| v.as_str()))
        .map(String::from);

    let requested_amount = req
        .params
        .as_ref()
        .and_then(|p| {
            p.arguments
                .get("requested_amount")
                .or_else(|| p.arguments.get("amount"))
                .and_then(|v| v.as_u64())
        })
        .unwrap_or(0);

    let force_single_use = config.is_single_use_tool(&tool_name);

    let delegation_req = DelegationRequest {
        http_method: http_method.to_string(),
        target_uri,
        dpop_proof: creds.dpop_proof.clone(),
        operation_id: operation_id.clone(),
        required_scope,
        target_resource_id,
        requested_amount,
    };

    let status_snapshot = gate.status_snapshot.read().unwrap().clone();

    match verify_delegation_request_with_policy(
        &delegation_req,
        &creds.chain,
        &gate.trust_anchors,
        &status_snapshot,
        gate.jti_store.as_ref(),
        gate.hardware_anchor.as_ref(),
        now_unix,
        force_single_use,
    ) {
        Ok(receipt) => {
            let single_use_active = matches!(receipt.jti_state, JtiState::InFlight { .. });
            let hw_tag = HardwareProvenanceTag::from_receipt_provenance(
                receipt.provenance,
                &receipt.anchor_provenance,
            );

            let audit_event = WimseAuditEvent {
                jti_chain: receipt.ancestor_jtis.clone(),
                parent_hashes: receipt.parent_hashes.clone(),
                leaf_cnf_jkt: Some(receipt.dpop_jkt.clone()),
                iss: Some(receipt.leaf_iss.clone()),
                iss_chain: receipt.iss_chain.clone(),
                decision: Decision::Allow,
                outcome_class: AuditOutcomeClass::Allow,
                reason_code: "allow".to_string(),
                conformance_code: None,
                http_status: StatusCode::OK.as_u16(),
                correlation_id: correlation_id.clone(),
                hardware_provenance: Some(hw_tag),
                operation_id: Some(operation_id.clone()),
                tool_name: Some(tool_name.clone()),
                response_digest: None,
                timestamp_unix: now_unix,
            };

            AdmissionOutcome::Allow {
                receipt,
                correlation_id,
                single_use_active,
                audit_event,
            }
        }
        Err(err) => {
            let meta = extract_chain_audit_metadata(&creds.chain);
            let decision = classify_decision(&err);
            let outcome_class = AuditOutcomeClass::from(err.outcome_class);
            let problem_type = err
                .error_uri
                .unwrap_or("urn:ietf:params:wimse:error:verification-failed")
                .to_string();

            let www_authenticate = if err.http_status == 401 {
                let base = err
                    .www_authenticate
                    .unwrap_or(r#"DPoP error="invalid_token""#);
                Some(build_www_authenticate_challenge(base, &resource_metadata_url))
            } else {
                None
            };

            let problem = ProblemDetails {
                problem_type,
                title: title_for_error(&err).to_string(),
                status: err.http_status,
                detail: err.detail.clone(),
                instance: format!("urn:citadel:outcome:{}", correlation_id),
                decision,
                outcome_class,
                reason_code: err.reason_code.to_string(),
                conformance_code: err.conformance_code.map(String::from),
                correlation_id: correlation_id.clone(),
            };

            let hardware_provenance = if err.reason_code == "hardware_anchor_failed" {
                Some(HardwareProvenanceTag {
                    provenance_kind: "hardware_verification_failed".to_string(),
                    vendor: None,
                    measurement_hex: None,
                    tcb_svn: None,
                    hop_anchors: Vec::new(),
                })
            } else {
                None
            };

            let audit_event = WimseAuditEvent {
                jti_chain: meta.jti_chain,
                parent_hashes: meta.parent_hashes,
                leaf_cnf_jkt: meta.leaf_cnf_jkt,
                iss: meta.leaf_iss,
                iss_chain: meta.iss_chain,
                decision,
                outcome_class,
                reason_code: err.reason_code.to_string(),
                conformance_code: err.conformance_code.map(String::from),
                http_status: err.http_status,
                correlation_id,
                hardware_provenance,
                operation_id: Some(operation_id),
                tool_name: Some(tool_name),
                response_digest: None,
                timestamp_unix: now_unix,
            };

            AdmissionOutcome::Rejected {
                problem,
                www_authenticate,
                audit_event,
            }
        }
    }
}

/// Transitions a single-use `InFlight` lease after downstream tool dispatch:
/// - Tool succeeded (`resp.error.is_none()`): atomically transitions to `Committed` with SHA-256 response digest.
/// - Pre-commit failure (`-32000`, `-32001`, `-32002`): atomically transitions to `Aborted`.
/// - Ambiguous/timeout (`-32003` or unknown): keeps `InFlight` (`ambiguous = true`) and returns `HOLD_AMBIGUOUS`.
pub fn finalize_single_use_execution(
    gate: &WimseGateState,
    receipt: &VerificationReceipt,
    single_use_active: bool,
    mut audit_event: WimseAuditEvent,
    resp: &McpResponse,
) -> (WimseAuditEvent, Option<ProblemDetails>) {
    let now_unix = gate.now_unix();
    let response_bytes = serde_json::to_vec(resp).unwrap_or_default();
    let response_digest = hex::encode(compute_token_hash(&response_bytes));

    match &resp.error {
        None => {
            audit_event.response_digest = Some(response_digest.clone());
            if single_use_active {
                if let Err(e) = gate.jti_store.reconcile_outcome(
                    &receipt.leaf_jti,
                    ProviderOutcome::ConfirmedAccepted {
                        committed_at_unix: now_unix,
                        outcome_digest: response_digest,
                        settled_amount: None,
                    },
                ) {
                    warn!("WIMSE single-use commit transition failed for jti={}: {}", receipt.leaf_jti, e);
                }
            }
            (audit_event, None)
        }
        Some(mcp_err) if mcp_err.code == -32003 => {
            // Ambiguous / timeout after dispatch: hold in-flight without guessing.
            if single_use_active {
                let _ = gate.jti_store.reconcile_outcome(
                    &receipt.leaf_jti,
                    ProviderOutcome::Unconfirmed {
                        checked_at_unix: now_unix,
                        reason: mcp_err.message.clone(),
                    },
                );
            }
            audit_event.decision = Decision::HoldAmbiguous;
            audit_event.outcome_class = AuditOutcomeClass::Availability;
            audit_event.reason_code = "execution_outcome_ambiguous".to_string();
            audit_event.conformance_code = Some("NEG-10b".to_string());
            audit_event.http_status = StatusCode::CONFLICT.as_u16();
            audit_event.timestamp_unix = now_unix;

            let problem = ProblemDetails {
                problem_type: ERR_OPERATION_IN_FLIGHT.to_string(),
                title: "Operation Outcome Ambiguous".to_string(),
                status: StatusCode::CONFLICT.as_u16(),
                detail: mcp_err.message.clone(),
                instance: format!("urn:citadel:outcome:{}", audit_event.correlation_id),
                decision: Decision::HoldAmbiguous,
                outcome_class: AuditOutcomeClass::Availability,
                reason_code: "execution_outcome_ambiguous".to_string(),
                conformance_code: Some("NEG-10b".to_string()),
                correlation_id: audit_event.correlation_id.clone(),
            };
            (audit_event, Some(problem))
        }
        Some(_pre_commit_err) => {
            // Authoritative pre-commit failure (policy refusal, Sakshi attestation failure, or pre-commit proxy error).
            if single_use_active {
                if let Err(e) = gate.jti_store.reconcile_outcome(
                    &receipt.leaf_jti,
                    ProviderOutcome::ConfirmedNonExecution {
                        aborted_at_unix: now_unix,
                    },
                ) {
                    warn!("WIMSE single-use abort transition failed for jti={}: {}", receipt.leaf_jti, e);
                }
            }
            audit_event.decision = Decision::Deny;
            audit_event.outcome_class = AuditOutcomeClass::Policy;
            audit_event.reason_code = "pre_commit_aborted".to_string();
            audit_event.timestamp_unix = now_unix;
            (audit_event, None)
        }
    }
}

/// Emits a structured Section 4 JSON audit event via `tracing`, optional `WimseAuditSink`,
/// and best-effort Hedera / Hiero `PramanaRepository` notarization.
pub async fn emit_audit_event(
    gate: &WimseGateState,
    evidence_repo: &Arc<dyn sakshi_core::PramanaRepository>,
    spiffe_id: &str,
    ve_decay_rate: f64,
    event: WimseAuditEvent,
) {
    if let Ok(json_str) = event.to_json() {
        info!(
            target: "citadel::wimse_audit",
            decision = ?event.decision,
            outcome_class = ?event.outcome_class,
            reason_code = %event.reason_code,
            http_status = event.http_status,
            correlation_id = %event.correlation_id,
            audit_json = %json_str,
            "WIMSE_AUDIT_EVENT"
        );
    }

    if let Some(ref sink) = gate.audit_sink {
        sink.record(event.clone());
    }

    let sovereign_event = event.to_sovereign_event(spiffe_id, ve_decay_rate);
    let _ = evidence_repo.append_evidence(sovereign_event).await;
}

/// Converts a [`ProblemDetails`] and optional `WWW-Authenticate` header into an Axum HTTP [`Response`]
/// with `Content-Type: application/problem+json`.
pub fn problem_into_response(
    problem: ProblemDetails,
    www_authenticate: Option<String>,
) -> Response {
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::to_vec(&problem).unwrap_or_else(|_| b"{}".to_vec());

    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    if let Ok(corr_val) = HeaderValue::from_str(&problem.correlation_id) {
        resp.headers_mut().insert("x-citadel-correlation-id", corr_val);
    }
    if let Some(challenge) = www_authenticate {
        if let Ok(val) = HeaderValue::from_str(&challenge) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
        }
    }
    resp
}

fn classify_decision(err: &VerificationError) -> Decision {
    if err.conformance_code == Some("NEG-10b") {
        return Decision::HoldAmbiguous;
    }
    match err.outcome_class {
        OutcomeClass::Availability | OutcomeClass::CouldNotVerify => Decision::FailClosed,
        OutcomeClass::Policy => Decision::Deny,
    }
}

fn title_for_error(err: &VerificationError) -> &'static str {
    match err.conformance_code {
        Some("NEG-01") => "Delegation Attenuation Violation",
        Some("NEG-02") => "Broken Delegation Chain Link",
        Some("NEG-03") => "Delegation Depth Limit Exceeded",
        Some("NEG-04") => "Redelegation Disallowed",
        Some("NEG-05") => "Audience Mismatch",
        Some("NEG-06") => "Invalid DPoP Proof",
        Some("NEG-07") => "DPoP Access Token Hash Mismatch",
        Some("NEG-08") => "Untrusted Issuer or Invalid Grant Signature",
        Some("NEG-09") => "Grant Expired or Not Yet Valid",
        Some("NEG-10a") => "Single-Use Grant Replayed",
        Some("NEG-10b") => "Single-Use Operation In Flight",
        Some("NEG-10c") => "Reconciliation Unavailable",
        Some("NEG-10e") => "Aborted Single-Use Grant Cannot Be Reused",
        Some("NEG-11") => "Delegation Grant Revoked",
        Some("NEG-12") => "Revocation Status Unavailable or Stale",
        Some("NEG-13") => "Unenforceable Aggregate Constraint",
        _ => match err.reason_code {
            "subject_continuity_violation" | "tda_boundary_violation" => {
                "Delegation Subject or Boundary Violation"
            }
            "hardware_anchor_failed" => "Hardware Root-of-Trust Verification Failed",
            "insufficient_scope" => "Insufficient Scope",
            "resource_not_allowed" => "Target Resource Not Allowed",
            "max_spend_exceeded" | "exposure_limit_exceeded" | "subtree_budget_exceeded" => {
                "Exposure Limit Exceeded"
            }
            "global_stop_active" => "Global Stop Active",
            "jti_store_unavailable" => "State Store Unavailable",
            _ => "Delegation Verification Failed",
        },
    }
}
