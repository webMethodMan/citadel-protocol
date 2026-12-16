use async_trait::async_trait;
use crate::AppState;
use crate::mcp::{McpRequest, process_request_matrix};
use crate::transport::InboundTransport;
use crate::wimse_gate::{
    build_protected_resource_metadata, emit_audit_event, evaluate_admission,
    finalize_single_use_execution, problem_into_response, AdmissionOutcome,
};
use sakshi_core::Error;
use std::sync::Arc;
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use tokio::net::TcpListener;
use tracing::info;

pub struct McpSseTransport {
    pub port: u16,
}

/// Builds the Axum HTTP router exposing the WIMSE-gated MCP JSON-RPC endpoint (`POST /mcp`)
/// and RFC 9728 Protected Resource Metadata endpoints aligned with MCP Revision `2026-07-28`.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_handler))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata_handler),
        )
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state)
}

#[async_trait]
impl InboundTransport for McpSseTransport {
    async fn listen(&self, state: Arc<AppState>) -> Result<(), Error> {
        let addr = format!("127.0.0.1:{}", self.port);
        let app = build_router(state);

        info!("--- Citadel SSE Gateway: ACTIVE | Port {} ---", addr);
        let listener = TcpListener::bind(&addr).await.map_err(|_| Error::InitializationError)?;
        axum::serve(listener, app).await.map_err(|_| Error::InitializationError)?;
        Ok(())
    }
}

async fn protected_resource_metadata_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let metadata = build_protected_resource_metadata(&state.config, &headers);
    Json(metadata).into_response()
}

async fn mcp_handler(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<McpRequest>,
) -> Response {
    let effective_spiffe = state
        .spiffe_id
        .clone()
        .unwrap_or_else(|| "spiffe://citadel.internal/anonymous".to_string());

    let telemetry_ve = req
        .params
        .as_ref()
        .and_then(|p| p.telemetry.as_ref().map(|t| t.v_e_decay))
        .unwrap_or(0.0);

    match evaluate_admission(&state.config, &state.wimse_gate, &headers, method.as_str(), &req) {
        AdmissionOutcome::BypassedLegacy => {
            Json(process_request_matrix(state, req).await).into_response()
        }
        AdmissionOutcome::Rejected {
            problem,
            www_authenticate,
            audit_event,
            ..
        } => {
            emit_audit_event(
                &state.wimse_gate,
                &state.evidence_repo,
                &effective_spiffe,
                telemetry_ve,
                audit_event,
            )
            .await;
            problem_into_response(problem, www_authenticate)
        }
        AdmissionOutcome::Allow {
            receipt,
            correlation_id,
            single_use_active,
            audit_event,
            ..
        } => {
            // Execute downstream tool ONLY on Decision::Allow.
            let resp = process_request_matrix(state.clone(), req).await;

            // Atomically transition single-use jti lease to Committed (with SHA-256 digest),
            // Aborted (on pre-commit failure), or HoldAmbiguous (on unconfirmed/timeout outcome).
            let (final_audit, maybe_hold_problem) = finalize_single_use_execution(
                &state.wimse_gate,
                &receipt,
                single_use_active,
                audit_event,
                &resp,
            );

            emit_audit_event(
                &state.wimse_gate,
                &state.evidence_repo,
                &effective_spiffe,
                telemetry_ve,
                final_audit,
            )
            .await;

            if let Some(hold_problem) = maybe_hold_problem {
                return problem_into_response(hold_problem, None);
            }

            let mut http_resp = Json(resp).into_response();
            if let Ok(val) = HeaderValue::from_str(&correlation_id) {
                http_resp.headers_mut().insert("x-citadel-correlation-id", val);
            }
            http_resp
        }
    }
}
