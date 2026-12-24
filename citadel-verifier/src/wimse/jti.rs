use std::collections::BTreeMap;
use std::sync::Mutex;

use sakshi_core::wimse::{
    ExposureScopeKey, ExposureTracker, GlobalStopEvent, ReserveExposureRequest, SubtreeCeiling,
    WimseError, YearMonth,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Three-state (plus terminal `Aborted`) action-level lifecycle for a single-use grant `jti`
/// (Section 3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JtiState {
    /// Grant `jti` has not yet been seen by the verifier.
    Unseen,
    /// Grant `jti` has been admitted and execution is currently in flight (or outcome is unresolved).
    InFlight {
        acquired_at_unix: u64,
        lease_expires_at_unix: u64,
    },
    /// Grant `jti` was authoritatively confirmed as executed/accepted by the provider.
    Committed {
        committed_at_unix: u64,
        outcome_digest: String,
    },
    /// Provider authoritatively confirmed non-execution; grant cannot be reused and
    /// requires a fresh grant/approval.
    Aborted,
}

/// Full action + operation correlation record stored for a tracked `jti`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JtiRecord {
    pub jti: String,
    pub operation_id: String,
    pub state: JtiState,
    /// `true` when reconciliation was attempted and the provider could not confirm outcome,
    /// leaving the action open/ambiguous without guessing.
    pub ambiguous: bool,
    pub scope_key: ExposureScopeKey,
    pub ancestor_jtis: Vec<String>,
    pub reserved_amount: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconciled_at_unix: Option<u64>,
}

/// Parameters for atomically acquiring a single-use `jti` lease and reserving continuous exposure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquireJtiRequest {
    pub jti: String,
    pub operation_id: String,
    pub now_unix: u64,
    pub lease_ttl_secs: u64,
    pub scope_key: ExposureScopeKey,
    pub ancestor_jtis: Vec<String>,
    pub requested_amount: u64,
    pub monthly_limit: Option<u64>,
    pub subtree_ceilings: Vec<SubtreeCeiling>,
}

/// Parameters for reserving continuous exposure for a non-single-use (multi-use) grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveMultiUseRequest {
    pub leaf_jti: String,
    pub operation_id: String,
    pub now_unix: u64,
    pub scope_key: ExposureScopeKey,
    pub ancestor_jtis: Vec<String>,
    pub requested_amount: u64,
    pub monthly_limit: Option<u64>,
    pub subtree_ceilings: Vec<SubtreeCeiling>,
}

/// Authoritative or ambiguous provider outcome supplied to [`JtiStateStore::reconcile_outcome`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderOutcome {
    /// (a) Provider confirmed acceptance/execution; transition to `Committed`.
    ConfirmedAccepted {
        committed_at_unix: u64,
        outcome_digest: String,
        /// Optional settled exposure amount (defaults to the originally reserved amount).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settled_amount: Option<u64>,
    },
    /// (b) Provider authoritatively confirmed non-execution; transition to `Aborted`
    /// and require a fresh grant/approval.
    ConfirmedNonExecution { aborted_at_unix: u64 },
    /// (c) Provider could not confirm outcome; keep state open/unresolved (`InFlight` / `Ambiguous`)
    /// without guessing and keep exposure continuously held.
    Unconfirmed {
        checked_at_unix: u64,
        reason: String,
    },
}

/// Result of provider outcome reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconciliationStatus {
    /// Transitioned to (or already in) `Committed`; subsequent status checks report settled/sent
    /// without duplicate execution.
    Settled {
        jti: String,
        operation_id: String,
        committed_at_unix: u64,
        outcome_digest: String,
    },
    /// Transitioned to (or already in) `Aborted`; exposure released; requires a fresh grant/approval.
    AbortedRequiresFreshGrant {
        jti: String,
        operation_id: String,
        aborted_at_unix: Option<u64>,
    },
    /// Provider could not confirm; state stays `InFlight` (`Ambiguous`) without guessing.
    RemainsUnresolved {
        jti: String,
        operation_id: String,
        acquired_at_unix: u64,
        lease_expires_at_unix: u64,
        reason: String,
    },
}

/// Errors returned while attempting to acquire a single-use `jti` lease or exposure reservation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JtiAcquireError {
    #[error("single-use grant '{jti}' was already committed")]
    GrantReplayed {
        jti: String,
        committed_at_unix: u64,
        outcome_digest: String,
    },
    #[error("single-use grant '{jti}' was aborted and requires a fresh grant/approval")]
    GrantAborted { jti: String },
    #[error("operation '{operation_id}' for grant '{jti}' is already in flight")]
    OperationInFlight {
        jti: String,
        operation_id: String,
        acquired_at_unix: u64,
        lease_expires_at_unix: u64,
        ambiguous: bool,
    },
    #[error("action grant '{jti}' is already in flight under another operation")]
    ActionInFlight {
        jti: String,
        existing_operation_id: String,
        requested_operation_id: String,
        acquired_at_unix: u64,
        lease_expires_at_unix: u64,
        ambiguous: bool,
    },
    #[error("reconciliation unavailable for in-flight grant '{jti}': {reason}")]
    ReconciliationUnavailable {
        jti: String,
        operation_id: String,
        acquired_at_unix: u64,
        lease_expires_at_unix: u64,
        reason: String,
    },
    #[error("global Stop active since {triggered_at}: {reason}")]
    GlobalStopActive { reason: String, triggered_at: u64 },
    #[error("monthly exposure ceiling {limit} exceeded for {month:?}")]
    MonthlyExposureExceeded {
        limit: u64,
        current_exposure: u64,
        requested: u64,
        month: YearMonth,
    },
    #[error("subtree ceiling {limit} exceeded for ancestor '{ancestor_jti}' at hop {hop}")]
    SubtreeBudgetExceeded {
        hop: usize,
        ancestor_jti: String,
        limit: u64,
        current_exposure: u64,
        requested: u64,
    },
    #[error("invalid operation_id")]
    InvalidOperationId,
    #[error("exposure arithmetic overflow")]
    ExposureOverflow,
    #[error("DPoP proof jti '{proof_jti}' has already been used")]
    DpopProofReplayed { proof_jti: String },
    #[error("jti state store unavailable: {0}")]
    StoreUnavailable(String),
}

/// Errors returned during provider outcome reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JtiReconcileError {
    #[error("unknown jti '{jti}'")]
    UnknownJti { jti: String },
    #[error("invalid state transition for jti '{jti}': {detail}")]
    InvalidStateTransition { jti: String, detail: String },
    #[error("exposure accounting error during reconciliation: {0}")]
    ExposureError(String),
    #[error("DPoP proof jti '{proof_jti}' has already been used")]
    DpopProofReplayed { proof_jti: String },
    #[error("jti state store unavailable: {0}")]
    StoreUnavailable(String),
}

/// Single-use `jti` lifecycle, operation correlation, continuous exposure accounting,
/// and lost-response reconciliation store (Section 3.4).
pub trait JtiStateStore: Send + Sync {
    /// Returns the current action-level state for `jti` (`JtiState::Unseen` if never acquired).
    fn get_state(&self, jti: &str) -> JtiState;

    /// Returns the full record for `jti` if present.
    fn get_record(&self, jti: &str) -> Option<JtiRecord>;

    /// Looks up a record by request/operation correlation identifier (`operation_id`).
    fn get_by_operation_id(&self, operation_id: &str) -> Option<JtiRecord>;

    /// Atomically checks `jti` state + continuous exposure ceilings + global Stop and transitions
    /// `Unseen -> InFlight { acquired_at_unix, lease_expires_at_unix }`.
    fn acquire_single_use(&self, req: AcquireJtiRequest) -> Result<JtiState, JtiAcquireError>;

    /// Reserves continuous exposure for a non-single-use grant (respecting global Stop and ceilings).
    fn reserve_multi_use(&self, req: ReserveMultiUseRequest) -> Result<(), JtiAcquireError>;

    /// Reconciles an `InFlight` / lost-response action against a provider outcome:
    /// - `ConfirmedAccepted` -> `Committed` (settles exposure; subsequent status checks report settled)
    /// - `ConfirmedNonExecution` -> `Aborted` (releases exposure; requires fresh grant/approval)
    /// - `Unconfirmed` -> stays `InFlight` (`ambiguous = true`) without guessing or dropping exposure.
    fn reconcile_outcome(
        &self,
        jti: &str,
        outcome: ProviderOutcome,
    ) -> Result<ReconciliationStatus, JtiReconcileError>;

    /// Lists all unresolved `InFlight` (including ambiguous and expired-lease) records.
    /// Remains visible across calendar month boundaries and during global Stop events until reconciled.
    fn unresolved_in_flight(&self) -> Vec<JtiRecord>;

    /// Returns `true` if this store is backed by an active shared accounting backend capable of
    /// enforcing aggregate constraints such as `max_subtree` across distributed sibling verifiers.
    /// Defaults to `false` (fail-closed NEG-13).
    fn has_shared_accounting_backend(&self) -> bool {
        false
    }

    /// Triggers a global Stop event: halts new admissions while preserving all `InFlight` obligations
    /// as visible and allowing reconciliation/draining.
    fn trigger_global_stop(&self, event: GlobalStopEvent);

    /// Clears the active global Stop state, re-enabling new admissions while preserving any
    /// still-unresolved `InFlight` obligations.
    fn resume_from_global_stop(&self);

    /// Returns whether a global Stop event is currently active.
    fn is_globally_stopped(&self) -> bool;

    /// Returns effective monthly exposure (`settled_in_month(now_unix) + continuous_in_flight`)
    /// for `scope` at timestamp `now_unix`.
    fn effective_monthly_exposure(
        &self,
        scope: &ExposureScopeKey,
        now_unix: u64,
    ) -> Result<u64, WimseError>;

    /// Returns effective aggregate subtree exposure (`settled + active IN_FLIGHT`) for `ancestor_jti`.
    fn effective_subtree_exposure(&self, ancestor_jti: &str) -> Result<u64, WimseError>;

    /// Optional RFC 9449 DPoP proof `jti` replay protection guard invoked at Stage 3
    /// (strictly before revocation status lookup or leaf grant `jti` acquisition).
    ///
    /// Defaults to a no-op (`Ok(())`) so stores without DPoP replay tracking remain compatible.
    fn record_dpop_proof_jti(
        &self,
        _proof_jti: &str,
        _now_unix: u64,
        _ttl_secs: u64,
    ) -> Result<(), JtiAcquireError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct InMemoryJtiStoreInner {
    records: BTreeMap<String, JtiRecord>,
    op_to_jti: BTreeMap<String, String>,
    dpop_jtis: BTreeMap<String, u64>,
    exposure: ExposureTracker,
    reconciliation_unavailable: bool,
}

/// Thread-safe in-memory [`JtiStateStore`] backed by `sakshi_core::wimse::ExposureTracker`
/// for deterministic testing and single-node operation.
///
/// By default `has_shared_accounting_backend()` returns `false` so aggregate constraints like
/// `max_subtree` fail closed with NEG-13 unless explicitly configured with a shared backend.
#[derive(Debug)]
pub struct InMemoryJtiStore {
    inner: Mutex<InMemoryJtiStoreInner>,
    shared_accounting_backend: bool,
    dpop_replay_protection: bool,
}

impl Default for InMemoryJtiStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryJtiStore {
    /// Creates a new single-node in-memory JTI store (without a shared accounting backend).
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InMemoryJtiStoreInner::default()),
            shared_accounting_backend: false,
            dpop_replay_protection: false,
        }
    }

    /// Configures whether this store represents an active shared accounting backend
    /// capable of enforcing `max_subtree` across distributed sibling verifiers.
    pub fn with_shared_accounting_backend(mut self, enabled: bool) -> Self {
        self.shared_accounting_backend = enabled;
        self
    }

    /// Configures RFC 9449 DPoP proof `jti` replay protection (fails closed with 401 before
    /// any second status lookup or dispatch when a DPoP proof `jti` is reused).
    pub fn with_dpop_replay_protection(mut self, enabled: bool) -> Self {
        self.dpop_replay_protection = enabled;
        self
    }

    /// Configures whether pre-dispatch/in-flight provider reconciliation is currently unavailable,
    /// causing retries against an `InFlight` single-use grant to fail closed with HTTP 503
    /// (`reconciliation_unavailable`, NEG-10c) while keeping the leaf grant `InFlight`.
    pub fn with_reconciliation_unavailable(self, unavailable: bool) -> Self {
        self.set_reconciliation_unavailable(unavailable);
        self
    }

    /// Dynamically toggles provider reconciliation availability at runtime.
    pub fn set_reconciliation_unavailable(&self, unavailable: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.reconciliation_unavailable = unavailable;
        }
    }

    /// Convenience helper to settle a committed/in-flight grant directly via `reconcile_outcome`.
    pub fn commit(
        &self,
        jti: &str,
        committed_at_unix: u64,
        outcome_digest: impl Into<String>,
        settled_amount: Option<u64>,
    ) -> Result<ReconciliationStatus, JtiReconcileError> {
        self.reconcile_outcome(
            jti,
            ProviderOutcome::ConfirmedAccepted {
                committed_at_unix,
                outcome_digest: outcome_digest.into(),
                settled_amount,
            },
        )
    }

    /// Convenience helper to abort a grant after authoritative non-execution confirmation.
    pub fn abort(
        &self,
        jti: &str,
        aborted_at_unix: u64,
    ) -> Result<ReconciliationStatus, JtiReconcileError> {
        self.reconcile_outcome(jti, ProviderOutcome::ConfirmedNonExecution { aborted_at_unix })
    }
}

fn map_exposure_err(err: WimseError) -> JtiAcquireError {
    match err {
        WimseError::GlobalStopActive {
            reason,
            triggered_at,
        } => JtiAcquireError::GlobalStopActive {
            reason,
            triggered_at,
        },
        WimseError::MonthlyExposureExceeded {
            limit,
            current_exposure,
            requested,
            month,
        } => JtiAcquireError::MonthlyExposureExceeded {
            limit,
            current_exposure,
            requested,
            month,
        },
        WimseError::SubtreeBudgetExceeded {
            hop,
            ancestor_jti,
            limit,
            current_exposure,
            requested,
        } => JtiAcquireError::SubtreeBudgetExceeded {
            hop,
            ancestor_jti,
            limit,
            current_exposure,
            requested,
        },
        WimseError::ExposureOverflow => JtiAcquireError::ExposureOverflow,
        WimseError::DuplicateOperationId { .. } => JtiAcquireError::InvalidOperationId,
        other => JtiAcquireError::StoreUnavailable(other.to_string()),
    }
}

impl JtiStateStore for InMemoryJtiStore {
    fn get_state(&self, jti: &str) -> JtiState {
        let Ok(guard) = self.inner.lock() else {
            return JtiState::Unseen;
        };
        guard
            .records
            .get(jti)
            .map(|r| r.state.clone())
            .unwrap_or(JtiState::Unseen)
    }

    fn get_record(&self, jti: &str) -> Option<JtiRecord> {
        let guard = self.inner.lock().ok()?;
        guard.records.get(jti).cloned()
    }

    fn get_by_operation_id(&self, operation_id: &str) -> Option<JtiRecord> {
        let guard = self.inner.lock().ok()?;
        let jti = guard.op_to_jti.get(operation_id)?;
        guard.records.get(jti).cloned()
    }

    fn acquire_single_use(&self, req: AcquireJtiRequest) -> Result<JtiState, JtiAcquireError> {
        if req.operation_id.trim().is_empty() {
            return Err(JtiAcquireError::InvalidOperationId);
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| JtiAcquireError::StoreUnavailable("store mutex poisoned".to_string()))?;

        // 1. Check existing action-level `jti` state first.
        if let Some(existing) = guard.records.get(&req.jti) {
            match &existing.state {
                JtiState::Committed {
                    committed_at_unix,
                    outcome_digest,
                } => {
                    return Err(JtiAcquireError::GrantReplayed {
                        jti: req.jti,
                        committed_at_unix: *committed_at_unix,
                        outcome_digest: outcome_digest.clone(),
                    });
                }
                JtiState::Aborted => {
                    return Err(JtiAcquireError::GrantAborted { jti: req.jti });
                }
                JtiState::InFlight {
                    acquired_at_unix,
                    lease_expires_at_unix,
                } => {
                    // If reconciliation is unavailable while the grant is still IN_FLIGHT,
                    // fail closed with 503 reconciliation_unavailable without mutating state (NEG-10c).
                    if guard.reconciliation_unavailable {
                        return Err(JtiAcquireError::ReconciliationUnavailable {
                            jti: req.jti,
                            operation_id: req.operation_id,
                            acquired_at_unix: *acquired_at_unix,
                            lease_expires_at_unix: *lease_expires_at_unix,
                            reason: "provider reconciliation endpoint unavailable".to_string(),
                        });
                    }
                    // Whether lease is unexpired OR expired-but-unreconciled/ambiguous,
                    // NEVER duplicate execution or drop exposure until reconciled.
                    if existing.operation_id == req.operation_id {
                        return Err(JtiAcquireError::OperationInFlight {
                            jti: req.jti,
                            operation_id: req.operation_id,
                            acquired_at_unix: *acquired_at_unix,
                            lease_expires_at_unix: *lease_expires_at_unix,
                            ambiguous: existing.ambiguous,
                        });
                    } else {
                        return Err(JtiAcquireError::ActionInFlight {
                            jti: req.jti,
                            existing_operation_id: existing.operation_id.clone(),
                            requested_operation_id: req.operation_id,
                            acquired_at_unix: *acquired_at_unix,
                            lease_expires_at_unix: *lease_expires_at_unix,
                            ambiguous: existing.ambiguous,
                        });
                    }
                }
                JtiState::Unseen => {}
            }
        }

        // 2. Check if this `operation_id` is already correlated with another grant.
        if let Some(existing_jti) = guard.op_to_jti.get(&req.operation_id).cloned() {
            if let Some(existing) = guard.records.get(&existing_jti) {
                match &existing.state {
                    JtiState::InFlight {
                        acquired_at_unix,
                        lease_expires_at_unix,
                    } => {
                        if guard.reconciliation_unavailable {
                            return Err(JtiAcquireError::ReconciliationUnavailable {
                                jti: existing_jti,
                                operation_id: req.operation_id,
                                acquired_at_unix: *acquired_at_unix,
                                lease_expires_at_unix: *lease_expires_at_unix,
                                reason: "provider reconciliation endpoint unavailable".to_string(),
                            });
                        }
                        return Err(JtiAcquireError::OperationInFlight {
                            jti: existing_jti,
                            operation_id: req.operation_id,
                            acquired_at_unix: *acquired_at_unix,
                            lease_expires_at_unix: *lease_expires_at_unix,
                            ambiguous: existing.ambiguous,
                        });
                    }
                    JtiState::Committed {
                        committed_at_unix,
                        outcome_digest,
                    } => {
                        return Err(JtiAcquireError::GrantReplayed {
                            jti: existing_jti,
                            committed_at_unix: *committed_at_unix,
                            outcome_digest: outcome_digest.clone(),
                        });
                    }
                    JtiState::Aborted => {
                        return Err(JtiAcquireError::GrantAborted { jti: existing_jti });
                    }
                    JtiState::Unseen => {}
                }
            }
        }

        // 3. Enforce global Stop and continuous exposure ceilings atomically via ExposureTracker.
        guard
            .exposure
            .check_and_reserve(ReserveExposureRequest {
                operation_id: req.operation_id.clone(),
                scope_key: req.scope_key.clone(),
                leaf_jti: req.jti.clone(),
                ancestor_jtis: req.ancestor_jtis.clone(),
                amount: req.requested_amount,
                now: req.now_unix,
                monthly_limit: req.monthly_limit,
                subtree_ceilings: req.subtree_ceilings,
            })
            .map_err(map_exposure_err)?;

        // 4. Transition Unseen -> InFlight.
        let state = JtiState::InFlight {
            acquired_at_unix: req.now_unix,
            lease_expires_at_unix: req.now_unix.saturating_add(req.lease_ttl_secs),
        };
        let record = JtiRecord {
            jti: req.jti.clone(),
            operation_id: req.operation_id.clone(),
            state: state.clone(),
            ambiguous: false,
            scope_key: req.scope_key,
            ancestor_jtis: req.ancestor_jtis,
            reserved_amount: req.requested_amount,
            aborted_at_unix: None,
            last_reconciled_at_unix: None,
        };
        guard.records.insert(req.jti.clone(), record);
        guard.op_to_jti.insert(req.operation_id, req.jti);

        Ok(state)
    }

    fn reserve_multi_use(&self, req: ReserveMultiUseRequest) -> Result<(), JtiAcquireError> {
        if req.operation_id.trim().is_empty() {
            return Err(JtiAcquireError::InvalidOperationId);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| JtiAcquireError::StoreUnavailable("store mutex poisoned".to_string()))?;

        guard
            .exposure
            .check_and_reserve(ReserveExposureRequest {
                operation_id: req.operation_id,
                scope_key: req.scope_key,
                leaf_jti: req.leaf_jti,
                ancestor_jtis: req.ancestor_jtis,
                amount: req.requested_amount,
                now: req.now_unix,
                monthly_limit: req.monthly_limit,
                subtree_ceilings: req.subtree_ceilings,
            })
            .map_err(map_exposure_err)?;

        Ok(())
    }

    fn reconcile_outcome(
        &self,
        jti: &str,
        outcome: ProviderOutcome,
    ) -> Result<ReconciliationStatus, JtiReconcileError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| JtiReconcileError::StoreUnavailable("store mutex poisoned".to_string()))?;

        let existing = guard
            .records
            .get(jti)
            .cloned()
            .ok_or_else(|| JtiReconcileError::UnknownJti {
                jti: jti.to_string(),
            })?;

        match outcome {
            ProviderOutcome::ConfirmedAccepted {
                committed_at_unix,
                outcome_digest,
                settled_amount,
            } => match &existing.state {
                JtiState::InFlight { .. } => {
                    let final_amount = settled_amount.unwrap_or(existing.reserved_amount);
                    guard
                        .exposure
                        .settle(&existing.operation_id, final_amount, committed_at_unix)
                        .map_err(|e| JtiReconcileError::ExposureError(e.to_string()))?;

                    if let Some(rec) = guard.records.get_mut(jti) {
                        rec.state = JtiState::Committed {
                            committed_at_unix,
                            outcome_digest: outcome_digest.clone(),
                        };
                        rec.ambiguous = false;
                        rec.last_reconciled_at_unix = Some(committed_at_unix);
                    }

                    Ok(ReconciliationStatus::Settled {
                        jti: jti.to_string(),
                        operation_id: existing.operation_id,
                        committed_at_unix,
                        outcome_digest,
                    })
                }
                JtiState::Committed {
                    committed_at_unix: prev_ts,
                    outcome_digest: prev_digest,
                } => Ok(ReconciliationStatus::Settled {
                    jti: jti.to_string(),
                    operation_id: existing.operation_id,
                    committed_at_unix: *prev_ts,
                    outcome_digest: prev_digest.clone(),
                }),
                JtiState::Aborted => Err(JtiReconcileError::InvalidStateTransition {
                    jti: jti.to_string(),
                    detail: "cannot commit a grant already transitioned to Aborted".to_string(),
                }),
                JtiState::Unseen => Err(JtiReconcileError::UnknownJti {
                    jti: jti.to_string(),
                }),
            },

            ProviderOutcome::ConfirmedNonExecution { aborted_at_unix } => match &existing.state {
                JtiState::InFlight { .. } => {
                    guard
                        .exposure
                        .release(&existing.operation_id, aborted_at_unix)
                        .map_err(|e| JtiReconcileError::ExposureError(e.to_string()))?;

                    if let Some(rec) = guard.records.get_mut(jti) {
                        rec.state = JtiState::Aborted;
                        rec.ambiguous = false;
                        rec.aborted_at_unix = Some(aborted_at_unix);
                        rec.last_reconciled_at_unix = Some(aborted_at_unix);
                    }

                    Ok(ReconciliationStatus::AbortedRequiresFreshGrant {
                        jti: jti.to_string(),
                        operation_id: existing.operation_id,
                        aborted_at_unix: Some(aborted_at_unix),
                    })
                }
                JtiState::Aborted => Ok(ReconciliationStatus::AbortedRequiresFreshGrant {
                    jti: jti.to_string(),
                    operation_id: existing.operation_id,
                    aborted_at_unix: existing.aborted_at_unix,
                }),
                JtiState::Committed { .. } => Err(JtiReconcileError::InvalidStateTransition {
                    jti: jti.to_string(),
                    detail: "cannot abort a grant already transitioned to Committed".to_string(),
                }),
                JtiState::Unseen => Err(JtiReconcileError::UnknownJti {
                    jti: jti.to_string(),
                }),
            },

            ProviderOutcome::Unconfirmed {
                checked_at_unix,
                reason,
            } => match &existing.state {
                JtiState::InFlight {
                    acquired_at_unix,
                    lease_expires_at_unix,
                } => {
                    if let Some(rec) = guard.records.get_mut(jti) {
                        rec.ambiguous = true;
                        rec.last_reconciled_at_unix = Some(checked_at_unix);
                    }
                    Ok(ReconciliationStatus::RemainsUnresolved {
                        jti: jti.to_string(),
                        operation_id: existing.operation_id,
                        acquired_at_unix: *acquired_at_unix,
                        lease_expires_at_unix: *lease_expires_at_unix,
                        reason,
                    })
                }
                JtiState::Committed {
                    committed_at_unix,
                    outcome_digest,
                } => Ok(ReconciliationStatus::Settled {
                    jti: jti.to_string(),
                    operation_id: existing.operation_id,
                    committed_at_unix: *committed_at_unix,
                    outcome_digest: outcome_digest.clone(),
                }),
                JtiState::Aborted => Ok(ReconciliationStatus::AbortedRequiresFreshGrant {
                    jti: jti.to_string(),
                    operation_id: existing.operation_id,
                    aborted_at_unix: existing.aborted_at_unix,
                }),
                JtiState::Unseen => Err(JtiReconcileError::UnknownJti {
                    jti: jti.to_string(),
                }),
            },
        }
    }

    fn unresolved_in_flight(&self) -> Vec<JtiRecord> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard
            .records
            .values()
            .filter(|rec| matches!(rec.state, JtiState::InFlight { .. }))
            .cloned()
            .collect()
    }

    fn has_shared_accounting_backend(&self) -> bool {
        self.shared_accounting_backend
    }

    fn trigger_global_stop(&self, event: GlobalStopEvent) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.exposure.trigger_global_stop(event);
        }
    }

    fn resume_from_global_stop(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.exposure.resume_from_global_stop();
        }
    }

    fn is_globally_stopped(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.exposure.is_globally_stopped())
            .unwrap_or(true)
    }

    fn effective_monthly_exposure(
        &self,
        scope: &ExposureScopeKey,
        now_unix: u64,
    ) -> Result<u64, WimseError> {
        let guard = self.inner.lock().map_err(|_| WimseError::ExposureOverflow)?;
        guard.exposure.effective_monthly_exposure(scope, now_unix)
    }

    fn effective_subtree_exposure(&self, ancestor_jti: &str) -> Result<u64, WimseError> {
        let guard = self.inner.lock().map_err(|_| WimseError::ExposureOverflow)?;
        guard.exposure.effective_subtree_exposure(ancestor_jti)
    }

    fn record_dpop_proof_jti(
        &self,
        proof_jti: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), JtiAcquireError> {
        if !self.dpop_replay_protection {
            return Ok(());
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| JtiAcquireError::StoreUnavailable("jti store lock poisoned".to_string()))?;

        // Evict expired DPoP proof jtis before checking membership.
        guard.dpop_jtis.retain(|_, &mut exp| exp > now_unix);

        if guard.dpop_jtis.contains_key(proof_jti) {
            return Err(JtiAcquireError::DpopProofReplayed {
                proof_jti: proof_jti.to_string(),
            });
        }

        let expires_at = now_unix.saturating_add(ttl_secs.max(1));
        guard.dpop_jtis.insert(proof_jti.to_string(), expires_at);
        Ok(())
    }
}
