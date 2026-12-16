use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use super::WimseError;

/// Exact UTC calendar `(year, month)` derived purely in `no_std` from Unix timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct YearMonth {
    pub year: i32,
    pub month: u8,
}

impl YearMonth {
    /// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) to UTC [`YearMonth`]
    /// using Howard Hinnant's exact civil-from-days algorithm (leap-year accurate).
    pub fn from_unix_secs(unix_secs: u64) -> Self {
        let days = (unix_secs / 86_400) as i64;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
        Self {
            year,
            month: m as u8,
        }
    }
}

/// Scope key isolating monthly exposure accounting by `(tenant_id, DT_0.sub)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExposureScopeKey {
    pub tenant_id: String,
    pub sub: String,
}

impl ExposureScopeKey {
    pub fn new(tenant_id: impl Into<String>, sub: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            sub: sub.into(),
        }
    }
}

/// Lifecycle status of a tracked exposure reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExposureStatus {
    /// Operation has been admitted and holds live exposure continuously across
    /// calendar month rollovers and global `Stop` events until settled or released.
    InFlight,
    /// Operation completed and committed final exposure into `settled_month`.
    Settled {
        settled_amount: u64,
        settled_at: u64,
        settled_month: YearMonth,
    },
    /// Operation aborted/rolled back without committing settled exposure.
    Released { released_at: u64 },
}

/// Record of an admitted operation carrying live `IN_FLIGHT` or terminal exposure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlightReservation {
    pub operation_id: String,
    pub scope_key: ExposureScopeKey,
    pub leaf_jti: String,
    /// All token `jti`s along `[DT_0, ..., DT_k]` participating in subtree accounting.
    pub ancestor_jtis: Vec<String>,
    pub reserved_amount: u64,
    pub opened_at: u64,
    pub opened_month: YearMonth,
    pub status: ExposureStatus,
}

/// Global emergency `Stop` event halting all new admissions while preserving
/// continuous `IN_FLIGHT` exposure accounting and permitting reconciliation/draining.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalStopEvent {
    pub reason: String,
    pub triggered_at: u64,
    pub sequence_number: Option<u64>,
}

impl GlobalStopEvent {
    pub fn new(reason: impl Into<String>, triggered_at: u64, sequence_number: Option<u64>) -> Self {
        Self {
            reason: reason.into(),
            triggered_at,
            sequence_number,
        }
    }
}

/// Per-hop `max_subtree` ceiling bound to an ancestor token's `jti`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubtreeCeiling {
    pub hop: usize,
    pub ancestor_jti: String,
    pub limit: u64,
}

/// Request to atomically check limits and reserve `IN_FLIGHT` exposure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveExposureRequest {
    pub operation_id: String,
    pub scope_key: ExposureScopeKey,
    pub leaf_jti: String,
    pub ancestor_jtis: Vec<String>,
    pub amount: u64,
    pub now: u64,
    pub monthly_limit: Option<u64>,
    pub subtree_ceilings: Vec<SubtreeCeiling>,
}

/// Receipt returned when an `IN_FLIGHT` exposure reservation is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureReservationReceipt {
    pub operation_id: String,
    pub opened_month: YearMonth,
    pub reserved_amount: u64,
    pub effective_monthly_exposure_after: u64,
}

/// Stateful `no_std + alloc` exposure ledger enforcing:
/// - Continuous `IN_FLIGHT` exposure across UTC calendar month rollovers (no midnight reset gap),
/// - Global `Stop` events that immediately fail closed on new admissions while retaining all
///   active `IN_FLIGHT` obligations and allowing settlement/release draining, and
/// - Aggregate `max_subtree` ceilings across parallel descendant sibling branches.
#[derive(Debug, Clone, Default)]
pub struct ExposureTracker {
    active_stop: Option<GlobalStopEvent>,
    stop_history: Vec<GlobalStopEvent>,
    in_flight: BTreeMap<String, InFlightReservation>,
    settled_monthly: BTreeMap<(ExposureScopeKey, YearMonth), u64>,
    settled_subtree: BTreeMap<String, u64>,
    completed: BTreeMap<String, InFlightReservation>,
}

impl ExposureTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Triggers a global `Stop` event. All subsequent new reservations fail closed
    /// with [`WimseError::GlobalStopActive`]. All existing `IN_FLIGHT` reservations remain
    /// continuously tracked and may still be settled or released to drain exposure.
    pub fn trigger_global_stop(&mut self, event: GlobalStopEvent) {
        self.stop_history.push(event.clone());
        self.active_stop = Some(event);
    }

    /// Clears the active global `Stop` state, re-enabling new admissions.
    /// All pre-existing unsettled `IN_FLIGHT` reservations remain continuously tracked.
    pub fn resume_from_global_stop(&mut self) {
        self.active_stop = None;
    }

    pub fn is_globally_stopped(&self) -> bool {
        self.active_stop.is_some()
    }

    pub fn active_global_stop(&self) -> Option<&GlobalStopEvent> {
        self.active_stop.as_ref()
    }

    pub fn stop_history(&self) -> &[GlobalStopEvent] {
        &self.stop_history
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn get_in_flight(&self, operation_id: &str) -> Option<&InFlightReservation> {
        self.in_flight.get(operation_id)
    }

    pub fn get_completed(&self, operation_id: &str) -> Option<&InFlightReservation> {
        self.completed.get(operation_id)
    }

    /// Total active `IN_FLIGHT` exposure across all principals and months.
    pub fn total_in_flight(&self) -> Result<u64, WimseError> {
        let mut total = 0u64;
        for entry in self.in_flight.values() {
            total = total
                .checked_add(entry.reserved_amount)
                .ok_or(WimseError::ExposureOverflow)?;
        }
        Ok(total)
    }

    /// Continuous active `IN_FLIGHT` exposure for `scope`, summing across ALL calendar months
    /// regardless of when each reservation was opened or whether a global `Stop` occurred.
    pub fn in_flight_for_scope(&self, scope: &ExposureScopeKey) -> Result<u64, WimseError> {
        let mut total = 0u64;
        for entry in self.in_flight.values() {
            if &entry.scope_key == scope {
                total = total
                    .checked_add(entry.reserved_amount)
                    .ok_or(WimseError::ExposureOverflow)?;
            }
        }
        Ok(total)
    }

    /// Continuous active `IN_FLIGHT` exposure across all descendant branches under `ancestor_jti`.
    pub fn in_flight_for_subtree(&self, ancestor_jti: &str) -> Result<u64, WimseError> {
        let mut total = 0u64;
        for entry in self.in_flight.values() {
            if entry.ancestor_jtis.iter().any(|j| j == ancestor_jti) {
                total = total
                    .checked_add(entry.reserved_amount)
                    .ok_or(WimseError::ExposureOverflow)?;
            }
        }
        Ok(total)
    }

    /// Settled exposure booked to `(scope, month)`.
    pub fn settled_in_month(&self, scope: &ExposureScopeKey, month: YearMonth) -> u64 {
        self.settled_monthly
            .get(&(scope.clone(), month))
            .copied()
            .unwrap_or(0)
    }

    /// Cumulative settled exposure across all descendants under `ancestor_jti`.
    pub fn settled_for_subtree(&self, ancestor_jti: &str) -> u64 {
        self.settled_subtree
            .get(ancestor_jti)
            .copied()
            .unwrap_or(0)
    }

    /// Effective monthly exposure at timestamp `now`:
    /// `settled_in_month(scope, YearMonth::from_unix_secs(now)) + in_flight_for_scope(scope)`.
    ///
    /// Because `in_flight_for_scope` is NOT partitioned or reset by month, active `IN_FLIGHT`
    /// holds seamlessly carry across UTC month rollovers and global `Stop` transitions.
    pub fn effective_monthly_exposure(
        &self,
        scope: &ExposureScopeKey,
        now: u64,
    ) -> Result<u64, WimseError> {
        let month = YearMonth::from_unix_secs(now);
        let settled = self.settled_in_month(scope, month);
        let active = self.in_flight_for_scope(scope)?;
        settled
            .checked_add(active)
            .ok_or(WimseError::ExposureOverflow)
    }

    /// Effective aggregate subtree exposure for `ancestor_jti` (`settled + active IN_FLIGHT`).
    pub fn effective_subtree_exposure(&self, ancestor_jti: &str) -> Result<u64, WimseError> {
        let settled = self.settled_for_subtree(ancestor_jti);
        let active = self.in_flight_for_subtree(ancestor_jti)?;
        settled
            .checked_add(active)
            .ok_or(WimseError::ExposureOverflow)
    }

    /// Atomically checks global `Stop`, monthly exposure ceiling, and every ancestor
    /// `max_subtree` ceiling before inserting an `IN_FLIGHT` reservation.
    pub fn check_and_reserve(
        &mut self,
        req: ReserveExposureRequest,
    ) -> Result<ExposureReservationReceipt, WimseError> {
        if let Some(stop) = &self.active_stop {
            return Err(WimseError::GlobalStopActive {
                reason: stop.reason.clone(),
                triggered_at: stop.triggered_at,
            });
        }

        if req.operation_id.is_empty()
            || self.in_flight.contains_key(&req.operation_id)
            || self.completed.contains_key(&req.operation_id)
        {
            return Err(WimseError::DuplicateOperationId {
                operation_id: req.operation_id,
            });
        }

        let current_month = YearMonth::from_unix_secs(req.now);
        let current_monthly = self.effective_monthly_exposure(&req.scope_key, req.now)?;
        let projected_monthly = current_monthly
            .checked_add(req.amount)
            .ok_or(WimseError::ExposureOverflow)?;

        if let Some(limit) = req.monthly_limit {
            if projected_monthly > limit {
                return Err(WimseError::MonthlyExposureExceeded {
                    limit,
                    current_exposure: current_monthly,
                    requested: req.amount,
                    month: current_month,
                });
            }
        }

        for ceiling in &req.subtree_ceilings {
            let current_sub = self.effective_subtree_exposure(&ceiling.ancestor_jti)?;
            let projected_sub = current_sub
                .checked_add(req.amount)
                .ok_or(WimseError::ExposureOverflow)?;
            if projected_sub > ceiling.limit {
                return Err(WimseError::SubtreeBudgetExceeded {
                    hop: ceiling.hop,
                    ancestor_jti: ceiling.ancestor_jti.clone(),
                    limit: ceiling.limit,
                    current_exposure: current_sub,
                    requested: req.amount,
                });
            }
        }

        let reservation = InFlightReservation {
            operation_id: req.operation_id.clone(),
            scope_key: req.scope_key,
            leaf_jti: req.leaf_jti,
            ancestor_jtis: req.ancestor_jtis,
            reserved_amount: req.amount,
            opened_at: req.now,
            opened_month: current_month,
            status: ExposureStatus::InFlight,
        };

        self.in_flight.insert(req.operation_id.clone(), reservation);

        Ok(ExposureReservationReceipt {
            operation_id: req.operation_id,
            opened_month: current_month,
            reserved_amount: req.amount,
            effective_monthly_exposure_after: projected_monthly,
        })
    }

    /// Settles an active `IN_FLIGHT` reservation, booking `settled_amount` into the UTC month
    /// of `settled_at` and into every ancestor's subtree ledger.
    ///
    /// Permitted even while a global `Stop` is active so in-flight obligations can be reconciled.
    pub fn settle(
        &mut self,
        operation_id: &str,
        settled_amount: u64,
        settled_at: u64,
    ) -> Result<InFlightReservation, WimseError> {
        let mut entry = self.in_flight.remove(operation_id).ok_or_else(|| {
            WimseError::UnknownOperationId {
                operation_id: String::from(operation_id),
            }
        })?;

        let settled_month = YearMonth::from_unix_secs(settled_at);

        // Pre-check overflow before mutating settled buckets so failure is atomic.
        let month_key = (entry.scope_key.clone(), settled_month);
        let new_monthly = self
            .settled_monthly
            .get(&month_key)
            .copied()
            .unwrap_or(0)
            .checked_add(settled_amount)
            .ok_or_else(|| {
                // Restore IN_FLIGHT entry on arithmetic error.
                self.in_flight.insert(entry.operation_id.clone(), entry.clone());
                WimseError::ExposureOverflow
            })?;

        let mut new_subtrees = Vec::with_capacity(entry.ancestor_jtis.len());
        for jti in &entry.ancestor_jtis {
            let updated = self
                .settled_subtree
                .get(jti)
                .copied()
                .unwrap_or(0)
                .checked_add(settled_amount)
                .ok_or_else(|| {
                    self.in_flight.insert(entry.operation_id.clone(), entry.clone());
                    WimseError::ExposureOverflow
                })?;
            new_subtrees.push((jti.clone(), updated));
        }

        self.settled_monthly.insert(month_key, new_monthly);
        for (jti, val) in new_subtrees {
            self.settled_subtree.insert(jti, val);
        }

        entry.status = ExposureStatus::Settled {
            settled_amount,
            settled_at,
            settled_month,
        };
        self.completed.insert(entry.operation_id.clone(), entry.clone());
        Ok(entry)
    }

    /// Releases (aborts/rolls back) an active `IN_FLIGHT` reservation without booking settled spend.
    ///
    /// Permitted even while a global `Stop` is active so operators can drain live exposure.
    pub fn release(
        &mut self,
        operation_id: &str,
        released_at: u64,
    ) -> Result<InFlightReservation, WimseError> {
        let mut entry = self.in_flight.remove(operation_id).ok_or_else(|| {
            WimseError::UnknownOperationId {
                operation_id: String::from(operation_id),
            }
        })?;

        entry.status = ExposureStatus::Released { released_at };
        self.completed.insert(entry.operation_id.clone(), entry.clone());
        Ok(entry)
    }
}
