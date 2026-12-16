use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Authoritative point-in-time revocation snapshot for delegation grants (Section 3.5).
///
/// Cache age is measured strictly from `resolved_at_unix`. Cache reads and failed refresh
/// attempts MUST NOT reset `resolved_at_unix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// Unix timestamp (seconds) when this snapshot was last authoritatively resolved.
    pub resolved_at_unix: u64,
    /// Revoked grant `jti` identifiers confirmed by this snapshot.
    pub revoked_jtis: BTreeSet<String>,
    /// Informational timestamp of the last cache read (never resets `resolved_at_unix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_read_at_unix: Option<u64>,
    /// Informational timestamp of the last failed refresh attempt (never resets `resolved_at_unix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_refresh_at_unix: Option<u64>,
}

impl StatusSnapshot {
    /// Creates a new status snapshot resolved at `resolved_at_unix`.
    pub fn new(
        resolved_at_unix: u64,
        revoked_jtis: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            resolved_at_unix,
            revoked_jtis: revoked_jtis.into_iter().collect(),
            last_read_at_unix: None,
            last_failed_refresh_at_unix: None,
        }
    }

    /// Creates an empty (no revocations) snapshot resolved at `resolved_at_unix`.
    pub fn fresh(resolved_at_unix: u64) -> Self {
        Self::new(resolved_at_unix, std::iter::empty())
    }

    /// Builder helper to mark a `jti` as revoked in this snapshot.
    pub fn with_revoked(mut self, jti: impl Into<String>) -> Self {
        self.revoked_jtis.insert(jti.into());
        self
    }

    /// Records a cache read. Intentionally does NOT reset `resolved_at_unix`.
    pub fn record_cache_read(&mut self, read_at_unix: u64) {
        self.last_read_at_unix = Some(read_at_unix);
    }

    /// Records a failed refresh attempt. Intentionally does NOT reset `resolved_at_unix`.
    pub fn record_failed_refresh(&mut self, attempted_at_unix: u64) {
        self.last_failed_refresh_at_unix = Some(attempted_at_unix);
    }

    /// Applies an authoritative successful refresh, updating both `resolved_at_unix` and `revoked_jtis`.
    pub fn apply_successful_refresh(
        &mut self,
        refreshed_at_unix: u64,
        revoked_jtis: BTreeSet<String>,
    ) {
        self.resolved_at_unix = refreshed_at_unix;
        self.revoked_jtis = revoked_jtis;
    }

    /// Returns the snapshot cache age `(now_unix - resolved_at_unix)` if `now_unix >= resolved_at_unix`.
    /// Returns `None` if `now_unix < resolved_at_unix` (negative age violates `0 <= age <= max`).
    pub fn cache_age_secs(&self, now_unix: u64) -> Option<u64> {
        now_unix.checked_sub(self.resolved_at_unix)
    }

    /// Enforces inclusive `0 <= (now_unix - resolved_at_unix) <= max_status_age_secs`.
    pub fn is_fresh(&self, now_unix: u64, max_status_age_secs: u64) -> bool {
        matches!(self.cache_age_secs(now_unix), Some(age) if age <= max_status_age_secs)
    }
}

/// Revocation check failures mapped strictly to NEG-11 and NEG-12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationFailure {
    /// NEG-12: Snapshot age is outside inclusive `[0, max_status_age_secs]`.
    Stale {
        resolved_at_unix: u64,
        now_unix: u64,
        max_status_age_secs: u64,
    },
    /// NEG-11: Confirmed revocation of at least one grant in the chain.
    /// Intentionally carries NO hop index or `jti` to prevent hop disclosure.
    Revoked,
}

/// Provider trait for lazily fetching a [`StatusSnapshot`] only when Stage 5 revocation
/// verification is actually reached (allowing instrumentation of status lookup counts).
pub trait StatusSnapshotProvider: Send + Sync {
    fn get_status_snapshot(&self) -> StatusSnapshot;
}

impl StatusSnapshotProvider for StatusSnapshot {
    fn get_status_snapshot(&self) -> StatusSnapshot {
        self.clone()
    }
}

/// Evaluates status freshness (NEG-12) and confirmed chain-wide revocation (NEG-11).
///
/// Returns `Ok(age_secs)` when the snapshot is fresh and no grant in `chain_jtis` is revoked.
pub fn verify_revocation_status(
    chain_jtis: &[String],
    snapshot: &StatusSnapshot,
    now_unix: u64,
    max_status_age_secs: u64,
) -> Result<u64, RevocationFailure> {
    let age_secs = match snapshot.cache_age_secs(now_unix) {
        Some(age) if age <= max_status_age_secs => age,
        _ => {
            return Err(RevocationFailure::Stale {
                resolved_at_unix: snapshot.resolved_at_unix,
                now_unix,
                max_status_age_secs,
            });
        }
    };

    if chain_jtis
        .iter()
        .any(|jti| snapshot.revoked_jtis.contains(jti))
    {
        return Err(RevocationFailure::Revoked);
    }

    Ok(age_secs)
}
