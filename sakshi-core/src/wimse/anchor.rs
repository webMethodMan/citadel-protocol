use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::types::Mrtd;
use crate::SiliconProvider;

use super::claims::ct_eq_32;
use super::WimseError;

/// Byte offset of `reportdata` inside an Intel TDX 1024-byte `TDREPORT_STRUCT`
/// (`REPORTMACSTRUCT` header fields occupy bytes 0..128; `reportdata` is 128..192).
pub const TDX_REPORT_DATA_OFFSET: usize = 128;

/// Hardware Root-of-Trust attestation evidence attached to a WIMSE delegation hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareAnchorEvidence {
    /// Expected or asserted 48-byte TEE static measurement (Intel TDX MRTD).
    #[serde(with = "serde_bytes")]
    pub measurement: Vec<u8>,
    /// Minimum / attested TCB Security Version Number.
    pub tcb_svn: u16,
    /// Raw 1024-byte hardware report (`TDREPORT`).
    #[serde(with = "serde_bytes")]
    pub report: Vec<u8>,
    /// 32-byte cryptographic binding embedded in `report` (must match the hop's token digest).
    pub expected_report_data: [u8; 32],
}

/// Specific reason why hardware Root-of-Trust verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareFailureReason {
    /// Report length is not 1024 bytes.
    InvalidReportLength,
    /// Measurement length is not 48 bytes.
    InvalidMeasurementLength,
    /// `expected_report_data` does not bind to the delegation token digest.
    TokenBindingMismatch,
    /// Hardware report's embedded `reportdata` does not match `expected_report_data`.
    ReportDataMismatch,
    /// TEE provider genuineness check failed.
    GenuinenessFailed,
    /// TEE provider failed to extract workload identity from report.
    IdentityExtractionFailed,
    /// Extracted MRTD does not match evidence or pinned golden measurement.
    MeasurementMismatch,
    /// Extracted TCB SVN is below the required minimum.
    TcbSvnTooLow,
    /// Unverified hardware evidence was presented to a strict software-only anchor.
    UnverifiedEvidenceInSoftwareMode,
}

/// Outcome of hardware Root-of-Trust verification for a single delegation hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorVerificationOutcome {
    /// Verified without hardware Root of Trust (default software-only path).
    SoftwareOnly,
    /// Verified against a hardware Root of Trust (e.g., Intel TDX).
    HardwareAttested {
        vendor: &'static str,
        measurement: [u8; 48],
        tcb_svn: u16,
    },
}

/// Trait-gated Hardware Root-of-Trust verifier for WIMSE delegation hops.
///
/// The default implementation is [`SoftwareOnlyAnchor`]. Hardware-backed
/// verification via `sakshi-tdx` is gated behind the `hardware-rot` Cargo feature
/// via [`TdxHardwareAnchor`].
pub trait HardwareAnchorVerifier: Send + Sync {
    /// Returns `true` if this verifier enforces real hardware Root-of-Trust attestation.
    fn supports_hardware_rot(&self) -> bool;

    /// Verifies optional hardware attestation evidence for hop `hop`.
    fn verify_anchor(
        &self,
        hop: usize,
        token_digest: &[u8; 32],
        evidence: Option<&HardwareAnchorEvidence>,
        require_hardware: bool,
    ) -> Result<AnchorVerificationOutcome, WimseError>;
}

/// Default software-only anchor verifier (`no_std + alloc`, zero hardware dependencies).
///
/// Fails closed with [`WimseError::HardwareAnchorRequired`] whenever policy mandates
/// hardware Root-of-Trust verification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareOnlyAnchor {
    /// When `true`, fail closed if hardware evidence is supplied while running in
    /// software-only mode rather than silently ignoring unverified hardware blobs.
    pub reject_unverified_evidence: bool,
}

impl SoftwareOnlyAnchor {
    pub const fn new() -> Self {
        Self {
            reject_unverified_evidence: false,
        }
    }

    pub const fn strict() -> Self {
        Self {
            reject_unverified_evidence: true,
        }
    }
}

impl HardwareAnchorVerifier for SoftwareOnlyAnchor {
    fn supports_hardware_rot(&self) -> bool {
        false
    }

    fn verify_anchor(
        &self,
        hop: usize,
        _token_digest: &[u8; 32],
        evidence: Option<&HardwareAnchorEvidence>,
        require_hardware: bool,
    ) -> Result<AnchorVerificationOutcome, WimseError> {
        if require_hardware {
            return Err(WimseError::HardwareAnchorRequired { hop });
        }
        if self.reject_unverified_evidence && evidence.is_some() {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::UnverifiedEvidenceInSoftwareMode,
            });
        }
        Ok(AnchorVerificationOutcome::SoftwareOnly)
    }
}

/// Generic [`HardwareAnchorVerifier`] backed by any [`SiliconProvider`].
pub struct SiliconHardwareAnchor<P: SiliconProvider> {
    provider: P,
    expected_mrtd: Option<Mrtd>,
    min_tcb_svn: u16,
    report_data_offset: usize,
}

impl<P: SiliconProvider> SiliconHardwareAnchor<P> {
    /// Creates a new hardware anchor verifier with default report-data offset `0`
    /// (matching [`crate::provider::MockProvider`]). Use [`Self::with_report_data_offset`]
    /// to match hardware-specific layouts (e.g., [`TDX_REPORT_DATA_OFFSET`] for Intel TDX).
    pub fn new(provider: P, expected_mrtd: Option<Mrtd>, min_tcb_svn: u16) -> Self {
        Self {
            provider,
            expected_mrtd,
            min_tcb_svn,
            report_data_offset: 0,
        }
    }

    pub fn with_report_data_offset(mut self, offset: usize) -> Self {
        self.report_data_offset = offset;
        self
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }
}

fn ct_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let mut diff = 0u8;
    for i in 0..48 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl<P: SiliconProvider> HardwareAnchorVerifier for SiliconHardwareAnchor<P> {
    fn supports_hardware_rot(&self) -> bool {
        true
    }

    fn verify_anchor(
        &self,
        hop: usize,
        token_digest: &[u8; 32],
        evidence: Option<&HardwareAnchorEvidence>,
        require_hardware: bool,
    ) -> Result<AnchorVerificationOutcome, WimseError> {
        let Some(ev) = evidence else {
            if require_hardware {
                return Err(WimseError::MissingHardwareAnchor { hop });
            }
            return Ok(AnchorVerificationOutcome::SoftwareOnly);
        };

        if ev.report.len() != 1024 {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::InvalidReportLength,
            });
        }
        if ev.measurement.len() != 48 {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::InvalidMeasurementLength,
            });
        }

        // Verify the hardware evidence cryptographically binds to this exact token digest.
        if !ct_eq_32(&ev.expected_report_data, token_digest) {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::TokenBindingMismatch,
            });
        }

        let mut report_arr = [0u8; 1024];
        report_arr.copy_from_slice(&ev.report);

        // Verify the embedded reportdata inside the TDREPORT matches expected_report_data.
        if self.report_data_offset.saturating_add(32) > 1024 {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::ReportDataMismatch,
            });
        }
        let mut embedded = [0u8; 32];
        embedded.copy_from_slice(&report_arr[self.report_data_offset..self.report_data_offset + 32]);
        if !ct_eq_32(&embedded, &ev.expected_report_data) {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::ReportDataMismatch,
            });
        }

        self.provider
            .verify_genuineness(&report_arr)
            .map_err(|_| WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::GenuinenessFailed,
            })?;

        let identity = self
            .provider
            .extract_identity(&report_arr)
            .map_err(|_| WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::IdentityExtractionFailed,
            })?;

        let mut asserted_mrtd = [0u8; 48];
        asserted_mrtd.copy_from_slice(&ev.measurement);
        if !ct_eq_48(&identity.measurement.0, &asserted_mrtd) {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::MeasurementMismatch,
            });
        }

        if let Some(expected) = self.expected_mrtd {
            if !ct_eq_48(&identity.measurement.0, &expected.0) {
                return Err(WimseError::HardwareAnchorVerificationFailed {
                    hop,
                    reason: HardwareFailureReason::MeasurementMismatch,
                });
            }
        }

        if identity.tcb_svn < self.min_tcb_svn || identity.tcb_svn < ev.tcb_svn {
            return Err(WimseError::HardwareAnchorVerificationFailed {
                hop,
                reason: HardwareFailureReason::TcbSvnTooLow,
            });
        }

        Ok(AnchorVerificationOutcome::HardwareAttested {
            vendor: self.provider.vendor(),
            measurement: identity.measurement.0,
            tcb_svn: identity.tcb_svn,
        })
    }
}

/// Intel TDX Hardware Root-of-Trust verifier backed by `sakshi-tdx`.
///
/// Only compiled when the `hardware-rot` feature is enabled.
#[cfg(feature = "hardware-rot")]
pub struct TdxHardwareAnchor {
    inner: SiliconHardwareAnchor<sakshi_tdx::TdxProvider>,
}

#[cfg(feature = "hardware-rot")]
impl TdxHardwareAnchor {
    /// Creates a `TdxHardwareAnchor` using `sakshi_tdx::TdxProvider` and standard
    /// Intel TDX `REPORTMACSTRUCT.reportdata` offset (`128`).
    pub fn new(expected_mrtd: Option<Mrtd>, min_tcb_svn: u16) -> Self {
        Self {
            inner: SiliconHardwareAnchor::new(sakshi_tdx::TdxProvider, expected_mrtd, min_tcb_svn)
                .with_report_data_offset(TDX_REPORT_DATA_OFFSET),
        }
    }

    pub fn with_report_data_offset(mut self, offset: usize) -> Self {
        self.inner = self.inner.with_report_data_offset(offset);
        self
    }

    pub fn provider(&self) -> &sakshi_tdx::TdxProvider {
        self.inner.provider()
    }
}

#[cfg(feature = "hardware-rot")]
impl HardwareAnchorVerifier for TdxHardwareAnchor {
    fn supports_hardware_rot(&self) -> bool {
        self.inner.supports_hardware_rot()
    }

    fn verify_anchor(
        &self,
        hop: usize,
        token_digest: &[u8; 32],
        evidence: Option<&HardwareAnchorEvidence>,
        require_hardware: bool,
    ) -> Result<AnchorVerificationOutcome, WimseError> {
        self.inner
            .verify_anchor(hop, token_digest, evidence, require_hardware)
    }
}
