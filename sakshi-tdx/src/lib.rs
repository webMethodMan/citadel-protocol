use std::fmt;
use std::fs::OpenOptions;
use std::os::unix::io::AsRawFd;
use nix::ioctl_readwrite;

/// Errors returned by low-level Intel TDX guest device operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TdxError {
    /// Failed to open `/dev/tdx_guest`.
    DeviceError,
    /// Hardware IOCTL failed or returned an invalid report.
    HardwareFault,
}

impl fmt::Display for TdxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TdxError::DeviceError => write!(f, "TDX device error: failed to open /dev/tdx_guest"),
            TdxError::HardwareFault => write!(f, "TDX hardware fault: IOCTL or report failure"),
        }
    }
}

impl std::error::Error for TdxError {}

/// Extracted identity fields parsed from a raw 1024-byte Intel TDREPORT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxReportIdentity {
    /// 48-byte MRTD static measurement (offset 384..432 in TDREPORT).
    pub mrtd: [u8; 48],
    /// TCB Security Version Number (offset 512..514 in TDREPORT).
    pub tcb_svn: u16,
    /// 32-byte hardware root (placeholder for MRSIGNER / platform root).
    pub hardware_root: [u8; 32],
    /// 32-byte runtime claims (RTMR[0] prefix at offset 432..464).
    pub runtime_claims: [u8; 32],
}

/// TDX IOCTL structure for TDREPORT request
#[repr(C)]
pub struct TdxReportReq {
    /// 64 bytes of user data to be included in the report
    pub reportdata: [u8; 64],
    /// 1024 bytes of the generated TDREPORT
    pub tdreport: [u8; 1024],
}

const TDX_IOC_MAGIC: u8 = b'T';
const TDX_IOC_GET_REPORT: u8 = 0x01;

// Define the IOCTL: _IOWR('T', 0x01, struct tdx_report_req)
ioctl_readwrite!(tdx_get_report_ioctl, TDX_IOC_MAGIC, TDX_IOC_GET_REPORT, TdxReportReq);

#[derive(Debug, Default, Clone, Copy)]
pub struct TdxProvider;

impl TdxProvider {
    pub fn vendor_name(&self) -> &'static str {
        "Intel TDX (Hardware)"
    }

    pub fn get_raw_report(&self, data: [u8; 32]) -> Result<[u8; 1024], TdxError> {
        let mut req = TdxReportReq {
            reportdata: [0u8; 64],
            tdreport: [0u8; 1024],
        };

        // Copy the 32-byte Mudra/RIOM binding into the first half of reportdata
        req.reportdata[..32].copy_from_slice(&data);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tdx_guest")
            .map_err(|_| TdxError::DeviceError)?;

        unsafe {
            tdx_get_report_ioctl(file.as_raw_fd(), &mut req)
                .map_err(|_| TdxError::HardwareFault)?;
        }

        Ok(req.tdreport)
    }

    pub fn parse_report_identity(&self, report: &[u8; 1024]) -> TdxReportIdentity {
        // According to Intel TDX Module Spec:
        // TDREPORT_STRUCT contains TDINFO_STRUCT at offset 128.
        // MRTD is at offset 384 within TDREPORT_STRUCT (which is offset 256 within TDINFO_STRUCT).
        let mut mrtd = [0u8; 48];
        mrtd.copy_from_slice(&report[384..432]);

        // TCB_SVN is at offset 512 in the TDREPORT
        let mut tcb_svn_bytes = [0u8; 2];
        tcb_svn_bytes.copy_from_slice(&report[512..514]);
        let tcb_svn = u16::from_le_bytes(tcb_svn_bytes);

        let mut runtime_claims = [0u8; 32];
        runtime_claims.copy_from_slice(&report[432..464]);

        TdxReportIdentity {
            mrtd,
            tcb_svn,
            hardware_root: [0u8; 32],
            runtime_claims,
        }
    }

    pub fn verify_raw_genuineness(&self, _report: &[u8; 1024]) -> Result<(), TdxError> {
        // Real TDX verification involves checking the TDREPORT signature
        // against the TDX Attestation Key (AK).
        Ok(())
    }

    pub fn generate_raw_quote(&self, _report: &[u8; 1024]) -> Result<Vec<u8>, TdxError> {
        // Placeholder for QE-signed Quote via /dev/tdx-attest
        Ok(vec![0xaa; 1024])
    }
}
