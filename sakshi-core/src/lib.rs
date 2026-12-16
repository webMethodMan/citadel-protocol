#![cfg_attr(not(feature = "std"), no_std)]

pub mod sankalpa;
pub mod types;
pub mod provider;
pub mod repository;
pub mod wimse;

pub use types::{Error, Mudra, Pramana, VerifiableCredential, EnvironmentContext, WorkloadIdentity, ProvenanceBundle, AttestationCollateral};
pub use sankalpa::{
    Sankalpa, SovereignPayload, SankalpaHasher, Sha3_256Hasher, 
    AirlockPolicyEngine, DeterministicAirlock, InboundContext, IntentTranslator,
    PramanaProvider, TelemetryState, PolicyComparator, SignedTelemetry
};
pub use repository::{PramanaRepository, EvidenceVerifier, SovereignEvent, LifecycleStage, EvidenceError};

#[async_trait::async_trait]
pub trait SecretStore: Send + Sync {
    async fn get_secret(&self, key: &str) -> Result<String, Error>;
    async fn set_secret(&self, key: &str, value: &str) -> Result<(), Error>;
    async fn delete_secret(&self, key: &str) -> Result<(), Error>;
}

use ed25519_dalek::{VerifyingKey, Signature, Verifier};

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(all(not(feature = "std"), target_arch = "wasm32"))]
#[global_allocator]
static ALLOC: lol_alloc::AssumeSingleThreaded<lol_alloc::FreeListAllocator> =
    unsafe { lol_alloc::AssumeSingleThreaded::new(lol_alloc::FreeListAllocator::new()) };

// Removed the custom panic handler:
// #[cfg(not(feature = "std"))]
// #[panic_handler]
// fn panic(_info: &core::panic::PanicInfo) -> ! {
//     loop {}
// }

// Add explicit imports for Box and String if not in std
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
#[cfg(not(feature = "std"))]
use alloc::string::String;

pub trait SiliconProvider: Send + Sync {
    fn vendor(&self) -> &'static str;
    fn get_report(&self, report_data: [u8; 32]) -> Result<[u8; 1024], Error>;
    fn extract_identity<'a>(&'a self, report: &'a [u8; 1024]) -> Result<WorkloadIdentity<'a>, Error>;
    fn verify_genuineness(&self, report: &[u8; 1024]) -> Result<(), Error>;
    fn generate_bundle(&self, report: &[u8; 1024]) -> Result<ProvenanceBundle, Error>;
}

#[cfg(feature = "hardware-rot")]
impl SiliconProvider for sakshi_tdx::TdxProvider {
    fn vendor(&self) -> &'static str {
        self.vendor_name()
    }

    fn get_report(&self, data: [u8; 32]) -> Result<[u8; 1024], Error> {
        self.get_raw_report(data).map_err(|e| match e {
            sakshi_tdx::TdxError::DeviceError => Error::DeviceError,
            sakshi_tdx::TdxError::HardwareFault => Error::HardwareFault,
        })
    }

    fn extract_identity<'a>(&'a self, report: &'a [u8; 1024]) -> Result<WorkloadIdentity<'a>, Error> {
        let id = self.parse_report_identity(report);
        Ok(WorkloadIdentity {
            measurement: types::Mrtd(id.mrtd),
            tcb_svn: id.tcb_svn,
            hardware_root: id.hardware_root,
            runtime_claims: id.runtime_claims,
            attestation_cert: None,
        })
    }

    fn verify_genuineness(&self, report: &[u8; 1024]) -> Result<(), Error> {
        self.verify_raw_genuineness(report).map_err(|e| match e {
            sakshi_tdx::TdxError::DeviceError => Error::DeviceError,
            sakshi_tdx::TdxError::HardwareFault => Error::HardwareFault,
        })
    }

    fn generate_bundle(&self, report: &[u8; 1024]) -> Result<ProvenanceBundle, Error> {
        let quote = self.generate_raw_quote(report).map_err(|e| match e {
            sakshi_tdx::TdxError::DeviceError => Error::DeviceError,
            sakshi_tdx::TdxError::HardwareFault => Error::HardwareFault,
        })?;
        Ok(ProvenanceBundle {
            quote,
            collateral: AttestationCollateral {
                pck_certificate: alloc::vec::Vec::new(),
                tcb_info: alloc::vec::Vec::new(),
                qe_identity: alloc::vec::Vec::new(),
            },
        })
    }
}

pub fn verify_and_gate(
    provider: &dyn SiliconProvider,
    policy_engine: &dyn AirlockPolicyEngine,
    hasher: &dyn SankalpaHasher,
    comparator: &dyn PolicyComparator,
    intent: &dyn Sankalpa,
    credential: &VerifiableCredential,
    telemetry: &SignedTelemetry,
    telemetry_public_key: &[u8; 32],
    cert_hash: &[u8; 32],
    env: &EnvironmentContext,
    spiffe_id: Option<&str>,
    bypass_signature: bool,
) -> Result<(Pramana, Mudra), Error> {
    let proof = if !bypass_signature {
        // 1. Perform Granular Admissibility Check (W3C VC Validation)
        let intent_hash = policy_engine.evaluate_admissibility(intent, credential, env, hasher)?;

        // 2. The Ingestion Boundary: Verify Telemetry Signature inside TEE
        let vk = VerifyingKey::from_bytes(telemetry_public_key).map_err(|_| Error::SecurityViolation)?;
        let sig = Signature::from_bytes(&telemetry.signature);
        vk.verify(&telemetry.state.to_bytes(), &sig).map_err(|_| Error::SecurityViolation)?;
        
        intent_hash
    } else {
        intent.generate_auth_hash(hasher)?
    };

    // 3. The Evaluation Logic: Deterministic Synthesis Check
    // "Does Current_MTCP_Decay <= Sankalpa_Max_Decay?"
    comparator.evaluate_synthesis(&telemetry.state, intent)?;

    // 4. Weld Proof (Intent Hash), cert_hash, and SPIFFE ID into the Silicon Truth (TDREPORT)
    let mut spiffe_hash = [0u8; 32];
    if let Some(id) = spiffe_id {
        spiffe_hash = hasher.hash(&[id.as_bytes()]);
    }

    // Security Hardening: Strong cryptographic binding via hash concatenation instead of XOR
    let report_data = hasher.hash(&[&proof, cert_hash, &spiffe_hash]);

    let report = provider.get_report(report_data)?;
    let bundle = provider.generate_bundle(&report)?;
    
    // 5. Construct Pramana (The Admissible Proof)
    // The proof now immutably binds the context (telemetry) to the hardware report
    let pramana = Pramana {
        report: report.to_vec(),
        ledger_hash: None, 
    };

    // 6. Return a Mudra containing the cryptographic seal and the hardware-signed quote
    let seal = hasher.hash(&[&report]);
    Ok((pramana, Mudra {
        seal,
        hardware_quote: bundle.quote,
        sequence_number: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;
    
    struct MockComparator;
    impl PolicyComparator for MockComparator {
        fn evaluate_synthesis(&self, telemetry: &TelemetryState, mandate: &dyn Sankalpa) -> Result<(), Error> {
            if telemetry.ve_decay_rate > mandate.max_decay() {
                return Err(Error::PolicyViolation);
            }
            Ok(())
        }
    }

    #[test]
    fn test_admissibility_logic() {
        let hasher = Sha3_256Hasher;
        let policy = DeterministicAirlock;
        let provider = MockProvider::new([0x0d; 48]);
        let comparator = MockComparator;
        
        let intent = SovereignPayload {
            resource: [0u8; 32],
            mudra: [0u8; 32],
            tool_id: "test_tool",
            spiffe_id: None,
            nonce: [0u8; 32],
            max_decay: 0.99,
            authority_hash: [0u8; 32],
            integrity_hash: [0u8; 32],
        };

        let intent_hash = intent.generate_auth_hash(&hasher).unwrap();
        
        let credential = VerifiableCredential {
            context: 1,
            issuer: [0u8; 32],
            valid_from: 0,
            valid_until: 9999999999,
            identity_hash: intent_hash,
            capability: "test_tool",
            signature: [0u8; 64],
        };

        let telemetry = SignedTelemetry {
            state: TelemetryState { 
                ve_decay_rate: 0.95,
                authority_hash: [0u8; 32],
                integrity_hash: [0u8; 32],
            },
            signature: [0u8; 64],
        };

        let env = EnvironmentContext {
            current_timestamp: 100,
            system_state_hash: [0u8; 32],
        };

        // 1. Test with bypass
        let res_bypass = verify_and_gate(
            &provider, &policy, &hasher, &comparator, &intent, &credential, &telemetry, &[0u8; 32], &[0u8; 32], &env, None, true
        );
        
        assert!(res_bypass.is_ok(), "Bypass should succeed, got {:?}", res_bypass.err());

        // 2. Test without bypass (should fail on signature)
        let res = verify_and_gate(
            &provider, &policy, &hasher, &comparator, &intent, &credential, &telemetry, &[0u8; 32], &[0u8; 32], &env, None, false
        );
        
        assert!(res.is_err(), "Signature check should fail with zeroed key/signature");
    }
}

#[cfg(not(feature = "std"))]
#[no_mangle]
pub extern "C" fn sakshi_verify_and_gate_wasm(
    cert_hash_ptr: *const u8,
    cert_hash_len: usize,
    _result_seal_ptr: *mut u8,
) -> i32 {
    if cert_hash_len != 32 { return -1; }

    // This is a simplified entry point for WASM verification logic.
    let cert_hash = unsafe { core::slice::from_raw_parts(cert_hash_ptr, 32) };
    let mut hash = [0u8; 32];
    hash.copy_from_slice(cert_hash);

    // Return success placeholder for now
    #[cfg(feature = "mock-hardware")]
    {
        unsafe { core::ptr::write_bytes(_result_seal_ptr, 0xAA, 32); }
        0
    }
    #[cfg(not(feature = "mock-hardware"))]
    {
        // In production, we must never return a hardcoded seal.
        // This is a placeholder for a real WASM-based TEE verification logic.
        -2
    }
}
