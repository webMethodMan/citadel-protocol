use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ED25519,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Low-level JWS/JWK parsing and verification errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JwsError {
    #[error("malformed compact JWS")]
    MalformedCompactJws,
    #[error("invalid base64url encoding")]
    InvalidBase64Url,
    #[error("invalid JWS protected header JSON")]
    InvalidHeaderJson,
    #[error("unsupported or disallowed JWS algorithm '{0}'")]
    UnsupportedAlgorithm(String),
    #[error("JWK contains private key material")]
    PrivateKeyMaterialPresent,
    #[error("malformed or unsupported JWK")]
    InvalidJwk,
    #[error("JWK algorithm or key use mismatch")]
    KeyMetadataMismatch,
    #[error("cryptographic signature verification failed")]
    SignatureVerificationFailed,
    #[error("signing error")]
    SigningFailed,
}

/// JSON Web Key (RFC 7517) restricted to public verification keys (`OKP/Ed25519` and `EC/P-256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    // Private key fields captured strictly so verification fails closed if any are present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dp: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dq: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qi: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oth: Option<serde_json::Value>,
}

impl Jwk {
    /// Builds a public `OKP/Ed25519` JWK from a 32-byte raw Ed25519 public key.
    pub fn from_ed25519_public_key(kid: Option<String>, public_key_bytes: &[u8; 32]) -> Self {
        Self {
            kty: "OKP".to_string(),
            crv: Some("Ed25519".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(public_key_bytes)),
            y: None,
            kid,
            alg: Some("EdDSA".to_string()),
            key_use: Some("sig".to_string()),
            d: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            qi: None,
            oth: None,
        }
    }

    /// Builds a public `EC/P-256` JWK from a 65-byte uncompressed SEC1 point (`0x04 || x || y`).
    pub fn from_p256_uncompressed_public_key(
        kid: Option<String>,
        uncompressed_point: &[u8],
    ) -> Result<Self, JwsError> {
        if uncompressed_point.len() != 65 || uncompressed_point[0] != 0x04 {
            return Err(JwsError::InvalidJwk);
        }
        Ok(Self {
            kty: "EC".to_string(),
            crv: Some("P-256".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(&uncompressed_point[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&uncompressed_point[33..65])),
            kid,
            alg: Some("ES256".to_string()),
            key_use: Some("sig".to_string()),
            d: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            qi: None,
            oth: None,
        })
    }

    /// Returns `true` if any private key parameter is present in this JWK.
    pub fn has_private_key_material(&self) -> bool {
        self.d.is_some()
            || self.p.is_some()
            || self.q.is_some()
            || self.dp.is_some()
            || self.dq.is_some()
            || self.qi.is_some()
            || self.oth.is_some()
    }

    /// Computes the RFC 7638 SHA-256 JWK Thumbprint encoded as base64url (no padding).
    pub fn thumbprint_s256(&self) -> Result<String, JwsError> {
        if self.has_private_key_material() {
            return Err(JwsError::PrivateKeyMaterialPresent);
        }

        let canonical = match self.kty.as_str() {
            "OKP" => {
                let crv = self.crv.as_deref().ok_or(JwsError::InvalidJwk)?;
                let x = self.x.as_deref().ok_or(JwsError::InvalidJwk)?;
                if crv != "Ed25519" {
                    return Err(JwsError::InvalidJwk);
                }
                let x_bytes = decode_b64url_no_pad(x)?;
                if x_bytes.len() != 32 {
                    return Err(JwsError::InvalidJwk);
                }
                // RFC 7638 required members for OKP in lexicographical order: crv, kty, x
                format!(r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#, crv, x)
            }
            "EC" => {
                let crv = self.crv.as_deref().ok_or(JwsError::InvalidJwk)?;
                let x = self.x.as_deref().ok_or(JwsError::InvalidJwk)?;
                let y = self.y.as_deref().ok_or(JwsError::InvalidJwk)?;
                if crv != "P-256" {
                    return Err(JwsError::InvalidJwk);
                }
                let x_bytes = decode_b64url_no_pad(x)?;
                let y_bytes = decode_b64url_no_pad(y)?;
                if x_bytes.len() != 32 || y_bytes.len() != 32 {
                    return Err(JwsError::InvalidJwk);
                }
                // RFC 7638 required members for EC in lexicographical order: crv, kty, x, y
                format!(r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#, crv, x, y)
            }
            _ => return Err(JwsError::InvalidJwk),
        };

        let hash = digest(&SHA256, canonical.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(hash.as_ref()))
    }

    /// Returns whether this JWK is compatible with the specified JWS `alg`.
    pub fn matches_alg(&self, alg: &str) -> bool {
        if let Some(ref key_alg) = self.alg {
            if key_alg != alg {
                return false;
            }
        }
        if let Some(ref key_use) = self.key_use {
            if key_use != "sig" {
                return false;
            }
        }
        match alg {
            "EdDSA" => self.kty == "OKP" && self.crv.as_deref() == Some("Ed25519"),
            "ES256" => self.kty == "EC" && self.crv.as_deref() == Some("P-256"),
            _ => false,
        }
    }
}

/// A JSON Web Key Set (RFC 7517 §5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_keys(keys: Vec<Jwk>) -> Self {
        Self { keys }
    }

    pub fn add_key(&mut self, key: Jwk) {
        self.keys.push(key);
    }
}

/// Out-of-band map of Trusted Delegation Authority (TDA) issuers to their trusted JWKS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdaJwks {
    issuers: BTreeMap<String, JwkSet>,
}

impl TdaJwks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_jwks(&mut self, issuer: impl Into<String>, jwks: JwkSet) {
        self.issuers.insert(issuer.into(), jwks);
    }

    pub fn register_key(&mut self, issuer: impl Into<String>, key: Jwk) {
        self.issuers.entry(issuer.into()).or_default().add_key(key);
    }

    pub fn get(&self, issuer: &str) -> Option<&JwkSet> {
        self.issuers.get(issuer)
    }

    pub fn contains_issuer(&self, issuer: &str) -> bool {
        self.issuers.contains_key(issuer)
    }
}

/// Decoded JWS Protected Header (RFC 7515).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsProtectedHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Jwk>,
}

/// Parsed RFC 7515 compact JWS before cryptographic signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJws {
    pub header: JwsProtectedHeader,
    pub payload_bytes: Vec<u8>,
    pub signing_input: String,
    pub signature_bytes: Vec<u8>,
}

/// Strict base64url decoder rejecting padding (`=`) and whitespace.
pub fn decode_b64url_no_pad(input: &str) -> Result<Vec<u8>, JwsError> {
    if input.is_empty() || input.contains('=') || input.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(JwsError::InvalidBase64Url);
    }
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| JwsError::InvalidBase64Url)
}

/// Parses an RFC 7515 compact JWS (`header.payload.signature`).
pub fn parse_compact_jws(compact: &str) -> Result<ParsedJws, JwsError> {
    let mut parts = compact.split('.');
    let header_b64 = parts.next().ok_or(JwsError::MalformedCompactJws)?;
    let payload_b64 = parts.next().ok_or(JwsError::MalformedCompactJws)?;
    let sig_b64 = parts.next().ok_or(JwsError::MalformedCompactJws)?;
    if parts.next().is_some() {
        return Err(JwsError::MalformedCompactJws);
    }

    let header_bytes = decode_b64url_no_pad(header_b64)?;
    let payload_bytes = decode_b64url_no_pad(payload_b64)?;
    let signature_bytes = decode_b64url_no_pad(sig_b64)?;

    let header: JwsProtectedHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| JwsError::InvalidHeaderJson)?;

    if header.alg.is_empty() || header.alg.eq_ignore_ascii_case("none") {
        return Err(JwsError::UnsupportedAlgorithm(header.alg));
    }

    Ok(ParsedJws {
        header,
        payload_bytes,
        signing_input: format!("{}.{}", header_b64, payload_b64),
        signature_bytes,
    })
}

/// Verifies a parsed compact JWS against a specific public [`Jwk`].
pub fn verify_jws_signature(parsed: &ParsedJws, jwk: &Jwk) -> Result<(), JwsError> {
    if jwk.has_private_key_material() {
        return Err(JwsError::PrivateKeyMaterialPresent);
    }
    if !jwk.matches_alg(&parsed.header.alg) {
        return Err(JwsError::KeyMetadataMismatch);
    }

    match parsed.header.alg.as_str() {
        "EdDSA" => {
            let x = jwk.x.as_deref().ok_or(JwsError::InvalidJwk)?;
            let pk_bytes = decode_b64url_no_pad(x)?;
            if pk_bytes.len() != 32 || parsed.signature_bytes.len() != 64 {
                return Err(JwsError::SignatureVerificationFailed);
            }
            let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
            verifier
                .verify(parsed.signing_input.as_bytes(), &parsed.signature_bytes)
                .map_err(|_| JwsError::SignatureVerificationFailed)
        }
        "ES256" => {
            let x = jwk.x.as_deref().ok_or(JwsError::InvalidJwk)?;
            let y = jwk.y.as_deref().ok_or(JwsError::InvalidJwk)?;
            let x_bytes = decode_b64url_no_pad(x)?;
            let y_bytes = decode_b64url_no_pad(y)?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 || parsed.signature_bytes.len() != 64 {
                return Err(JwsError::SignatureVerificationFailed);
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x_bytes);
            uncompressed[33..65].copy_from_slice(&y_bytes);

            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed);
            verifier
                .verify(parsed.signing_input.as_bytes(), &parsed.signature_bytes)
                .map_err(|_| JwsError::SignatureVerificationFailed)
        }
        other => Err(JwsError::UnsupportedAlgorithm(other.to_string())),
    }
}

/// Verifies a parsed compact JWS against an issuer's [`JwkSet`].
///
/// If the JWS header carries `kid`, only keys with that exact `kid` are tried.
/// Otherwise, all keys compatible with `header.alg` are tried.
pub fn verify_jws_with_jwks(parsed: &ParsedJws, jwks: &JwkSet) -> Result<(), JwsError> {
    let candidates: Vec<&Jwk> = match parsed.header.kid.as_deref() {
        Some(kid) => jwks
            .keys
            .iter()
            .filter(|k| k.kid.as_deref() == Some(kid))
            .collect(),
        None => jwks
            .keys
            .iter()
            .filter(|k| k.matches_alg(&parsed.header.alg))
            .collect(),
    };

    if candidates.is_empty() {
        return Err(JwsError::SignatureVerificationFailed);
    }

    for key in candidates {
        if verify_jws_signature(parsed, key).is_ok() {
            return Ok(());
        }
    }

    Err(JwsError::SignatureVerificationFailed)
}

/// Computes the RFC 9449 §4.2 `ath` claim: base64url(SHA-256(ASCII(presented_leaf_token))).
pub fn compute_ath(presented_leaf_token: &str) -> String {
    let hash = digest(&SHA256, presented_leaf_token.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

/// Constant-time string comparison.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Signs a JSON payload as an RFC 7515 compact JWS using an Ed25519 key pair (`EdDSA`).
pub fn sign_compact_jws_ed25519<T: Serialize>(
    header: &JwsProtectedHeader,
    payload: &T,
    key_pair: &Ed25519KeyPair,
) -> Result<String, JwsError> {
    let header_json = serde_json::to_vec(header).map_err(|_| JwsError::SigningFailed)?;
    let payload_json = serde_json::to_vec(payload).map_err(|_| JwsError::SigningFailed)?;
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let sig = key_pair.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{}.{}", signing_input, sig_b64))
}

/// Signs a JSON payload as an RFC 7515 compact JWS using an ECDSA P-256 key pair (`ES256`).
pub fn sign_compact_jws_es256<T: Serialize>(
    header: &JwsProtectedHeader,
    payload: &T,
    key_pair: &EcdsaKeyPair,
) -> Result<String, JwsError> {
    let header_json = serde_json::to_vec(header).map_err(|_| JwsError::SigningFailed)?;
    let payload_json = serde_json::to_vec(payload).map_err(|_| JwsError::SigningFailed)?;
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let rng = SystemRandom::new();
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| JwsError::SigningFailed)?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{}.{}", signing_input, sig_b64))
}
