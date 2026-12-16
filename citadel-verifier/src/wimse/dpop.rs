use serde::{Deserialize, Serialize};

use super::jws::{
    compute_ath, ct_eq_str, parse_compact_jws, verify_jws_signature, JwsError,
};

/// RFC 9449 DPoP proof JWT payload claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopClaims {
    /// Unique identifier for the DPoP proof JWT.
    pub jti: String,
    /// HTTP method of the request (e.g. `"POST"`).
    pub htm: String,
    /// HTTP target URI without query and fragment parts.
    pub htu: String,
    /// Creation timestamp of the JWT (Unix seconds).
    pub iat: u64,
    /// Base64url-encoded SHA-256 hash of the presented leaf access/delegation token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    /// Optional server-provided DPoP nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Verified DPoP proof summary returned on successful RFC 9449 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpop {
    pub jkt: String,
    pub ath: String,
    pub normalized_htu: String,
    pub htm: String,
    pub iat: u64,
    pub proof_jti: String,
}

/// Structured DPoP validation error distinguishing NEG-06 vs NEG-07 failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopFailure {
    pub conformance_code: &'static str,
    pub reason_code: &'static str,
    pub www_authenticate: &'static str,
    pub detail: String,
}

impl DpopFailure {
    fn neg06(reason_code: &'static str, www_authenticate: &'static str, detail: impl Into<String>) -> Self {
        Self {
            conformance_code: "NEG-06",
            reason_code,
            www_authenticate,
            detail: detail.into(),
        }
    }

    fn neg07(detail: impl Into<String>) -> Self {
        Self {
            conformance_code: "NEG-07",
            reason_code: "dpop_ath_mismatch",
            www_authenticate: r#"DPoP error="invalid_dpop_proof""#,
            detail: detail.into(),
        }
    }
}

/// Normalizes a URI per RFC 3986 / RFC 9449 §4.2-4.3:
/// - Lowercases scheme and host
/// - Strips default ports (`http:80`, `https:443`)
/// - Resolves `.` and `..` path segments
/// - Uppercases hex digits in percent-encodings
/// - For `http`/`https`, normalizes empty path to `"/"`
/// - When `reject_query_or_fragment` is `true` (used for DPoP `htu`), fails closed if `?` or `#` appears;
///   otherwise strips query and fragment components.
pub fn normalize_uri(raw: &str, reject_query_or_fragment: bool) -> Result<String, String> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URI is empty or contains whitespace/control characters".to_string());
    }

    let without_qf = if reject_query_or_fragment {
        if raw.contains('?') || raw.contains('#') {
            return Err("DPoP htu must not contain query or fragment parts".to_string());
        }
        raw
    } else {
        let cut = raw
            .find(['?', '#'])
            .unwrap_or(raw.len());
        &raw[..cut]
    };

    let (scheme_raw, rest) = without_qf
        .split_once("://")
        .ok_or_else(|| "URI missing '://' scheme separator".to_string())?;

    validate_scheme(scheme_raw)?;
    let scheme = scheme_raw.to_ascii_lowercase();

    let (authority_raw, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority_raw.is_empty() {
        return Err("URI missing authority/host".to_string());
    }
    if authority_raw.contains('@') {
        return Err("URI authority must not contain userinfo".to_string());
    }

    let (host_raw, port_opt) = split_host_port(authority_raw)?;
    if host_raw.is_empty() {
        return Err("URI host is empty".to_string());
    }
    let host = host_raw.to_ascii_lowercase();

    let port_suffix = match port_opt {
        Some(port_str) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("URI port is invalid".to_string());
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| "URI port out of range".to_string())?;
            let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
            if is_default {
                String::new()
            } else {
                format!(":{}", port)
            }
        }
        None => String::new(),
    };

    let normalized_path = if path_raw.is_empty() {
        if scheme == "http" || scheme == "https" {
            "/".to_string()
        } else {
            String::new()
        }
    } else {
        let pct_norm = normalize_percent_encoding(path_raw)?;
        remove_dot_segments(&pct_norm)
    };

    Ok(format!("{}://{}{}{}", scheme, host, port_suffix, normalized_path))
}

fn validate_scheme(scheme: &str) -> Result<(), String> {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return Err("URI scheme is empty".to_string());
    };
    if !first.is_ascii_alphabetic() {
        return Err("URI scheme must start with an ASCII letter".to_string());
    }
    for b in bytes {
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
            return Err("URI scheme contains invalid character".to_string());
        }
    }
    Ok(())
}

fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .ok_or_else(|| "unclosed IPv6 literal in URI authority".to_string())?;
        let host = &authority[..=close_idx + 1];
        let tail = &authority[close_idx + 2..];
        if tail.is_empty() {
            Ok((host, None))
        } else if let Some(port) = tail.strip_prefix(':') {
            Ok((host, Some(port)))
        } else {
            Err("invalid trailing characters after IPv6 host".to_string())
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("unexpected ':' in non-bracketed host".to_string());
        }
        Ok((host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

fn normalize_percent_encoding(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err("malformed percent-encoding in URI path".to_string());
            }
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_uppercase());
            out.push((bytes[i + 2] as char).to_ascii_uppercase());
            i += 3;
        } else {
            // Safe because we iterate over UTF-8 char boundaries when not '%'
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| "invalid UTF-8 in URI".to_string())?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// RFC 3986 §5.2.4 `remove_dot_segments`.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output: Vec<&str> = Vec::new();

    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = &input[2..]; // replace with "/" + rest
            let _ = rest;
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..]; // replace with "/" + rest
            output.pop();
        } else if input == "/.." {
            input = "/";
            output.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let next_slash = if input.starts_with('/') {
                input[1..].find('/').map(|idx| idx + 1)
            } else {
                input.find('/')
            };
            match next_slash {
                Some(idx) => {
                    output.push(&input[..idx]);
                    input = &input[idx..];
                }
                None => {
                    output.push(input);
                    input = "";
                }
            }
        }
    }

    output.concat()
}

/// Verifies an RFC 9449 DPoP proof against request metadata, leaf `cnf.jkt`, and presented leaf token.
#[allow(clippy::too_many_arguments)]
pub fn verify_dpop_proof(
    dpop_header: Option<&str>,
    req_http_method: &str,
    req_target_uri: &str,
    presented_leaf_token: &str,
    expected_cnf_jkt: Option<&str>,
    now_unix: u64,
    clock_skew_secs: u64,
    dpop_max_age_secs: u64,
) -> Result<VerifiedDpop, DpopFailure> {
    let dpop_raw = match dpop_header {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => {
            return Err(DpopFailure::neg06(
                "dpop_missing",
                r#"DPoP error="invalid_dpop_proof""#,
                "missing DPoP proof header",
            ));
        }
    };

    let parsed = parse_compact_jws(dpop_raw).map_err(|e| {
        DpopFailure::neg06(
            "dpop_invalid_proof",
            r#"DPoP error="invalid_dpop_proof""#,
            format!("malformed DPoP JWS: {}", e),
        )
    })?;

    if parsed.header.typ.as_deref() != Some("dpop+jwt") {
        return Err(DpopFailure::neg06(
            "dpop_invalid_typ",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP header typ must equal 'dpop+jwt'",
        ));
    }

    let jwk = parsed.header.jwk.as_ref().ok_or_else(|| {
        DpopFailure::neg06(
            "dpop_missing_jwk",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP protected header missing embedded jwk",
        )
    })?;

    if jwk.has_private_key_material() {
        return Err(DpopFailure::neg06(
            "dpop_private_jwk",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP jwk must not contain private key material",
        ));
    }

    verify_jws_signature(&parsed, jwk).map_err(|e| {
        let detail = match e {
            JwsError::UnsupportedAlgorithm(a) => format!("unsupported DPoP algorithm '{}'", a),
            other => format!("DPoP proof signature verification failed: {}", other),
        };
        DpopFailure::neg06(
            "dpop_invalid_signature",
            r#"DPoP error="invalid_dpop_proof""#,
            detail,
        )
    })?;

    let claims: DpopClaims = serde_json::from_slice(&parsed.payload_bytes).map_err(|_| {
        DpopFailure::neg06(
            "dpop_malformed_claims",
            r#"DPoP error="invalid_dpop_proof""#,
            "invalid DPoP payload JSON",
        )
    })?;

    if claims.jti.is_empty() {
        return Err(DpopFailure::neg06(
            "dpop_missing_jti",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP proof jti must be non-empty",
        ));
    }

    // Verify HTTP method (htm)
    let expected_htm = req_http_method.to_ascii_uppercase();
    if expected_htm.is_empty() || claims.htm != expected_htm {
        return Err(DpopFailure::neg06(
            "dpop_htm_mismatch",
            r#"DPoP error="invalid_dpop_proof""#,
            format!("DPoP htm '{}' does not match request method '{}'", claims.htm, expected_htm),
        ));
    }

    // Verify normalized HTTP target URI (htu) without query/fragment
    let normalized_htu = normalize_uri(&claims.htu, true).map_err(|e| {
        DpopFailure::neg06(
            "dpop_invalid_htu",
            r#"DPoP error="invalid_dpop_proof""#,
            format!("invalid DPoP htu: {}", e),
        )
    })?;
    let normalized_target = normalize_uri(req_target_uri, false).map_err(|e| {
        DpopFailure::neg06(
            "dpop_invalid_target_uri",
            r#"DPoP error="invalid_dpop_proof""#,
            format!("invalid request target URI: {}", e),
        )
    })?;
    if normalized_htu != normalized_target {
        return Err(DpopFailure::neg06(
            "dpop_htu_mismatch",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP htu does not match normalized target URI",
        ));
    }

    // Verify iat freshness with configurable skew and max age
    if claims.iat > now_unix.saturating_add(clock_skew_secs) {
        return Err(DpopFailure::neg06(
            "dpop_iat_future",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP proof iat is in the future",
        ));
    }
    let max_valid_now = claims
        .iat
        .saturating_add(dpop_max_age_secs)
        .saturating_add(clock_skew_secs);
    if now_unix > max_valid_now {
        return Err(DpopFailure::neg06(
            "dpop_iat_stale",
            r#"DPoP error="invalid_dpop_proof""#,
            "DPoP proof iat is too old",
        ));
    }

    // Verify RFC 7638 JWK thumbprint against leaf cnf.jkt
    let expected_jkt = match expected_cnf_jkt {
        Some(jkt) if !jkt.is_empty() => jkt,
        _ => {
            return Err(DpopFailure::neg06(
                "missing_cnf_jkt",
                r#"DPoP error="invalid_token""#,
                "leaf grant missing cnf.jkt holder binding",
            ));
        }
    };
    let computed_jkt = jwk.thumbprint_s256().map_err(|e| {
        DpopFailure::neg06(
            "dpop_invalid_jwk",
            r#"DPoP error="invalid_dpop_proof""#,
            format!("failed to compute DPoP JWK thumbprint: {}", e),
        )
    })?;
    if !ct_eq_str(&computed_jkt, expected_jkt) {
        return Err(DpopFailure::neg06(
            "dpop_jkt_mismatch",
            r#"DPoP error="invalid_token""#,
            "DPoP JWK thumbprint does not match leaf cnf.jkt",
        ));
    }

    // Verify DPoP ath == base64url(SHA-256(presented_leaf_token)) (NEG-07)
    let expected_ath = compute_ath(presented_leaf_token);
    let presented_ath = claims.ath.as_deref().ok_or_else(|| {
        DpopFailure::neg07("DPoP proof missing required ath claim")
    })?;
    if !ct_eq_str(presented_ath, &expected_ath) {
        return Err(DpopFailure::neg07(
            "DPoP ath does not match SHA-256 hash of presented leaf grant token",
        ));
    }

    Ok(VerifiedDpop {
        jkt: computed_jkt,
        ath: expected_ath,
        normalized_htu,
        htm: claims.htm,
        iat: claims.iat,
        proof_jti: claims.jti,
    })
}
