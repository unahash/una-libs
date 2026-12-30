// SPDX-License-Identifier: MPL-2.0
//! Ed25519 key parsing, detached and signed-envelope verification, SHA-256 digest validation,
//! and strict HTTP authority validation.

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt, net::Ipv6Addr};

#[cfg(feature = "ed25519")]
pub use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(feature = "ed25519")]
use serde::de::DeserializeOwned;

/// ASN.1 DER SubjectPublicKeyInfo (SPKI) prefix for an Ed25519 public key (RFC 8410).
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Wire envelope carrying a UTF-8 JSON payload string and its hex-encoded Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope {
    pub signed: String,
    pub signature: String,
}

#[derive(Debug)]
pub enum VerifyError {
    InvalidPublicKey(&'static str),
    InvalidSignature(&'static str),
    SignatureMismatch,
    DecodePayload(serde_json::Error),
    TrailingPayloadData(serde_json::Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey(reason) => write!(f, "invalid Ed25519 public key: {reason}"),
            Self::InvalidSignature(reason) => write!(f, "invalid Ed25519 signature: {reason}"),
            Self::SignatureMismatch => f.write_str("Ed25519 signature verification failed"),
            Self::DecodePayload(err) => write!(f, "decode signed payload: {err}"),
            Self::TrailingPayloadData(_) => {
                f.write_str("unexpected trailing data in signed payload")
            }
        }
    }
}

impl Error for VerifyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DecodePayload(err) | Self::TrailingPayloadData(err) => Some(err),
            _ => None,
        }
    }
}

/// Returns `true` if `value` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Returns `true` if `raw` is a valid HTTP `host[:port]` authority without userinfo, path,
/// query, fragment, whitespace, or control characters.
///
/// Accepts DNS hostnames, IPv4 literals, and bracketed IPv6 literals (`[::1]` or `[::1]:8080`).
pub fn is_valid_http_authority(raw: &str) -> bool {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || raw.contains(['@', '/', '?', '#', '\\'])
    {
        return false;
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        return match after {
            "" => true,
            _ => after.strip_prefix(':').is_some_and(is_valid_port),
        };
    }

    if raw.contains(['[', ']']) {
        return false;
    }

    let (host, port) = match raw.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return false;
            }
            (h, Some(p))
        }
        None => (raw, None),
    };

    if let Some(port) = port {
        if !is_valid_port(port) {
            return false;
        }
    }

    is_valid_host(host)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Extracts a raw 32-byte Ed25519 public key from:
/// - a raw 32-byte slice,
/// - a 64-character hexadecimal UTF-8 string (optional surrounding whitespace), or
/// - an RFC 8410 SPKI PEM block (`-----BEGIN PUBLIC KEY-----` ... `-----END PUBLIC KEY-----`).
pub fn parse_ed25519_key_bytes(input: &[u8]) -> Result<[u8; 32], VerifyError> {
    if input.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(input);
        return Ok(out);
    }

    let text = std::str::from_utf8(input)
        .map_err(|_| VerifyError::InvalidPublicKey("expected 32 raw bytes, hex, or UTF-8 PEM"))?;
    let trimmed = text.trim();

    if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
        return parse_ed25519_spki_pem_bytes(trimmed);
    }

    if trimmed.len() == 64 {
        return decode_hex_array::<32>(trimmed).ok_or(VerifyError::InvalidPublicKey(
            "invalid 64-char hex public key",
        ));
    }

    Err(VerifyError::InvalidPublicKey(
        "unsupported key encoding (expected 32 raw bytes, 64-char hex, or SPKI PEM)",
    ))
}

/// Parses an Ed25519 verifying key from raw 32 bytes, 64-char hex, or SPKI PEM.
#[cfg(feature = "ed25519")]
pub fn parse_ed25519_key(input: &[u8]) -> Result<VerifyingKey, VerifyError> {
    let bytes = parse_ed25519_key_bytes(input)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| VerifyError::InvalidPublicKey("not a valid Ed25519 curve point"))
}

/// Strictly verifies a detached Ed25519 signature over `message`.
///
/// Accepts either a raw 64-byte signature or a 128-character hexadecimal UTF-8 signature.
#[cfg(feature = "ed25519")]
pub fn verify_ed25519_detached(
    pubkey: &VerifyingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let sig_bytes = parse_signature_bytes(signature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    pubkey
        .verify_strict(message, &sig)
        .map_err(|_| VerifyError::SignatureMismatch)
}

/// Strictly verifies a [`SignedEnvelope`] and decodes its UTF-8 JSON payload into `T`,
/// rejecting trailing JSON data.
#[cfg(feature = "ed25519")]
pub fn verify_signed_envelope<T: DeserializeOwned>(
    pubkey: &VerifyingKey,
    envelope: &SignedEnvelope,
) -> Result<T, VerifyError> {
    let sig_bytes = decode_hex_array::<64>(envelope.signature.trim()).ok_or(
        VerifyError::InvalidSignature("expected 128-char hex signature"),
    )?;
    let sig = Signature::from_bytes(&sig_bytes);
    pubkey
        .verify_strict(envelope.signed.as_bytes(), &sig)
        .map_err(|_| VerifyError::SignatureMismatch)?;

    let mut decoder = serde_json::Deserializer::from_str(&envelope.signed);
    let value = T::deserialize(&mut decoder).map_err(VerifyError::DecodePayload)?;
    decoder.end().map_err(VerifyError::TrailingPayloadData)?;
    Ok(value)
}

#[cfg(feature = "ed25519")]
fn parse_signature_bytes(signature: &[u8]) -> Result<[u8; 64], VerifyError> {
    if signature.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(signature);
        return Ok(out);
    }
    let text = std::str::from_utf8(signature)
        .map_err(|_| VerifyError::InvalidSignature("expected 64 raw bytes or 128-char hex"))?;
    decode_hex_array::<64>(text.trim()).ok_or(VerifyError::InvalidSignature(
        "expected 64 raw bytes or 128-char hex",
    ))
}

fn parse_ed25519_spki_pem_bytes(pem: &str) -> Result<[u8; 32], VerifyError> {
    let mut in_body = false;
    let mut found_end = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN PUBLIC KEY-----" {
            if in_body {
                return Err(VerifyError::InvalidPublicKey("duplicate PEM header"));
            }
            in_body = true;
            continue;
        }
        if line == "-----END PUBLIC KEY-----" && in_body {
            found_end = true;
            break;
        }
        if in_body {
            b64.push_str(line);
        }
    }

    if !found_end {
        return Err(VerifyError::InvalidPublicKey(
            "missing Ed25519 SPKI PEM footer",
        ));
    }

    let der = base64_decode(&b64).ok_or(VerifyError::InvalidPublicKey(
        "invalid Ed25519 SPKI PEM base64",
    ))?;
    if der.len() != ED25519_SPKI_PREFIX.len() + 32 || !der.starts_with(&ED25519_SPKI_PREFIX) {
        return Err(VerifyError::InvalidPublicKey(
            "unsupported Ed25519 SPKI public key",
        ));
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
    Ok(out)
}

fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if last => {
                if b & 0x0f != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_b, b'=') if last => {
                let c = val(c_b)?;
                if c & 0x03 != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c_b, d_b) => {
                let c = val(c_b)?;
                let d = val(d_b)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}
