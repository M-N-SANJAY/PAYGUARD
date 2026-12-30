//! RFC 8785 JSON Canonicalization Scheme (JCS) implementation for VPEB integrity digests.
//!
//! Rules implemented per RFC 8785 (https://www.rfc-editor.org/rfc/rfc8785.html):
//! - Object member names are sorted strictly by UTF-16 code unit order (no NFC normalization).
//! - Strings use minimal escaping (§3.2.2.2): `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`,
//!   and lowercase `\u00xx` for control characters U+0000..=U+001F. All other Unicode
//!   scalar values are emitted verbatim as UTF-8 with no HTML escaping.
//! - Numbers: exact signed (`i64`) and unsigned (`u64`) integers emitted in base-10.
//!   Floating-point numbers are rejected because `#![deny(clippy::float_arithmetic)]`
//!   and PAYGUARD policy forbid floats in payment evidence.
//! - Zero insignificant whitespace.
//!
//! Matches `gateway/internal/evidence/jcs.go` byte-for-byte.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JcsError {
    #[error("floating-point numbers are forbidden in RFC 8785 PAYGUARD evidence payloads")]
    FloatingPointNotSupported,
    #[error("JSON serialization failed during RFC 8785 canonicalization: {0}")]
    SerializationFailed(String),
}

fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ai = a.encode_utf16();
    let mut bi = b.encode_utf16();
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(&y);
                }
            }
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn write_jcs_string(raw: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in raw.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_jcs_value(val: &Value, out: &mut Vec<u8>) -> Result<(), JcsError> {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(JcsError::FloatingPointNotSupported);
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Canonicalize a `serde_json::Value` according to RFC 8785 (integer numbers only).
pub fn rfc8785_canonicalize_value(val: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::with_capacity(512);
    write_jcs_value(val, &mut out)?;
    Ok(out)
}

/// Canonicalize any `Serialize` type according to RFC 8785 (integer numbers only).
pub fn rfc8785_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    let val = serde_json::to_value(value)
        .map_err(|e| JcsError::SerializationFailed(e.to_string()))?;
    rfc8785_canonicalize_value(&val)
}

/// Compute lowercase hex SHA-256 over RFC 8785 canonical bytes of a `serde_json::Value`.
pub fn rfc8785_value_sha256_hex(val: &Value) -> Result<String, JcsError> {
    let bytes = rfc8785_canonicalize_value(val)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Compute lowercase hex SHA-256 over RFC 8785 canonical bytes of any `Serialize` value.
pub fn rfc8785_sha256_hex<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let bytes = rfc8785_canonical_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}
