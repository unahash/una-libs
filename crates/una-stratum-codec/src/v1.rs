// SPDX-License-Identifier: MPL-2.0
//! Bounded, newline-delimited JSON objects for Stratum V1.
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    InvalidJson,
    NotAnObject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinePrefix {
    pub bytes: usize,
    pub complete: bool,
}

/// Identify the bytes to consume from the next socket buffer without exceeding the line limit.
/// The limit includes the newline. Bytes belonging to the next message are left in the buffer.
pub fn line_prefix(buffered: usize, next: &[u8], limit: usize) -> Result<LinePrefix, Error> {
    let end = next.iter().position(|byte| *byte == b'\n');
    let bytes = end.map_or(next.len(), |index| index + 1);
    if bytes > limit.saturating_sub(buffered) || buffered > limit {
        return Err(Error::TooLarge);
    }
    Ok(LinePrefix {
        bytes,
        complete: end.is_some(),
    })
}

pub fn decode(line: &[u8], limit: usize) -> Result<Value, Error> {
    if line.len() > limit {
        return Err(Error::TooLarge);
    }
    let value: Value = serde_json::from_slice(line).map_err(|_| Error::InvalidJson)?;
    if !value.is_object() {
        return Err(Error::NotAnObject);
    }
    Ok(value)
}

pub fn encode(value: &Value, limit: usize) -> Result<Vec<u8>, Error> {
    if !value.is_object() {
        return Err(Error::NotAnObject);
    }
    let mut bytes = serde_json::to_vec(value).map_err(|_| Error::InvalidJson)?;
    if bytes.len() >= limit {
        return Err(Error::TooLarge);
    }
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fragmented_line_keeps_the_next_message_and_enforces_exact_limit() {
        let wire = b"{}\r\n{}\n";
        assert_eq!(
            line_prefix(1, &wire[1..], 4),
            Ok(LinePrefix {
                bytes: 3,
                complete: true
            })
        );
        assert_eq!(line_prefix(1, &wire[1..], 3), Err(Error::TooLarge));
        assert_eq!(decode(&wire[..4], 4).unwrap(), json!({}));
        assert_eq!(decode(b"[]\n", 4), Err(Error::NotAnObject));
        assert_eq!(encode(&json!({}), 3).unwrap(), b"{}\n");
        assert_eq!(encode(&json!({}), 2), Err(Error::TooLarge));
    }
}
