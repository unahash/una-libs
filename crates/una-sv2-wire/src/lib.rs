// SPDX-License-Identifier: MPL-2.0
//! Canonical Stratum V2 6-byte framing, `SetupConnection` / `RequestExtensions` binary handshakes,
//! and UNA SV2 extension `0x5343` JSON application messages.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Size of an unencrypted Stratum V2 frame header in bytes (`u16 ext | u8 msg_type | u24 len`).
pub const HEADER_BYTES: usize = 6;
/// Maximum allowed SV2 frame payload length (64 KiB cap; `0`-byte payloads are permitted).
pub const MAX_FRAME_BYTES: usize = 65_535;
/// Bit 15 of `extension_type` marks a channel-specific SV2 message (SV2 spec §3.1).
pub const CHANNEL_MSG_FLAG: u16 = 0x8000;

/// Base SV2 protocol extension ID (`0x0000`, `SetupConnection*`).
pub const EXTENSION_BASE: u16 = 0x0000;
/// SV2 Extension Negotiation extension ID (`0x0001`, `RequestExtensions*`).
pub const EXTENSION_NEGOTIATION: u16 = 0x0001;
/// UNA Scrypt / SHA-256d / X11 JSON-over-SV2 extension (`"SC"` = `0x5343`).
pub const EXTENSION_UNA_SCRYPT_BTC: u16 = 0x5343;
/// UNA Kaspa SV2 extension (`"KA"` = `0x4b41`).
pub const EXTENSION_UNA_KAS: u16 = 0x4b41;
/// UNA Zcash SV2 extension (`"ZE"` = `0x5a45`).
pub const EXTENSION_UNA_ZEC: u16 = 0x5a45;
/// UNA fee journal SV2 extension (`"ZF"` = `0x5a46`).
pub const EXTENSION_UNA_FEE_JOURNAL: u16 = 0x5a46;

/// WebSocket subprotocol for plaintext SV2 framing over TLS (`wss://`) or LAN (`ws://`).
pub const WS_SUBPROTOCOL_TLS: &str = "una-v2-tls";
/// WebSocket subprotocol for Noise NX encrypted SV2 framing.
pub const WS_SUBPROTOCOL_NOISE: &str = "una-v2";

/// Standard BIP 320 version-rolling bitmask (`0x1fff_e000`).
pub const BIP320_VERSION_MASK: u32 = 0x1fff_e000;

/// Upstream pool extranonce prefix length in bytes.
pub const PREFIX_BYTES: usize = 8;
/// Proxy-assigned extranonce partition length in bytes.
pub const PROXY_BYTES: usize = 4;
/// Miner-rolled extranonce length in bytes.
pub const MINER_BYTES: usize = 4;
/// Combined fixed prefix assigned to a direct miner (`PREFIX_BYTES + PROXY_BYTES`).
pub const MINER_PREFIX_BYTES: usize = PREFIX_BYTES + PROXY_BYTES;
/// Combined proxy + miner extranonce submitted upstream (`PROXY_BYTES + MINER_BYTES`).
pub const PROXY_EXTRANONCE_BYTES: usize = PROXY_BYTES + MINER_BYTES;

/// `SetupConnection` message type under extension `0x0000`.
pub const MSG_SETUP_CONNECTION: u8 = 0x00;
/// `SetupConnection.Success` message type under extension `0x0000`.
pub const MSG_SETUP_CONNECTION_SUCCESS: u8 = 0x01;
/// `SetupConnection.Error` message type under extension `0x0000`.
pub const MSG_SETUP_CONNECTION_ERROR: u8 = 0x02;

/// `RequestExtensions` message type under extension `0x0001`.
pub const MSG_REQUEST_EXTENSIONS: u8 = 0x00;
/// `RequestExtensions.Success` message type under extension `0x0001`.
pub const MSG_REQUEST_EXTENSIONS_SUCCESS: u8 = 0x01;
/// `RequestExtensions.Error` message type under extension `0x0001`.
pub const MSG_REQUEST_EXTENSIONS_ERROR: u8 = 0x02;

/// Application JSON message type under UNA extension `0x5343`.
pub const MSG_UNA_JSON: u8 = 0x00;

/// Maximum number of extension IDs accepted in a single `RequestExtensions*` payload.
pub const MAX_EXTENSIONS_PER_REQUEST: usize = 32;

/// 32-byte block or merkle hash.
pub type Hash = [u8; 32];

/// Wire encoding, framing, handshake, and JSON codec errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    FrameTooLarge {
        len: usize,
        max: usize,
    },
    UnexpectedFrame {
        expected_extension: u16,
        expected_msg_type: u8,
        actual_extension: u16,
        actual_msg_type: u8,
    },
    Truncated,
    TrailingBytes(usize),
    InvalidUtf8,
    StringTooLong(usize),
    TooManyExtensions(usize),
    Protocol(String),
    SetupRejected {
        flags: u32,
        error_code: String,
    },
    ExtensionsRejected(RequestExtensionsError),
    Json(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "SV2 frame payload {len} bytes exceeds maximum {max} bytes")
            }
            Self::UnexpectedFrame {
                expected_extension,
                expected_msg_type,
                actual_extension,
                actual_msg_type,
            } => write!(
                f,
                "unexpected SV2 frame ext={actual_extension:#06x} msg_type={actual_msg_type}, expected ext={expected_extension:#06x} msg_type={expected_msg_type}"
            ),
            Self::Truncated => f.write_str("truncated SV2 message"),
            Self::TrailingBytes(n) => write!(f, "unexpected {n} trailing bytes in SV2 message"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in SV2 string field"),
            Self::StringTooLong(len) => write!(f, "SV2 STR0_255 length {len} exceeds 255 bytes"),
            Self::TooManyExtensions(n) => {
                write!(
                    f,
                    "extension count {n} exceeds limit {MAX_EXTENSIONS_PER_REQUEST}"
                )
            }
            Self::Protocol(msg) => write!(f, "SV2 protocol error: {msg}"),
            Self::SetupRejected { flags, error_code } => {
                write!(f, "SetupConnection rejected (flags={flags:#x}): {error_code}")
            }
            Self::ExtensionsRejected(err) => write!(
                f,
                "RequestExtensions rejected (request_id={}, unsupported={:?}, required={:?})",
                err.request_id, err.unsupported, err.required
            ),
            Self::Json(msg) => write!(f, "JSON codec error: {msg}"),
        }
    }
}

impl Error for WireError {}

/// Six-byte Stratum V2 frame header (`extension_type u16 LE | msg_type u8 | msg_length u24 LE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sv2FrameHeader {
    pub extension_type: u16,
    pub msg_type: u8,
    pub msg_length: u32,
}

impl Sv2FrameHeader {
    /// Decodes a 6-byte little-endian SV2 header and checks `msg_length <= MAX_FRAME_BYTES`.
    /// Zero-length payloads (`msg_length == 0`) are valid per the SV2 specification.
    pub fn decode(bytes: [u8; HEADER_BYTES]) -> Result<Self, WireError> {
        let header = Self {
            extension_type: u16::from_le_bytes([bytes[0], bytes[1]]),
            msg_type: bytes[2],
            msg_length: u32::from_le_bytes([bytes[3], bytes[4], bytes[5], 0]),
        };
        header.validate()?;
        Ok(header)
    }

    /// Encodes the header into its 6-byte little-endian wire representation.
    pub fn encode(self) -> Result<[u8; HEADER_BYTES], WireError> {
        self.validate()?;
        let [e0, e1] = self.extension_type.to_le_bytes();
        let [l0, l1, l2, _] = self.msg_length.to_le_bytes();
        Ok([e0, e1, self.msg_type, l0, l1, l2])
    }

    /// Returns `true` when bit 15 (`CHANNEL_MSG_FLAG`) is set in `extension_type`.
    pub const fn is_channel_msg(&self) -> bool {
        self.extension_type & CHANNEL_MSG_FLAG != 0
    }

    /// Returns `extension_type` with `CHANNEL_MSG_FLAG` cleared.
    pub const fn extension_id(&self) -> u16 {
        self.extension_type & !CHANNEL_MSG_FLAG
    }

    fn validate(&self) -> Result<(), WireError> {
        let len = self.msg_length as usize;
        if len > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge {
                len,
                max: MAX_FRAME_BYTES,
            });
        }
        Ok(())
    }
}

/// A complete unencrypted SV2 frame (header fields plus raw payload bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sv2Frame {
    pub extension_type: u16,
    pub msg_type: u8,
    pub payload: Vec<u8>,
}

impl Sv2Frame {
    /// Creates a new SV2 frame.
    pub fn new(extension_type: u16, msg_type: u8, payload: Vec<u8>) -> Self {
        Self {
            extension_type,
            msg_type,
            payload,
        }
    }

    /// Builds and validates the corresponding [`Sv2FrameHeader`].
    pub fn header(&self) -> Result<Sv2FrameHeader, WireError> {
        if self.payload.len() > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge {
                len: self.payload.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        Ok(Sv2FrameHeader {
            extension_type: self.extension_type,
            msg_type: self.msg_type,
            msg_length: self.payload.len() as u32,
        })
    }

    /// Serializes the 6-byte header followed by the payload into wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let header = self.header()?.encode()?;
        let mut out = Vec::with_capacity(HEADER_BYTES + self.payload.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes one complete SV2 frame from the front of `bytes`, returning `(frame, bytes_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), WireError> {
        if bytes.len() < HEADER_BYTES {
            return Err(WireError::Truncated);
        }
        let mut raw_header = [0u8; HEADER_BYTES];
        raw_header.copy_from_slice(&bytes[..HEADER_BYTES]);
        let header = Sv2FrameHeader::decode(raw_header)?;
        let len = header.msg_length as usize;
        let total = HEADER_BYTES
            .checked_add(len)
            .ok_or(WireError::FrameTooLarge {
                len,
                max: MAX_FRAME_BYTES,
            })?;
        if bytes.len() < total {
            return Err(WireError::Truncated);
        }
        Ok((
            Self {
                extension_type: header.extension_type,
                msg_type: header.msg_type,
                payload: bytes[HEADER_BYTES..total].to_vec(),
            },
            total,
        ))
    }
}

/// SV2 `SetupConnection` message payload (`ext = 0x0000, msg_type = 0x00`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupConnection {
    pub protocol: u8,
    pub min_version: u16,
    pub max_version: u16,
    pub flags: u32,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub vendor: String,
    pub hardware_version: String,
    pub firmware: String,
    pub device_id: String,
}

impl Default for SetupConnection {
    fn default() -> Self {
        Self {
            protocol: 0,
            min_version: 2,
            max_version: 2,
            flags: 0,
            endpoint_host: String::new(),
            endpoint_port: 0,
            vendor: String::new(),
            hardware_version: String::new(),
            firmware: String::new(),
            device_id: String::new(),
        }
    }
}

impl SetupConnection {
    /// Creates a standard UNA Mining Protocol v2 `SetupConnection` (`protocol = 0, version 2..=2, flags = 0`).
    pub fn una_mining(
        endpoint_host: impl Into<String>,
        endpoint_port: u16,
        vendor: impl Into<String>,
        hardware_version: impl Into<String>,
        firmware: impl Into<String>,
        device_id: impl Into<String>,
    ) -> Self {
        Self {
            protocol: 0,
            min_version: 2,
            max_version: 2,
            flags: 0,
            endpoint_host: endpoint_host.into(),
            endpoint_port,
            vendor: vendor.into(),
            hardware_version: hardware_version.into(),
            firmware: firmware.into(),
            device_id: device_id.into(),
        }
    }
}

/// SV2 `SetupConnection.Success` payload (`ext = 0x0000, msg_type = 0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupConnectionSuccess {
    pub used_version: u16,
    pub flags: u32,
}

/// SV2 `SetupConnection.Error` payload (`ext = 0x0000, msg_type = 0x02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupConnectionError {
    pub flags: u32,
    pub error_code: String,
}

/// SV2 `RequestExtensions` payload (`ext = 0x0001, msg_type = 0x00`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestExtensions {
    pub request_id: u16,
    pub requested_extensions: Vec<u16>,
}

/// SV2 `RequestExtensions.Success` payload (`ext = 0x0001, msg_type = 0x01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestExtensionsSuccess {
    pub request_id: u16,
    pub supported_extensions: Vec<u16>,
}

/// SV2 `RequestExtensions.Error` payload (`ext = 0x0001, msg_type = 0x02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestExtensionsError {
    pub request_id: u16,
    pub unsupported: Vec<u16>,
    pub required: Vec<u16>,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn str0_255(&mut self) -> Result<String, WireError> {
        let len = self.u8()? as usize;
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|_| WireError::InvalidUtf8)
    }

    fn seq_u16(&mut self) -> Result<Vec<u16>, WireError> {
        let count = self.u16()? as usize;
        if count > MAX_EXTENSIONS_PER_REQUEST {
            return Err(WireError::TooManyExtensions(count));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.u16()?);
        }
        Ok(out)
    }

    fn done(&self) -> Result<(), WireError> {
        if !self.0.is_empty() {
            return Err(WireError::TrailingBytes(self.0.len()));
        }
        Ok(())
    }
}

fn push_str0_255(out: &mut Vec<u8>, s: &str) -> Result<(), WireError> {
    if s.len() > 255 {
        return Err(WireError::StringTooLong(s.len()));
    }
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn push_seq_u16(out: &mut Vec<u8>, values: &[u16]) -> Result<(), WireError> {
    if values.len() > MAX_EXTENSIONS_PER_REQUEST {
        return Err(WireError::TooManyExtensions(values.len()));
    }
    out.extend_from_slice(&(values.len() as u16).to_le_bytes());
    for &id in values {
        out.extend_from_slice(&id.to_le_bytes());
    }
    Ok(())
}

/// Builds a `SetupConnection` frame (`ext = 0x0000, msg_type = 0x00`).
pub fn build_setup_connection(setup: &SetupConnection) -> Result<Sv2Frame, WireError> {
    let mut payload = Vec::with_capacity(
        16 + setup.endpoint_host.len()
            + setup.vendor.len()
            + setup.hardware_version.len()
            + setup.firmware.len()
            + setup.device_id.len(),
    );
    payload.push(setup.protocol);
    payload.extend_from_slice(&setup.min_version.to_le_bytes());
    payload.extend_from_slice(&setup.max_version.to_le_bytes());
    payload.extend_from_slice(&setup.flags.to_le_bytes());
    push_str0_255(&mut payload, &setup.endpoint_host)?;
    payload.extend_from_slice(&setup.endpoint_port.to_le_bytes());
    push_str0_255(&mut payload, &setup.vendor)?;
    push_str0_255(&mut payload, &setup.hardware_version)?;
    push_str0_255(&mut payload, &setup.firmware)?;
    push_str0_255(&mut payload, &setup.device_id)?;
    Ok(Sv2Frame::new(EXTENSION_BASE, MSG_SETUP_CONNECTION, payload))
}

/// Parses a `SetupConnection` frame (`ext = 0x0000, msg_type = 0x00`).
pub fn parse_setup_connection(frame: &Sv2Frame) -> Result<SetupConnection, WireError> {
    if frame.extension_type != EXTENSION_BASE || frame.msg_type != MSG_SETUP_CONNECTION {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_BASE,
            expected_msg_type: MSG_SETUP_CONNECTION,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let setup = SetupConnection {
        protocol: c.u8()?,
        min_version: c.u16()?,
        max_version: c.u16()?,
        flags: c.u32()?,
        endpoint_host: c.str0_255()?,
        endpoint_port: c.u16()?,
        vendor: c.str0_255()?,
        hardware_version: c.str0_255()?,
        firmware: c.str0_255()?,
        device_id: c.str0_255()?,
    };
    c.done()?;
    Ok(setup)
}

/// Builds a `SetupConnection.Success` frame (`ext = 0x0000, msg_type = 0x01`).
pub fn build_setup_connection_success(used_version: u16, flags: u32) -> Sv2Frame {
    let mut payload = Vec::with_capacity(6);
    payload.extend_from_slice(&used_version.to_le_bytes());
    payload.extend_from_slice(&flags.to_le_bytes());
    Sv2Frame::new(EXTENSION_BASE, MSG_SETUP_CONNECTION_SUCCESS, payload)
}

/// Builds a `SetupConnection.Error` frame (`ext = 0x0000, msg_type = 0x02`).
pub fn build_setup_connection_error(flags: u32, error_code: &str) -> Result<Sv2Frame, WireError> {
    let mut payload = Vec::with_capacity(5 + error_code.len());
    payload.extend_from_slice(&flags.to_le_bytes());
    push_str0_255(&mut payload, error_code)?;
    Ok(Sv2Frame::new(
        EXTENSION_BASE,
        MSG_SETUP_CONNECTION_ERROR,
        payload,
    ))
}

/// Parses a `SetupConnection.Error` frame (`ext = 0x0000, msg_type = 0x02`).
pub fn parse_setup_connection_error(frame: &Sv2Frame) -> Result<SetupConnectionError, WireError> {
    if frame.extension_type != EXTENSION_BASE || frame.msg_type != MSG_SETUP_CONNECTION_ERROR {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_BASE,
            expected_msg_type: MSG_SETUP_CONNECTION_ERROR,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let flags = c.u32()?;
    let error_code = c.str0_255()?;
    c.done()?;
    Ok(SetupConnectionError { flags, error_code })
}

/// Parses a `SetupConnection.Success` frame, converting `SetupConnection.Error` into
/// [`WireError::SetupRejected`].
pub fn parse_setup_connection_success(
    frame: &Sv2Frame,
) -> Result<SetupConnectionSuccess, WireError> {
    if frame.extension_type == EXTENSION_BASE && frame.msg_type == MSG_SETUP_CONNECTION_ERROR {
        let err = parse_setup_connection_error(frame)?;
        return Err(WireError::SetupRejected {
            flags: err.flags,
            error_code: err.error_code,
        });
    }
    if frame.extension_type != EXTENSION_BASE || frame.msg_type != MSG_SETUP_CONNECTION_SUCCESS {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_BASE,
            expected_msg_type: MSG_SETUP_CONNECTION_SUCCESS,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let used_version = c.u16()?;
    let flags = c.u32()?;
    c.done()?;
    Ok(SetupConnectionSuccess {
        used_version,
        flags,
    })
}

/// Validates that a `SetupConnection.Success` frame negotiated SV2 version `2` with `flags == 0`.
pub fn verify_setup_connection_success(frame: &Sv2Frame) -> Result<(), WireError> {
    let ok = parse_setup_connection_success(frame)?;
    if ok.used_version != 2 || ok.flags != 0 {
        return Err(WireError::Protocol(format!(
            "unexpected SetupConnection.Success version={} flags={:#x}",
            ok.used_version, ok.flags
        )));
    }
    Ok(())
}

/// Builds a `RequestExtensions` frame (`ext = 0x0001, msg_type = 0x00`).
pub fn build_request_extensions(
    request_id: u16,
    extensions: &[u16],
) -> Result<Sv2Frame, WireError> {
    let mut payload = Vec::with_capacity(4 + extensions.len() * 2);
    payload.extend_from_slice(&request_id.to_le_bytes());
    push_seq_u16(&mut payload, extensions)?;
    Ok(Sv2Frame::new(
        EXTENSION_NEGOTIATION,
        MSG_REQUEST_EXTENSIONS,
        payload,
    ))
}

/// Parses a `RequestExtensions` frame (`ext = 0x0001, msg_type = 0x00`).
pub fn parse_request_extensions(frame: &Sv2Frame) -> Result<RequestExtensions, WireError> {
    if frame.extension_type != EXTENSION_NEGOTIATION || frame.msg_type != MSG_REQUEST_EXTENSIONS {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_NEGOTIATION,
            expected_msg_type: MSG_REQUEST_EXTENSIONS,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let request_id = c.u16()?;
    let requested_extensions = c.seq_u16()?;
    c.done()?;
    Ok(RequestExtensions {
        request_id,
        requested_extensions,
    })
}

/// Builds a `RequestExtensions.Success` frame (`ext = 0x0001, msg_type = 0x01`).
pub fn build_request_extensions_success(
    request_id: u16,
    supported: &[u16],
) -> Result<Sv2Frame, WireError> {
    let mut payload = Vec::with_capacity(4 + supported.len() * 2);
    payload.extend_from_slice(&request_id.to_le_bytes());
    push_seq_u16(&mut payload, supported)?;
    Ok(Sv2Frame::new(
        EXTENSION_NEGOTIATION,
        MSG_REQUEST_EXTENSIONS_SUCCESS,
        payload,
    ))
}

/// Builds a `RequestExtensions.Error` frame (`ext = 0x0001, msg_type = 0x02`).
pub fn build_request_extensions_error(
    request_id: u16,
    unsupported: &[u16],
    required: &[u16],
) -> Result<Sv2Frame, WireError> {
    let mut payload = Vec::with_capacity(6 + (unsupported.len() + required.len()) * 2);
    payload.extend_from_slice(&request_id.to_le_bytes());
    push_seq_u16(&mut payload, unsupported)?;
    push_seq_u16(&mut payload, required)?;
    Ok(Sv2Frame::new(
        EXTENSION_NEGOTIATION,
        MSG_REQUEST_EXTENSIONS_ERROR,
        payload,
    ))
}

/// Parses a `RequestExtensions.Error` frame (`ext = 0x0001, msg_type = 0x02`).
pub fn parse_request_extensions_error(
    frame: &Sv2Frame,
) -> Result<RequestExtensionsError, WireError> {
    if frame.extension_type != EXTENSION_NEGOTIATION
        || frame.msg_type != MSG_REQUEST_EXTENSIONS_ERROR
    {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_NEGOTIATION,
            expected_msg_type: MSG_REQUEST_EXTENSIONS_ERROR,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let request_id = c.u16()?;
    let unsupported = c.seq_u16()?;
    let required = c.seq_u16()?;
    c.done()?;
    Ok(RequestExtensionsError {
        request_id,
        unsupported,
        required,
    })
}

/// Parses a `RequestExtensions.Success` frame, converting `RequestExtensions.Error` into
/// [`WireError::ExtensionsRejected`].
pub fn parse_request_extensions_success(
    frame: &Sv2Frame,
) -> Result<RequestExtensionsSuccess, WireError> {
    if frame.extension_type == EXTENSION_NEGOTIATION
        && frame.msg_type == MSG_REQUEST_EXTENSIONS_ERROR
    {
        return Err(WireError::ExtensionsRejected(
            parse_request_extensions_error(frame)?,
        ));
    }
    if frame.extension_type != EXTENSION_NEGOTIATION
        || frame.msg_type != MSG_REQUEST_EXTENSIONS_SUCCESS
    {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_NEGOTIATION,
            expected_msg_type: MSG_REQUEST_EXTENSIONS_SUCCESS,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    let mut c = Cursor(&frame.payload);
    let request_id = c.u16()?;
    let supported_extensions = c.seq_u16()?;
    c.done()?;
    Ok(RequestExtensionsSuccess {
        request_id,
        supported_extensions,
    })
}

/// Validates a `RequestExtensions.Success` frame for `expected_request_id` and confirms that
/// `required_extension` was accepted by the peer.
pub fn verify_request_extensions_success(
    frame: &Sv2Frame,
    expected_request_id: u16,
    required_extension: u16,
) -> Result<RequestExtensionsSuccess, WireError> {
    let ok = parse_request_extensions_success(frame)?;
    if ok.request_id != expected_request_id {
        return Err(WireError::Protocol(format!(
            "extension request_id mismatch: got {}, expected {expected_request_id}",
            ok.request_id
        )));
    }
    if !ok.supported_extensions.contains(&required_extension) {
        return Err(WireError::Protocol(format!(
            "required extension {required_extension:#06x} was not negotiated"
        )));
    }
    Ok(ok)
}

/// Proof-of-work algorithm advertised in [`UnaJob`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    #[default]
    Scrypt,
    Sha256d,
    X11,
}

/// Work template delivered in [`UnaMessage::Work`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnaJob {
    pub id: u64,
    pub previous: Hash,
    pub coinbase1: Vec<u8>,
    pub coinbase2: Vec<u8>,
    pub merkle: Vec<Hash>,
    pub version: u32,
    pub bits: u32,
    pub time: u32,
    pub difficulty: u32,
    pub height: u32,
    pub chains: Vec<String>,
    #[serde(default)]
    pub algorithm: Algorithm,
    /// Optional BIP 320 version-rolling bitmask (e.g. `Some(0x1fff_e000)` for SHA-256d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_mask: Option<u32>,
}

/// Share payload forwarded by a proxy in [`UnaMessage::Submit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnaShare {
    pub job: u64,
    pub extranonce: [u8; PROXY_EXTRANONCE_BYTES],
    pub time: u32,
    pub nonce: u32,
    /// Optional BIP 320 rolled version bits (`rolled_version & version_mask`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_bits: Option<u32>,
}

/// Canonical JSON application messages carried inside SV2 extension `0x5343` (`msg_type = 0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum UnaMessage {
    Authenticate {
        token: String,
    },
    Ready {
        prefix: [u8; PREFIX_BYTES],
    },
    MinerAuthenticate {
        worker: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        token: String,
    },
    MinerReady {
        prefix: [u8; MINER_PREFIX_BYTES],
        extranonce_size: u8,
    },
    Work(UnaJob),
    Pause,
    Submit {
        id: u64,
        worker: String,
        share: UnaShare,
    },
    MinerSubmit {
        id: u64,
        job: u64,
        extranonce: [u8; MINER_BYTES],
        time: u32,
        nonce: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version_bits: Option<u32>,
    },
    Result {
        id: u64,
        accepted: bool,
        reason: Option<String>,
    },
}

/// Encodes a [`UnaMessage`] into an SV2 extension `0x5343` (`msg_type = 0`) frame.
pub fn encode_una_message(message: &UnaMessage) -> Result<Sv2Frame, WireError> {
    let payload = serde_json::to_vec(message).map_err(|e| WireError::Json(e.to_string()))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(Sv2Frame::new(
        EXTENSION_UNA_SCRYPT_BTC,
        MSG_UNA_JSON,
        payload,
    ))
}

/// Decodes an SV2 extension `0x5343` (`msg_type = 0`) frame into a [`UnaMessage`].
pub fn decode_una_message(frame: &Sv2Frame) -> Result<UnaMessage, WireError> {
    if frame.extension_type != EXTENSION_UNA_SCRYPT_BTC || frame.msg_type != MSG_UNA_JSON {
        return Err(WireError::UnexpectedFrame {
            expected_extension: EXTENSION_UNA_SCRYPT_BTC,
            expected_msg_type: MSG_UNA_JSON,
            actual_extension: frame.extension_type,
            actual_msg_type: frame.msg_type,
        });
    }
    serde_json::from_slice(&frame.payload).map_err(|e| WireError::Json(e.to_string()))
}
