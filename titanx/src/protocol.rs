// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, authenticated control protocol between the GeDefense app (client)
//! and the Titan X lab daemon over a private filesystem Unix domain socket.
//!
//! # Boundary rules
//!
//! * Fixed magic (`TXV1`) and version (`1`). No negotiation, no downgrade.
//! * Hard frame cap: **65 536 bytes total** (header + payload + MAC); the
//!   payload length is validated *before* any allocation.
//! * Handshake frame carries the 32-byte control token and the 32-byte caller
//!   identity pin. Afterwards both sides derive a session key
//!   `HMAC-SHA-256(token, "titanx-session-v1" || client_nonce || server_nonce)`
//!   and every further frame carries a truncated 128-bit HMAC-SHA-256.
//! * Strict message allowlist: typed requests only, no command strings, no
//!   file paths, no PIDs or UIDs outside validated numeric fields, and no
//!   shell/argv passthrough of any kind.
//! * Unknown message kinds, unknown flag bits, trailing bytes, wrong lengths
//!   and MAC failures close the connection. Nothing is "best effort".
//!
//! This module is transport-only and fully portable so that it can be tested
//! on a non-Android host. Linux/Android FFI (peer credentials, socket setup)
//! lives in `platform.rs`; command semantics live in `main.rs`.

use std::fmt;
use std::io::{self, Read, Write};

use crate::crypto;

/// Fixed protocol magic.
pub const MAGIC: [u8; 4] = *b"TXV1";
/// Fixed protocol version.
pub const VERSION: u16 = 1;
/// Hard total frame cap (header + payload + MAC).
pub const MAX_FRAME_BYTES: usize = 65_536;
/// Fixed header size.
pub const FRAME_HEADER_BYTES: usize = 20;
/// Truncated HMAC length.
pub const MAC_BYTES: usize = 16;
/// Maximum payload for one frame.
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - FRAME_HEADER_BYTES - MAC_BYTES;
/// Maximum findings carried by one scan response.
pub const MAX_WIRE_FINDINGS: usize = 256;
/// Maximum path bytes carried per wire finding.
pub const MAX_WIRE_FINDING_PATH: usize = 128;
/// Maximum egress rules carried by one plan request.
pub const MAX_WIRE_RULES: usize = 64;

const SESSION_KEY_LABEL: &[u8] = b"titanx-session-v1";

/// Typed message kinds. There is intentionally no "raw"/"exec"/"shell" kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Hello,
    HelloAck,
    StatusRequest,
    StatusResponse,
    ArmRequest,
    ScanRequest,
    ScanResponse,
    EgressPlanRequest,
    EgressPlanResponse,
    StopRequest,
    StopResponse,
    WitnessStatusRequest,
    WitnessStatusResponse,
    ShutdownRequest,
    ShutdownResponse,
    ErrorResponse,
}

impl MessageKind {
    /// Wire value.
    pub fn as_u8(self) -> u8 {
        match self {
            MessageKind::Hello => 1,
            MessageKind::HelloAck => 2,
            MessageKind::StatusRequest => 3,
            MessageKind::StatusResponse => 4,
            MessageKind::ArmRequest => 5,
            MessageKind::ScanRequest => 6,
            MessageKind::ScanResponse => 7,
            MessageKind::EgressPlanRequest => 8,
            MessageKind::EgressPlanResponse => 9,
            MessageKind::StopRequest => 10,
            MessageKind::StopResponse => 11,
            MessageKind::WitnessStatusRequest => 12,
            MessageKind::WitnessStatusResponse => 13,
            MessageKind::ShutdownRequest => 14,
            MessageKind::ShutdownResponse => 15,
            MessageKind::ErrorResponse => 16,
        }
    }

    /// Parse a wire value; unknown values are rejected (no generic dispatch).
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => MessageKind::Hello,
            2 => MessageKind::HelloAck,
            3 => MessageKind::StatusRequest,
            4 => MessageKind::StatusResponse,
            5 => MessageKind::ArmRequest,
            6 => MessageKind::ScanRequest,
            7 => MessageKind::ScanResponse,
            8 => MessageKind::EgressPlanRequest,
            9 => MessageKind::EgressPlanResponse,
            10 => MessageKind::StopRequest,
            11 => MessageKind::StopResponse,
            12 => MessageKind::WitnessStatusRequest,
            13 => MessageKind::WitnessStatusResponse,
            14 => MessageKind::ShutdownRequest,
            15 => MessageKind::ShutdownResponse,
            16 => MessageKind::ErrorResponse,
            _ => return None,
        })
    }

    /// Handshake frames are unauthenticated at the frame layer (the HELLO
    /// payload carries the token); all other kinds require a session MAC.
    pub fn is_handshake(self) -> bool {
        matches!(self, MessageKind::Hello | MessageKind::HelloAck)
    }
}

/// One decoded control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: MessageKind,
    pub session_id: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Build a frame. Payload size is validated by the encoder.
    pub fn new(kind: MessageKind, session_id: u64, payload: Vec<u8>) -> Self {
        Self {
            kind,
            session_id,
            payload,
        }
    }

    /// Encode a frame. `mac_key` is `None` only for the handshake frames.
    pub fn encode(&self, mac_key: Option<&[u8; 32]>) -> Result<Vec<u8>, ProtocolError> {
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        match (self.kind.is_handshake(), mac_key) {
            (true, None) | (false, Some(_)) => {}
            (true, Some(_)) => return Err(ProtocolError::HandshakeMacUnexpected),
            (false, None) => return Err(ProtocolError::SessionMacRequired),
        }
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| ProtocolError::FrameTooLarge)?;
        let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + self.payload.len() + MAC_BYTES);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.push(self.kind.as_u8());
        out.push(0); // flags: reserved, must be zero
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        let mac = match mac_key {
            Some(key) => {
                let full = crypto::hmac_sha256(key, &out);
                let mut truncated = [0u8; MAC_BYTES];
                truncated.copy_from_slice(&full[..MAC_BYTES]);
                truncated
            }
            None => [0u8; MAC_BYTES],
        };
        out.extend_from_slice(&mac);
        debug_assert!(out.len() <= MAX_FRAME_BYTES);
        Ok(out)
    }
}

/// Why a frame could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    BadMagic,
    UnsupportedVersion,
    UnknownMessageKind,
    ReservedFlagsSet,
    FrameTooLarge,
    MacInvalid,
    PlainFrameMacNotZero,
    HandshakeMacUnexpected,
    SessionMacRequired,
    MalformedPayload(&'static str),
    TrailingBytes,
    EmptyPayload,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::BadMagic => f.write_str("bad protocol magic"),
            ProtocolError::UnsupportedVersion => f.write_str("unsupported protocol version"),
            ProtocolError::UnknownMessageKind => f.write_str("unknown message kind"),
            ProtocolError::ReservedFlagsSet => f.write_str("reserved frame flags are set"),
            ProtocolError::FrameTooLarge => f.write_str("frame exceeds the 64 KiB budget"),
            ProtocolError::MacInvalid => f.write_str("frame MAC verification failed"),
            ProtocolError::PlainFrameMacNotZero => {
                f.write_str("handshake frame unexpectedly carries a MAC")
            }
            ProtocolError::HandshakeMacUnexpected => {
                f.write_str("handshake frame must not be MAC-authenticated")
            }
            ProtocolError::SessionMacRequired => f.write_str("session frame requires a MAC"),
            ProtocolError::MalformedPayload(reason) => write!(f, "malformed payload: {reason}"),
            ProtocolError::TrailingBytes => f.write_str("payload contains trailing bytes"),
            ProtocolError::EmptyPayload => f.write_str("payload is empty"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Frame read/write error.
#[derive(Debug)]
pub enum FrameIoError {
    Io(io::Error),
    Protocol(ProtocolError),
}

impl fmt::Display for FrameIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameIoError::Io(error) => write!(f, "control socket I/O error: {error}"),
            FrameIoError::Protocol(error) => write!(f, "control protocol error: {error}"),
        }
    }
}

impl std::error::Error for FrameIoError {}

impl From<io::Error> for FrameIoError {
    fn from(error: io::Error) -> Self {
        FrameIoError::Io(error)
    }
}

impl From<ProtocolError> for FrameIoError {
    fn from(error: ProtocolError) -> Self {
        FrameIoError::Protocol(error)
    }
}

/// Write one frame. `mac_key` must be `None` only for handshake frames.
pub fn write_frame<W: Write>(
    writer: &mut W,
    frame: &Frame,
    mac_key: Option<&[u8; 32]>,
) -> Result<(), FrameIoError> {
    let encoded = frame.encode(mac_key)?;
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// Read one frame. Returns `Ok(None)` on a clean EOF at a frame boundary.
///
/// The payload length from the header is validated against
/// [`MAX_PAYLOAD_BYTES`] before the payload buffer is allocated.
pub fn read_frame<R: Read>(
    reader: &mut R,
    mac_key: Option<&[u8; 32]>,
) -> Result<Option<Frame>, FrameIoError> {
    let Some(header) = read_header(reader)? else {
        return Ok(None);
    };
    if header[0..4] != MAGIC {
        return Err(ProtocolError::BadMagic.into());
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    if version != VERSION {
        return Err(ProtocolError::UnsupportedVersion.into());
    }
    let kind = MessageKind::from_u8(header[6]).ok_or(ProtocolError::UnknownMessageKind)?;
    if header[7] != 0 {
        return Err(ProtocolError::ReservedFlagsSet.into());
    }
    let session_id = u64::from_be_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let payload_len = u32::from_be_bytes([header[16], header[17], header[18], header[19]]) as usize;
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge.into());
    }
    match (kind.is_handshake(), mac_key) {
        (true, None) | (false, Some(_)) => {}
        (true, Some(_)) => return Err(ProtocolError::HandshakeMacUnexpected.into()),
        (false, None) => return Err(ProtocolError::SessionMacRequired.into()),
    }

    let mut payload = vec![0u8; payload_len];
    read_exact_std(reader, &mut payload)?;
    let mut mac = [0u8; MAC_BYTES];
    read_exact_std(reader, &mut mac)?;

    match mac_key {
        Some(key) => {
            let mut signed = Vec::with_capacity(FRAME_HEADER_BYTES + payload_len);
            signed.extend_from_slice(&header);
            signed.extend_from_slice(&payload);
            let expected = crypto::hmac_sha256(key, &signed);
            if !crypto::ct_eq(&expected[..MAC_BYTES], &mac) {
                return Err(ProtocolError::MacInvalid.into());
            }
        }
        None => {
            if mac.iter().any(|byte| *byte != 0) {
                return Err(ProtocolError::PlainFrameMacNotZero.into());
            }
        }
    }

    Ok(Some(Frame::new(kind, session_id, payload)))
}

fn read_header<R: Read>(reader: &mut R) -> io::Result<Option<[u8; FRAME_HEADER_BYTES]>> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    let mut filled = 0usize;
    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated control frame header",
                ));
            }
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(Some(header))
}

fn read_exact_std<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated control frame body",
                ));
            }
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Derive the per-connection session key. The token never crosses the socket
/// again after the handshake.
pub fn derive_session_key(
    token: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut message = Vec::with_capacity(SESSION_KEY_LABEL.len() + 64);
    message.extend_from_slice(SESSION_KEY_LABEL);
    message.extend_from_slice(client_nonce);
    message.extend_from_slice(server_nonce);
    crypto::hmac_sha256(token, &message)
}

// ---------------------------------------------------------------------------
// Message payloads
// ---------------------------------------------------------------------------

/// Capability level reported by the daemon. Full is intentionally never
/// reported by this lab module (process-to-socket attribution is not shipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Unavailable,
    Minimal,
    Partial,
    Full,
}

impl Capability {
    pub fn as_u8(self) -> u8 {
        match self {
            Capability::Unavailable => 0,
            Capability::Minimal => 1,
            Capability::Partial => 2,
            Capability::Full => 3,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        Ok(match value {
            0 => Capability::Unavailable,
            1 => Capability::Minimal,
            2 => Capability::Partial,
            3 => Capability::Full,
            _ => return Err(ProtocolError::MalformedPayload("unknown capability level")),
        })
    }
}

/// Witness state code in status responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessStateCode {
    Unknown,
    Clean,
    Divergent,
    Unavailable,
    Stale,
    Rollback,
    BadMac,
    Missing,
}

impl WitnessStateCode {
    pub fn as_u8(self) -> u8 {
        match self {
            WitnessStateCode::Unknown => 0,
            WitnessStateCode::Clean => 1,
            WitnessStateCode::Divergent => 2,
            WitnessStateCode::Unavailable => 3,
            WitnessStateCode::Stale => 4,
            WitnessStateCode::Rollback => 5,
            WitnessStateCode::BadMac => 6,
            WitnessStateCode::Missing => 7,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        Ok(match value {
            0 => WitnessStateCode::Unknown,
            1 => WitnessStateCode::Clean,
            2 => WitnessStateCode::Divergent,
            3 => WitnessStateCode::Unavailable,
            4 => WitnessStateCode::Stale,
            5 => WitnessStateCode::Rollback,
            6 => WitnessStateCode::BadMac,
            7 => WitnessStateCode::Missing,
            _ => return Err(ProtocolError::MalformedPayload("unknown witness state")),
        })
    }
}

/// Client HELLO payload: token + caller pin + client nonce.
#[derive(Debug, Clone)]
pub struct Hello {
    pub token: [u8; 32],
    pub caller_pin_sha256: [u8; 32],
    pub client_nonce: [u8; 32],
}

impl Hello {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 96;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.caller_pin_sha256);
        out.extend_from_slice(&self.client_nonce);
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "HELLO must be exactly 96 bytes",
            ));
        }
        let mut token = [0u8; 32];
        let mut caller_pin_sha256 = [0u8; 32];
        let mut client_nonce = [0u8; 32];
        token.copy_from_slice(&payload[0..32]);
        caller_pin_sha256.copy_from_slice(&payload[32..64]);
        client_nonce.copy_from_slice(&payload[64..96]);
        Ok(Self {
            token,
            caller_pin_sha256,
            client_nonce,
        })
    }
}

/// Server HELLO_ACK payload.
#[derive(Debug, Clone)]
pub struct HelloAck {
    pub server_nonce: [u8; 32],
    pub capability: Capability,
    pub max_frame_bytes: u32,
}

impl HelloAck {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 40;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.server_nonce);
        out.push(self.capability.as_u8());
        out.extend_from_slice(&self.max_frame_bytes.to_be_bytes());
        out.extend_from_slice(&[0u8; 3]); // reserved, must be zero
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "HELLO_ACK must be exactly 40 bytes",
            ));
        }
        let mut server_nonce = [0u8; 32];
        server_nonce.copy_from_slice(&payload[0..32]);
        let capability = Capability::from_u8(payload[32])?;
        let max_frame_bytes =
            u32::from_be_bytes([payload[33], payload[34], payload[35], payload[36]]);
        if payload[37..40] != [0u8; 3] {
            return Err(ProtocolError::MalformedPayload(
                "HELLO_ACK reserved bytes are set",
            ));
        }
        if max_frame_bytes != MAX_FRAME_BYTES as u32 {
            return Err(ProtocolError::MalformedPayload("unexpected frame budget"));
        }
        Ok(Self {
            server_nonce,
            capability,
            max_frame_bytes,
        })
    }
}

/// Control-plane status snapshot.
#[derive(Debug, Clone)]
pub struct StatusResponse {
    pub enabled: bool,
    pub armed: bool,
    pub root: bool,
    pub witness: WitnessStateCode,
    pub capability: Capability,
    pub findings: u16,
    pub egress_rules: u16,
    pub daemon_pid: u32,
    pub uptime_s: u32,
    pub blindspot: bool,
}

impl StatusResponse {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 18;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(u8::from(self.enabled));
        out.push(u8::from(self.armed));
        out.push(u8::from(self.root));
        out.push(self.witness.as_u8());
        out.push(self.capability.as_u8());
        out.extend_from_slice(&self.findings.to_be_bytes());
        out.extend_from_slice(&self.egress_rules.to_be_bytes());
        out.extend_from_slice(&self.daemon_pid.to_be_bytes());
        out.extend_from_slice(&self.uptime_s.to_be_bytes());
        out.push(u8::from(self.blindspot));
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "status must be exactly 18 bytes",
            ));
        }
        Ok(Self {
            enabled: parse_bool_byte(payload[0])?,
            armed: parse_bool_byte(payload[1])?,
            root: parse_bool_byte(payload[2])?,
            witness: WitnessStateCode::from_u8(payload[3])?,
            capability: Capability::from_u8(payload[4])?,
            findings: u16::from_be_bytes([payload[5], payload[6]]),
            egress_rules: u16::from_be_bytes([payload[7], payload[8]]),
            daemon_pid: u32::from_be_bytes([payload[9], payload[10], payload[11], payload[12]]),
            uptime_s: u32::from_be_bytes([payload[13], payload[14], payload[15], payload[16]]),
            blindspot: parse_bool_byte(payload[17])?,
        })
    }
}

fn parse_bool_byte(value: u8) -> Result<bool, ProtocolError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError::MalformedPayload("boolean must be 0 or 1")),
    }
}

/// Client arming request: proves possession of the root-only arming token.
#[derive(Debug, Clone)]
pub struct ArmRequest {
    pub arming_token: [u8; 32],
}

impl ArmRequest {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 32;

    pub fn encode(&self) -> Vec<u8> {
        self.arming_token.to_vec()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "arm request must be 32 bytes",
            ));
        }
        let mut arming_token = [0u8; 32];
        arming_token.copy_from_slice(payload);
        Ok(Self { arming_token })
    }
}

/// Scan request bounds. Zero means "use daemon config"; nonzero values are
/// clamped by the daemon and can never exceed config limits.
#[derive(Debug, Clone, Copy)]
pub struct ScanRequest {
    pub max_pids: u16,
    pub max_lines_per_pid: u16,
    pub max_bytes_per_pid: u32,
}

impl ScanRequest {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 8;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.max_pids.to_be_bytes());
        out.extend_from_slice(&self.max_lines_per_pid.to_be_bytes());
        out.extend_from_slice(&self.max_bytes_per_pid.to_be_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "scan request must be 8 bytes",
            ));
        }
        Ok(Self {
            max_pids: u16::from_be_bytes([payload[0], payload[1]]),
            max_lines_per_pid: u16::from_be_bytes([payload[2], payload[3]]),
            max_bytes_per_pid: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        })
    }
}

/// One wire finding. Paths are informational only and never used as paths for
/// actions or file access.
#[derive(Debug, Clone)]
pub struct WireFinding {
    pub pid: u32,
    pub start: u64,
    pub end: u64,
    pub kind: u8,
    pub path: Vec<u8>,
}

/// Scan response.
#[derive(Debug, Clone)]
pub struct ScanResponse {
    pub truncated: bool,
    pub processes_scanned: u16,
    pub total_findings: u16,
    pub findings: Vec<WireFinding>,
}

impl ScanResponse {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.findings.len() > MAX_WIRE_FINDINGS {
            return Err(ProtocolError::MalformedPayload("too many findings"));
        }
        let mut out = Vec::with_capacity(8 + self.findings.len() * 32);
        out.push(u8::from(self.truncated));
        out.extend_from_slice(&self.processes_scanned.to_be_bytes());
        out.extend_from_slice(&self.total_findings.to_be_bytes());
        let count = u16::try_from(self.findings.len())
            .map_err(|_| ProtocolError::MalformedPayload("too many findings"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for finding in &self.findings {
            if finding.path.len() > MAX_WIRE_FINDING_PATH {
                return Err(ProtocolError::MalformedPayload("finding path is too long"));
            }
            out.extend_from_slice(&finding.pid.to_be_bytes());
            out.extend_from_slice(&finding.start.to_be_bytes());
            out.extend_from_slice(&finding.end.to_be_bytes());
            out.push(finding.kind);
            out.push(
                u8::try_from(finding.path.len())
                    .map_err(|_| ProtocolError::MalformedPayload("finding path length overflow"))?,
            );
            out.extend_from_slice(&finding.path);
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(payload);
        let truncated = parse_bool_byte(reader.u8()?)?;
        let processes_scanned = reader.u16()?;
        let total_findings = reader.u16()?;
        let count = reader.u16()? as usize;
        if count > MAX_WIRE_FINDINGS {
            return Err(ProtocolError::MalformedPayload("too many findings"));
        }
        let mut findings = Vec::with_capacity(count);
        for _ in 0..count {
            let pid = reader.u32()?;
            let start = reader.u64()?;
            let end = reader.u64()?;
            let kind = reader.u8()?;
            let path_len = reader.u8()? as usize;
            if path_len > MAX_WIRE_FINDING_PATH {
                return Err(ProtocolError::MalformedPayload("finding path is too long"));
            }
            let path = reader.bytes(path_len)?.to_vec();
            findings.push(WireFinding {
                pid,
                start,
                end,
                kind,
                path,
            });
        }
        reader.finish()?;
        Ok(Self {
            truncated,
            processes_scanned,
            total_findings,
            findings,
        })
    }
}

/// One declarative UID egress rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireUidRule {
    pub uid: u32,
    pub verdict: u8, // 0 = allow, 1 = block
}

/// Declarative egress plan request.
#[derive(Debug, Clone)]
pub struct EgressPlanRequest {
    pub dry_run: bool,
    pub rules: Vec<WireUidRule>,
}

impl EgressPlanRequest {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.rules.is_empty() || self.rules.len() > MAX_WIRE_RULES {
            return Err(ProtocolError::MalformedPayload("rule count out of range"));
        }
        let mut out = Vec::with_capacity(2 + self.rules.len() * 5);
        out.push(u8::from(self.dry_run));
        out.push(
            u8::try_from(self.rules.len())
                .map_err(|_| ProtocolError::MalformedPayload("rule count overflow"))?,
        );
        for rule in &self.rules {
            out.extend_from_slice(&rule.uid.to_be_bytes());
            out.push(rule.verdict);
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(payload);
        let dry_run = parse_bool_byte(reader.u8()?)?;
        let count = reader.u8()? as usize;
        if count == 0 || count > MAX_WIRE_RULES {
            return Err(ProtocolError::MalformedPayload("rule count out of range"));
        }
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            let uid = reader.u32()?;
            let verdict = reader.u8()?;
            if verdict > 1 {
                return Err(ProtocolError::MalformedPayload("verdict must be 0 or 1"));
            }
            rules.push(WireUidRule { uid, verdict });
        }
        reader.finish()?;
        Ok(Self { dry_run, rules })
    }
}

/// Result of a declarative egress plan.
#[derive(Debug, Clone)]
pub struct EgressPlanResponse {
    pub rendered_sha256: [u8; 32],
    pub applied: bool,
    pub dry_run: bool,
    pub rule_count: u16,
    pub error_code: u16,
}

impl EgressPlanResponse {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 37;
    /// Error code: no error.
    pub const ERROR_NONE: u16 = 0;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.rendered_sha256);
        out.push(u8::from(self.applied) | (u8::from(self.dry_run) << 1));
        out.extend_from_slice(&self.rule_count.to_be_bytes());
        out.extend_from_slice(&self.error_code.to_be_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "egress result must be 37 bytes",
            ));
        }
        let mut rendered_sha256 = [0u8; 32];
        rendered_sha256.copy_from_slice(&payload[0..32]);
        let flags = payload[32];
        if flags & !0b11 != 0 {
            return Err(ProtocolError::MalformedPayload(
                "unknown egress result flags",
            ));
        }
        Ok(Self {
            rendered_sha256,
            applied: flags & 0b01 != 0,
            dry_run: flags & 0b10 != 0,
            rule_count: u16::from_be_bytes([payload[33], payload[34]]),
            error_code: u16::from_be_bytes([payload[35], payload[36]]),
        })
    }
}

/// SIGSTOP containment request. `operator_ack` is an HMAC over the target PID
/// produced after an explicit operator confirmation; it is not a password.
#[derive(Debug, Clone)]
pub struct StopRequest {
    pub pid: u32,
    pub operator_ack: [u8; 32],
}

impl StopRequest {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 36;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.pid.to_be_bytes());
        out.extend_from_slice(&self.operator_ack);
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "stop request must be 36 bytes",
            ));
        }
        let mut operator_ack = [0u8; 32];
        operator_ack.copy_from_slice(&payload[4..36]);
        Ok(Self {
            pid: u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
            operator_ack,
        })
    }
}

/// SIGSTOP response decision codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopDecisionCode {
    Denied,
    AllowedDryRun,
    Stopped,
}

impl StopDecisionCode {
    pub fn as_u8(self) -> u8 {
        match self {
            StopDecisionCode::Denied => 0,
            StopDecisionCode::AllowedDryRun => 1,
            StopDecisionCode::Stopped => 2,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        Ok(match value {
            0 => StopDecisionCode::Denied,
            1 => StopDecisionCode::AllowedDryRun,
            2 => StopDecisionCode::Stopped,
            _ => return Err(ProtocolError::MalformedPayload("unknown stop decision")),
        })
    }
}

/// SIGSTOP response.
#[derive(Debug, Clone, Copy)]
pub struct StopResponse {
    pub decision: StopDecisionCode,
    pub reason: u8,
}

impl StopResponse {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 2;

    pub fn encode(&self) -> Vec<u8> {
        vec![self.decision.as_u8(), self.reason]
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "stop response must be 2 bytes",
            ));
        }
        Ok(Self {
            decision: StopDecisionCode::from_u8(payload[0])?,
            reason: payload[1],
        })
    }
}

/// Witness status response.
#[derive(Debug, Clone)]
pub struct WitnessStatusResponse {
    pub sequence: u64,
    pub generated_at_unix_ms: i64,
    pub clean: bool,
    pub blindspot: bool,
    pub view_a_sha256: [u8; 32],
    pub view_b_sha256: [u8; 32],
}

impl WitnessStatusResponse {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 82;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.generated_at_unix_ms.to_be_bytes());
        out.push(u8::from(self.clean));
        out.push(u8::from(self.blindspot));
        out.extend_from_slice(&self.view_a_sha256);
        out.extend_from_slice(&self.view_b_sha256);
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "witness status must be 82 bytes",
            ));
        }
        let mut view_a_sha256 = [0u8; 32];
        let mut view_b_sha256 = [0u8; 32];
        view_a_sha256.copy_from_slice(&payload[18..50]);
        view_b_sha256.copy_from_slice(&payload[50..82]);
        Ok(Self {
            sequence: u64::from_be_bytes(payload[0..8].try_into().unwrap_or_default()),
            generated_at_unix_ms: i64::from_be_bytes(payload[8..16].try_into().unwrap_or_default()),
            clean: parse_bool_byte(payload[16])?,
            blindspot: parse_bool_byte(payload[17])?,
            view_a_sha256,
            view_b_sha256,
        })
    }
}

/// Error response with a stable numeric code and no free-form text.
#[derive(Debug, Clone, Copy)]
pub struct ErrorResponse {
    pub code: u16,
}

impl ErrorResponse {
    /// Fixed encoded length.
    pub const ENCODED_LEN: usize = 2;

    pub fn encode(&self) -> Vec<u8> {
        self.code.to_be_bytes().to_vec()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::ENCODED_LEN {
            return Err(ProtocolError::MalformedPayload(
                "error response must be 2 bytes",
            ));
        }
        Ok(Self {
            code: u16::from_be_bytes([payload[0], payload[1]]),
        })
    }
}

/// Stable error codes used in [`ErrorResponse`].
pub mod error_code {
    pub const PROTOCOL: u16 = 1;
    pub const NOT_ARMED: u16 = 2;
    pub const WITNESS: u16 = 3;
    pub const POLICY: u16 = 4;
    pub const INVALID: u16 = 5;
    pub const IO: u16 = 6;
    pub const UNSUPPORTED: u16 = 7;
}

/// Small bounded cursor for strict payload decoding.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or(ProtocolError::MalformedPayload("payload is truncated"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.bytes(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        if self.remaining() < len {
            return Err(ProtocolError::MalformedPayload("payload is truncated"));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn finish(self) -> Result<(), ProtocolError> {
        if self.pos != self.data.len() {
            return Err(ProtocolError::TrailingBytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn key() -> [u8; 32] {
        [0x33u8; 32]
    }

    fn frame(kind: MessageKind, payload: &[u8]) -> Frame {
        Frame::new(kind, 7, payload.to_vec())
    }

    #[test]
    fn plain_handshake_roundtrip() {
        let original = frame(MessageKind::Hello, &[0x11u8; Hello::ENCODED_LEN]);
        let encoded = original.encode(None).unwrap();
        assert_eq!(encoded.len(), FRAME_HEADER_BYTES + 96 + MAC_BYTES);
        let mut cursor = Cursor::new(encoded);
        let decoded = read_frame(&mut cursor, None).unwrap().unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn authed_frame_roundtrip() {
        let original = frame(MessageKind::StatusRequest, &[]);
        let encoded = original.encode(Some(&key())).unwrap();
        let mut cursor = Cursor::new(encoded);
        let decoded = read_frame(&mut cursor, Some(&key())).unwrap().unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn clean_eof_is_distinguished_from_truncation() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(read_frame(&mut empty, None).unwrap().is_none());

        let mut partial = Cursor::new(vec![b'T', b'X']);
        assert!(matches!(
            read_frame(&mut partial, None),
            Err(FrameIoError::Io(_))
        ));
    }

    #[test]
    fn rejects_bad_magic_version_flags_and_unknown_kind() {
        let good = frame(MessageKind::Hello, &[]).encode(None).unwrap();

        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            read_frame(&mut Cursor::new(bad_magic), None),
            Err(FrameIoError::Protocol(ProtocolError::BadMagic))
        ));

        let mut bad_version = good.clone();
        bad_version[5] = 2;
        assert!(matches!(
            read_frame(&mut Cursor::new(bad_version), None),
            Err(FrameIoError::Protocol(ProtocolError::UnsupportedVersion))
        ));

        let mut bad_flags = good.clone();
        bad_flags[7] = 1;
        assert!(matches!(
            read_frame(&mut Cursor::new(bad_flags), None),
            Err(FrameIoError::Protocol(ProtocolError::ReservedFlagsSet))
        ));

        let mut unknown_kind = good;
        unknown_kind[6] = 200;
        assert!(matches!(
            read_frame(&mut Cursor::new(unknown_kind), None),
            Err(FrameIoError::Protocol(ProtocolError::UnknownMessageKind))
        ));
    }

    #[test]
    fn rejects_oversized_payload_before_allocation() {
        // Header with payload_len = MAX_PAYLOAD_BYTES + 1, no body at all.
        let mut header = Vec::new();
        header.extend_from_slice(&MAGIC);
        header.extend_from_slice(&VERSION.to_be_bytes());
        header.push(MessageKind::Hello.as_u8());
        header.push(0);
        header.extend_from_slice(&0u64.to_be_bytes());
        header.extend_from_slice(&((MAX_PAYLOAD_BYTES + 1) as u32).to_be_bytes());
        assert!(matches!(
            read_frame(&mut Cursor::new(header), None),
            Err(FrameIoError::Protocol(ProtocolError::FrameTooLarge))
        ));

        let maximum = vec![0u8; MAX_PAYLOAD_BYTES];
        assert!(
            frame(MessageKind::StatusRequest, &maximum)
                .encode(Some(&key()))
                .is_ok()
        );
        let too_large = vec![0u8; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            frame(MessageKind::StatusRequest, &too_large).encode(Some(&key())),
            Err(ProtocolError::FrameTooLarge)
        );
    }

    #[test]
    fn rejects_mac_failures() {
        let encoded = frame(MessageKind::StatusRequest, &[1, 2, 3])
            .encode(Some(&key()))
            .unwrap();

        let mut cursor = Cursor::new(encoded.clone());
        assert!(matches!(
            read_frame(&mut cursor, Some(&[0x44u8; 32])),
            Err(FrameIoError::Protocol(ProtocolError::MacInvalid))
        ));

        // A MAC-authenticated frame must not be accepted as plain.
        let mut cursor = Cursor::new(encoded.clone());
        assert!(matches!(
            read_frame(&mut cursor, None),
            Err(FrameIoError::Protocol(ProtocolError::SessionMacRequired))
        ));

        // Plain frame with a forged MAC is rejected.
        let mut tampered = encoded;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            read_frame(&mut Cursor::new(tampered), Some(&key())),
            Err(FrameIoError::Protocol(ProtocolError::MacInvalid))
        ));
    }

    #[test]
    fn handshake_mac_rules_are_enforced() {
        assert_eq!(
            frame(MessageKind::Hello, &[]).encode(Some(&key())),
            Err(ProtocolError::HandshakeMacUnexpected)
        );
        assert_eq!(
            frame(MessageKind::StatusRequest, &[]).encode(None),
            Err(ProtocolError::SessionMacRequired)
        );
    }

    #[test]
    fn hello_codec() {
        let hello = Hello {
            token: [1u8; 32],
            caller_pin_sha256: [2u8; 32],
            client_nonce: [3u8; 32],
        };
        let decoded = Hello::decode(&hello.encode()).unwrap();
        assert_eq!(decoded.token, hello.token);
        assert_eq!(decoded.caller_pin_sha256, hello.caller_pin_sha256);
        assert_eq!(decoded.client_nonce, hello.client_nonce);
        assert!(Hello::decode(&[0u8; 95]).is_err());
        assert!(Hello::decode(&[0u8; 97]).is_err());
    }

    #[test]
    fn hello_ack_codec() {
        let ack = HelloAck {
            server_nonce: [4u8; 32],
            capability: Capability::Partial,
            max_frame_bytes: MAX_FRAME_BYTES as u32,
        };
        let decoded = HelloAck::decode(&ack.encode()).unwrap();
        assert_eq!(decoded.server_nonce, ack.server_nonce);
        assert_eq!(decoded.capability, Capability::Partial);
        let mut bad = ack.encode();
        bad[37] = 1;
        assert!(HelloAck::decode(&bad).is_err());
    }

    #[test]
    fn status_codec() {
        let status = StatusResponse {
            enabled: true,
            armed: false,
            root: true,
            witness: WitnessStateCode::Clean,
            capability: Capability::Minimal,
            findings: 3,
            egress_rules: 2,
            daemon_pid: 4242,
            uptime_s: 99,
            blindspot: false,
        };
        let decoded = StatusResponse::decode(&status.encode()).unwrap();
        assert_eq!(decoded.daemon_pid, 4242);
        assert_eq!(decoded.uptime_s, 99);
        assert_eq!(decoded.findings, 3);
        assert_eq!(decoded.witness, WitnessStateCode::Clean);
        assert!(StatusResponse::decode(&[0u8; 17]).is_err());
    }

    #[test]
    fn scan_codec_bounds() {
        let findings = vec![
            WireFinding {
                pid: 101,
                start: 0x1000,
                end: 0x2000,
                kind: 1,
                path: b"memfd:test".to_vec(),
            },
            WireFinding {
                pid: 202,
                start: 0x3000,
                end: 0x4000,
                kind: 3,
                path: Vec::new(),
            },
        ];
        let response = ScanResponse {
            truncated: true,
            processes_scanned: 500,
            total_findings: 2,
            findings,
        };
        let decoded = ScanResponse::decode(&response.encode().unwrap()).unwrap();
        assert_eq!(decoded.total_findings, 2);
        assert_eq!(decoded.findings.len(), 2);
        assert_eq!(decoded.findings[0].path, b"memfd:test");

        let too_long = ScanResponse {
            truncated: false,
            processes_scanned: 1,
            total_findings: 1,
            findings: vec![WireFinding {
                pid: 1,
                start: 0,
                end: 1,
                kind: 0,
                path: vec![b'a'; MAX_WIRE_FINDING_PATH + 1],
            }],
        };
        assert!(too_long.encode().is_err());
    }

    #[test]
    fn egress_plan_codec_and_validation() {
        let plan = EgressPlanRequest {
            dry_run: true,
            rules: vec![
                WireUidRule {
                    uid: 10123,
                    verdict: 1,
                },
                WireUidRule {
                    uid: 10124,
                    verdict: 0,
                },
            ],
        };
        let decoded = EgressPlanRequest::decode(&plan.encode().unwrap()).unwrap();
        assert!(decoded.dry_run);
        assert_eq!(decoded.rules.len(), 2);
        assert_eq!(decoded.rules[0].uid, 10123);

        let empty = EgressPlanRequest {
            dry_run: true,
            rules: Vec::new(),
        };
        assert!(empty.encode().is_err());
        assert!(EgressPlanRequest::decode(&[0u8, 0u8]).is_err());

        let mut bad = plan.encode().unwrap();
        bad[6] = 2; // first verdict byte is out of range
        assert!(EgressPlanRequest::decode(&bad).is_err());

        let result = EgressPlanResponse {
            rendered_sha256: [9u8; 32],
            applied: false,
            dry_run: true,
            rule_count: 2,
            error_code: EgressPlanResponse::ERROR_NONE,
        };
        let decoded = EgressPlanResponse::decode(&result.encode()).unwrap();
        assert!(decoded.dry_run);
        assert_eq!(decoded.rule_count, 2);
        assert_eq!(decoded.error_code, 0);
    }

    #[test]
    fn stop_and_witness_codecs() {
        let request = StopRequest {
            pid: 4321,
            operator_ack: [7u8; 32],
        };
        let decoded = StopRequest::decode(&request.encode()).unwrap();
        assert_eq!(decoded.pid, 4321);
        assert_eq!(decoded.operator_ack, [7u8; 32]);

        let response = StopResponse {
            decision: StopDecisionCode::AllowedDryRun,
            reason: 4,
        };
        let decoded = StopResponse::decode(&response.encode()).unwrap();
        assert_eq!(decoded.decision, StopDecisionCode::AllowedDryRun);
        assert_eq!(decoded.reason, 4);
        assert!(StopResponse::decode(&[9, 0]).is_err());

        let witness = WitnessStatusResponse {
            sequence: 42,
            generated_at_unix_ms: 1_765_300_000_000,
            clean: true,
            blindspot: false,
            view_a_sha256: [1u8; 32],
            view_b_sha256: [1u8; 32],
        };
        let decoded = WitnessStatusResponse::decode(&witness.encode()).unwrap();
        assert_eq!(decoded.sequence, 42);
        assert!(decoded.clean);
        assert_eq!(decoded.view_a_sha256, [1u8; 32]);
    }

    #[test]
    fn error_response_codec() {
        let error = ErrorResponse {
            code: error_code::WITNESS,
        };
        assert_eq!(ErrorResponse::decode(&error.encode()).unwrap().code, 3);
        assert!(ErrorResponse::decode(&[1, 2, 3]).is_err());
    }

    #[test]
    fn session_key_is_bound_to_all_inputs() {
        let token = [1u8; 32];
        let client = [2u8; 32];
        let server = [3u8; 32];
        let key = derive_session_key(&token, &client, &server);
        assert_ne!(key, derive_session_key(&[9u8; 32], &client, &server));
        assert_ne!(key, derive_session_key(&token, &[9u8; 32], &server));
        assert_ne!(key, derive_session_key(&token, &client, &[9u8; 32]));
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let encoded = frame(MessageKind::StatusRequest, &[])
            .encode(Some(&key()))
            .unwrap();
        let truncated = &encoded[..encoded.len() - 1];
        assert!(matches!(
            read_frame(&mut Cursor::new(truncated.to_vec()), Some(&key())),
            Err(FrameIoError::Io(_))
        ));
    }
}
