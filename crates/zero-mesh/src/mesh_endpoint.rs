//! Real UDP mesh endpoint for the Android client (T-MESH-07 follow-up).
//!
//! This module turns the in-process transport prototype into a loopback-first
//! UDP endpoint: a [`UdpCarrier`] implements [`DatagramIo`] over
//! `std::net::UdpSocket`, a [`MeshServer`] answers the ZMST handshake and JSON
//! RPCs, and a [`MeshClient`] drives the same protocol for tests and the
//! `zero-meshd` binary.
//!
//! ## Wire protocol
//!
//! Every datagram is the existing ZMST frame:
//!
//! ```text
//! magic "ZMST" (4) | version 1 (1) | kind (1) | stream_id u64 |
//! fragment_index u32 | total_fragments u32 | payload_len u16 |
//! payload | blake3 body hash truncated to 16 bytes
//! ```
//!
//! Kind `0` is data, `1` ack, `2` keepalive, `3` close, and `4` control. Data
//! and ack frames reuse [`crate::transport::StreamMux`] per RPC stream. A control
//! frame carries one JSON [`MeshControl`] value:
//!
//! ```json
//! {"type":"hello","device_id":"…","device_pubkey":"…","join_token":{"id":"…","secret_b64":"…"},"nonce":"…","protocol":1}
//! {"type":"welcome","device_id":"…","device_pubkey":"…","nonce":"…","protocol":1,"peer_id":"…"}
//! {"type":"denied","code":"pending","reason":"…","nonce":"…","protocol":1}
//! ```
//!
//! After the handshake an RPC is one stream id in each direction. The request
//! body is `{"id":<json>,"method":"…","params":<json>}` and the response body is
//! `{"id":<json>,"result":<json>}` or `{"id":<json>,"error":{"code":"…","message":"…"}}`.
//!
//! ## Security boundary
//!
//! The join token is single-use and the device still needs owner approval: a
//! valid token records a pending join and the server answers `denied` until the
//! owner approves. After approval a reconnect is welcomed. The transport is
//! **plaintext** until the mesh crypto from the ADR exists; the token is a
//! secret and a LAN-visible prototype must be treated accordingly. Binding a
//! non-loopback address is opt-in (`allow_non_loopback`), so the default is the
//! loopback interface for tests and the Android emulator bridge. No panic is
//! reachable from network input: malformed JSON, oversized fields, unknown
//! methods, and bad frames are typed errors or dropped datagrams.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::identity::{device_id_for, JoinPayload, JoinToken, KeyPair, Membership};
use crate::session::{Role, SessionCrypto, SessionSecrets};
use crate::transport::{
    // T-PUB-27: the data-frame kinds the carrier translates between.
    KIND_DATA, KIND_SECRET,
    decode_frame, encode_control, DatagramIo, Frame, PeerId, StreamConfig, StreamError, StreamMux,
    TransferStats, CONTROL_STREAM_ID, FRAME_HEADER_BYTES, HASH_BYTES, MAX_FRAGMENT_BYTES,
};

/// Protocol version in the control JSON (separate from the ZMST frame version).
pub const MESH_PROTOCOL: u16 = 1;

/// Default largest number of concurrently welcomed peers.
pub const DEFAULT_MAX_PEERS: usize = 64;

/// Largest number of concurrently welcomed peers.
pub const MAX_PEERS: usize = 1024;

/// Largest RPC request or response body, in bytes: 1 MiB.
pub const MAX_RPC_BYTES: usize = 1024 * 1024;

/// Largest number of completed request ids remembered per peer for duplicate
/// suppression.
pub const MAX_PROCESSED_STREAMS: usize = 4096;

/// Largest control JSON payload, in bytes.
pub const MAX_CONTROL_BYTES: usize = MAX_FRAGMENT_BYTES;

/// UDP receive buffer. A frame is bounded by [`MAX_FRAGMENT_BYTES`].
pub const MAX_DATAGRAM_BYTES: usize = 4096;

/// Default connect timeout, in milliseconds.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 3_000;

/// Default per-RPC timeout, in milliseconds.
pub const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;

/// Default handshake retry interval, in milliseconds.
pub const DEFAULT_RETRY_MS: u64 = 200;

/// Largest session listing.
pub const MAX_SESSIONS: usize = 1024;

/// Largest transcript read from one session file, in bytes.
pub const MAX_TRANSCRIPT_BYTES: usize = 4 * 1024 * 1024;

/// Largest transcript line count returned.
pub const MAX_TRANSCRIPT_LINES: usize = 10_000;

/// Largest prompt text accepted by the file handler, in bytes.
pub const MAX_PROMPT_BYTES: usize = 64 * 1024;

/// Largest shared artifact accepted by the file handler, in bytes.
pub const MAX_SHARE_BYTES: usize = 256 * 1024;

/// A mesh endpoint failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MeshError {
    /// The handshake or an RPC was refused.
    #[error("mesh denied: {0}")]
    Denied(String),
    /// A caller-supplied value or a peer's JSON was unusable.
    #[error("mesh invalid input: {0}")]
    Invalid(String),
    /// A peer, stream, payload, or buffer is above its bound.
    #[error("mesh limit exceeded: {0}")]
    Limit(String),
    /// A named session, artifact, or method does not exist.
    #[error("mesh not found: {0}")]
    NotFound(String),
    /// The handshake or an RPC ran out of time.
    #[error("mesh timed out: {0}")]
    Timeout(String),
    /// The local socket failed.
    #[error("mesh io failed: {0}")]
    Io(String),
    /// The method is not implemented by this handler.
    #[error("mesh method not supported: {0}")]
    Unsupported(String),
    /// A local invariant failed.
    #[error("mesh internal error: {0}")]
    Internal(String),
}

impl MeshError {
    /// The stable JSON error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Denied(_) => "denied",
            Self::Invalid(_) => "invalid",
            Self::Limit(_) => "limit",
            Self::NotFound(_) => "not_found",
            Self::Timeout(_) => "timeout",
            Self::Io(_) => "io",
            Self::Unsupported(_) => "unsupported_method",
            Self::Internal(_) => "internal",
        }
    }

    /// The message without the variant prefix.
    pub fn message(&self) -> String {
        match self {
            Self::Denied(message)
            | Self::Invalid(message)
            | Self::Limit(message)
            | Self::NotFound(message)
            | Self::Timeout(message)
            | Self::Io(message)
            | Self::Unsupported(message)
            | Self::Internal(message) => message.clone(),
        }
    }

    fn from_code(code: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        match code {
            "denied" => Self::Denied(message),
            "invalid" => Self::Invalid(message),
            "limit" => Self::Limit(message),
            "not_found" => Self::NotFound(message),
            "timeout" => Self::Timeout(message),
            "io" => Self::Io(message),
            "unsupported_method" => Self::Unsupported(message),
            _ => Self::Internal(message),
        }
    }
}

impl From<StreamError> for MeshError {
    fn from(error: StreamError) -> Self {
        match error {
            StreamError::Corrupt(message) => Self::Invalid(message),
            StreamError::Oversized(message) => Self::Limit(message),
            StreamError::Timeout(message) => Self::Timeout(message),
            StreamError::Invalid(message) => Self::Invalid(message),
            StreamError::Io(message) => Self::Io(message),
        }
    }
}

impl From<std::io::Error> for MeshError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// A JSON RPC request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    /// Caller-chosen correlation id, echoed in the response.
    pub id: Value,
    /// Method name.
    pub method: String,
    /// Method parameters; `null` when absent.
    #[serde(default)]
    pub params: Value,
}

/// A JSON RPC response: exactly one of `result` or `error`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// The request id.
    pub id: Value,
    /// Success value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Typed error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    fn error(id: Value, error: &MeshError) -> Self {
        Self {
            id,
            result: None,
            error: Some(RpcError {
                code: error.code().to_string(),
                message: error.message(),
            }),
        }
    }

    fn into_result(self) -> Result<Value, MeshError> {
        if let Some(error) = self.error {
            return Err(MeshError::from_code(&error.code, error.message));
        }
        self.result
            .ok_or_else(|| MeshError::Invalid("RPC response carries neither result nor error".into()))
    }
}

/// The JSON error object carried by [`RpcResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// Stable code, matching [`MeshError::code`].
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
}

/// The RPC surface the mesh server exposes.
pub trait MeshHandler: Send {
    /// Handle one method call. Unknown methods should return
    /// [`MeshError::Unsupported`].
    fn handle(&mut self, method: &str, params: &Value) -> Result<Value, MeshError>;
}

/// The handshake control JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum MeshControl {
    /// Client hello.
    Hello {
        /// The client device id (blake3 of its public key).
        device_id: String,
        /// The client public key, base64.
        device_pubkey: String,
        /// The join token material, when the device is not yet a member.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        join_token: Option<JoinPayload>,
        /// Client nonce, echoed by welcome/denied.
        nonce: String,
        /// Control protocol version.
        protocol: u16,
        /// The client's ephemeral X25519 public key, base64 (T-PUB-27). A
        /// hello without it pairs in plaintext; a hello with it expects the
        /// session key in the welcome's own ephemeral.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        eph_pub_b64: Option<String>,
    },
    /// Server welcome.
    Welcome {
        /// The server device id.
        device_id: String,
        /// The server public key, base64.
        device_pubkey: String,
        /// Echo of the client nonce.
        nonce: String,
        /// Control protocol version.
        protocol: u16,
        /// The server's peer id.
        peer_id: String,
        /// The server's ephemeral X25519 public key, base64. Present exactly
        /// when the hello carried one; both sides derive the session keys from
        /// the two ephemerals and the two device ids.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        eph_pub_b64: Option<String>,
    },
    /// Server refusal with a clear next step.
    Denied {
        /// Stable code (`pending`, `bad_token`, `no_token`, …).
        code: String,
        /// Human-readable reason.
        reason: String,
        /// Echo of the client nonce, or empty when unparseable.
        nonce: String,
        /// Control protocol version.
        protocol: u16,
        /// The server device id, for the client's diagnostics.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        /// The server public key, base64, for the client's diagnostics.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_pubkey: Option<String>,
    },
}

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshServerConfig {
    /// Control protocol version; must be [`MESH_PROTOCOL`].
    pub protocol: u16,
    /// Welcomed peer bound.
    pub max_peers: usize,
    /// Stream bounds for every peer mux.
    pub stream: StreamConfig,
    /// Peer idle timeout, in milliseconds.
    pub idle_timeout_ms: u64,
    /// Approve a pending join automatically (development only).
    pub auto_approve: bool,
}

impl Default for MeshServerConfig {
    fn default() -> Self {
        Self {
            protocol: MESH_PROTOCOL,
            max_peers: DEFAULT_MAX_PEERS,
            stream: StreamConfig::default(),
            idle_timeout_ms: DEFAULT_RPC_TIMEOUT_MS * 2,
            auto_approve: false,
        }
    }
}

impl MeshServerConfig {
    /// Validate every bound.
    pub fn validate(&self) -> Result<(), MeshError> {
        if self.protocol != MESH_PROTOCOL {
            return Err(MeshError::Invalid(format!(
                "control protocol {} is not {MESH_PROTOCOL}",
                self.protocol
            )));
        }
        if self.max_peers == 0 || self.max_peers > MAX_PEERS {
            return Err(MeshError::Limit(format!(
                "max_peers {} is outside 1..={MAX_PEERS}",
                self.max_peers
            )));
        }
        self.stream.validate()?;
        if self.idle_timeout_ms == 0 {
            return Err(MeshError::Invalid(
                "idle_timeout_ms must be positive".into(),
            ));
        }
        if self.idle_timeout_ms < self.stream.keepalive_interval_ms {
            return Err(MeshError::Invalid(
                "idle_timeout_ms must not be shorter than the keepalive interval".into(),
            ));
        }
        Ok(())
    }
}

/// Client configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshClientConfig {
    /// Control protocol version; must be [`MESH_PROTOCOL`].
    pub protocol: u16,
    /// Stream bounds.
    pub stream: StreamConfig,
    /// Handshake deadline, in milliseconds.
    pub connect_timeout_ms: u64,
    /// Per-RPC deadline, in milliseconds.
    pub rpc_timeout_ms: u64,
    /// Handshake retry interval, in milliseconds.
    pub retry_ms: u64,
}

impl Default for MeshClientConfig {
    fn default() -> Self {
        Self {
            protocol: MESH_PROTOCOL,
            stream: StreamConfig::default(),
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            rpc_timeout_ms: DEFAULT_RPC_TIMEOUT_MS,
            retry_ms: DEFAULT_RETRY_MS,
        }
    }
}

impl MeshClientConfig {
    /// Validate every bound.
    pub fn validate(&self) -> Result<(), MeshError> {
        if self.protocol != MESH_PROTOCOL {
            return Err(MeshError::Invalid(format!(
                "control protocol {} is not {MESH_PROTOCOL}",
                self.protocol
            )));
        }
        self.stream.validate()?;
        if self.connect_timeout_ms == 0 || self.rpc_timeout_ms == 0 || self.retry_ms == 0 {
            return Err(MeshError::Invalid(
                "timeouts and retry_ms must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// A small offer the host can put in a QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshOffer {
    /// The host bind address the client dials.
    pub host: String,
    /// The UDP port.
    pub port: u16,
    /// The host device id (peer id).
    pub peer_id: String,
    /// The single-use join payload (`zero-join:v1:<id>:<secret>`).
    pub join_payload: String,
    /// The host public key, base64.
    pub public_key_b64: String,
}

/// A welcomed peer, reported for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeer {
    /// UDP peer label.
    pub peer: String,
    /// Authenticated device id.
    pub device_id: String,
    /// Device public key, base64.
    pub public_key_b64: String,
    /// Last inbound datagram, in milliseconds since the epoch.
    pub last_seen_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn now_ms_i64() -> i64 {
    i64::try_from(now_ms()).unwrap_or(i64::MAX)
}

fn random_hex(bytes: usize) -> Result<String, MeshError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::getrandom(&mut buffer)
        .map_err(|error| MeshError::Internal(format!("cannot read random bytes: {error}")))?;
    Ok(buffer.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// A UDP datagram carrier implementing [`DatagramIo`].
///
/// The socket is non-blocking by default; [`Self::recv_timeout`] temporarily
/// switches to a blocking read with a timeout for tests and clients. Routing is
/// by [`PeerId`], so the transport layer never sees a socket address. A
/// non-loopback bind is refused unless `allow_non_loopback` is set, which is the
/// LAN pairing opt-in.
#[derive(Debug)]
pub struct UdpCarrier {
    socket: UdpSocket,
    routes: BTreeMap<PeerId, SocketAddr>,
    names: BTreeMap<SocketAddr, PeerId>,
    held: VecDeque<(PeerId, Vec<u8>)>,
    /// Per-peer session encryption (T-PUB-27). A peer with an entry sends and
    /// receives only encrypted data frames; peers without an entry (for
    /// example a client that did not offer an ephemeral) stay plaintext.
    sessions: BTreeMap<PeerId, PeerSession>,
    /// Frames dropped because their ciphertext failed authentication, their
    /// nonce failed the replay window, or their envelope was malformed.
    decryption_failures: u64,
    sends: u64,
    received: u64,
    dropped: u64,
    duplicated: u64,
    corrupted: u64,
    drop_every: u32,
    duplicate_every: u32,
    corrupt_every: u32,
    corrupt_once: bool,
    reorder_every: u32,
}

/// One peer's session state: the derived keys and which side of the handshake
/// this endpoint is. The Debug impl prints the role only — never key bytes.
struct PeerSession {
    crypto: SessionCrypto,
    role: Role,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession").field("role", &self.role).finish()
    }
}

impl UdpCarrier {
    /// Bind a UDP socket. A non-loopback address requires
    /// `allow_non_loopback`.
    pub fn bind(bind: SocketAddr, allow_non_loopback: bool) -> Result<Self, MeshError> {
        if !allow_non_loopback && !bind.ip().is_loopback() {
            return Err(MeshError::Denied(format!(
                "refusing to bind {bind}: only loopback is allowed unless LAN pairing is enabled"
            )));
        }
        let socket = UdpSocket::bind(bind)
            .map_err(|error| MeshError::Io(format!("cannot bind {bind}: {error}")))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| MeshError::Io(format!("cannot set non-blocking: {error}")))?;
        Ok(Self {
            socket,
            routes: BTreeMap::new(),
            names: BTreeMap::new(),
            held: VecDeque::new(),
            sessions: BTreeMap::new(),
            decryption_failures: 0,
            sends: 0,
            received: 0,
            dropped: 0,
            duplicated: 0,
            corrupted: 0,
            drop_every: 0,
            duplicate_every: 0,
            corrupt_every: 0,
            corrupt_once: false,
            reorder_every: 0,
        })
    }

    /// Install (or replace) the session for one peer. After this call every
    /// data frame to and from that peer is sealed with ChaCha20-Poly1305;
    /// handshake control frames and ack/keepalive/close metadata stay in the
    /// clear by design (see `crate::session`).
    pub fn set_session(&mut self, peer: &PeerId, crypto: SessionCrypto, role: Role) {
        self.sessions.insert(peer.clone(), PeerSession { crypto, role });
    }

    /// Whether a session key exists for this peer.
    pub fn session_active(&self, peer: &PeerId) -> bool {
        self.sessions.contains_key(peer)
    }

    /// Frames dropped at the crypto layer: failed tags, replayed nonces, or
    /// malformed envelopes. Retransmission makes drops transparent to the
    /// RPC layer; this counter is the honest signal that the wire was
    /// attacked or degraded.
    pub fn decryption_failures(&self) -> u64 {
        self.decryption_failures
    }

    /// Seal one outbound data frame into an encrypted frame. Returns the new
    /// frame bytes, or `None` when nothing should change (not a data frame, no
    /// session, or the seal failed — the caller drops the frame and the
    /// retransmission budget handles it).
    fn seal_frame(&mut self, peer: &PeerId, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < crate::transport::FRAME_HEADER_BYTES || frame[5] != KIND_DATA {
            return None;
        }
        let session = self.sessions.get_mut(peer)?;
        let payload_len = usize::from(u16::from_be_bytes([frame[22], frame[23]]));
        let end = crate::transport::FRAME_HEADER_BYTES + payload_len;
        if frame.len() < end {
            return None;
        }
        let (header, payload) = frame.split_at(crate::transport::FRAME_HEADER_BYTES);
        let mut sealed_header = header.to_vec();
        sealed_header[5] = KIND_SECRET;
        let stream_id = u64::from_be_bytes(header[6..14].try_into().expect("eight bytes"));
        let index = u32::from_be_bytes(header[14..18].try_into().expect("four bytes"));
        let total = u32::from_be_bytes(header[18..22].try_into().expect("four bytes"));
        // The AAD is the header as it will appear on the wire, so the length
        // field must describe the sealed payload (nonce + ciphertext + tag)
        // BEFORE the seal computes its tag over it.
        let sealed_len = payload_len + 12 + 16;
        sealed_header[22..24].copy_from_slice(&(sealed_len as u16).to_be_bytes());
        let sealed = session
            .crypto
            .seal(session.role, &sealed_header, &payload[..payload_len])
            .ok()?;
        debug_assert_eq!(sealed.len(), sealed_len);
        sealed_header[22..24].copy_from_slice(&(sealed.len() as u16).to_be_bytes());
        Some(crate::transport::encode_frame(
            KIND_SECRET,
            stream_id,
            index,
            total,
            &sealed,
        ))
    }

    /// Open one inbound encrypted frame back into a plaintext data frame, in
    /// place. Returns whether the buffer now holds a plaintext frame.
    fn open_frame(&mut self, peer: &PeerId, bytes: &mut Vec<u8>) -> bool {
        if bytes.len() < crate::transport::FRAME_HEADER_BYTES + HASH_BYTES
            || bytes[5] != KIND_SECRET
        {
            return true;
        }
        let Some(session) = self.sessions.get_mut(peer) else {
            // An encrypted frame from a peer with no session is not ours to
            // read; drop it instead of passing ciphertext upstream.
            self.decryption_failures = self.decryption_failures.saturating_add(1);
            return false;
        };
        let payload_len = usize::from(u16::from_be_bytes([bytes[22], bytes[23]]));
        let end = crate::transport::FRAME_HEADER_BYTES + payload_len + HASH_BYTES;
        if bytes.len() != end {
            self.decryption_failures = self.decryption_failures.saturating_add(1);
            return false;
        }
        let stream_id = u64::from_be_bytes(bytes[6..14].try_into().expect("eight bytes"));
        let index = u32::from_be_bytes(bytes[14..18].try_into().expect("four bytes"));
        let total = u32::from_be_bytes(bytes[18..22].try_into().expect("four bytes"));
        let sealed = &bytes[crate::transport::FRAME_HEADER_BYTES
            ..crate::transport::FRAME_HEADER_BYTES + payload_len];
        let sender_role = session.role.flip();
        match session.crypto.open(sender_role, &bytes[..crate::transport::FRAME_HEADER_BYTES], sealed)
        {
            Ok(plaintext) => {
                *bytes = crate::transport::encode_frame(
                    KIND_DATA,
                    stream_id,
                    index,
                    total,
                    &plaintext,
                );
                true
            }
            Err(_) => {
                self.decryption_failures = self.decryption_failures.saturating_add(1);
                false
            }
        }
    }

    /// The local socket address, including an OS-assigned port.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.socket
            .local_addr()
            .map_err(|error| MeshError::Io(format!("cannot read the local address: {error}")))
    }

    /// Register a route from a peer label to a socket address.
    pub fn add_peer(&mut self, peer: PeerId, addr: SocketAddr) {
        self.routes.insert(peer.clone(), addr);
        self.names.insert(addr, peer);
    }

    /// Datagrams offered to the socket.
    pub fn sends(&self) -> u64 {
        self.sends
    }

    /// Datagrams received from the socket.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Datagrams dropped by the test loss pattern.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Extra copies made by the test duplication pattern.
    pub fn duplicated(&self) -> u64 {
        self.duplicated
    }

    /// Datagrams whose data payload was flipped by the test corruption pattern.
    pub fn corrupted(&self) -> u64 {
        self.corrupted
    }

    /// Drop every `every`th outbound datagram (`0` disables).
    pub fn set_drop_every(&mut self, every: u32) {
        self.drop_every = every;
    }

    /// Duplicate every `every`th outbound datagram (`0` disables).
    pub fn set_duplicate_every(&mut self, every: u32) {
        self.duplicate_every = every;
    }

    /// Flip one payload byte of every `every`th data fragment (`0` disables).
    pub fn set_corrupt_every(&mut self, every: u32) {
        self.corrupt_every = every;
    }

    /// Corrupt the next data fragment once, then stop.
    pub fn corrupt_next_data(&mut self) {
        self.corrupt_once = true;
    }

    /// Hold every `every`th outbound datagram until the next receive (`0`
    /// disables).
    pub fn set_reorder_every(&mut self, every: u32) {
        self.reorder_every = every;
    }

    /// Receive one datagram, waiting up to `timeout`.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Option<(PeerId, Vec<u8>)> {
        if let Some(datagram) = self.recv() {
            return Some(datagram);
        }
        if self
            .socket
            .set_nonblocking(false)
            .and_then(|()| self.socket.set_read_timeout(Some(timeout)))
            .is_err()
        {
            return None;
        }
        let mut buffer = [0u8; MAX_DATAGRAM_BYTES];
        let result = self.socket.recv_from(&mut buffer);
        let _ = self.socket.set_nonblocking(true);
        match result {
            Ok((length, addr)) => {
                self.received = self.received.saturating_add(1);
                let peer = self.name_for(addr)?;
                let mut bytes = buffer[..length].to_vec();
                if !self.open_frame(&peer, &mut bytes) {
                    return None;
                }
                Some((peer, bytes))
            }
            Err(_) => None,
        }
    }

    fn name_for(&mut self, addr: SocketAddr) -> Option<PeerId> {
        if let Some(peer) = self.names.get(&addr) {
            return Some(peer.clone());
        }
        let peer = PeerId::new(addr.to_string()).ok()?;
        self.names.insert(addr, peer.clone());
        self.routes.insert(peer.clone(), addr);
        Some(peer)
    }

    fn send_raw(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), MeshError> {
        let addr = self
            .routes
            .get(peer)
            .copied()
            .or_else(|| peer.as_str().parse::<SocketAddr>().ok())
            .ok_or_else(|| MeshError::Invalid(format!("no UDP route for peer `{peer}`")))?;
        self.socket
            .send_to(bytes, addr)
            .map_err(|error| MeshError::Io(format!("cannot send to {addr}: {error}")))?;
        Ok(())
    }

    fn flush_held(&mut self) {
        while let Some((peer, bytes)) = self.held.pop_front() {
            let _ = self.send_raw(&peer, &bytes);
        }
    }
}

impl crate::transport::DatagramIo for UdpCarrier {
    fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError> {
        self.sends = self.sends.saturating_add(1);
        if self.drop_every != 0 && self.sends.is_multiple_of(u64::from(self.drop_every)) {
            self.dropped = self.dropped.saturating_add(1);
            return Ok(());
        }

        let mut frame = bytes.to_vec();
        // T-PUB-27: a data frame to a peer with a session is sealed before
        // the fault-injection knobs, so the knobs (and every retransmission)
        // operate on real wire bytes.
        if let Some(sealed) = self.seal_frame(peer, &frame) {
            frame = sealed;
        }
        let data_kind = is_data_kind(frame.get(5).copied().unwrap_or(u8::MAX));
        let once = self.corrupt_once
            && frame.len() > FRAME_HEADER_BYTES + HASH_BYTES
            && data_kind;
        if once {
            self.corrupt_once = false;
        }
        if (once
            || (self.corrupt_every != 0
                && self.sends.is_multiple_of(u64::from(self.corrupt_every))))
            && frame.len() > FRAME_HEADER_BYTES + HASH_BYTES
            && data_kind
        {
            let at = frame.len() - HASH_BYTES - 1;
            frame[at] ^= 0xff;
            self.corrupted = self.corrupted.saturating_add(1);
        }

        if self.reorder_every != 0 && self.sends.is_multiple_of(u64::from(self.reorder_every)) {
            self.held.push_back((peer.clone(), frame));
            return Ok(());
        }

        self.send_raw(peer, &frame).map_err(|error| match error {
            MeshError::Io(message) => StreamError::Io(message),
            other => StreamError::Invalid(other.message()),
        })?;

        if self.duplicate_every != 0
            && self
                .sends
                .is_multiple_of(u64::from(self.duplicate_every))
        {
            self.send_raw(peer, &frame)
                .map_err(|error| StreamError::Io(error.message()))?;
            self.duplicated = self.duplicated.saturating_add(1);
        }
        Ok(())
    }

    fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
        self.flush_held();
        let mut buffer = [0u8; MAX_DATAGRAM_BYTES];
        match self.socket.recv_from(&mut buffer) {
            Ok((length, addr)) => {
                self.received = self.received.saturating_add(1);
                let peer = self.name_for(addr)?;
                let mut bytes = buffer[..length].to_vec();
                if !self.open_frame(&peer, &mut bytes) {
                    // Failed tags, replays, and malformed envelopes are
                    // dropped; retransmission makes the loss transparent.
                    return None;
                }
                Some((peer, bytes))
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(_) => None,
        }
    }
}

/// Whether a frame kind carries fragment payload bytes (plaintext or sealed).
fn is_data_kind(kind: u8) -> bool {
    kind == crate::transport::KIND_DATA || kind == crate::transport::KIND_SECRET
}

struct PeerState {
    device_id: String,
    public_key_b64: String,
    mux: StreamMux,
    last_seen_ms: u64,
    processed: BTreeSet<u64>,
    processed_order: VecDeque<u64>,
    /// B-19: the server ephemeral minted for this peer's current client
    /// ephemeral. Identical hello retries reuse it, so the re-derived
    /// session and the re-sent welcome are byte-identical and the client
    /// (which accepts the first welcome) never skew keys with the host.
    session_eph: Option<(String, SessionSecrets)>,
}

impl PeerState {
    fn new(device_id: String, public_key_b64: String, mux: StreamMux, now: u64) -> Self {
        Self {
            device_id,
            public_key_b64,
            mux,
            last_seen_ms: now,
            processed: BTreeSet::new(),
            processed_order: VecDeque::new(),
            session_eph: None,
        }
    }

    /// Remember a completed request id. Returns `false` when the id was already
    /// handled, which suppresses a retransmitted request that arrived after the
    /// response stream was opened.
    fn mark_processed(&mut self, stream_id: u64) -> bool {
        if !self.processed.insert(stream_id) {
            return false;
        }
        self.processed_order.push_back(stream_id);
        while self.processed_order.len() > MAX_PROCESSED_STREAMS {
            if let Some(oldest) = self.processed_order.pop_front() {
                self.processed.remove(&oldest);
            }
        }
        true
    }
}

/// A UDP mesh server.
///
/// The server owns the membership state, the host key, an optional single join
/// token, and one [`StreamMux`] per welcomed peer. [`Self::step`] processes one
/// inbound datagram and ticks every mux; [`Self::run_with_stop`] is the binary's
/// loop.
pub struct MeshServer<H: MeshHandler> {
    carrier: UdpCarrier,
    handler: H,
    config: MeshServerConfig,
    device_key: KeyPair,
    membership: Membership,
    token: Option<JoinToken>,
    peers: BTreeMap<PeerId, PeerState>,
    evicted: u64,
    dropped_corrupt: u32,
}

impl<H: MeshHandler> MeshServer<H> {
    /// Bind the server. `device_key` is the host identity and must be the owner
    /// root for [`Self::approve`] to succeed.
    pub fn bind(
        handler: H,
        config: MeshServerConfig,
        device_key: KeyPair,
        membership: Membership,
        token: Option<JoinToken>,
        bind: SocketAddr,
        allow_non_loopback: bool,
    ) -> Result<Self, MeshError> {
        config.validate()?;
        let carrier = UdpCarrier::bind(bind, allow_non_loopback)?;
        Ok(Self {
            carrier,
            handler,
            config,
            device_key,
            membership,
            token,
            peers: BTreeMap::new(),
            evicted: 0,
            dropped_corrupt: 0,
        })
    }

    /// The bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.carrier.local_addr()
    }

    /// The host device id.
    pub fn device_id(&self) -> &str {
        self.device_key.device_id()
    }

    /// The host public key, base64.
    pub fn public_key_b64(&self) -> String {
        self.device_key.public_key_b64()
    }

    /// The join payload of the configured token, if one exists.
    pub fn join_payload(&self) -> Option<String> {
        self.token.as_ref().and_then(|token| token.payload().ok())
    }

    /// A QR-ready pairing offer.
    pub fn offer(&self) -> Result<MeshOffer, MeshError> {
        let addr = self.local_addr()?;
        let join_payload = self
            .join_payload()
            .ok_or_else(|| MeshError::Invalid("no join token is configured".into()))?;
        Ok(MeshOffer {
            host: addr.ip().to_string(),
            port: addr.port(),
            peer_id: self.device_id().to_string(),
            join_payload,
            public_key_b64: self.public_key_b64(),
        })
    }

    /// The membership state.
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// The pending device ids awaiting owner approval.
    pub fn pending(&self) -> Vec<String> {
        self.membership.pending.keys().cloned().collect()
    }

    /// Approve a pending device with the host key (the owner root).
    pub fn approve(&mut self, device_id: &str) -> Result<(), MeshError> {
        self.membership
            .approve(&self.device_key, device_id, now_ms_i64())
            .map(|_| ())
            .map_err(|error| MeshError::Denied(error.message().to_string()))
    }

    /// Welcomed peers, ascending by UDP peer label.
    pub fn peers(&self) -> Vec<MeshPeer> {
        self.peers
            .iter()
            .map(|(peer, state)| MeshPeer {
                peer: peer.to_string(),
                device_id: state.device_id.clone(),
                public_key_b64: state.public_key_b64.clone(),
                last_seen_ms: state.last_seen_ms,
            })
            .collect()
    }

    /// Peers evicted for idleness.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Datagrams dropped as corrupt across every peer mux.
    pub fn dropped_corrupt(&self) -> u32 {
        self.peers
            .values()
            .map(|state| state.mux.dropped_corrupt())
            .fold(self.dropped_corrupt, u32::saturating_add)
    }

    /// Process one inbound datagram (with `timeout`), tick every peer, and evict
    /// idle peers. Returns `true` when a datagram arrived.
    pub fn step(&mut self, timeout: Duration) -> Result<bool, MeshError> {
        let mut received = false;
        if let Some((peer, bytes)) = self.carrier.recv_timeout(timeout) {
            let now = now_ms();
            self.handle_datagram(&peer, &bytes, now)?;
            received = true;
        }
        let now = now_ms();
        self.tick(now)?;
        self.evict(now);
        Ok(received)
    }

    /// Run until `stop` is set.
    pub fn run_with_stop(&mut self, stop: &AtomicBool, poll: Duration) -> Result<(), MeshError> {
        while !stop.load(Ordering::Relaxed) {
            self.step(poll)?;
        }
        Ok(())
    }

    fn handle_datagram(&mut self, peer: &PeerId, bytes: &[u8], now: u64) -> Result<(), MeshError> {
        let frame = match decode_frame(bytes, MAX_FRAGMENT_BYTES) {
            Ok(frame) => frame,
            Err(StreamError::Corrupt(_) | StreamError::Oversized(_)) => {
                // A corrupt datagram is dropped and counted; the sender
                // retransmits because no ack is produced. A bad packet never
                // ends a healthy stream or the peer session.
                self.dropped_corrupt = self.dropped_corrupt.saturating_add(1);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };

        if let Frame::Control { payload, .. } = frame {
            if payload.len() > MAX_CONTROL_BYTES {
                return Ok(());
            }
            let control: MeshControl = match serde_json::from_slice(&payload) {
                Ok(control) => control,
                Err(error) => {
                    self.send_denied(peer, "invalid-control", &error.to_string(), "")?;
                    return Ok(());
                }
            };
            if let MeshControl::Hello {
                device_id,
                device_pubkey,
                join_token,
                nonce,
                protocol,
                eph_pub_b64,
            } = control
            {
                self.handle_hello(
                    peer,
                    &device_id,
                    &device_pubkey,
                    join_token,
                    &nonce,
                    protocol,
                    eph_pub_b64,
                    now,
                )?;
            }
            return Ok(());
        }

        let Some(state) = self.peers.get_mut(peer) else {
            return Ok(());
        };
        state.last_seen_ms = now;
        if let Some(ack) = state.mux.on_datagram(bytes, now)? {
            self.carrier.send(peer, &ack)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_hello(
        &mut self,
        peer: &PeerId,
        device_id: &str,
        device_pubkey: &str,
        join_token: Option<JoinPayload>,
        nonce: &str,
        protocol: u16,
        client_eph_b64: Option<String>,
        now: u64,
    ) -> Result<(), MeshError> {
        if protocol != self.config.protocol {
            return self.send_denied(peer, "bad_protocol", "control protocol mismatch", nonce);
        }
        let derived = match device_id_for(device_pubkey) {
            Ok(derived) => derived,
            Err(error) => {
                return self.send_denied(peer, "bad_key", error.message(), nonce)
            }
        };
        if derived != device_id {
            return self.send_denied(
                peer,
                "bad_key",
                "device id does not match the presented public key",
                nonce,
            );
        }
        if !self.peers.contains_key(peer) && self.peers.len() >= self.config.max_peers {
            return self.send_denied(peer, "peer_limit", "the server peer table is full", nonce);
        }

        match self.authenticate(device_id, device_pubkey, join_token) {
            Ok(()) => self.welcome(peer, device_id, device_pubkey, nonce, client_eph_b64, now),
            Err(error) => self.send_denied(peer, "denied", &error.message(), nonce),
        }
    }

    fn authenticate(
        &mut self,
        device_id: &str,
        device_pubkey: &str,
        join_token: Option<JoinPayload>,
    ) -> Result<(), MeshError> {
        if self.membership.is_member(device_id) {
            return Ok(());
        }

        if self.membership.pending.contains_key(device_id) {
            if self.config.auto_approve {
                self.approve(device_id)?;
                return Ok(());
            }
            return Err(MeshError::Denied(format!(
                "device `{device_id}` is pending owner approval on the host"
            )));
        }

        let Some(payload) = join_token else {
            return Err(MeshError::Denied(
                "a join token is required; scan the host QR or type its short code".into(),
            ));
        };
        let Some(token) = self.token.as_mut() else {
            return Err(MeshError::Denied(
                "the host has no join token configured for this pairing".into(),
            ));
        };
        if token.id != payload.id
            || !constant_time_eq(token.secret_b64.as_bytes(), payload.secret_b64.as_bytes())
        {
            return Err(MeshError::Denied(
                "the join token does not match the host's current invite".into(),
            ));
        }

        match self
            .membership
            .join(token, device_pubkey, now_ms_i64())
        {
            Ok(_) => Ok(()),
            Err(error) => {
                if self.config.auto_approve && self.membership.pending.contains_key(device_id) {
                    self.approve(device_id)?;
                    Ok(())
                } else {
                    Err(MeshError::Denied(error.message().to_string()))
                }
            }
        }
    }

    fn welcome(
        &mut self,
        peer: &PeerId,
        device_id: &str,
        device_pubkey: &str,
        nonce: &str,
        client_eph_b64: Option<String>,
        now: u64,
    ) -> Result<(), MeshError> {
        if !self.peers.contains_key(peer) {
            let mux = StreamMux::new(&self.config.stream)?;
            self.peers.insert(
                peer.clone(),
                PeerState::new(
                    device_id.to_string(),
                    device_pubkey.to_string(),
                    mux,
                    now,
                ),
            );
        } else if let Some(state) = self.peers.get_mut(peer) {
            state.device_id = device_id.to_string();
            state.public_key_b64 = device_pubkey.to_string();
            state.last_seen_ms = now;
        }

        // T-PUB-27 (B-19): a hello with an ephemeral upgrades the pair to an
        // encrypted session. The server eph is minted ONCE per client eph and
        // cached on the peer: identical hello retries (the same bytes, resent
        // on a 1.5 s cadence) re-derive the *same* session and re-send the
        // *same* welcome, so the client — which accepts the first welcome —
        // can never skew keys with a later retry. A hello with a *new*
        // client eph (a fresh handshake attempt) mints a fresh server eph.
        let eph_pub_b64 = match client_eph_b64 {
            Some(client_eph) => {
                let state = self
                    .peers
                    .get_mut(peer)
                    .ok_or_else(|| MeshError::Internal("the welcome peer vanished".into()))?;
                let server_eph = match state
                    .session_eph
                    .as_ref()
                    .filter(|(seen_client_eph, _)| seen_client_eph == &client_eph)
                {
                    Some((_, cached)) => cached.clone(),
                    None => {
                        let fresh = SessionSecrets::generate().map_err(|error| {
                            MeshError::Internal(format!("no session ephemeral: {error}"))
                        })?;
                        state.session_eph = Some((client_eph.clone(), fresh.clone()));
                        fresh
                    }
                };
                let crypto = SessionCrypto::derive(
                    &server_eph,
                    &client_eph,
                    device_id,
                    self.device_id(),
                )
                .map_err(|error| MeshError::Invalid(format!("cannot derive the session: {error}")))?;
                self.carrier.set_session(peer, crypto, Role::Server);
                Some(server_eph.public_b64())
            }
            None => None,
        };

        let welcome = MeshControl::Welcome {
            device_id: self.device_id().to_string(),
            device_pubkey: self.public_key_b64(),
            nonce: nonce.to_string(),
            protocol: self.config.protocol,
            peer_id: self.device_id().to_string(),
            eph_pub_b64,
        };
        let payload = serde_json::to_vec(&welcome)
            .map_err(|error| MeshError::Internal(format!("cannot encode welcome: {error}")))?;
        let frame = encode_control(CONTROL_STREAM_ID, &payload);
        self.carrier.send(peer, &frame)?;
        Ok(())
    }

    fn send_denied(
        &mut self,
        peer: &PeerId,
        code: &str,
        reason: &str,
        nonce: &str,
    ) -> Result<(), MeshError> {
        let denied = MeshControl::Denied {
            code: code.to_string(),
            reason: reason.to_string(),
            nonce: nonce.to_string(),
            protocol: self.config.protocol,
            device_id: Some(self.device_id().to_string()),
            device_pubkey: Some(self.public_key_b64()),
        };
        let payload = serde_json::to_vec(&denied)
            .map_err(|error| MeshError::Internal(format!("cannot encode denial: {error}")))?;
        let frame = encode_control(CONTROL_STREAM_ID, &payload);
        self.carrier.send(peer, &frame)?;
        Ok(())
    }

    fn tick(&mut self, now: u64) -> Result<(), MeshError> {
        let mut completed = Vec::new();
        let peers: Vec<PeerId> = self.peers.keys().cloned().collect();
        for peer in peers {
            let frames = {
                let state = self
                    .peers
                    .get_mut(&peer)
                    .ok_or_else(|| MeshError::Internal("peer disappeared during tick".into()))?;
                state.mux.poll(now)
            };
            for frame in frames {
                self.carrier.send(&peer, &frame)?;
            }
            let done = {
                let state = self
                    .peers
                    .get_mut(&peer)
                    .ok_or_else(|| MeshError::Internal("peer disappeared during tick".into()))?;
                state.mux.take_completed()
            };
            for (stream_id, bytes) in done {
                completed.push((peer.clone(), stream_id, bytes));
            }
        }

        for (peer, stream_id, bytes) in completed {
            let fresh = self
                .peers
                .get_mut(&peer)
                .is_some_and(|state| state.mark_processed(stream_id));
            if fresh {
                self.respond(&peer, stream_id, &bytes, now)?;
            }
        }
        Ok(())
    }

    fn respond(
        &mut self,
        peer: &PeerId,
        stream_id: u64,
        request_bytes: &[u8],
        now: u64,
    ) -> Result<(), MeshError> {
        let response = if request_bytes.len() > MAX_RPC_BYTES {
            RpcResponse::error(
                Value::Null,
                &MeshError::Limit(format!(
                    "request is {} bytes; the RPC limit is {MAX_RPC_BYTES}",
                    request_bytes.len()
                )),
            )
        } else {
            match serde_json::from_slice::<RpcRequest>(request_bytes) {
                Ok(request) => {
                    let result = self.handler.handle(&request.method, &request.params);
                    match result {
                        Ok(value) => RpcResponse::ok(request.id, value),
                        Err(error) => RpcResponse::error(request.id, &error),
                    }
                }
                Err(error) => RpcResponse::error(
                    Value::Null,
                    &MeshError::Invalid(format!("invalid RPC request: {error}")),
                ),
            }
        };

        let bytes = serde_json::to_vec(&response)
            .map_err(|error| MeshError::Internal(format!("cannot encode RPC response: {error}")))?;
        if bytes.len() > MAX_RPC_BYTES {
            let fallback = RpcResponse::error(
                response.id,
                &MeshError::Limit("response exceeds the RPC limit".into()),
            );
            let bytes = serde_json::to_vec(&fallback).map_err(|error| {
                MeshError::Internal(format!("cannot encode RPC error response: {error}"))
            })?;
            return self.send_response(peer, stream_id, &bytes, now);
        }
        self.send_response(peer, stream_id, &bytes, now)
    }

    fn send_response(
        &mut self,
        peer: &PeerId,
        stream_id: u64,
        bytes: &[u8],
        now: u64,
    ) -> Result<(), MeshError> {
        let frames = {
            let state = self
                .peers
                .get_mut(peer)
                .ok_or_else(|| MeshError::Internal("peer disappeared before response".into()))?;
            match state.mux.open_send(stream_id, bytes) {
                Ok(()) => {}
                Err(StreamError::Invalid(_)) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
            state.mux.poll(now)
        };
        for frame in frames {
            self.carrier.send(peer, &frame)?;
        }
        Ok(())
    }

    fn evict(&mut self, now: u64) {
        let expired: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, state)| {
                now.saturating_sub(state.last_seen_ms) >= self.config.idle_timeout_ms
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in expired {
            self.peers.remove(&peer);
            self.evicted = self.evicted.saturating_add(1);
        }
    }
}

/// A UDP mesh client used by tests and the daemon's self-test.
pub struct MeshClient {
    carrier: UdpCarrier,
    server_peer: PeerId,
    mux: StreamMux,
    config: MeshClientConfig,
    welcome: MeshControl,
    next_stream: u64,
    last_stats: TransferStats,
}

impl MeshClient {
    /// Bind a loopback client and complete the handshake with `server_addr`.
    ///
    /// A valid token that is still pending returns [`MeshError::Denied`] with
    /// the host's pending-approval reason; the caller retries after approval.
    pub fn connect(
        server_addr: SocketAddr,
        device_key: &KeyPair,
        join: Option<JoinPayload>,
        config: MeshClientConfig,
    ) -> Result<Self, MeshError> {
        config.validate()?;
        let mut carrier = UdpCarrier::bind(
            "127.0.0.1:0"
                .parse()
                .map_err(|error| MeshError::Internal(format!("bad loopback address: {error}")))?,
            false,
        )?;
        let server_peer = PeerId::new(server_addr.to_string())?;
        carrier.add_peer(server_peer.clone(), server_addr);

        let nonce = random_hex(16)?;
        // T-PUB-27: offer an ephemeral so the whole session is sealed; the
        // welcome answers with the server's ephemeral.
        let client_eph = SessionSecrets::generate()
            .map_err(|error| MeshError::Internal(format!("no session ephemeral: {error}")))?;
        let hello = MeshControl::Hello {
            device_id: device_key.device_id().to_string(),
            device_pubkey: device_key.public_key_b64(),
            join_token: join,
            nonce: nonce.clone(),
            protocol: config.protocol,
            eph_pub_b64: Some(client_eph.public_b64()),
        };
        let payload = serde_json::to_vec(&hello)
            .map_err(|error| MeshError::Invalid(format!("cannot encode hello: {error}")))?;
        if payload.len() > MAX_CONTROL_BYTES {
            return Err(MeshError::Limit("hello exceeds the control frame limit".into()));
        }
        let frame = encode_control(CONTROL_STREAM_ID, &payload);

        let deadline = Instant::now() + Duration::from_millis(config.connect_timeout_ms);
        let mut next_send = Instant::now();
        loop {
            if Instant::now() >= next_send {
                carrier.send(&server_peer, &frame)?;
                next_send = Instant::now() + Duration::from_millis(config.retry_ms);
            }
            if let Some((from, bytes)) = carrier.recv_timeout(Duration::from_millis(20)) {
                if from != server_peer {
                    continue;
                }
                let Ok(Frame::Control { payload, .. }) = decode_frame(&bytes, MAX_FRAGMENT_BYTES)
                else {
                    continue;
                };
                if payload.len() > MAX_CONTROL_BYTES {
                    continue;
                }
                let Ok(control) = serde_json::from_slice::<MeshControl>(&payload) else {
                    continue;
                };
                match control {
                    MeshControl::Welcome {
                        device_id,
                        device_pubkey,
                        nonce: welcome_nonce,
                        protocol,
                        peer_id,
                        eph_pub_b64,
                    } if welcome_nonce == nonce && protocol == config.protocol => {
                        if let Some(server_eph) = &eph_pub_b64 {
                            // Derive the same keys the server did, from the
                            // answered ephemerals and both device ids, and
                            // seal every data frame from here on.
                            let crypto = SessionCrypto::derive(
                                &client_eph,
                                server_eph,
                                device_key.device_id(),
                                &device_id,
                            )
                            .map_err(|error| {
                                MeshError::Invalid(format!(
                                    "cannot derive the session: {error}"
                                ))
                            })?;
                            carrier.set_session(&server_peer, crypto, Role::Client);
                        }
                        let mux = StreamMux::new(&config.stream)?;
                        return Ok(Self {
                            carrier,
                            server_peer,
                            mux,
                            config,
                            welcome: MeshControl::Welcome {
                                device_id,
                                device_pubkey,
                                nonce: welcome_nonce,
                                protocol,
                                peer_id,
                                eph_pub_b64,
                            },
                            next_stream: 1,
                            last_stats: TransferStats::default(),
                        });
                    }
                    MeshControl::Denied { reason, .. } => {
                        return Err(MeshError::Denied(reason));
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(MeshError::Timeout(format!(
                    "handshake with {server_addr} timed out"
                )));
            }
        }
    }

    /// The bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.carrier.local_addr()
    }

    /// The welcomed control value.
    pub fn welcome(&self) -> &MeshControl {
        &self.welcome
    }

    /// The client's mutable carrier, for test fault injection.
    pub fn carrier_mut(&mut self) -> &mut UdpCarrier {
        &mut self.carrier
    }

    /// Telemetry captured by the most recent successful RPC.
    pub fn stats(&self) -> &TransferStats {
        &self.last_stats
    }

    /// Call one RPC method and return its result.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, MeshError> {
        let stream_id = self.allocate_stream()?;
        let request = RpcRequest {
            id: Value::from(stream_id),
            method: method.to_string(),
            params,
        };
        let bytes = serde_json::to_vec(&request)
            .map_err(|error| MeshError::Invalid(format!("cannot encode request: {error}")))?;
        if bytes.len() > MAX_RPC_BYTES {
            return Err(MeshError::Limit(format!(
                "request is {} bytes; the RPC limit is {MAX_RPC_BYTES}",
                bytes.len()
            )));
        }
        self.mux.open_send(stream_id, &bytes)?;

        let deadline = Instant::now() + Duration::from_millis(self.config.rpc_timeout_ms);
        loop {
            let now = now_ms();
            for frame in self.mux.poll(now) {
                self.carrier.send(&self.server_peer, &frame)?;
            }

            if self.mux.has_output(stream_id) {
                self.last_stats = self.mux.stats();
                let output = self
                    .mux
                    .take_output(stream_id)
                    .ok_or_else(|| MeshError::Internal("response vanished".into()))?;
                let close = self.mux.close(stream_id);
                let _ = self.carrier.send(&self.server_peer, &close);
                let response: RpcResponse = serde_json::from_slice(&output).map_err(|error| {
                    MeshError::Invalid(format!("invalid RPC response: {error}"))
                })?;
                return response.into_result();
            }

            if let Some((from, datagram)) = self.carrier.recv_timeout(Duration::from_millis(10)) {
                if from == self.server_peer {
                    if let Some(ack) = self.mux.on_datagram(&datagram, now)? {
                        self.carrier.send(&self.server_peer, &ack)?;
                    }
                }
            }

            if self.mux.is_stalled(now) {
                return Err(MeshError::Timeout(format!(
                    "RPC `{method}` exhausted its retransmission budget"
                )));
            }
            if Instant::now() >= deadline {
                return Err(MeshError::Timeout(format!(
                    "RPC `{method}` timed out after {} ms",
                    self.config.rpc_timeout_ms
                )));
            }
        }
    }

    /// Send one keepalive tick. Android calls this while a session is idle so
    /// the server does not evict the peer; the mux keeps the cadence.
    pub fn keepalive(&mut self) -> Result<(), MeshError> {
        let now = now_ms();
        for frame in self.mux.poll(now) {
            self.carrier.send(&self.server_peer, &frame)?;
        }
        Ok(())
    }

    /// Send a graceful close for the control stream.
    pub fn disconnect(&mut self) -> Result<(), MeshError> {
        let frame = self.mux.close(CONTROL_STREAM_ID);
        self.carrier.send(&self.server_peer, &frame)?;
        Ok(())
    }

    fn allocate_stream(&mut self) -> Result<u64, MeshError> {
        let stream_id = self.next_stream.max(1);
        self.next_stream = stream_id
            .checked_add(1)
            .ok_or_else(|| MeshError::Limit("stream id counter is exhausted".into()))?;
        Ok(stream_id)
    }
}

/// The minimal file-backed handler served by `zero-meshd`.
///
/// It performs no model calls: `prompt` appends one JSON line to
/// `<data-dir>/.zero/queue/inbox.jsonl`, `share` writes under
/// `<data-dir>/.zero/inbox/`, and `sessions.list`/`transcript` read
/// `<data-dir>/sessions/*.jsonl`. Every path is checked to stay inside those
/// directories, and every read and write is bounded.
#[derive(Debug)]
pub struct FileMeshHandler {
    data_dir: PathBuf,
    cancelled: BTreeSet<u64>,
    next_seq: u64,
}

impl FileMeshHandler {
    /// Prepare the handler's directories under `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, MeshError> {
        let data_dir = data_dir.into();
        fs::create_dir_all(data_dir.join("sessions"))?;
        fs::create_dir_all(data_dir.join(".zero").join("queue"))?;
        fs::create_dir_all(data_dir.join(".zero").join("inbox"))?;
        let next_seq = count_lines(&data_dir.join(".zero").join("queue").join("inbox.jsonl"))
            .saturating_add(1);
        Ok(Self {
            data_dir,
            cancelled: BTreeSet::new(),
            next_seq,
        })
    }

    fn sessions_dir(&self) -> PathBuf {
        self.data_dir.join("sessions")
    }

    fn inbox_file(&self) -> PathBuf {
        self.data_dir.join(".zero").join("queue").join("inbox.jsonl")
    }

    fn artifacts_dir(&self) -> PathBuf {
        self.data_dir.join(".zero").join("inbox")
    }

    fn list_sessions(&self) -> Result<Value, MeshError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(self.sessions_dir())? {
            if entries.len() >= MAX_SESSIONS {
                break;
            }
            let entry = entry?;
            if entry.file_type()?.is_symlink() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let metadata = entry.metadata()?;
            entries.push(json!({
                "name": name,
                "bytes": metadata.len(),
                "modified_ms": metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|duration| duration.as_millis() as u64)
                    .unwrap_or(0),
            }));
        }
        entries.sort_by(|left, right| {
            left.get("name")
                .and_then(Value::as_str)
                .cmp(&right.get("name").and_then(Value::as_str))
        });
        Ok(Value::Array(entries))
    }

    fn transcript(&self, params: &Value) -> Result<Value, MeshError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("transcript needs `name`".into()))?;
        validate_file_name(name)?;
        let path = self.sessions_dir().join(name);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| MeshError::NotFound(format!("cannot stat session `{name}`: {error}")))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(MeshError::Invalid(format!(
                "session `{name}` must be a regular file"
            )));
        }
        let mut file = fs::File::open(&path)
            .map_err(|error| MeshError::NotFound(format!("cannot open session `{name}`: {error}")))?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_TRANSCRIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_TRANSCRIPT_BYTES {
            return Err(MeshError::Limit(format!(
                "session `{name}` exceeds {MAX_TRANSCRIPT_BYTES} bytes"
            )));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| MeshError::Invalid("session file is not UTF-8".into()))?;
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(2_000)
            .min(MAX_TRANSCRIPT_LINES as u64) as usize;
        let mut lines = Vec::new();
        for line in text.lines().take(limit) {
            let value = serde_json::from_str::<Value>(line)
                .unwrap_or_else(|_| Value::String(line.to_string()));
            lines.push(value);
        }
        Ok(json!({"name": name, "count": lines.len(), "lines": lines}))
    }

    fn prompt(&mut self, params: &Value) -> Result<Value, MeshError> {
        let text = params
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("prompt needs `text`".into()))?;
        if text.is_empty() {
            return Err(MeshError::Invalid("prompt text is empty".into()));
        }
        if text.len() > MAX_PROMPT_BYTES {
            return Err(MeshError::Limit(format!(
                "prompt is {} bytes; the limit is {MAX_PROMPT_BYTES}",
                text.len()
            )));
        }
        let role = params
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user");
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let record = json!({
            "seq": seq,
            "received_ms": now_ms_i64(),
            "role": role,
            "text": text,
        });
        append_line(&self.inbox_file(), &serde_json::to_string(&record).map_err(|error| {
            MeshError::Internal(format!("cannot encode prompt record: {error}"))
        })?)?;
        Ok(json!({"queued": true, "seq": seq}))
    }

    fn queue(&self) -> Result<Value, MeshError> {
        let mut items = Vec::new();
        for line in read_lines_bounded(&self.inbox_file(), MAX_RPC_BYTES)? {
            let Ok(value) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let seq = value.get("seq").and_then(Value::as_u64).unwrap_or(0);
            if self.cancelled.contains(&seq) {
                continue;
            }
            items.push(value);
            if items.len() >= 1_000 {
                break;
            }
        }
        Ok(json!({"count": items.len(), "items": items}))
    }

    fn cancel(&mut self, params: &Value) -> Result<Value, MeshError> {
        let seq = params
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| MeshError::Invalid("cancel needs `seq`".into()))?;
        self.cancelled.insert(seq);
        Ok(json!({"cancelled": true, "seq": seq}))
    }

    fn share(&self, params: &Value) -> Result<Value, MeshError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("share needs `name`".into()))?;
        validate_file_name(name)?;
        let content = params
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("share needs `content`".into()))?;
        if content.len() > MAX_SHARE_BYTES {
            return Err(MeshError::Limit(format!(
                "shared artifact is {} bytes; the limit is {MAX_SHARE_BYTES}",
                content.len()
            )));
        }
        let path = self.artifacts_dir().join(name);
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if metadata.file_type().is_symlink() {
                return Err(MeshError::Invalid(
                    "refusing to write through a symlink".into(),
                ));
            }
        }
        fs::write(&path, content.as_bytes())?;
        Ok(json!({"path": path.to_string_lossy(), "bytes": content.len()}))
    }
}

impl MeshHandler for FileMeshHandler {
    fn handle(&mut self, method: &str, params: &Value) -> Result<Value, MeshError> {
        match method {
            "sessions.list" => self.list_sessions(),
            "transcript" => self.transcript(params),
            "prompt" => self.prompt(params),
            "queue" => self.queue(),
            "cancel" => self.cancel(params),
            "share" => self.share(params),
            "steer" | "approval.respond" | "secret.submit" => Err(MeshError::Unsupported(
                format!("the file handler does not implement `{method}`"),
            )),
            other => Err(MeshError::Unsupported(format!(
                "unknown mesh method `{other}`"
            ))),
        }
    }
}

fn validate_file_name(name: &str) -> Result<(), MeshError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(MeshError::Invalid("a file name is required".into()));
    }
    if name.len() > 255 || name.chars().any(char::is_control) {
        return Err(MeshError::Invalid("the file name is not usable".into()));
    }
    let path = Path::new(name);
    if path.file_name().and_then(|value| value.to_str()) != Some(name) {
        return Err(MeshError::Invalid(format!(
            "`{name}` must be a plain file name, not a path"
        )));
    }
    Ok(())
}

fn count_lines(path: &Path) -> u64 {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return 0;
        }
    }
    let Ok(file) = fs::File::open(path) else {
        return 0;
    };
    let mut count = 0u64;
    for _ in std::io::BufRead::lines(std::io::BufReader::new(file)) {
        count = count.saturating_add(1);
    }
    count
}

fn read_lines_bounded(path: &Path, limit: usize) -> Result<Vec<String>, MeshError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(MeshError::Invalid(
                "refusing to read a symlinked queue file".into(),
            ));
        }
    }
    let Ok(file) = fs::File::open(path) else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    std::io::BufReader::new(file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(MeshError::Limit(format!(
            "`{}` exceeds {limit} bytes",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| MeshError::Invalid("queued data is not UTF-8".into()))?;
    Ok(text.lines().map(ToString::to_string).collect())
}

fn append_line(path: &Path, line: &str) -> Result<(), MeshError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(MeshError::Invalid(
                "refusing to append through a symlink".into(),
            ));
        }
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    use std::io::Write;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{issue_token, parse_join_payload};
    use std::sync::Arc;
    use std::thread;

    fn test_stream_config() -> StreamConfig {
        StreamConfig {
            keepalive_interval_ms: 200,
            idle_timeout_ms: 2_000,
            initial_rto_ms: 40,
            min_rto_ms: 20,
            max_rto_ms: 400,
            max_retransmits: 12,
            ..StreamConfig::default()
        }
    }

    fn test_client_config() -> MeshClientConfig {
        MeshClientConfig {
            connect_timeout_ms: 3_000,
            rpc_timeout_ms: 8_000,
            stream: test_stream_config(),
            ..MeshClientConfig::default()
        }
    }

    fn make_server(
        dir: &Path,
        owner: KeyPair,
        membership: Membership,
        token: Option<JoinToken>,
        auto_approve: bool,
        idle_timeout_ms: u64,
    ) -> MeshServer<FileMeshHandler> {
        let handler = FileMeshHandler::new(dir).expect("handler");
        let config = MeshServerConfig {
            auto_approve,
            stream: StreamConfig {
                idle_timeout_ms: idle_timeout_ms.max(200),
                ..test_stream_config()
            },
            idle_timeout_ms: idle_timeout_ms.max(200),
            ..MeshServerConfig::default()
        };
        MeshServer::bind(
            handler,
            config,
            owner,
            membership,
            token,
            "127.0.0.1:0".parse().expect("loopback"),
            false,
        )
        .expect("server")
    }

    fn owner_and_token() -> (KeyPair, Membership, JoinToken, JoinPayload) {
        let owner = KeyPair::generate().expect("owner key");
        let membership = Membership::new(owner.public_key_b64()).expect("membership");
        let token = issue_token(&owner, 60 * 60 * 1000, now_ms_i64()).expect("token");
        let join = parse_join_payload(
            &token.payload().expect("join payload"),
        )
        .expect("parse payload");
        (owner, membership, token, join)
    }

    type ServerThread =
        thread::JoinHandle<(MeshServer<FileMeshHandler>, Result<(), MeshError>)>;

    struct RunningServer {
        addr: SocketAddr,
        device_id: String,
        stop: Arc<AtomicBool>,
        handle: Option<ServerThread>,
    }

    impl RunningServer {
        fn start(mut server: MeshServer<FileMeshHandler>) -> Self {
            let addr = server.local_addr().expect("bound address");
            let device_id = server.device_id().to_string();
            let stop = Arc::new(AtomicBool::new(false));
            let handle = {
                let stop = stop.clone();
                thread::spawn(move || {
                    let result = server.run_with_stop(&stop, Duration::from_millis(10));
                    (server, result)
                })
            };
            Self {
                addr,
                device_id,
                stop,
                handle: Some(handle),
            }
        }

        fn stop(mut self) -> MeshServer<FileMeshHandler> {
            self.stop.store(true, Ordering::Relaxed);
            let handle = self.handle.take().expect("running server");
            let (server, result) = handle.join().expect("server thread");
            result.expect("server step");
            server
        }
    }

    impl Drop for RunningServer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                self.stop.store(true, Ordering::Relaxed);
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn udp_carrier_refuses_non_loopback_without_the_lan_opt_in() {
        let error = UdpCarrier::bind("0.0.0.0:0".parse().expect("addr"), false)
            .expect_err("a wildcard bind needs the opt-in");
        assert_eq!(error.code(), "denied");
        let carrier = UdpCarrier::bind("127.0.0.1:0".parse().expect("addr"), false)
            .expect("loopback binds");
        assert!(carrier.local_addr().expect("address").ip().is_loopback());
    }

    #[test]
    fn the_wire_carries_no_plaintext_and_tampering_replays_fail_closed() {
        // T-PUB-27 (F1): with a session installed, the frame on the wire is
        // ciphertext in a `KIND_SECRET` envelope; a captured datagram cannot
        // contain the prompt text, tampering fails the tag, and a replayed
        // frame is dropped by the nonce window.
        let client_eph = SessionSecrets::generate().expect("client eph");
        let server_eph = SessionSecrets::generate().expect("server eph");
        let mut client = UdpCarrier::bind("127.0.0.1:0".parse().unwrap(), false).expect("bind");
        let mut server = UdpCarrier::bind("127.0.0.1:0".parse().unwrap(), false).expect("bind");
        let client_addr = client.local_addr().expect("addr");
        let server_addr = server.local_addr().expect("addr");
        client.add_peer(PeerId::new(server_addr.to_string()).unwrap(), server_addr);
        server.add_peer(PeerId::new(client_addr.to_string()).unwrap(), client_addr);

        let client_crypto = SessionCrypto::derive(
            &client_eph,
            &server_eph.public_b64(),
            "device-client",
            "device-server",
        )
        .expect("derive");
        let server_crypto = SessionCrypto::derive(
            &server_eph,
            &client_eph.public_b64(),
            "device-client",
            "device-server",
        )
        .expect("derive");
        client.set_session(
            &PeerId::new(server_addr.to_string()).unwrap(),
            client_crypto,
            Role::Client,
        );
        server.set_session(
            &PeerId::new(client_addr.to_string()).unwrap(),
            server_crypto,
            Role::Server,
        );

        // One data frame carrying a prompt over the mesh.
        let prompt = b"the prompt: a secret sentence over the mesh";
        let frame = crate::transport::encode_frame(KIND_DATA, 1, 0, 1, prompt);
        let server_peer = PeerId::new(server_addr.to_string()).unwrap();

        // What actually goes on the wire.
        let sealed = client.seal_frame(&server_peer, &frame).expect("the frame is sealed");
        assert_eq!(sealed[5], KIND_SECRET, "the wire frame is a secret frame");
        assert!(
            !String::from_utf8_lossy(&sealed).contains("secret sentence"),
            "the captured datagram must not contain the prompt text"
        );
        assert_ne!(&sealed[..], &frame[..], "the wire bytes differ from plaintext");

        // The receiver recovers the exact original frame.
        client.send(&server_peer, &frame).expect("send on the wire");
        let (peer, received) = server
            .recv_timeout(Duration::from_millis(2_000))
            .expect("the sealed frame arrives");
        assert_eq!(peer.as_str(), client_addr.to_string());
        assert_eq!(received, frame, "the opened frame is byte-identical");
        assert_eq!(server.decryption_failures(), 0);

        // A tampered frame fails its tag and is dropped: the corruption knob
        // flips a byte of the ciphertext after the seal, exactly what an
        // on-path attacker would do.
        client.corrupt_next_data();
        client.send(&server_peer, &frame).expect("tampered send");
        assert!(
            server.recv_timeout(Duration::from_millis(2_000)).is_none(),
            "the tampered frame must be dropped"
        );
        assert!(server.decryption_failures() >= 1);

        // A verbatim replay of a delivered frame is dropped by the window.
        client.set_duplicate_every(1);
        client.send(&server_peer, &frame).expect("replay send");
        assert!(
            server.recv_timeout(Duration::from_millis(2_000)).is_some(),
            "the first copy is delivered"
        );
        assert!(
            server.recv_timeout(Duration::from_millis(2_000)).is_none(),
            "the replayed copy must be dropped"
        );
        assert!(server.decryption_failures() >= 2);
    }

    #[test]
    fn a_handshake_without_a_token_is_denied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (owner, membership, token, _) = owner_and_token();
        let server = make_server(dir.path(), owner, membership, Some(token), false, 2_000);
        let running = RunningServer::start(server);
        let client_key = KeyPair::generate().expect("client key");
        let error = match MeshClient::connect(running.addr, &client_key, None, test_client_config()) {
            Ok(_) => panic!("a tokenless handshake must be denied"),
            Err(error) => error,
        };
        assert!(matches!(error, MeshError::Denied(_)), "{error:?}");
        assert!(
            error.message().contains("join token"),
            "the reason should name the missing token: {}",
            error.message()
        );
        let _ = running.stop();
    }

    #[test]
    fn a_valid_token_is_pending_until_the_owner_approves() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (owner, membership, token, join) = owner_and_token();
        let server = make_server(dir.path(), owner, membership, Some(token), false, 2_000);
        let offer = server.offer().expect("offer");
        let running = RunningServer::start(server);
        assert_eq!(offer.host, "127.0.0.1");
        assert_eq!(offer.port, running.addr.port());

        let client_key = KeyPair::generate().expect("client key");
        let error = match MeshClient::connect(
            running.addr,
            &client_key,
            Some(join),
            test_client_config(),
        ) {
            Ok(_) => panic!("a pending join must be denied until approved"),
            Err(error) => error,
        };
        assert!(matches!(error, MeshError::Denied(_)), "{error:?}");
        assert!(
            error.message().contains("pending"),
            "the reason should say pending approval: {}",
            error.message()
        );

        let mut server = running.stop();
        assert!(server
            .pending()
            .contains(&client_key.device_id().to_string()));
        server.approve(client_key.device_id()).expect("approval");
        let running = RunningServer::start(server);
        let client = MeshClient::connect(running.addr, &client_key, None, test_client_config())
            .expect("the approved device is welcomed");
        match client.welcome() {
            MeshControl::Welcome { peer_id, .. } => assert_eq!(peer_id, &running.device_id),
            other => panic!("expected a welcome, got {other:?}"),
        }
        let _ = running.stop();
    }

    #[test]
    fn rpc_over_lossy_and_corrupting_udp_recovers() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sessions")).expect("sessions");
        fs::write(
            dir.path().join("sessions").join("demo.jsonl"),
            "{\"seq\":0,\"role\":\"user\",\"text\":\"hello\"}\n\
             {\"seq\":1,\"role\":\"assistant\",\"text\":\"world\"}\n",
        )
        .expect("demo session");

        let (owner, membership, token, join) = owner_and_token();
        let server = make_server(dir.path(), owner, membership, Some(token), false, 2_000);
        let running = RunningServer::start(server);
        let client_key = KeyPair::generate().expect("client key");
        let _ = match MeshClient::connect(
            running.addr,
            &client_key,
            Some(join),
            test_client_config(),
        ) {
            Ok(_) => panic!("pending"),
            Err(error) => error,
        };
        let mut server = running.stop();
        server.approve(client_key.device_id()).expect("approval");
        let running = RunningServer::start(server);
        let mut client = MeshClient::connect(running.addr, &client_key, None, test_client_config())
            .expect("welcome");

        client.carrier_mut().set_drop_every(7);
        client.carrier_mut().set_duplicate_every(9);
        client.carrier_mut().set_reorder_every(8);

        let sessions = client
            .call("sessions.list", Value::Null)
            .expect("sessions.list");
        let names: Vec<&str> = sessions
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"demo.jsonl"), "{sessions}");

        let transcript = client
            .call("transcript", json!({"name": "demo.jsonl", "limit": 10}))
            .expect("transcript");
        assert_eq!(transcript["count"], 2, "{transcript}");

        client.carrier_mut().corrupt_next_data();
        let prompt = client
            .call(
                "prompt",
                json!({"text": "x".repeat(1_500), "role": "user"}),
            )
            .expect("prompt");
        assert_eq!(prompt["queued"], true, "{prompt}");
        assert!(
            client.stats().retransmits > 0,
            "the corrupted fragment must be retransmitted: {:?}",
            client.stats()
        );
        let seq = prompt["seq"].as_u64().expect("seq");

        let queue = client.call("queue", Value::Null).expect("queue");
        assert!(queue["count"].as_u64().unwrap_or(0) >= 1, "{queue}");

        let cancelled = client
            .call("cancel", json!({"seq": seq}))
            .expect("cancel");
        assert_eq!(cancelled["cancelled"], true);

        let shared = client
            .call(
                "share",
                json!({"name": "artifact.txt", "content": "artifact over the mesh\n"}),
            )
            .expect("share");
        assert!(dir.path().join(".zero").join("inbox").join("artifact.txt").exists());
        assert_eq!(shared["bytes"], 23);

        let unsupported = client.call("steer", json!({"text": "no"})).expect_err("typed error");
        assert_eq!(unsupported.code(), "unsupported_method");

        let server = running.stop();
        // Under session encryption the corrupted fragment is stopped at the
        // crypto layer: its AEAD tag fails, it never reaches the stream mux,
        // and the retransmission still delivers the RPC. The server counts it
        // as a decryption failure rather than a mux-level corrupt drop.
        assert!(
            server.carrier.decryption_failures() >= 1,
            "the server must count the tampered ciphertext"
        );
    }

    #[test]
    fn an_idle_peer_is_evicted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (owner, membership, token, join) = owner_and_token();
        let server = make_server(dir.path(), owner, membership, Some(token), true, 300);
        let running = RunningServer::start(server);
        let client_key = KeyPair::generate().expect("client key");
        let client = MeshClient::connect(running.addr, &client_key, Some(join), test_client_config())
            .expect("auto-approved welcome");
        drop(client);
        thread::sleep(Duration::from_millis(700));
        let server = running.stop();
        assert!(server.evicted() >= 1, "evicted {}", server.evicted());
        assert!(server.peers().is_empty());
    }

    #[test]
    fn the_file_handler_serves_sessions_queue_and_artifacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sessions")).expect("sessions");
        fs::write(
            dir.path().join("sessions").join("demo.jsonl"),
            "{\"seq\":0,\"text\":\"one\"}\n{\"seq\":1,\"text\":\"two\"}\n",
        )
        .expect("session");
        let mut handler = FileMeshHandler::new(dir.path()).expect("handler");

        let sessions = handler
            .handle("sessions.list", &Value::Null)
            .expect("sessions.list");
        assert_eq!(sessions.as_array().expect("array").len(), 1);
        let transcript = handler
            .handle("transcript", &json!({"name": "demo.jsonl"}))
            .expect("transcript");
        assert_eq!(transcript["count"], 2);

        let prompt = handler
            .handle("prompt", &json!({"text": "queued prompt"}))
            .expect("prompt");
        let seq = prompt["seq"].as_u64().expect("seq");
        let queue = handler.handle("queue", &Value::Null).expect("queue");
        assert_eq!(queue["count"], 1, "{queue}");
        handler
            .handle("cancel", &json!({"seq": seq}))
            .expect("cancel");
        let queue = handler.handle("queue", &Value::Null).expect("queue");
        assert_eq!(queue["count"], 0, "{queue}");

        let shared = handler
            .handle("share", &json!({"name": "artifact.txt", "content": "bytes"}))
            .expect("share");
        assert_eq!(shared["bytes"], 5);
        assert!(dir.path().join(".zero").join("inbox").join("artifact.txt").exists());

        assert_eq!(
            handler
                .handle("steer", &Value::Null)
                .expect_err("unsupported")
                .code(),
            "unsupported_method"
        );
        assert_eq!(
            handler
                .handle("share", &json!({"name": "../escape", "content": "x"}))
                .expect_err("path traversal is refused")
                .code(),
            "invalid"
        );
    }

    #[test]
    fn server_client_and_handler_bounds_are_typed() {
        assert!(MeshServerConfig {
            max_peers: 0,
            ..MeshServerConfig::default()
        }
        .validate()
        .is_err());
        assert!(MeshClientConfig {
            connect_timeout_ms: 0,
            ..MeshClientConfig::default()
        }
        .validate()
        .is_err());
        assert!(MeshServerConfig {
            protocol: MESH_PROTOCOL + 1,
            ..MeshServerConfig::default()
        }
        .validate()
        .is_err());
        assert!(MeshServerConfig {
            idle_timeout_ms: 100,
            stream: StreamConfig {
                keepalive_interval_ms: 500,
                ..StreamConfig::default()
            },
            ..MeshServerConfig::default()
        }
        .validate()
        .is_err());
    }
}

