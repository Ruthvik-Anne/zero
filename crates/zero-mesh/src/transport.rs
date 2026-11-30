//! Reliable session stream over datagrams (T-MESH-07, MESH-01, MESH-04,
//! MESH-05).
//!
//! The overlay carries datagrams, not an IP stack. This slice is the small
//! reliable layer the mesh needs above that carrier: a source byte stream is
//! fragmented, each fragment carries a sequence number and a blake3 hash, a
//! bounded window controls how many fragments may be in flight, acks drive
//! retransmission, and the receiver reassembles duplicates and out-of-order
//! arrivals back into the exact original bytes. See
//! `docs/decisions/0002-mesh-transport.md` for why datagram streams were chosen
//! over a userspace TCP/IP stack.
//!
//! The only transport seam is [`DatagramIo`]:
//!
//! ```text
//! send(peer, bytes)          enqueue one datagram for a peer
//! recv() -> Option<(peer, bytes)>   the next inbound datagram, or None
//! ```
//!
//! A WireGuard-style userspace overlay supplies that trait with its real
//! encrypted datagram carrier. This module opens no socket and reads no clock;
//! [`SimulatedNet`] is an in-memory loss/reorder/duplicate harness for tests and
//! for the prototype in [`move_stream`].
//!
//! [`SessionStream`] is the sender side. It is built from the source bytes once,
//! encodes one data frame per fragment, and exposes [`SessionStream::poll`]
//! (which frames may be sent or retransmitted at a round) and
//! [`SessionStream::on_ack`]. [`Reassembler`] is the receiver side. It validates
//! each frame, suppresses duplicates, buffers a bounded amount of out-of-order
//! data, and returns the ack to send. [`move_stream`] wires the two ends
//! together over one [`DatagramIo`] and writes the reassembled stream to a sink.
//!
//! The prototype is deliberately single-process: `move_stream` runs both ends,
//! so the harness can prove the Done criterion — a representative session JSONL
//! stream moves byte-identically under loss, reordering, and duplication —
//! without a network. `move_streams` does the same for several concurrent
//! streams (a session journal and a control channel) over one carrier.
//!
//! [`StreamMux`] is the hardened, multiplexed endpoint. It owns one
//! [`AdaptiveSender`] and one [`Reassembler`] per stream id, so loss on one
//! stream never blocks another stream's contiguous prefix. It drops a datagram
//! whose hash or structure is bad, counts it in [`TransferStats::dropped_corrupt`],
//! and lets the sender's retransmission repair it instead of failing the whole
//! stream. `StreamError::Corrupt` is therefore reserved for unrecoverable input
//! (a reassembled stream that differs from its source, or an impossible frame
//! shape at an API boundary).
//!
//! The sender is adaptive rather than fixed-window: it keeps an EWMA round-trip
//! estimate and a derived retransmit timeout, grows a congestion window on each
//! ack, halves it on a timeout, bounds both, and paces at most
//! `pacing_fragments` frames per tick. Time is injected as `now_ms`; the module
//! still opens no socket, starts no thread, and reads no clock.
//!
//! Wire format per datagram:
//!
//! ```text
//! magic "ZMST" (4) | version (1) | kind (1) | stream id (8) |
//! fragment index (4) | total fragments (4) | payload length (2) |
//! payload | blake3 body hash truncated to 16 bytes
//! ```
//!
//! Kind `0` is a data fragment, `1` an acknowledgement, `2` a keepalive, and
//! `3` a graceful close. Control frames carry no payload and no fragment index.
//! Integers are big-endian. Every fragment is hashed, so a flipped byte is
//! rejected before it can enter the reassembly buffer; the hardened mux drops
//! and counts it rather than ending the stream.
//!
//! ### Legacy single-stream driver
//!
//! [`move_stream`] is the original T-MESH-07 evidence path and keeps its strict
//! behaviour: the first corrupt datagram is `StreamError::Corrupt`, which is
//! what `a_corrupt_datagram_fails_the_stream` asserts. Production and the
//! multiplexed prototype use [`StreamMux`] / [`move_streams`], where a corrupt
//! fragment is dropped, counted, and retransmitted. The ADR records this split
//! and why the legacy test was not rewritten.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// Wire protocol version carried by every frame.
pub const PROTOCOL_VERSION: u8 = 1;

/// Frame magic, the first four bytes of every datagram.
pub const FRAME_MAGIC: [u8; 4] = *b"ZMST";

/// Bytes of each frame's blake3 body hash that travel on the wire.
pub const HASH_BYTES: usize = 16;

/// Fixed header length: magic, version, kind, stream id, index, total, length.
pub const FRAME_HEADER_BYTES: usize = 4 + 1 + 1 + 8 + 4 + 4 + 2;

/// Default payload bytes per fragment: a conservative overlay datagram size.
pub const DEFAULT_FRAGMENT_BYTES: usize = 512;

/// Largest accepted fragment payload, in bytes.
pub const MAX_FRAGMENT_BYTES: usize = 1200;

/// Default number of unacknowledged fragments allowed in flight.
pub const DEFAULT_WINDOW: usize = 8;

/// Largest accepted send window, in fragments.
pub const MAX_WINDOW: usize = 128;

/// Default out-of-order reassembly slots.
pub const DEFAULT_BUFFERED: usize = 32;

/// Largest accepted out-of-order reassembly buffer, in fragments.
pub const MAX_BUFFERED: usize = 256;

/// Default largest stream this layer will move, in bytes: 4 MiB.
pub const DEFAULT_STREAM_BYTES: usize = 4 * 1024 * 1024;

/// Largest stream this layer will move, in bytes: 8 MiB.
pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Default largest fragment count for one stream.
pub const DEFAULT_FRAGMENTS: usize = 16_384;

/// Largest fragment count for one stream.
pub const MAX_FRAGMENTS: usize = 16_384;

/// Default retransmissions allowed per fragment.
pub const DEFAULT_RETRANSMITS: u8 = 8;

/// Largest retransmissions allowed per fragment.
pub const MAX_RETRANSMITS: u8 = 16;

/// Default round budget for one transfer.
pub const DEFAULT_ROUNDS: u32 = 10_000;

/// Largest round budget for one transfer.
pub const MAX_ROUNDS: u32 = 50_000;

/// Longest accepted peer id, in bytes.
pub const MAX_PEER_BYTES: usize = 256;

/// Default number of concurrently open stream ids per endpoint.
pub const DEFAULT_STREAMS: usize = 64;

/// Largest number of concurrently open stream ids per endpoint.
pub const MAX_STREAMS: usize = 256;

/// Default initial congestion window, in fragments.
pub const DEFAULT_INITIAL_CWND: usize = 8;

/// Smallest usable congestion window, in fragments.
pub const MIN_CWND: usize = 1;

/// Default largest congestion window, in fragments.
pub const DEFAULT_MAX_CWND: usize = 32;

/// Default frame budget per stream per tick.
pub const DEFAULT_PACING: usize = 4;

/// Default initial retransmit timeout, in milliseconds.
pub const DEFAULT_INITIAL_RTO_MS: u64 = 200;

/// Smallest retransmit timeout, in milliseconds.
pub const MIN_RTO_MS: u64 = 20;

/// Largest retransmit timeout, in milliseconds.
pub const MAX_RTO_MS: u64 = 5_000;

/// Default per-stream replay window, in fragments.
pub const DEFAULT_REPLAY_WINDOW: u32 = 1024;

/// Largest accepted per-stream replay window, in fragments.
pub const MAX_REPLAY_WINDOW: u32 = 4096;

/// Default idle keepalive interval, in milliseconds.
pub const DEFAULT_KEEPALIVE_MS: u64 = 5_000;

/// Largest accepted keepalive interval, in milliseconds.
pub const MAX_KEEPALIVE_MS: u64 = 60_000;

/// Default idle timeout, in milliseconds.
pub const DEFAULT_IDLE_MS: u64 = 30_000;

/// Largest accepted idle timeout, in milliseconds.
pub const MAX_IDLE_MS: u64 = 600_000;

/// Default prototype tick length, in milliseconds.
pub const DEFAULT_TICK_MS: u64 = 10;

/// Largest accepted prototype tick length, in milliseconds.
pub const MAX_TICK_MS: u64 = 1_000;

/// Reserved stream id for carrier-wide control frames (keepalive).
pub const CONTROL_STREAM_ID: u64 = 0;

/// Domain separator for the deterministic stream id.
const STREAM_ID_DOMAIN: &[u8] = b"zero.mesh.transport.stream.v1\0";

/// Frame kind for a data fragment.
pub(crate) const KIND_DATA: u8 = 0;

/// Frame kind for an **encrypted** data fragment (T-PUB-27). The endpoint's
/// carrier seals every [`KIND_DATA`] frame into this kind when a session key
/// exists, and opens it back into [`KIND_DATA`] before the stream mux sees
/// it; nothing else in the transport treats it specially.
pub(crate) const KIND_SECRET: u8 = 5;

/// Frame kind for an acknowledgement.
const KIND_ACK: u8 = 1;

/// Frame kind for a keepalive.
const KIND_KEEPALIVE: u8 = 2;

/// Frame kind for a graceful close.
const KIND_CLOSE: u8 = 3;

/// Frame kind for a JSON control frame (handshake).
const KIND_CONTROL: u8 = 4;

/// A transport-layer failure.
///
/// These are transport errors, not [`zero_types::ZeroError`]s: a corrupt or
/// oversized datagram, a stream that made no progress inside its budget, and a
/// local read or write failure are all reported here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamError {
    /// A frame failed its structure or hash check, or disagreed with the
    /// stream's established id or fragment count.
    #[error("corrupt stream frame: {0}")]
    Corrupt(String),
    /// A fragment, buffer, stream, or configuration value is above its bound.
    #[error("stream limit exceeded: {0}")]
    Oversized(String),
    /// The stream made no progress inside its retransmission or round budget.
    #[error("stream timed out: {0}")]
    Timeout(String),
    /// A caller-supplied configuration or local input is unusable.
    #[error("invalid stream input: {0}")]
    Invalid(String),
    /// The local reader or writer failed.
    #[error("stream io failed: {0}")]
    Io(String),
}

/// The identity of the peer on the other side of a datagram link.
///
/// It is an opaque label (a device id or an overlay address label), not a
/// network address: the [`DatagramIo`] implementation decides how to route it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PeerId(String);

impl PeerId {
    /// Build a peer id. It must be non-empty and at most [`MAX_PEER_BYTES`].
    pub fn new(value: impl Into<String>) -> Result<Self, StreamError> {
        let value = value.into();
        if value.is_empty() {
            return Err(StreamError::Invalid("a peer id must not be empty".into()));
        }
        if value.len() > MAX_PEER_BYTES {
            return Err(StreamError::Oversized(format!(
                "peer id is {} bytes; the limit is {MAX_PEER_BYTES}",
                value.len()
            )));
        }
        Ok(Self(value))
    }

    /// The label as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PeerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// The datagram carrier seam.
///
/// The mesh supplies this trait with a userspace encrypted overlay (the
/// WireGuard-style carrier in MESH-01); the prototype supplies [`SimulatedNet`].
/// The trait deliberately carries bytes and an opaque peer id only: no socket,
/// address, clock, or crypto type leaks into the stream layer.
pub trait DatagramIo {
    /// Send one datagram to `peer`.
    fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError>;

    /// Receive the next datagram, or `None` when the carrier has nothing ready.
    fn recv(&mut self) -> Option<(PeerId, Vec<u8>)>;
}

/// Bounds for one session stream.
///
/// The legacy [`SessionStream`] uses `window` and `retransmit_after_rounds`
/// only. [`AdaptiveSender`] and [`StreamMux`] additionally use the congestion,
/// pacing, RTT, replay, keepalive, and idle fields; see [`Self::validate`] for
/// every bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamConfig {
    /// Payload bytes per fragment, at most [`MAX_FRAGMENT_BYTES`].
    pub fragment_bytes: usize,
    /// Unacknowledged fragments allowed in flight by the legacy sender, at most
    /// [`MAX_WINDOW`].
    pub window: usize,
    /// Out-of-order reassembly slots, at most [`MAX_BUFFERED`].
    pub max_buffered: usize,
    /// Largest source stream, in bytes, at most [`MAX_STREAM_BYTES`].
    pub max_stream_bytes: usize,
    /// Largest fragment count, at most [`MAX_FRAGMENTS`].
    pub max_fragments: usize,
    /// Retransmissions allowed per fragment, at most [`MAX_RETRANSMITS`].
    pub max_retransmits: u8,
    /// Total poll rounds or ticks before the transfer times out, at most
    /// [`MAX_ROUNDS`].
    pub max_rounds: u32,
    /// Rounds a legacy fragment waits for an ack before it is resent.
    pub retransmit_after_rounds: u32,
    /// Concurrent stream ids one [`StreamMux`] endpoint may hold, at most
    /// [`MAX_STREAMS`].
    pub max_streams: usize,
    /// Initial congestion window of an [`AdaptiveSender`], in fragments.
    pub initial_cwnd: usize,
    /// Largest congestion window of an [`AdaptiveSender`], at most
    /// [`MAX_WINDOW`].
    pub max_cwnd: usize,
    /// Frames one stream may emit per tick, at most [`MAX_WINDOW`].
    pub pacing_fragments: usize,
    /// Retransmit timeout before any RTT sample, in milliseconds.
    pub initial_rto_ms: u64,
    /// Smallest retransmit timeout, in milliseconds.
    pub min_rto_ms: u64,
    /// Largest retransmit timeout, in milliseconds, at most [`MAX_RTO_MS`].
    pub max_rto_ms: u64,
    /// Per-stream replay window, in fragments, at most
    /// [`MAX_REPLAY_WINDOW`].
    pub replay_window: u32,
    /// Keepalive interval while a stream is open, in milliseconds, at most
    /// [`MAX_KEEPALIVE_MS`].
    pub keepalive_interval_ms: u64,
    /// Idle timeout with no inbound traffic, in milliseconds, at most
    /// [`MAX_IDLE_MS`].
    pub idle_timeout_ms: u64,
    /// Wall-clock advance per prototype tick, in milliseconds, at most
    /// [`MAX_TICK_MS`].
    pub tick_ms: u64,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            fragment_bytes: DEFAULT_FRAGMENT_BYTES,
            window: DEFAULT_WINDOW,
            max_buffered: DEFAULT_BUFFERED,
            max_stream_bytes: DEFAULT_STREAM_BYTES,
            max_fragments: DEFAULT_FRAGMENTS,
            max_retransmits: DEFAULT_RETRANSMITS,
            max_rounds: DEFAULT_ROUNDS,
            retransmit_after_rounds: 2,
            max_streams: DEFAULT_STREAMS,
            initial_cwnd: DEFAULT_INITIAL_CWND,
            max_cwnd: DEFAULT_MAX_CWND,
            pacing_fragments: DEFAULT_PACING,
            initial_rto_ms: DEFAULT_INITIAL_RTO_MS,
            min_rto_ms: MIN_RTO_MS,
            max_rto_ms: MAX_RTO_MS,
            replay_window: DEFAULT_REPLAY_WINDOW,
            keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
            idle_timeout_ms: DEFAULT_IDLE_MS,
            tick_ms: DEFAULT_TICK_MS,
        }
    }
}

impl StreamConfig {
    /// Refuse a configuration the sender or receiver cannot honour.
    ///
    /// A zero or nonsensical value is [`StreamError::Invalid`]; a value above a
    /// ceiling is [`StreamError::Oversized`]. A retransmit wait longer than the
    /// whole round budget is invalid, because no retransmission could happen.
    pub fn validate(&self) -> Result<(), StreamError> {
        bounded("fragment_bytes", self.fragment_bytes, 1, MAX_FRAGMENT_BYTES)?;
        bounded("window", self.window, 1, MAX_WINDOW)?;
        bounded("max_buffered", self.max_buffered, 1, MAX_BUFFERED)?;
        bounded(
            "max_stream_bytes",
            self.max_stream_bytes,
            1,
            MAX_STREAM_BYTES,
        )?;
        bounded("max_fragments", self.max_fragments, 1, MAX_FRAGMENTS)?;
        bounded(
            "max_retransmits",
            usize::from(self.max_retransmits),
            1,
            usize::from(MAX_RETRANSMITS),
        )?;
        bounded(
            "max_rounds",
            self.max_rounds as usize,
            1,
            MAX_ROUNDS as usize,
        )?;
        bounded(
            "retransmit_after_rounds",
            self.retransmit_after_rounds as usize,
            1,
            self.max_rounds as usize,
        )?;
        bounded("max_streams", self.max_streams, 1, MAX_STREAMS)?;
        bounded("initial_cwnd", self.initial_cwnd, MIN_CWND, MAX_WINDOW)?;
        bounded("max_cwnd", self.max_cwnd, MIN_CWND, MAX_WINDOW)?;
        if self.initial_cwnd > self.max_cwnd {
            return Err(StreamError::Invalid(format!(
                "initial_cwnd is {}; max_cwnd is {} and must not be smaller",
                self.initial_cwnd, self.max_cwnd
            )));
        }
        bounded("pacing_fragments", self.pacing_fragments, 1, MAX_WINDOW)?;
        bounded("initial_rto_ms", self.initial_rto_ms as usize, 1, MAX_RTO_MS as usize)?;
        bounded("min_rto_ms", self.min_rto_ms as usize, 1, MAX_RTO_MS as usize)?;
        bounded("max_rto_ms", self.max_rto_ms as usize, 1, MAX_RTO_MS as usize)?;
        if self.min_rto_ms > self.max_rto_ms {
            return Err(StreamError::Invalid(format!(
                "min_rto_ms is {}; max_rto_ms is {} and must not be smaller",
                self.min_rto_ms, self.max_rto_ms
            )));
        }
        if !(self.min_rto_ms..=self.max_rto_ms).contains(&self.initial_rto_ms) {
            return Err(StreamError::Invalid(format!(
                "initial_rto_ms {} is outside {}..={}",
                self.initial_rto_ms, self.min_rto_ms, self.max_rto_ms
            )));
        }
        bounded(
            "replay_window",
            self.replay_window as usize,
            1,
            MAX_REPLAY_WINDOW as usize,
        )?;
        bounded(
            "keepalive_interval_ms",
            self.keepalive_interval_ms as usize,
            1,
            MAX_KEEPALIVE_MS as usize,
        )?;
        bounded(
            "idle_timeout_ms",
            self.idle_timeout_ms as usize,
            1,
            MAX_IDLE_MS as usize,
        )?;
        if self.idle_timeout_ms < self.keepalive_interval_ms {
            return Err(StreamError::Invalid(format!(
                "idle_timeout_ms {} is shorter than keepalive_interval_ms {}",
                self.idle_timeout_ms, self.keepalive_interval_ms
            )));
        }
        bounded("tick_ms", self.tick_ms as usize, 1, MAX_TICK_MS as usize)?;
        Ok(())
    }
}

fn bounded(name: &str, value: usize, min: usize, max: usize) -> Result<(), StreamError> {
    if value < min {
        return Err(StreamError::Invalid(format!(
            "{name} is {value}; it must be at least {min}"
        )));
    }
    if value > max {
        return Err(StreamError::Oversized(format!(
            "{name} is {value}; the limit is {max}"
        )));
    }
    Ok(())
}

/// What one transfer moved.
///
/// The adaptive/multiplexed path fills every field. The legacy [`move_stream`]
/// path fills `bytes`, `fragments`, `retransmits`, `reordered`, `duplicates`,
/// and `cwnd` (the fixed window) and leaves the RTT and per-stream map empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStats {
    /// Reassembled stream length in bytes; equals the source length.
    pub bytes: usize,
    /// Number of fragments the source was split into.
    pub fragments: usize,
    /// Retransmissions the sender performed.
    pub retransmits: u32,
    /// Fragments dropped because their hash or structure failed.
    pub dropped_corrupt: u32,
    /// Unique fragments the receiver accepted out of order.
    pub reordered: u32,
    /// Fragments repeated by the sender or the carrier and suppressed.
    pub duplicates: u32,
    /// Smoothed round-trip estimate in milliseconds; zero when unsampled.
    pub rtt_ms: u64,
    /// Smallest congestion window across the transfer's senders, in fragments.
    pub cwnd: usize,
    /// Bytes moved per stream id.
    pub stream_bytes: BTreeMap<u64, usize>,
}

/// The sender half of one session stream.
///
/// The source is fragmented and encoded once. [`Self::poll`] returns the frames
/// that may be sent in a round: first sends fill the window in fragment order,
/// and any unacknowledged fragment whose retransmit wait has elapsed is resent
/// while it has retransmissions left. [`Self::on_ack`] retires a fragment and
/// frees its window slot.
#[derive(Debug, Clone)]
pub struct SessionStream {
    stream_id: u64,
    total: u32,
    bytes: usize,
    config: StreamConfig,
    frames: Vec<Vec<u8>>,
    state: Vec<FragmentState>,
    acked_count: usize,
    in_flight_count: usize,
    retransmits: u32,
}

#[derive(Debug, Clone, Copy)]
struct FragmentState {
    acked: bool,
    in_flight: bool,
    attempts: u8,
    due_round: u32,
}

impl SessionStream {
    /// Fragment `source` into an encoded stream identified by `stream_id`.
    ///
    /// The whole source is bounded by [`StreamConfig::max_stream_bytes`], and
    /// the resulting fragment count by [`StreamConfig::max_fragments`]. An empty
    /// source is a complete stream with zero fragments.
    pub fn new(stream_id: u64, source: &[u8], config: &StreamConfig) -> Result<Self, StreamError> {
        config.validate()?;
        if source.len() > config.max_stream_bytes {
            return Err(StreamError::Oversized(format!(
                "source is {} bytes; this stream moves at most {}",
                source.len(),
                config.max_stream_bytes
            )));
        }

        let fragment_count = source.len().div_ceil(config.fragment_bytes);
        if fragment_count > config.max_fragments {
            return Err(StreamError::Oversized(format!(
                "source needs {fragment_count} fragments; the limit is {}",
                config.max_fragments
            )));
        }
        let total = u32::try_from(fragment_count).map_err(|_| {
            StreamError::Oversized("fragment count does not fit the wire header".to_string())
        })?;

        let frames = source
            .chunks(config.fragment_bytes)
            .enumerate()
            .map(|(index, payload)| encode_data(stream_id, index as u32, total, payload))
            .collect::<Vec<_>>();

        Ok(Self {
            stream_id,
            total,
            bytes: source.len(),
            config: *config,
            state: vec![
                FragmentState {
                    acked: false,
                    in_flight: false,
                    attempts: 0,
                    due_round: 0,
                };
                frames.len()
            ],
            frames,
            acked_count: 0,
            in_flight_count: 0,
            retransmits: 0,
        })
    }

    /// The stream id carried by every frame.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Fragment count for this stream.
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Source length in bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Fragments acknowledged so far.
    pub fn acked_fragments(&self) -> usize {
        self.acked_count
    }

    /// Fragments currently in flight.
    pub fn in_flight(&self) -> usize {
        self.in_flight_count
    }

    /// Retransmissions performed so far.
    pub fn retransmits(&self) -> u32 {
        self.retransmits
    }

    /// True when every fragment has been acknowledged.
    pub fn is_complete(&self) -> bool {
        self.acked_count == self.total as usize
    }

    /// True when every outstanding fragment has spent its retransmission
    /// budget and its last wait has elapsed, so no further progress is possible.
    pub fn is_stalled(&self, round: u32) -> bool {
        !self.is_complete()
            && self.state.iter().all(|state| {
                state.acked
                    || (state.attempts >= self.config.max_retransmits && state.due_round <= round)
            })
    }

    /// The frames to send or resend in `round`.
    ///
    /// New fragments are sent only while fewer than [`StreamConfig::window`]
    /// fragments are in flight. A retransmission does not consume another slot.
    pub fn poll(&mut self, round: u32) -> Vec<Vec<u8>> {
        let after = self.config.retransmit_after_rounds;
        let max_attempts = self.config.max_retransmits;
        let window = self.config.window;
        let mut out = Vec::new();

        for (index, state) in self.state.iter_mut().enumerate() {
            if state.acked {
                continue;
            }
            if state.in_flight {
                if state.due_round <= round && state.attempts < max_attempts {
                    state.attempts += 1;
                    state.due_round = round.saturating_add(after);
                    self.retransmits += 1;
                    out.push(self.frames[index].clone());
                }
            } else if self.in_flight_count < window {
                state.in_flight = true;
                state.due_round = round.saturating_add(after);
                self.in_flight_count += 1;
                out.push(self.frames[index].clone());
            }
        }

        out
    }

    /// Retire fragment `index` after an ack.
    ///
    /// Returns `true` when the ack moved a fragment from unacknowledged to
    /// acknowledged. A duplicate ack, or an index outside the stream, is
    /// `false` and changes nothing.
    pub fn on_ack(&mut self, index: u32) -> bool {
        let Some(state) = self.state.get_mut(index as usize) else {
            return false;
        };
        if state.acked {
            return false;
        }
        state.acked = true;
        if state.in_flight {
            state.in_flight = false;
            self.in_flight_count -= 1;
        }
        self.acked_count += 1;
        true
    }
}

/// The receiver half of one session stream.
///
/// Every accepted fragment yields the ack datagram to return. A duplicate is
/// acked again without being appended; an out-of-order fragment is buffered
/// within [`StreamConfig::max_buffered`] slots and drained as soon as the gap
/// closes.
#[derive(Debug, Clone)]
pub struct Reassembler {
    stream_id: u64,
    total: u32,
    config: StreamConfig,
    next: u32,
    out: Vec<u8>,
    pending: BTreeMap<u32, Vec<u8>>,
    buffered_bytes: usize,
    received: u32,
    reordered: u32,
    duplicates: u32,
    stale: u32,
    replay_window: u32,
}

impl Reassembler {
    /// Prepare to reassemble a stream of `total` fragments.
    ///
    /// The count is bounded by [`StreamConfig::max_fragments`]. A zero count is
    /// an empty stream and is complete immediately.
    pub fn new(stream_id: u64, total: u32, config: &StreamConfig) -> Result<Self, StreamError> {
        config.validate()?;
        if total as usize > config.max_fragments {
            return Err(StreamError::Oversized(format!(
                "stream declares {total} fragments; the limit is {}",
                config.max_fragments
            )));
        }
        Ok(Self {
            stream_id,
            total,
            config: *config,
            next: 0,
            out: Vec::new(),
            pending: BTreeMap::new(),
            buffered_bytes: 0,
            received: 0,
            reordered: 0,
            duplicates: 0,
            stale: 0,
            replay_window: config.replay_window,
        })
    }

    /// The stream id this receiver accepts.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// The declared fragment count.
    pub fn total_fragments(&self) -> u32 {
        self.total
    }

    /// The next fragment index the contiguous prefix expects.
    pub fn next_expected(&self) -> u32 {
        self.next
    }

    /// Unique fragments accepted so far.
    pub fn received_fragments(&self) -> u32 {
        self.received
    }

    /// Unique fragments accepted ahead of the contiguous prefix.
    pub fn reordered(&self) -> u32 {
        self.reordered
    }

    /// Duplicate fragments suppressed.
    pub fn duplicates(&self) -> u32 {
        self.duplicates
    }

    /// Fragments older than the replay window and refused as stale.
    pub fn stale(&self) -> u32 {
        self.stale
    }

    /// The per-stream replay window, in fragments.
    pub fn replay_window(&self) -> u32 {
        self.replay_window
    }

    /// Out-of-order fragments currently buffered.
    pub fn buffered(&self) -> usize {
        self.pending.len()
    }

    /// True when the contiguous prefix covers the whole declared stream.
    pub fn is_complete(&self) -> bool {
        self.next == self.total
    }

    /// Decode one inbound datagram and accept it when it is a data frame.
    ///
    /// Returns `Some(ack)` for a data frame and `None` for an ack frame. A
    /// corrupt or oversized datagram is [`StreamError::Corrupt`] or
    /// [`StreamError::Oversized`].
    pub fn accept_datagram(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, StreamError> {
        let frame = decode_frame(bytes, self.config.fragment_bytes)?;
        match &frame {
            Frame::Data { .. } => Ok(Some(self.accept(&frame)?)),
            Frame::Ack { .. } | Frame::Keepalive { .. } | Frame::Close { .. } | Frame::Control { .. } => {
                Ok(None)
            }
        }
    }

    /// Consume the stream once every fragment has arrived.
    ///
    /// An incomplete stream is [`StreamError::Corrupt`]: the caller must not
    /// treat a missing fragment as the end of the stream.
    pub fn finish(self) -> Result<Vec<u8>, StreamError> {
        if !self.is_complete() {
            return Err(StreamError::Corrupt(format!(
                "stream reassembled {} of {} fragments",
                self.next, self.total
            )));
        }
        Ok(self.out)
    }

    fn accept(&mut self, frame: &Frame) -> Result<Vec<u8>, StreamError> {
        let Frame::Data {
            stream_id,
            index,
            total,
            payload,
        } = frame
        else {
            return Err(StreamError::Corrupt(
                "an acknowledgement was offered to the reassembler".into(),
            ));
        };

        if *stream_id != self.stream_id {
            return Err(StreamError::Corrupt(format!(
                "frame is for stream {:016x}; this receiver holds {:016x}",
                stream_id, self.stream_id
            )));
        }
        if *total != self.total {
            return Err(StreamError::Corrupt(format!(
                "frame declares {total} fragments; this stream has {}",
                self.total
            )));
        }
        if *index >= self.total {
            return Err(StreamError::Corrupt(format!(
                "fragment index {index} is outside a {}-fragment stream",
                self.total
            )));
        }
        if payload.is_empty() {
            return Err(StreamError::Corrupt(format!(
                "fragment {index} carries no payload"
            )));
        }
        if payload.len() > self.config.fragment_bytes {
            return Err(StreamError::Oversized(format!(
                "fragment {index} is {} bytes; the configured fragment size is {}",
                payload.len(),
                self.config.fragment_bytes
            )));
        }

        let ack = encode_ack(self.stream_id, *index, self.total);

        if *index < self.next {
            if self.next - *index > self.replay_window {
                self.stale += 1;
            } else {
                self.duplicates += 1;
            }
            return Ok(ack);
        }
        if self.pending.contains_key(index) {
            self.duplicates += 1;
            return Ok(ack);
        }

        if *index != self.next {
            if self.pending.len() >= self.config.max_buffered {
                return Err(StreamError::Oversized(format!(
                    "reassembly buffer already holds {} fragments; the limit is {}",
                    self.pending.len(),
                    self.config.max_buffered
                )));
            }
            if self.out.len() + self.buffered_bytes + payload.len() > self.config.max_stream_bytes {
                return Err(StreamError::Oversized(format!(
                    "reassembly would exceed the {} byte stream limit",
                    self.config.max_stream_bytes
                )));
            }
            self.pending.insert(*index, payload.clone());
            self.buffered_bytes += payload.len();
            self.reordered += 1;
            return Ok(ack);
        }

        if self.out.len() + self.buffered_bytes + payload.len() > self.config.max_stream_bytes {
            return Err(StreamError::Oversized(format!(
                "reassembly would exceed the {} byte stream limit",
                self.config.max_stream_bytes
            )));
        }
        self.out.extend_from_slice(payload);
        self.next += 1;
        self.received += 1;

        loop {
            let next = self.next;
            let Some(payload) = self.pending.remove(&next) else {
                break;
            };
            self.buffered_bytes -= payload.len();
            self.out.extend_from_slice(&payload);
            self.next += 1;
            self.received += 1;
        }

        Ok(ack)
    }
}

/// Per-fragment state for [`AdaptiveSender`].
#[derive(Debug, Clone, Copy)]
struct AdaptiveFragment {
    acked: bool,
    in_flight: bool,
    attempts: u8,
    sent_ms: u64,
    due_ms: u64,
}

/// Sender half of one multiplexed stream (T-MESH-07 hardening).
///
/// Unlike the fixed-window [`SessionStream`], this sender keeps an EWMA RTT, a
/// derived retransmit timeout, and a bounded congestion window. The congestion
/// window starts at [`StreamConfig::initial_cwnd`], grows by one fragment per
/// acknowledged fragment up to [`StreamConfig::max_cwnd`], and halves (never
/// below [`MIN_CWND`]) when a fragment times out. The RTO doubles on a timeout
/// and is clamped to `min_rto_ms..=max_rto_ms`. [`Self::poll_at`] emits at most
/// [`StreamConfig::pacing_fragments`] frames per tick.
#[derive(Debug, Clone)]
pub struct AdaptiveSender {
    stream_id: u64,
    total: u32,
    bytes: usize,
    frames: Vec<Vec<u8>>,
    state: Vec<AdaptiveFragment>,
    config: StreamConfig,
    acked_count: usize,
    in_flight_count: usize,
    retransmits: u32,
    cwnd: usize,
    srtt_ms: Option<u64>,
    rttvar_ms: u64,
    rto_ms: u64,
}

impl AdaptiveSender {
    /// Fragment `source` for `stream_id` with the adaptive sender.
    pub fn new(stream_id: u64, source: &[u8], config: &StreamConfig) -> Result<Self, StreamError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(StreamError::Invalid(format!(
                "stream id {CONTROL_STREAM_ID} is reserved for control frames"
            )));
        }
        let base = SessionStream::new(stream_id, source, config)?;
        let total = base.total;
        let bytes = base.bytes;
        let frames = base.frames;
        let count = frames.len();
        Ok(Self {
            stream_id,
            total,
            bytes,
            state: vec![
                AdaptiveFragment {
                    acked: false,
                    in_flight: false,
                    attempts: 0,
                    sent_ms: 0,
                    due_ms: 0,
                };
                count
            ],
            frames,
            config: *config,
            acked_count: 0,
            in_flight_count: 0,
            retransmits: 0,
            cwnd: config.initial_cwnd,
            srtt_ms: None,
            rttvar_ms: 0,
            rto_ms: config.initial_rto_ms,
        })
    }

    /// The stream id carried by every frame.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Declared fragment count.
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Source length in bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Fragments acknowledged so far.
    pub fn acked_fragments(&self) -> usize {
        self.acked_count
    }

    /// Fragments currently in flight.
    pub fn in_flight(&self) -> usize {
        self.in_flight_count
    }

    /// Retransmissions performed.
    pub fn retransmits(&self) -> u32 {
        self.retransmits
    }

    /// Smoothed RTT in milliseconds; zero when no sample exists.
    pub fn rtt_ms(&self) -> u64 {
        self.srtt_ms.unwrap_or(0)
    }

    /// Current retransmit timeout in milliseconds.
    pub fn rto_ms(&self) -> u64 {
        self.rto_ms
    }

    /// Current congestion window in fragments.
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// True when every fragment has been acknowledged.
    pub fn is_complete(&self) -> bool {
        self.acked_count == self.total as usize
    }

    /// True when every outstanding fragment has spent its retransmission budget
    /// and its last wait has elapsed, so no further progress is possible.
    pub fn is_stalled(&self, now_ms: u64) -> bool {
        !self.is_complete()
            && self.state.iter().all(|state| {
                state.acked
                    || (state.attempts >= self.config.max_retransmits && state.due_ms <= now_ms)
            })
    }

    /// Frames to send at `now_ms`, bounded by the congestion window and pacing.
    ///
    /// Retransmissions are chosen before new fragments so a lost fragment is
    /// repaired before the sender expands its in-flight set.
    pub fn poll_at(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let pacing = self.config.pacing_fragments;
        let max_attempts = self.config.max_retransmits;
        let mut out = Vec::new();
        let mut timed_out = false;

        for index in 0..self.state.len() {
            if out.len() >= pacing {
                break;
            }
            let state = self.state[index];
            if state.acked || !state.in_flight {
                continue;
            }
            if now_ms >= state.due_ms && state.attempts < max_attempts {
                let state = &mut self.state[index];
                state.attempts = state.attempts.saturating_add(1);
                state.sent_ms = now_ms;
                state.due_ms = now_ms.saturating_add(self.rto_ms);
                self.retransmits = self.retransmits.saturating_add(1);
                timed_out = true;
                out.push(self.frames[index].clone());
            }
        }

        if timed_out {
            self.cwnd = (self.cwnd / 2).max(MIN_CWND);
            self.rto_ms = self
                .rto_ms
                .saturating_mul(2)
                .min(self.config.max_rto_ms);
            for state in &mut self.state {
                if state.in_flight && !state.acked {
                    state.due_ms = now_ms.saturating_add(self.rto_ms);
                }
            }
        }

        for index in 0..self.state.len() {
            if out.len() >= pacing || self.in_flight_count >= self.cwnd {
                break;
            }
            let state = &mut self.state[index];
            if state.acked || state.in_flight {
                continue;
            }
            state.in_flight = true;
            state.sent_ms = now_ms;
            state.due_ms = now_ms.saturating_add(self.rto_ms);
            self.in_flight_count += 1;
            out.push(self.frames[index].clone());
        }

        out
    }

    /// Retire fragment `index` after an ack and update the RTT and cwnd.
    ///
    /// Returns `true` when this ack retired a fragment. An unknown or duplicate
    /// index changes nothing and returns `false`.
    pub fn on_ack(&mut self, index: u32, now_ms: u64) -> bool {
        let Some(state) = self.state.get(index as usize) else {
            return false;
        };
        if state.acked {
            return false;
        }
        let sample = if state.in_flight && state.attempts == 0 && now_ms >= state.sent_ms {
            Some(now_ms - state.sent_ms)
        } else {
            None
        };
        let was_in_flight = state.in_flight;
        let state = &mut self.state[index as usize];
        state.acked = true;
        state.in_flight = false;
        self.acked_count += 1;
        if was_in_flight {
            self.in_flight_count -= 1;
        }
        if let Some(rtt) = sample {
            self.update_rtt(rtt);
        }
        self.cwnd = (self.cwnd + 1).min(self.config.max_cwnd);
        true
    }

    fn update_rtt(&mut self, sample_ms: u64) {
        let sample = sample_ms.max(1);
        let (srtt, rttvar) = match self.srtt_ms {
            None => (sample, sample / 2),
            Some(previous) => {
                let difference = previous.abs_diff(sample);
                let rttvar = (self.rttvar_ms.saturating_mul(3) + difference) / 4;
                let srtt = (previous.saturating_mul(7) + sample) / 8;
                (srtt, rttvar)
            }
        };
        self.srtt_ms = Some(srtt);
        self.rttvar_ms = rttvar;
        self.rto_ms = srtt
            .saturating_add(rttvar.saturating_mul(4))
            .clamp(self.config.min_rto_ms, self.config.max_rto_ms);
    }
}

/// One multiplexed endpoint: independent senders and reassemblers per stream.
///
/// The mux is the hardened receive path. A datagram that fails its structure or
/// hash check is dropped and counted in [`Self::dropped_corrupt`]; the sender
/// retransmits because no ack was produced. A data frame for an unknown stream
/// opens a receiver only while the configured stream bound is available, so a
/// remote peer cannot grow the map without limit.
#[derive(Debug, Clone)]
pub struct StreamMux {
    config: StreamConfig,
    senders: BTreeMap<u64, AdaptiveSender>,
    receivers: BTreeMap<u64, Reassembler>,
    completed: BTreeMap<u64, Vec<u8>>,
    closed: BTreeMap<u64, bool>,
    last_keepalive_ms: Option<u64>,
    last_remote_ms: Option<u64>,
    dropped_corrupt: u32,
    dropped_unknown: u32,
    duplicate_acks: u32,
    reordered_total: u32,
    duplicates_total: u32,
    stale_total: u32,
}

impl StreamMux {
    /// Build an empty endpoint. `config` is validated.
    pub fn new(config: &StreamConfig) -> Result<Self, StreamError> {
        config.validate()?;
        Ok(Self {
            config: *config,
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            completed: BTreeMap::new(),
            closed: BTreeMap::new(),
            last_keepalive_ms: None,
            last_remote_ms: None,
            dropped_corrupt: 0,
            dropped_unknown: 0,
            duplicate_acks: 0,
            reordered_total: 0,
            duplicates_total: 0,
            stale_total: 0,
        })
    }

    /// The configuration this endpoint uses.
    pub fn config(&self) -> &StreamConfig {
        &self.config
    }

    /// Open an outbound stream and fragment `source`.
    pub fn open_send(&mut self, stream_id: u64, source: &[u8]) -> Result<(), StreamError> {
        self.check_stream_slot(stream_id)?;
        let sender = AdaptiveSender::new(stream_id, source, &self.config)?;
        self.senders.insert(stream_id, sender);
        Ok(())
    }

    /// Open a receiver for a stream of `total` fragments.
    pub fn open_recv(&mut self, stream_id: u64, total: u32) -> Result<(), StreamError> {
        self.check_stream_slot(stream_id)?;
        let receiver = Reassembler::new(stream_id, total, &self.config)?;
        self.receivers.insert(stream_id, receiver);
        Ok(())
    }

    fn check_stream_slot(&mut self, stream_id: u64) -> Result<(), StreamError> {
        if stream_id == CONTROL_STREAM_ID {
            return Err(StreamError::Invalid(format!(
                "stream id {CONTROL_STREAM_ID} is reserved for control frames"
            )));
        }
        if self.senders.contains_key(&stream_id)
            || self.receivers.contains_key(&stream_id)
            || self.completed.contains_key(&stream_id)
        {
            return Err(StreamError::Invalid(format!(
                "stream {stream_id:016x} is already open or complete"
            )));
        }
        if self.senders.len() + self.receivers.len() >= self.config.max_streams {
            return Err(StreamError::Oversized(format!(
                "{} streams are open; the limit is {}",
                self.senders.len() + self.receivers.len(),
                self.config.max_streams
            )));
        }
        Ok(())
    }

    /// Frames to send at `now_ms` from every sender, plus a keepalive when due.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for sender in self.senders.values_mut() {
            out.extend(sender.poll_at(now_ms));
        }
        let due = self
            .last_keepalive_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= self.config.keepalive_interval_ms);
        if due {
            out.push(encode_keepalive(CONTROL_STREAM_ID));
            self.last_keepalive_ms = Some(now_ms);
        }
        if self.last_remote_ms.is_none() {
            self.last_remote_ms = Some(now_ms);
        }
        out
    }

    /// Route one inbound datagram. Returns the ack to send, if any.
    ///
    /// A corrupt or oversized datagram is dropped and counted; it never fails
    /// the stream. Control frames are treated as keepalive activity here; the
    /// mesh endpoint parses them above this layer.
    pub fn on_datagram(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, StreamError> {
        self.last_remote_ms = Some(now_ms);
        let frame = match decode_frame(bytes, self.config.fragment_bytes) {
            Ok(frame) => frame,
            Err(StreamError::Corrupt(_) | StreamError::Oversized(_)) => {
                self.dropped_corrupt = self.dropped_corrupt.saturating_add(1);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };

        match &frame {
            Frame::Data {
                stream_id,
                total,
                ..
            } => {
                if !self.receivers.contains_key(stream_id) {
                    if self.senders.len() + self.receivers.len() >= self.config.max_streams {
                        self.dropped_unknown = self.dropped_unknown.saturating_add(1);
                        return Ok(None);
                    }
                    match Reassembler::new(*stream_id, *total, &self.config) {
                        Ok(receiver) => {
                            self.receivers.insert(*stream_id, receiver);
                        }
                        Err(StreamError::Corrupt(_) | StreamError::Oversized(_)) => {
                            self.dropped_corrupt = self.dropped_corrupt.saturating_add(1);
                            return Ok(None);
                        }
                        Err(error) => return Err(error),
                    }
                }

                let (result, before) = {
                    let Some(receiver) = self.receivers.get_mut(stream_id) else {
                        self.dropped_unknown = self.dropped_unknown.saturating_add(1);
                        return Ok(None);
                    };
                    let before = (
                        receiver.reordered(),
                        receiver.duplicates(),
                        receiver.stale(),
                    );
                    (receiver.accept(&frame), before)
                };

                match result {
                    Ok(ack) => {
                        let Some(receiver) = self.receivers.get_mut(stream_id) else {
                            self.dropped_unknown = self.dropped_unknown.saturating_add(1);
                            return Ok(None);
                        };
                        self.reordered_total = self.reordered_total.saturating_add(
                            receiver.reordered().saturating_sub(before.0),
                        );
                        self.duplicates_total = self.duplicates_total.saturating_add(
                            receiver.duplicates().saturating_sub(before.1),
                        );
                        self.stale_total = self
                            .stale_total
                            .saturating_add(receiver.stale().saturating_sub(before.2));
                        if receiver.is_complete() {
                            if let Some(receiver) = self.receivers.remove(stream_id) {
                                self.completed.insert(*stream_id, receiver.finish()?);
                            }
                        }
                        Ok(Some(ack))
                    }
                    Err(StreamError::Corrupt(_) | StreamError::Oversized(_)) => {
                        self.dropped_corrupt = self.dropped_corrupt.saturating_add(1);
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }
            Frame::Ack { stream_id, index } => {
                if let Some(sender) = self.senders.get_mut(stream_id) {
                    if !sender.on_ack(*index, now_ms) {
                        self.duplicate_acks = self.duplicate_acks.saturating_add(1);
                    }
                } else {
                    self.dropped_unknown = self.dropped_unknown.saturating_add(1);
                }
                Ok(None)
            }
            Frame::Keepalive { .. } | Frame::Control { .. } => Ok(None),
            Frame::Close { stream_id } => {
                self.senders.remove(stream_id);
                self.receivers.remove(stream_id);
                self.closed.insert(*stream_id, true);
                Ok(None)
            }
        }
    }

    /// True when every sender has been acknowledged (an endpoint with no
    /// senders is trivially complete).
    pub fn senders_complete(&self) -> bool {
        self.senders.values().all(AdaptiveSender::is_complete)
    }

    /// True when any open sender has exhausted its retransmission budget.
    pub fn is_stalled(&self, now_ms: u64) -> bool {
        self.senders
            .values()
            .any(|sender| !sender.is_complete() && sender.is_stalled(now_ms))
    }

    /// True when an open sender for `stream_id` is complete.
    pub fn sender_complete(&self, stream_id: u64) -> bool {
        self.senders
            .get(&stream_id)
            .is_some_and(AdaptiveSender::is_complete)
    }

    /// The number of completed reassembled streams.
    pub fn completed_count(&self) -> usize {
        self.completed.len()
    }

    /// Take a completed reassembled stream.
    pub fn take_output(&mut self, stream_id: u64) -> Option<Vec<u8>> {
        self.completed.remove(&stream_id)
    }

    /// Take every completed reassembled stream.
    pub fn take_completed(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.completed).into_iter().collect()
    }

    /// True when `stream_id` has been reassembled.
    pub fn has_output(&self, stream_id: u64) -> bool {
        self.completed.contains_key(&stream_id)
    }

    /// True when a close frame has been received for `stream_id`.
    pub fn is_closed(&self, stream_id: u64) -> bool {
        self.closed.contains_key(&stream_id)
    }

    /// Build the close frame for `stream_id` and forget its local state.
    pub fn close(&mut self, stream_id: u64) -> Vec<u8> {
        self.senders.remove(&stream_id);
        self.receivers.remove(&stream_id);
        self.closed.insert(stream_id, true);
        encode_close(stream_id)
    }

    /// True when no inbound datagram has arrived within the idle timeout.
    pub fn is_idle(&self, now_ms: u64) -> bool {
        self.last_remote_ms
            .is_some_and(|last| now_ms.saturating_sub(last) >= self.config.idle_timeout_ms)
    }

    /// Datagrams dropped because their hash or structure failed.
    pub fn dropped_corrupt(&self) -> u32 {
        self.dropped_corrupt
    }

    /// Data or ack frames for a stream this endpoint never opened.
    pub fn dropped_unknown(&self) -> u32 {
        self.dropped_unknown
    }

    /// Duplicate acks suppressed.
    pub fn duplicate_acks(&self) -> u32 {
        self.duplicate_acks
    }

    /// Telemetry for this endpoint.
    ///
    /// For a sender-side mux `bytes` is the source size; for a receiver-side mux
    /// it is the reassembled size. `cwnd` is the smallest sender window and
    /// `rtt_ms` the largest smoothed estimate, so the reported values describe
    /// the most constrained stream.
    pub fn stats(&self) -> TransferStats {
        let mut stream_bytes = BTreeMap::new();
        let mut bytes = 0usize;
        let mut fragments = 0usize;
        let mut retransmits = 0u32;
        let mut rtt_ms = 0u64;
        let mut cwnd = usize::MAX;
        let mut have_sender = false;

        for (stream_id, sender) in &self.senders {
            stream_bytes.insert(*stream_id, sender.bytes());
            bytes = bytes.saturating_add(sender.bytes());
            fragments = fragments.saturating_add(sender.frame_count());
            retransmits = retransmits.saturating_add(sender.retransmits());
            rtt_ms = rtt_ms.max(sender.rtt_ms());
            cwnd = cwnd.min(sender.cwnd());
            have_sender = true;
        }
        for (stream_id, output) in &self.completed {
            stream_bytes.insert(*stream_id, output.len());
            bytes = bytes.saturating_add(output.len());
        }

        TransferStats {
            bytes,
            fragments,
            retransmits,
            dropped_corrupt: self.dropped_corrupt,
            reordered: self.reordered_total,
            duplicates: self.duplicates_total.saturating_add(self.duplicate_acks),
            rtt_ms,
            cwnd: if have_sender { cwnd } else { 0 },
            stream_bytes,
        }
    }

    /// Fragments refused as stale (older than the per-stream replay window).
    pub fn stale(&self) -> u32 {
        self.stale_total
    }
}

/// One source stream for [`move_streams`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSource {
    /// Stream id; must not be [`CONTROL_STREAM_ID`].
    pub stream_id: u64,
    /// The exact bytes to move.
    pub data: Vec<u8>,
}

impl MuxSource {
    /// Build a source stream.
    pub fn new(stream_id: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            stream_id,
            data: data.into(),
        }
    }
}

/// What [`move_streams`] moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxReport {
    /// Merged receiver telemetry: retransmits/RTT/cwnd from the sender side, and
    /// bytes/reordering/duplicates from the receiver side.
    pub stats: TransferStats,
    /// Reassembled bytes per stream id.
    pub streams: BTreeMap<u64, Vec<u8>>,
    /// Ticks consumed.
    pub ticks: u32,
}

/// Move several byte streams concurrently over one carrier.
///
/// This is the multiplexed T-MESH-07 prototype. Both endpoints run in this call
/// and share one [`DatagramIo`]; a session journal and a control channel travel
/// as independent stream ids, so loss on one does not block the other's
/// contiguous prefix. Every reassembled stream is checked against its source
/// before it is returned, and any mismatch is [`StreamError::Corrupt`].
pub fn move_streams(
    sources: &[MuxSource],
    io: &mut dyn DatagramIo,
    config: &StreamConfig,
) -> Result<MuxReport, StreamError> {
    config.validate()?;
    if sources.len() > config.max_streams {
        return Err(StreamError::Oversized(format!(
            "{} streams were requested; the limit is {}",
            sources.len(),
            config.max_streams
        )));
    }

    let mut sender_side = StreamMux::new(config)?;
    let mut receiver_side = StreamMux::new(config)?;
    for source in sources {
        sender_side.open_send(source.stream_id, &source.data)?;
        receiver_side.open_recv(
            source.stream_id,
            sender_side
                .senders
                .get(&source.stream_id)
                .map_or(0, AdaptiveSender::frame_count)
                .try_into()
                .map_err(|_| {
                    StreamError::Oversized("fragment count does not fit the wire header".into())
                })?,
        )?;
    }

    let peer_a = PeerId::new("mux-a").expect("a fixed peer label is valid");
    let peer_b = PeerId::new("mux-b").expect("a fixed peer label is valid");

    for tick in 0..config.max_rounds {
        let now_ms = u64::from(tick).saturating_mul(config.tick_ms);
        let ticks = tick.saturating_add(1);

        for frame in sender_side.poll(now_ms) {
            io.send(&peer_b, &frame)?;
        }
        for frame in receiver_side.poll(now_ms) {
            io.send(&peer_a, &frame)?;
        }

        while let Some((from, datagram)) = io.recv() {
            if from == peer_b {
                if let Some(ack) = receiver_side.on_datagram(&datagram, now_ms)? {
                    io.send(&peer_a, &ack)?;
                }
            } else if from == peer_a {
                if let Some(ack) = sender_side.on_datagram(&datagram, now_ms)? {
                    io.send(&peer_b, &ack)?;
                }
            }
        }

        if sender_side.senders_complete()
            && sources
                .iter()
                .all(|source| receiver_side.has_output(source.stream_id))
        {
            let mut streams = BTreeMap::new();
            let mut stream_bytes = BTreeMap::new();
            let mut bytes = 0usize;
            for source in sources {
                let moved = receiver_side
                    .take_output(source.stream_id)
                    .ok_or_else(|| {
                        StreamError::Corrupt(format!(
                            "stream {:016x} completed without reassembled bytes",
                            source.stream_id
                        ))
                    })?;
                if moved != source.data {
                    return Err(StreamError::Corrupt(format!(
                        "stream {:016x} differs from its source",
                        source.stream_id
                    )));
                }
                bytes = bytes.saturating_add(moved.len());
                stream_bytes.insert(source.stream_id, moved.len());
                streams.insert(source.stream_id, moved);
            }

            let sent = sender_side.stats();
            let received = receiver_side.stats();
            let stats = TransferStats {
                bytes,
                fragments: sent.fragments,
                retransmits: sent.retransmits,
                dropped_corrupt: sent.dropped_corrupt.saturating_add(received.dropped_corrupt),
                reordered: received.reordered,
                duplicates: sent.duplicates.saturating_add(received.duplicates),
                rtt_ms: sent.rtt_ms,
                cwnd: sent.cwnd,
                stream_bytes,
            };
            return Ok(MuxReport {
                stats,
                streams,
                ticks,
            });
        }

        if sender_side.is_stalled(now_ms) {
            return Err(StreamError::Timeout(format!(
                "a multiplexed stream stalled after {ticks} tick(s)"
            )));
        }
    }

    Err(StreamError::Timeout(format!(
        "multiplexed transfer used its {} tick budget",
        config.max_rounds
    )))
}


/// Move a byte stream across the overlay and write it to `dest`.
///
/// The source is read once, bounded by [`StreamConfig::max_stream_bytes`],
/// fragmented, and sent through `io` to `peer`. The frames the receiver
/// acknowledges are retired; unacknowledged frames are retransmitted after
/// [`StreamConfig::retransmit_after_rounds`] until
/// [`StreamConfig::max_retransmits`] is spent. The reassembled bytes are checked
/// against the source before anything is written, so `dest` either receives the
/// exact original stream or nothing.
///
/// This is the T-MESH-07 prototype: both endpoints run in this call and the
/// [`DatagramIo`] is the simulated overlay between them. A real carrier runs
/// [`SessionStream`] and [`Reassembler`] on the two hosts instead.
pub fn move_stream(
    source: &mut dyn Read,
    dest: &mut dyn Write,
    io: &mut dyn DatagramIo,
    peer: &PeerId,
    config: &StreamConfig,
) -> Result<TransferStats, StreamError> {
    config.validate()?;

    let mut data = Vec::new();
    let limit = config.max_stream_bytes as u64 + 1;
    source
        .take(limit)
        .read_to_end(&mut data)
        .map_err(|error| StreamError::Io(format!("cannot read the source stream: {error}")))?;
    if data.len() > config.max_stream_bytes {
        return Err(StreamError::Oversized(format!(
            "source is longer than the {} byte stream limit",
            config.max_stream_bytes
        )));
    }

    let stream_id = stream_id_for(&data);
    let mut sender = SessionStream::new(stream_id, &data, config)?;
    let mut receiver = Reassembler::new(stream_id, sender.frame_count() as u32, config)?;
    let mut round = 0u32;

    loop {
        for datagram in sender.poll(round) {
            io.send(peer, &datagram)?;
        }

        while let Some((_from, datagram)) = io.recv() {
            let frame = decode_frame(&datagram, config.fragment_bytes)?;
            match &frame {
                Frame::Data { .. } => {
                    let ack = receiver.accept(&frame)?;
                    io.send(peer, &ack)?;
                }
                Frame::Ack { stream_id, index } => {
                    if *stream_id == sender.stream_id() {
                        sender.on_ack(*index);
                    }
                }
                Frame::Keepalive { .. }
                | Frame::Close { .. }
                | Frame::Control { .. } => {}
            }
        }

        if sender.is_complete() {
            let reordered = receiver.reordered();
            let duplicates = receiver.duplicates();
            let reassembled = receiver.finish()?;
            if reassembled != data {
                return Err(StreamError::Corrupt(
                    "reassembled stream differs from the source stream".into(),
                ));
            }
            dest.write_all(&reassembled).map_err(|error| {
                StreamError::Io(format!("cannot write the reassembled stream: {error}"))
            })?;
            dest.flush().map_err(|error| {
                StreamError::Io(format!("cannot flush the reassembled stream: {error}"))
            })?;
            return Ok(TransferStats {
                bytes: reassembled.len(),
                fragments: sender.frame_count(),
                retransmits: sender.retransmits(),
                reordered,
                duplicates,
                cwnd: config.window,
                dropped_corrupt: 0,
                rtt_ms: 0,
                stream_bytes: BTreeMap::new(),
            });
        }

        if sender.is_stalled(round) || round >= config.max_rounds {
            return Err(StreamError::Timeout(format!(
                "stream {stream_id:016x} stalled after {round} round(s) with {} of {} fragments acknowledged",
                sender.acked_fragments(),
                sender.frame_count()
            )));
        }
        round += 1;
    }
}

/// A deterministic in-memory [`DatagramIo`] for tests and the prototype.
///
/// Every `send` is scheduled for a later `recv` (the harness is a loopback bus
/// standing in for the whole overlay path). Three knobs make the carrier behave
/// badly without a random source:
///
/// - [`Self::with_loss_every`] drops every *n*th datagram;
/// - [`Self::with_reorder_every`] holds every *n*th datagram for a number of
///   receive ticks, so later datagrams overtake it;
/// - [`Self::with_duplicate_every`] delivers every *n*th datagram twice.
///
/// The patterns are deterministic, so a test either always passes or always
/// fails; counters expose what the harness did.
#[derive(Debug, Clone, Default)]
pub struct SimulatedNet {
    queue: Vec<Scheduled>,
    clock: u64,
    sends: u64,
    delivered: u64,
    dropped: u64,
    held: u64,
    duplicated: u64,
    drop_every: u32,
    reorder_every: u32,
    reorder_delay: u64,
    duplicate_every: u32,
}

#[derive(Debug, Clone)]
struct Scheduled {
    deliver_at: u64,
    peer: PeerId,
    bytes: Vec<u8>,
}

impl SimulatedNet {
    /// A carrier that delivers everything in order.
    pub fn lossless() -> Self {
        Self::default()
    }

    /// Drop every `every`th datagram. `0` disables loss.
    pub fn with_loss_every(mut self, every: u32) -> Self {
        self.drop_every = every;
        self
    }

    /// Hold every `every`th datagram for `delay` receive ticks. `0` disables
    /// reordering.
    pub fn with_reorder_every(mut self, every: u32, delay: u64) -> Self {
        self.reorder_every = every;
        self.reorder_delay = delay;
        self
    }

    /// Deliver every `every`th datagram twice. `0` disables duplication.
    pub fn with_duplicate_every(mut self, every: u32) -> Self {
        self.duplicate_every = every;
        self
    }

    /// Datagrams offered to the carrier.
    pub fn sends(&self) -> u64 {
        self.sends
    }

    /// Datagrams delivered to `recv`.
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Datagrams dropped by the loss pattern.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Datagrams delayed by the reorder pattern.
    pub fn held(&self) -> u64 {
        self.held
    }

    /// Extra copies delivered by the duplication pattern.
    pub fn duplicated(&self) -> u64 {
        self.duplicated
    }

    /// Datagrams still scheduled.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }
}

impl DatagramIo for SimulatedNet {
    fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError> {
        self.sends += 1;

        if self.drop_every != 0 && self.sends.is_multiple_of(u64::from(self.drop_every)) {
            self.dropped += 1;
            return Ok(());
        }

        let mut deliver_at = self.clock;
        if self.reorder_every != 0 && self.sends.is_multiple_of(u64::from(self.reorder_every)) {
            deliver_at = deliver_at.saturating_add(self.reorder_delay);
            self.held += 1;
        }

        self.queue.push(Scheduled {
            deliver_at,
            peer: peer.clone(),
            bytes: bytes.to_vec(),
        });

        if self.duplicate_every != 0 && self.sends.is_multiple_of(u64::from(self.duplicate_every)) {
            self.queue.push(Scheduled {
                deliver_at: deliver_at.saturating_add(1),
                peer: peer.clone(),
                bytes: bytes.to_vec(),
            });
            self.duplicated += 1;
        }

        Ok(())
    }

    fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
        self.clock = self.clock.saturating_add(1);
        // Deliver the earliest eligible datagram, not merely the first one in
        // insertion order: a held datagram must let later ones overtake it.
        let position = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, scheduled)| scheduled.deliver_at <= self.clock)
            .min_by_key(|(_, scheduled)| scheduled.deliver_at)
            .map(|(position, _)| position)?;
        let scheduled = self.queue.remove(position);
        self.delivered += 1;
        Some((scheduled.peer, scheduled.bytes))
    }
}

/// The wire frame. Data and ack frames carry the per-stream fragment fields;
/// keepalive and close are carrier-level; control carries a JSON payload used by
/// the UDP mesh handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A data fragment.
    Data {
        /// Stream this fragment belongs to.
        stream_id: u64,
        /// Zero-based fragment index.
        index: u32,
        /// Declared fragment count for the stream.
        total: u32,
        /// Fragment payload.
        payload: Vec<u8>,
    },
    /// An acknowledgement for one fragment.
    Ack {
        /// Stream the ack belongs to.
        stream_id: u64,
        /// Acknowledged fragment index.
        index: u32,
    },
    /// A keepalive for one stream (or [`CONTROL_STREAM_ID`]).
    Keepalive {
        /// Stream the keepalive names.
        stream_id: u64,
    },
    /// A graceful close for one stream.
    Close {
        /// Stream to close.
        stream_id: u64,
    },
    /// A control frame carrying a JSON payload.
    Control {
        /// Control stream id.
        stream_id: u64,
        /// JSON bytes.
        payload: Vec<u8>,
    },
}

/// Encode a data fragment.
pub fn encode_data(stream_id: u64, index: u32, total: u32, payload: &[u8]) -> Vec<u8> {
    encode_frame(KIND_DATA, stream_id, index, total, payload)
}

/// Encode an acknowledgement.
pub fn encode_ack(stream_id: u64, index: u32, total: u32) -> Vec<u8> {
    encode_frame(KIND_ACK, stream_id, index, total, &[])
}

/// Encode a keepalive for `stream_id`.
pub fn encode_keepalive(stream_id: u64) -> Vec<u8> {
    encode_frame(KIND_KEEPALIVE, stream_id, 0, 0, &[])
}

/// Encode a graceful close for `stream_id`.
pub fn encode_close(stream_id: u64) -> Vec<u8> {
    encode_frame(KIND_CLOSE, stream_id, 0, 0, &[])
}

/// Encode a control frame with a JSON payload.
pub fn encode_control(stream_id: u64, payload: &[u8]) -> Vec<u8> {
    encode_frame(KIND_CONTROL, stream_id, 0, 0, payload)
}

pub(crate) fn encode_frame(kind: u8, stream_id: u64, index: u32, total: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len() + HASH_BYTES);
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(kind);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    let hash = blake3::hash(&out);
    out.extend_from_slice(&hash.as_bytes()[..HASH_BYTES]);
    out
}

/// Decode one datagram into a [`Frame`].
///
/// `max_payload` bounds the payload (the configured fragment size); a control
/// frame is additionally bounded by [`MAX_FRAGMENT_BYTES`].
pub fn decode_frame(bytes: &[u8], max_payload: usize) -> Result<Frame, StreamError> {
    if bytes.len() < FRAME_HEADER_BYTES + HASH_BYTES {
        return Err(corrupt("frame is shorter than its header and hash"));
    }
    if bytes[..4] != FRAME_MAGIC {
        return Err(corrupt("frame magic is wrong"));
    }
    if bytes[4] != PROTOCOL_VERSION {
        return Err(corrupt(format!(
            "frame version {} is not {PROTOCOL_VERSION}",
            bytes[4]
        )));
    }
    let kind = bytes[5];
    let stream_id = u64::from_be_bytes(
        bytes[6..14]
            .try_into()
            .expect("the frame header holds a stream id"),
    );
    let index = u32::from_be_bytes(
        bytes[14..18]
            .try_into()
            .expect("the frame header holds a fragment index"),
    );
    let total = u32::from_be_bytes(
        bytes[18..22]
            .try_into()
            .expect("the frame header holds a fragment count"),
    );
    let payload_len = usize::from(u16::from_be_bytes([bytes[22], bytes[23]]));

    if payload_len > max_payload || payload_len > MAX_FRAGMENT_BYTES {
        return Err(StreamError::Oversized(format!(
            "frame declares a {payload_len} byte payload; the limit is {}",
            max_payload.min(MAX_FRAGMENT_BYTES)
        )));
    }
    let expected_len = FRAME_HEADER_BYTES + payload_len + HASH_BYTES;
    if bytes.len() != expected_len {
        return Err(corrupt(format!(
            "frame is {} bytes but its header describes {expected_len}",
            bytes.len()
        )));
    }

    let (body, provided) = bytes.split_at(expected_len - HASH_BYTES);
    let hash = blake3::hash(body);
    if provided != &hash.as_bytes()[..HASH_BYTES] {
        return Err(corrupt("frame hash does not match its body"));
    }

    match kind {
        KIND_DATA => {
            if total == 0 || index >= total {
                return Err(corrupt(format!(
                    "fragment index {index} is outside a {total}-fragment stream"
                )));
            }
            if payload_len == 0 {
                return Err(corrupt("a data frame carries no payload"));
            }
            Ok(Frame::Data {
                stream_id,
                index,
                total,
                payload: bytes[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload_len].to_vec(),
            })
        }
        KIND_ACK => {
            if total == 0 || index >= total {
                return Err(corrupt(format!(
                    "ack index {index} is outside a {total}-fragment stream"
                )));
            }
            if payload_len != 0 {
                return Err(corrupt("an ack frame carries a payload"));
            }
            Ok(Frame::Ack { stream_id, index })
        }
        KIND_KEEPALIVE => {
            if index != 0 || total != 0 || payload_len != 0 {
                return Err(corrupt("a keepalive frame carries no fields or payload"));
            }
            Ok(Frame::Keepalive { stream_id })
        }
        KIND_CLOSE => {
            if index != 0 || total != 0 || payload_len != 0 {
                return Err(corrupt("a close frame carries no fields or payload"));
            }
            Ok(Frame::Close { stream_id })
        }
        KIND_CONTROL => {
            if index != 0 || total != 0 || payload_len == 0 {
                return Err(corrupt(
                    "a control frame carries a payload and no fragment fields",
                ));
            }
            Ok(Frame::Control {
                stream_id,
                payload: bytes[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload_len].to_vec(),
            })
        }
        other => Err(corrupt(format!("unknown frame kind {other}"))),
    }
}

/// Derive the deterministic stream id for a source stream.
fn stream_id_for(data: &[u8]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STREAM_ID_DOMAIN);
    hasher.update(data);
    let hash = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash.as_bytes()[..8]);
    u64::from_be_bytes(id)
}

fn corrupt(message: impl Into<String>) -> StreamError {
    StreamError::Corrupt(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn peer() -> PeerId {
        PeerId::new("peer-a").expect("peer id")
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn session_jsonl(events: usize) -> Vec<u8> {
        let mut out = String::new();
        for seq in 0..events {
            let role = if seq % 2 == 0 { "user" } else { "assistant" };
            out.push_str(&format!(
                "{{\"seq\":{seq},\"kind\":\"event\",\"role\":\"{role}\",\"text\":\"turn {seq}: a representative session line with enough text to span several fragments\"}}\n"
            ));
        }
        out.into_bytes()
    }

    fn receive(
        data: &[u8],
        io: &mut dyn DatagramIo,
        config: &StreamConfig,
    ) -> Result<(Vec<u8>, TransferStats), StreamError> {
        let mut source = Cursor::new(data.to_vec());
        let mut dest = Vec::new();
        let stats = move_stream(&mut source, &mut dest, io, &peer(), config)?;
        Ok((dest, stats))
    }

    #[test]
    fn data_and_ack_frames_round_trip() {
        let data = Frame::Data {
            stream_id: 9,
            index: 1,
            total: 3,
            payload: b"slice".to_vec(),
        };
        let encoded = encode_data(9, 1, 3, b"slice");
        assert_eq!(decode_frame(&encoded, MAX_FRAGMENT_BYTES), Ok(data));

        let ack = encode_ack(9, 1, 3);
        assert_eq!(
            decode_frame(&ack, MAX_FRAGMENT_BYTES),
            Ok(Frame::Ack {
                stream_id: 9,
                index: 1
            })
        );
    }

    #[test]
    fn golden_frames_match_the_android_vectors() {
        // Cross-language golden vectors (T-PUB-12). The Android
        // MeshGoldenVectorTest asserts the SAME literal hex strings, so the
        // two codecs cannot drift; these bytes are also documented in
        // docs/android.md ("Golden vectors").
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }

        // Control hello probe: {"type":"hello"} on stream 0, index 0, total 0
        // (a control datagram is one packet, not a fragment).
        let control = encode_control(0, br#"{"type":"hello"}"#);
        assert_eq!(
            hex(&control),
            concat!(
                "5a4d53540104000000000000000000000000000000000010",
                "7b2274797065223a2268656c6c6f227d",
                "bc041328dd95539a50857654152298de",
            ),
            "control frame must match the Android golden vector"
        );
        let control_body = &control[..control.len() - HASH_BYTES];
        assert_eq!(
            hex(&blake3::hash(control_body).as_bytes()[..32]),
            "bc041328dd95539a50857654152298def6b059055cf6d3a9f3d938498d6da1bb"
        );
        assert_eq!(
            hex(&blake3::hash(&control).as_bytes()[..32]),
            "daf9fd4230daaf4121737d76f6c0420b1034b7201841ee2f7ef24a81b03e138b"
        );

        // Small data frame: b"zero" on stream 1, index 0, total 1.
        let data = encode_data(1, 0, 1, b"zero");
        assert_eq!(
            hex(&data),
            concat!(
                "5a4d53540100000000000000000100000000000000010004",
                "7a65726f",
                "1ac0d5c6e31b77ffccffbb5d3f3e253a",
            ),
            "data frame must match the Android golden vector"
        );
        let data_body = &data[..data.len() - HASH_BYTES];
        assert_eq!(
            hex(&blake3::hash(data_body).as_bytes()[..32]),
            "1ac0d5c6e31b77ffccffbb5d3f3e253a1c3824f6b7bf9c3524cbb3e286886333"
        );
        assert_eq!(
            hex(&blake3::hash(&data).as_bytes()[..32]),
            "916f17bb50f85ed08518d13b9895334e560a68fd7e6890ae0a59239e49bb0a58"
        );

        // Both vectors decode back to their frames.
        assert!(matches!(
            decode_frame(&control, MAX_FRAGMENT_BYTES),
            Ok(Frame::Control { .. })
        ));
        assert!(matches!(
            decode_frame(&data, MAX_FRAGMENT_BYTES),
            Ok(Frame::Data {
                stream_id: 1,
                index: 0,
                total: 1,
                ..
            })
        ));
    }

    #[test]
    fn corrupt_frames_are_rejected() {
        let encoded = encode_data(4, 0, 2, b"payload");

        let mut flipped = encoded.clone();
        let last_payload = flipped.len() - HASH_BYTES - 1;
        flipped[last_payload] ^= 0xff;
        assert!(matches!(
            decode_frame(&flipped, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));

        let mut magic = encoded.clone();
        magic[0] ^= 0xff;
        assert!(matches!(
            decode_frame(&magic, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));

        let mut kind = encoded.clone();
        kind[5] = 9;
        assert!(matches!(
            decode_frame(&kind, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));

        let mut truncated = encoded.clone();
        truncated.pop();
        assert!(matches!(
            decode_frame(&truncated, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));

        assert!(matches!(
            decode_frame(&encoded, 2),
            Err(StreamError::Oversized(_))
        ));

        let mut index_outside = encode_data(4, 2, 2, b"payload");
        // Recompute the hash so the only fault is the out-of-range index.
        let body_len = index_outside.len() - HASH_BYTES;
        let hash = blake3::hash(&index_outside[..body_len]);
        index_outside.truncate(body_len);
        index_outside.extend_from_slice(&hash.as_bytes()[..HASH_BYTES]);
        assert!(matches!(
            decode_frame(&index_outside, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));
    }

    #[test]
    fn fragmentation_and_reassembly_are_exact_without_loss() {
        let data = pattern(2048);
        let mut io = SimulatedNet::lossless();
        let (moved, stats) =
            receive(&data, &mut io, &StreamConfig::default()).expect("a clean carrier moves data");

        assert_eq!(moved, data);
        assert_eq!(stats.bytes, data.len());
        assert_eq!(stats.fragments, data.len().div_ceil(DEFAULT_FRAGMENT_BYTES));
        assert_eq!(stats.retransmits, 0);
        assert_eq!(stats.reordered, 0);
        assert_eq!(io.dropped(), 0);
        assert_eq!(io.held(), 0);
    }

    #[test]
    fn loss_is_repaired_by_retransmission() {
        let data = pattern(3000);
        let mut io = SimulatedNet::lossless().with_loss_every(3);
        let (moved, stats) =
            receive(&data, &mut io, &StreamConfig::default()).expect("retransmission repairs loss");

        assert_eq!(moved, data);
        assert!(stats.retransmits > 0, "{stats:?}");
        assert!(io.dropped() > 0);
    }

    #[test]
    fn reordered_fragments_are_buffered_and_ordered() {
        let data = pattern(2500);
        let mut io = SimulatedNet::lossless().with_reorder_every(2, 2);
        let (moved, stats) =
            receive(&data, &mut io, &StreamConfig::default()).expect("reordering is buffered");

        assert_eq!(moved, data);
        assert!(stats.reordered > 0, "{stats:?}");
        assert!(io.held() > 0);
    }

    #[test]
    fn duplicate_fragments_are_suppressed() {
        let config = StreamConfig {
            fragment_bytes: 4,
            ..StreamConfig::default()
        };
        let source = b"abcdefgh";
        let mut sender = SessionStream::new(5, source, &config).expect("stream");
        let frames = sender.poll(0);
        assert_eq!(frames.len(), 2);

        let mut receiver = Reassembler::new(5, 2, &config).expect("reassembler");
        let first = receiver
            .accept_datagram(&frames[0])
            .expect("first fragment")
            .expect("a data frame yields an ack");
        assert!(!first.is_empty());
        assert_eq!(receiver.received_fragments(), 1);

        let duplicate = receiver
            .accept_datagram(&frames[0])
            .expect("duplicate is acked")
            .expect("a data frame yields an ack");
        assert_eq!(duplicate, first, "the duplicate is acked again");
        assert_eq!(receiver.received_fragments(), 1, "not appended twice");
        assert_eq!(receiver.duplicates(), 1);

        receiver.accept_datagram(&frames[1]).expect("second");
        assert_eq!(receiver.finish().expect("complete"), source);

        // The whole prototype also survives a carrier that duplicates datagrams.
        let data = pattern(1800);
        let mut io = SimulatedNet::lossless().with_duplicate_every(2);
        let (moved, _) =
            receive(&data, &mut io, &StreamConfig::default()).expect("duplicates are harmless");
        assert_eq!(moved, data);
        assert!(io.duplicated() > 0);
    }

    /// A carrier that flips one byte of the first data datagram it carries.
    struct CorruptingIo {
        inner: SimulatedNet,
        corrupted: bool,
    }

    impl DatagramIo for CorruptingIo {
        fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError> {
            if !self.corrupted && bytes[5] == KIND_DATA {
                self.corrupted = true;
                let mut flipped = bytes.to_vec();
                let at = flipped.len() - HASH_BYTES - 1;
                flipped[at] ^= 0xff;
                return self.inner.send(peer, &flipped);
            }
            self.inner.send(peer, bytes)
        }

        fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
            self.inner.recv()
        }
    }

    #[test]
    fn a_corrupt_datagram_fails_the_stream() {
        let data = pattern(1500);
        let mut io = CorruptingIo {
            inner: SimulatedNet::lossless(),
            corrupted: false,
        };
        let mut source = Cursor::new(data);
        let mut dest = Vec::new();
        let error = move_stream(
            &mut source,
            &mut dest,
            &mut io,
            &peer(),
            &StreamConfig::default(),
        )
        .expect_err("a corrupt fragment is rejected");
        assert!(matches!(error, StreamError::Corrupt(_)), "{error:?}");
        assert!(dest.is_empty(), "nothing is written for a failed stream");
    }

    #[test]
    fn oversized_streams_fragments_and_configs_are_rejected() {
        let defaults = StreamConfig::default();

        assert!(matches!(
            StreamConfig {
                fragment_bytes: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                fragment_bytes: MAX_FRAGMENT_BYTES + 1,
                ..defaults
            }
            .validate(),
            Err(StreamError::Oversized(_))
        ));
        assert!(matches!(
            StreamConfig {
                window: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                max_buffered: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                max_retransmits: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                max_rounds: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));

        let too_many_bytes = StreamConfig {
            max_stream_bytes: 8,
            ..defaults
        };
        assert!(matches!(
            SessionStream::new(1, &[0u8; 9], &too_many_bytes),
            Err(StreamError::Oversized(_))
        ));
        assert!(matches!(
            receive(&[0u8; 9], &mut SimulatedNet::lossless(), &too_many_bytes),
            Err(StreamError::Oversized(_))
        ));

        let too_many_fragments = StreamConfig {
            fragment_bytes: 4,
            max_fragments: 1,
            ..defaults
        };
        assert!(matches!(
            SessionStream::new(1, b"12345", &too_many_fragments),
            Err(StreamError::Oversized(_))
        ));
        assert!(matches!(
            Reassembler::new(1, 2, &too_many_fragments),
            Err(StreamError::Oversized(_))
        ));
    }

    #[test]
    fn the_reassembly_buffer_is_bounded() {
        let config = StreamConfig {
            fragment_bytes: 4,
            max_buffered: 1,
            ..StreamConfig::default()
        };
        let mut receiver = Reassembler::new(1, 3, &config).expect("reassembler");

        receiver
            .accept_datagram(&encode_data(1, 1, 3, b"bbbb"))
            .expect("one fragment may wait");
        assert_eq!(receiver.buffered(), 1);

        let error = receiver
            .accept_datagram(&encode_data(1, 2, 3, b"cccc"))
            .expect_err("the second out-of-order fragment exceeds the buffer");
        assert!(matches!(error, StreamError::Oversized(_)), "{error:?}");
        assert_eq!(receiver.buffered(), 1);
    }

    #[test]
    fn a_stalled_stream_times_out() {
        let config = StreamConfig {
            max_retransmits: 1,
            max_rounds: 1_000,
            retransmit_after_rounds: 1,
            ..StreamConfig::default()
        };
        let mut io = SimulatedNet::lossless().with_loss_every(1);
        let mut source = Cursor::new(pattern(600));
        let mut dest = Vec::new();

        let error = move_stream(&mut source, &mut dest, &mut io, &peer(), &config)
            .expect_err("no datagram is ever delivered");
        assert!(matches!(error, StreamError::Timeout(_)), "{error:?}");
        assert!(dest.is_empty());
        assert!(io.dropped() > 0);
    }

    #[test]
    fn the_send_window_is_bounded() {
        let config = StreamConfig {
            fragment_bytes: 4,
            window: 3,
            ..StreamConfig::default()
        };
        let mut sender = SessionStream::new(7, b"0123456789abcdef", &config).expect("stream");
        assert_eq!(sender.frame_count(), 4);

        let first = sender.poll(0);
        assert_eq!(first.len(), 3, "only the window may be in flight");
        assert_eq!(sender.in_flight(), 3);
        assert!(sender.poll(0).is_empty(), "nothing is due again yet");

        assert!(sender.on_ack(0));
        assert!(!sender.on_ack(0), "a duplicate ack changes nothing");
        let next = sender.poll(0);
        assert_eq!(next.len(), 1, "an ack frees exactly one slot");
        assert_eq!(sender.in_flight(), 3);

        assert!(sender.on_ack(1));
        assert!(sender.on_ack(2));
        assert!(sender.on_ack(3));
        assert!(sender.is_complete());
        assert!(sender.poll(1).is_empty());
    }

    #[test]
    fn a_session_jsonl_stream_moves_byte_identically() {
        // The Done criterion: a representative session stream crosses a carrier
        // that loses, reorders, and duplicates datagrams, and the receiver
        // writes exactly the source bytes.
        let data = session_jsonl(160);
        assert!(data.len() > 16_000);
        let mut io = SimulatedNet::lossless()
            .with_loss_every(5)
            .with_reorder_every(4, 2)
            .with_duplicate_every(7);
        let (moved, stats) =
            receive(&data, &mut io, &StreamConfig::default()).expect("the session stream crosses");

        assert_eq!(moved, data, "the reassembled stream is byte-identical");
        assert_eq!(stats.bytes, data.len());
        assert_eq!(stats.fragments, data.len().div_ceil(DEFAULT_FRAGMENT_BYTES));
        assert!(stats.fragments > 20);
        assert!(stats.retransmits > 0, "{stats:?}");
        assert!(stats.reordered > 0, "{stats:?}");
        assert!(io.dropped() > 0 && io.held() > 0 && io.duplicated() > 0);

        // The bytes are not just equal but still a valid JSONL session log.
        let text = std::str::from_utf8(&moved).expect("utf-8 session text");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 160);
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line).expect("each line is valid JSON");
        }
    }

    #[test]
    fn an_empty_stream_moves_nothing() {
        let mut source = Cursor::new(Vec::new());
        let mut dest = Vec::new();
        let stats = move_stream(
            &mut source,
            &mut dest,
            &mut SimulatedNet::lossless(),
            &peer(),
            &StreamConfig::default(),
        )
        .expect("an empty stream is complete");

        assert_eq!(
            stats,
            TransferStats {
                cwnd: DEFAULT_WINDOW,
                ..TransferStats::default()
            }
        );
        assert!(dest.is_empty());
    }

    #[test]
    fn peer_ids_configs_and_stats_survive_serde() {
        let peer = peer();
        let json = serde_json::to_string(&peer).expect("peer serialises");
        assert_eq!(json, "\"peer-a\"");
        assert_eq!(
            serde_json::from_str::<PeerId>(&json).expect("peer parses"),
            peer
        );

        let config = StreamConfig::default();
        let json = serde_json::to_string(&config).expect("config serialises");
        assert_eq!(
            serde_json::from_str::<StreamConfig>(&json).expect("config parses"),
            config
        );

        let stats = TransferStats {
            bytes: 42,
            fragments: 2,
            retransmits: 1,
            dropped_corrupt: 4,
            reordered: 3,
            duplicates: 5,
            rtt_ms: 12,
            cwnd: 6,
            stream_bytes: BTreeMap::from([(1u64, 42usize)]),
        };
        let json = serde_json::to_string(&stats).expect("stats serialise");
        assert_eq!(
            serde_json::from_str::<TransferStats>(&json).expect("stats parse"),
            stats
        );
    }

    #[test]
    fn peer_ids_are_bounded() {
        assert!(matches!(PeerId::new(""), Err(StreamError::Invalid(_))));
        assert!(matches!(
            PeerId::new("a".repeat(MAX_PEER_BYTES + 1)),
            Err(StreamError::Oversized(_))
        ));
        assert_eq!(peer().as_str(), "peer-a");
    }

    #[test]
    fn the_module_opens_no_socket_and_reads_no_clock() {
        let source = include_str!("transport.rs");
        // Assembled at compile time so this test's own literals are not what it
        // finds in the source.
        let forbidden = [
            concat!("Udp", "Socket"),
            concat!("Tcp", "Stream"),
            concat!("Tcp", "Listener"),
            concat!("std::", "net"),
            concat!("std::", "time"),
            concat!("to_socket", "_addrs"),
        ];
        for needle in forbidden {
            assert!(
                !source.contains(needle),
                "transport must stay carrier-agnostic but names `{needle}`"
            );
        }
    }

    fn adaptive_config() -> StreamConfig {
        StreamConfig {
            fragment_bytes: 64,
            initial_cwnd: 8,
            max_cwnd: 32,
            pacing_fragments: 8,
            initial_rto_ms: 40,
            min_rto_ms: 20,
            max_rto_ms: 500,
            keepalive_interval_ms: 60_000,
            idle_timeout_ms: 120_000,
            ..StreamConfig::default()
        }
    }

    #[test]
    fn adaptive_cwnd_grows_on_ack_and_halves_on_timeout() {
        let config = StreamConfig {
            fragment_bytes: 4,
            initial_cwnd: 2,
            max_cwnd: 4,
            pacing_fragments: 8,
            initial_rto_ms: 100,
            min_rto_ms: 50,
            max_rto_ms: 400,
            ..StreamConfig::default()
        };
        let mut sender = AdaptiveSender::new(1, b"0123456789abcdef", &config).expect("sender");
        assert_eq!(sender.frame_count(), 4);
        assert_eq!(sender.cwnd(), 2);

        let first = sender.poll_at(0);
        assert_eq!(first.len(), 2, "the initial cwnd bounds the first flight");
        assert_eq!(sender.in_flight(), 2);

        assert!(sender.on_ack(0, 10));
        assert_eq!(sender.cwnd(), 3, "cwnd grows by one on an ack");
        assert_eq!(sender.rtt_ms(), 10);
        assert_eq!(sender.rto_ms(), 50, "rto is clamped to the configured minimum");

        let second = sender.poll_at(10);
        assert_eq!(second.len(), 2, "cwnd 3 allows two more fragments");

        let timeouts = sender.poll_at(60);
        assert_eq!(timeouts.len(), 2, "every due fragment is retransmitted");
        assert_eq!(sender.cwnd(), 1, "a timeout halves cwnd to the floor");
        assert!(sender.rto_ms() >= 100, "a timeout doubles the rto");

        assert!(sender.on_ack(1, 70));
        assert_eq!(sender.cwnd(), 2, "an ack grows cwnd again");
        assert!(!sender.is_complete());
    }

    #[test]
    fn pacing_limits_frames_per_tick() {
        let config = StreamConfig {
            fragment_bytes: 1,
            initial_cwnd: 32,
            max_cwnd: 32,
            pacing_fragments: 3,
            ..StreamConfig::default()
        };
        let source = pattern(20);
        let mut sender = AdaptiveSender::new(2, &source, &config).expect("sender");
        let first = sender.poll_at(0);
        assert_eq!(first.len(), 3, "pacing caps one tick at three fragments");
        let second = sender.poll_at(0);
        assert_eq!(second.len(), 3, "the next tick may send another three");
        assert_eq!(sender.in_flight(), 6);
    }

    #[test]
    fn replay_window_rejects_stale_and_suppresses_duplicates() {
        let config = StreamConfig {
            fragment_bytes: 1,
            replay_window: 2,
            ..StreamConfig::default()
        };
        let mut receiver = Reassembler::new(1, 8, &config).expect("reassembler");
        for index in 0..5u32 {
            receiver
                .accept_datagram(&encode_data(1, index, 8, b"x"))
                .expect("in-order fragment");
        }
        assert_eq!(receiver.next_expected(), 5);
        assert_eq!(receiver.received_fragments(), 5);

        receiver
            .accept_datagram(&encode_data(1, 0, 8, b"x"))
            .expect("a very old replay is acked but not appended");
        assert_eq!(receiver.stale(), 1, "index 0 is outside the window");
        assert_eq!(receiver.received_fragments(), 5);

        receiver
            .accept_datagram(&encode_data(1, 4, 8, b"x"))
            .expect("an in-window duplicate is acked");
        assert_eq!(receiver.duplicates(), 1);
        assert_eq!(receiver.stale(), 1);
    }

    #[test]
    fn keepalive_idle_and_close_frames_are_emitted() {
        let config = StreamConfig {
            keepalive_interval_ms: 100,
            idle_timeout_ms: 300,
            ..StreamConfig::default()
        };
        let mut mux = StreamMux::new(&config).expect("mux");
        let first = mux.poll(0);
        assert_eq!(first.len(), 1);
        assert_eq!(
            decode_frame(&first[0], MAX_FRAGMENT_BYTES).expect("keepalive decodes"),
            Frame::Keepalive {
                stream_id: CONTROL_STREAM_ID
            }
        );
        assert!(!mux.is_idle(0));
        assert!(!mux.is_idle(299));
        assert!(mux.is_idle(300));

        mux.on_datagram(&encode_keepalive(CONTROL_STREAM_ID), 250)
            .expect("a keepalive is accepted");
        assert!(!mux.is_idle(300));
        assert!(mux.is_idle(550));

        let close = mux.close(9);
        assert_eq!(
            decode_frame(&close, MAX_FRAGMENT_BYTES).expect("close decodes"),
            Frame::Close { stream_id: 9 }
        );
        assert!(mux.is_closed(9));
    }

    #[test]
    fn stream_ids_are_bounded_and_control_is_reserved() {
        let config = StreamConfig {
            max_streams: 2,
            ..StreamConfig::default()
        };
        let mut mux = StreamMux::new(&config).expect("mux");
        assert!(matches!(
            mux.open_send(CONTROL_STREAM_ID, b"x"),
            Err(StreamError::Invalid(_))
        ));
        mux.open_send(1, b"a").expect("first stream");
        mux.open_send(2, b"b").expect("second stream");
        assert!(matches!(
            mux.open_send(3, b"c"),
            Err(StreamError::Oversized(_))
        ));
        assert!(matches!(
            mux.open_recv(4, 1),
            Err(StreamError::Oversized(_))
        ));
    }

    #[test]
    fn adaptive_config_bounds_are_enforced() {
        let defaults = StreamConfig::default();
        assert!(matches!(
            StreamConfig {
                initial_cwnd: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                initial_cwnd: 40,
                max_cwnd: 30,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                max_rto_ms: MAX_RTO_MS + 1,
                ..defaults
            }
            .validate(),
            Err(StreamError::Oversized(_))
        ));
        assert!(matches!(
            StreamConfig {
                idle_timeout_ms: 100,
                keepalive_interval_ms: 500,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
        assert!(matches!(
            StreamConfig {
                replay_window: 0,
                ..defaults
            }
            .validate(),
            Err(StreamError::Invalid(_))
        ));
    }

    #[test]
    fn control_keepalive_and_close_frames_round_trip() {
        let control = b"{\"type\":\"hello\"}";
        let encoded = encode_control(CONTROL_STREAM_ID, control);
        assert_eq!(
            decode_frame(&encoded, MAX_FRAGMENT_BYTES).expect("control decodes"),
            Frame::Control {
                stream_id: CONTROL_STREAM_ID,
                payload: control.to_vec()
            }
        );
        assert_eq!(
            decode_frame(&encode_keepalive(7), MAX_FRAGMENT_BYTES).expect("keepalive decodes"),
            Frame::Keepalive { stream_id: 7 }
        );
        assert_eq!(
            decode_frame(&encode_close(8), MAX_FRAGMENT_BYTES).expect("close decodes"),
            Frame::Close { stream_id: 8 }
        );
        let mut bad = encode_keepalive(1);
        let last_payload = bad.len() - HASH_BYTES - 1;
        bad[last_payload] ^= 0xff;
        assert!(matches!(
            decode_frame(&bad, MAX_FRAGMENT_BYTES),
            Err(StreamError::Corrupt(_))
        ));
    }

    /// A carrier that corrupts the first data fragment it carries.
    struct MuxCorruptingIo {
        inner: SimulatedNet,
        corrupted: bool,
    }

    impl DatagramIo for MuxCorruptingIo {
        fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError> {
            if !self.corrupted && bytes.len() > FRAME_HEADER_BYTES + HASH_BYTES && bytes[5] == KIND_DATA
            {
                self.corrupted = true;
                let mut flipped = bytes.to_vec();
                let at = flipped.len() - HASH_BYTES - 1;
                flipped[at] ^= 0xff;
                return self.inner.send(peer, &flipped);
            }
            self.inner.send(peer, bytes)
        }

        fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
            self.inner.recv()
        }
    }

    #[test]
    fn a_corrupt_fragment_is_dropped_and_retransmitted() {
        let data = session_jsonl(30);
        let mut io = MuxCorruptingIo {
            inner: SimulatedNet::lossless(),
            corrupted: false,
        };
        let report = move_streams(
            &[MuxSource::new(7, data.clone())],
            &mut io,
            &adaptive_config(),
        )
        .expect("a dropped corrupt fragment is repaired");
        assert_eq!(report.streams.get(&7), Some(&data));
        assert!(report.stats.dropped_corrupt >= 1, "{:?}", report.stats);
        assert!(report.stats.retransmits > 0, "{:?}", report.stats);
        assert_eq!(report.stats.bytes, data.len());
        assert!(io.corrupted);
    }

    /// A carrier that drops data fragments for one stream until its budget is
    /// spent, leaving the other streams untouched.
    struct StreamDroppingIo {
        inner: SimulatedNet,
        stream_id: u64,
        budget: u32,
        dropped: u32,
    }

    impl DatagramIo for StreamDroppingIo {
        fn send(&mut self, peer: &PeerId, bytes: &[u8]) -> Result<(), StreamError> {
            if bytes.len() > FRAME_HEADER_BYTES + HASH_BYTES && bytes[5] == KIND_DATA {
                let stream = u64::from_be_bytes(
                    bytes[6..14]
                        .try_into()
                        .expect("the header carries a stream id"),
                );
                if stream == self.stream_id && self.dropped < self.budget {
                    self.dropped += 1;
                    return Ok(());
                }
            }
            self.inner.send(peer, bytes)
        }

        fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
            self.inner.recv()
        }
    }

    #[test]
    fn multiplexed_streams_progress_independently_under_loss() {
        let config = adaptive_config();
        let session = session_jsonl(20);
        let control = b"{\"rpc\":\"control\",\"seq\":1}".to_vec();
        let mut sender = StreamMux::new(&config).expect("sender mux");
        let mut receiver = StreamMux::new(&config).expect("receiver mux");
        sender.open_send(1, &session).expect("session stream");
        sender.open_send(2, &control).expect("control stream");

        let mut io = StreamDroppingIo {
            inner: SimulatedNet::lossless(),
            stream_id: 1,
            budget: 5,
            dropped: 0,
        };
        let peer_a = PeerId::new("a").expect("peer");
        let peer_b = PeerId::new("b").expect("peer");
        let mut control_done = None;
        let mut session_done = None;

        for tick in 0..2_000u32 {
            let now = u64::from(tick).saturating_mul(config.tick_ms);
            for frame in sender.poll(now) {
                io.send(&peer_b, &frame).expect("send");
            }
            for frame in receiver.poll(now) {
                io.send(&peer_a, &frame).expect("send");
            }
            while let Some((from, datagram)) = io.recv() {
                if from == peer_b {
                    if let Some(ack) = receiver.on_datagram(&datagram, now).expect("receive") {
                        io.send(&peer_a, &ack).expect("ack");
                    }
                } else if from == peer_a {
                    if let Some(ack) = sender.on_datagram(&datagram, now).expect("receive") {
                        io.send(&peer_b, &ack).expect("ack");
                    }
                }
            }
            if receiver.has_output(2) && control_done.is_none() {
                control_done = Some(tick);
            }
            if receiver.has_output(1) && session_done.is_none() {
                session_done = Some(tick);
            }
            if control_done.is_some() && session_done.is_some() {
                break;
            }
        }

        let control_done = control_done.expect("the control stream completes");
        let session_done = session_done.expect("the session stream completes");
        assert!(
            control_done < session_done,
            "the loss-free control stream finished first ({control_done} < {session_done})"
        );
        assert!(io.dropped > 0);
        assert_eq!(receiver.take_output(1), Some(session));
        assert_eq!(receiver.take_output(2), Some(control));
    }

    #[test]
    fn move_streams_moves_session_and_control_byte_identically() {
        let session = session_jsonl(60);
        let control = b"{\"rpc\":\"tick\",\"seq\":42}".to_vec();
        let mut io = SimulatedNet::lossless()
            .with_loss_every(5)
            .with_reorder_every(4, 2)
            .with_duplicate_every(7);
        let report = move_streams(
            &[
                MuxSource::new(1, session.clone()),
                MuxSource::new(2, control.clone()),
            ],
            &mut io,
            &adaptive_config(),
        )
        .expect("both streams cross");

        assert_eq!(report.streams.len(), 2);
        assert_eq!(report.streams.get(&1), Some(&session));
        assert_eq!(report.streams.get(&2), Some(&control));
        assert_eq!(report.stats.bytes, session.len() + control.len());
        assert_eq!(
            report.stats.stream_bytes.get(&1),
            Some(&session.len())
        );
        assert_eq!(
            report.stats.stream_bytes.get(&2),
            Some(&control.len())
        );
        assert!(report.stats.retransmits > 0, "{:?}", report.stats);
        assert!(report.stats.reordered > 0, "{:?}", report.stats);
        assert!(io.dropped() > 0 && io.held() > 0 && io.duplicated() > 0);
        assert!(report.ticks > 0);
    }
}
