# 0002 — Datagram streams for the mesh overlay

Status: **accepted for the spike; production hardening is listed under
Consequences.** Date: 2026-11-26. Requirements: MESH-01, MESH-04, MESH-05,
MESH-07.

## Question

The mesh needs to carry Zero's own traffic — session journal chunks, telemetry,
and control messages — between peers that may sit behind NATs and may only be
reachable through an approved relay. MESH-01 forbids a TUN device, administrator
rights, and Android `VpnService`, so the overlay must live in the application.
Should it run a userspace TCP/IP stack, or keep the carrier as datagrams and add
a small reliable session-stream layer above it?

## Options

| Concern | Userspace TCP/IP stack | Datagrams + session stream |
|---|---|---|
| No TUN, admin, or VpnService | Only if every consumer uses the in-app stack; carrying IP for unmodified apps needs a TUN/`VpnService` interface, which MESH-01 forbids. | Natural: the carrier is an application UDP socket (or an overlay over one), with no packet interface at all. |
| NAT traversal (MESH-04) | TCP over the punched path needs the stack to own SYN/ACK state, keepalive, and rebinding; a symmetric-NAT fallback still needs TCP/443 or a relay. | Matches MESH-04 directly: STUN, UDP punch, TCP/443 fallback, and relay all carry the same opaque datagrams. |
| Relay-friendly (MESH-05) | A relay sees a stream of IP packets it cannot parse, with per-connection state, retransmission, and control segments. Metering and store-and-forward are opaque. | Fixed-size, self-describing frames. A relay can forward, size-check, and meter them without parsing payloads, exactly like the existing ciphertext envelope. |
| Head-of-line blocking | A lost segment blocks every later byte on that connection; multiple connections need multiple sockets. | A lost fragment blocks only its own stream's contiguous prefix. Independent streams can be muxed later without cross-stream blocking. Within one stream, ordering is still enforced. |
| Complexity | Very high: connection state machine, RTO estimation, SACK, windows, congestion control, path MTU, TIME_WAIT, attacks on each. Reimplementing TCP is a large, security-sensitive surface; adopting a stack (smoltcp, lwIP, gVisor netstack) adds a large dependency and integration surface. | Small: sequence numbers, a bounded window, acks, retransmission, a bounded reassembly buffer, and a per-fragment hash. The prototype is one module with no sockets. |
| MTU | The stack must discover and honour the path MTU, handle fragmentation (IPv4) or packet-too-big, and keep timers per path. | The mesh chooses the fragment size; the prototype defaults to 512-byte payloads, well under a typical 1500-byte path and a WireGuard tunnel. There is no IP fragmentation to reason about. |
| Retransmission | Implemented inside TCP, with mature but intricate RTO and fast-retransmit rules. | Explicit and inspectable: the sender resends an unacknowledged fragment after a fixed wait, up to a configured budget, then fails the stream. |
| Mobile battery | The system stack can be serviced while the app sleeps, but an in-app stack must be woken for every timer; the radio sees keepalives and retransmits either way. | Acks can be batched and the idle keepalive can be long; retransmit timers only wake the app while a stream is active. The mesh's existing cost policy (MESH-14) can defer work on battery or metered links. |
| Implementation risk | High: a from-scratch stack is easy to get subtly wrong, and a borrowed stack is a large new supply-chain and platform surface. | Low and testable: every rule is a pure state machine over injected bytes, exercised in memory with loss, reordering, duplication, and corruption. The risk moves to missing congestion control, which is explicit and bounded. |

## Decision

- **Use datagram streams.** The overlay stays a WireGuard-style datagram
  carrier: encrypted, unordered, and unreliable at the wire level. A small
  reliable **session-stream layer** supplies fragmentation, sequence numbers,
  acks, retransmission, a bounded window, duplicate suppression, bounded
  reassembly, and a per-fragment hash for the traffic Zero actually sends
  (session journal chunks and telemetry).
- **Keep the carrier abstract.** `zero_mesh::transport::DatagramIo` is the only
  seam: `send(peer, bytes)` and `recv() -> Option<(peer, bytes)>`. The real
  userspace overlay supplies it; tests and the prototype supply the in-memory
  `SimulatedNet`. The stream layer never sees a socket, an address family, a
  clock, or a key.
- **Do not build a TCP/IP stack.** There is no IP routing, no ARP, no
  connection handshake, no congestion-control algorithm, and no packet
  interface. If Zero later needs to carry arbitrary IP traffic for unmodified
  applications, that is a new requirement and a new decision (see below), not a
  silent extension of this layer.
- **Relays stay opaque.** A session frame is forwarded as bytes by the existing
  approved-relay and ciphertext-envelope rules; the relay sees framing metadata
  and sizes, never the payload.

## Hardening (2026-11-26)

The spike's single fixed-window stream is now extended, without changing the
carrier choice:

- **Multiplexing.** `StreamMux` owns independent `AdaptiveSender` and
  `Reassembler` state per stream id, bounded by `StreamConfig::max_streams`
  (`MAX_STREAMS = 256`). A session journal and a control channel share one
  carrier; loss on one does not block the other's contiguous prefix. Stream id 0
  is reserved for carrier-wide control/keepalive frames.
- **Corruption.** The hardened path decodes each datagram, drops a bad hash,
  magic, version, length, or index, increments `dropped_corrupt`, and lets the
  sender's retransmission repair it. `StreamError::Corrupt` remains for an
  unrecoverable/config error (for example, a reassembled stream that differs
  from its source). The original `move_stream` evidence path is retained as a
  strict single-stream driver because its test asserts that a corrupt datagram
  fails the stream; production code uses `StreamMux`/`move_streams`.
- **Congestion and RTT.** The adaptive sender keeps an EWMA smoothed RTT and
  RTT variance, derives an RTO clamped to `min_rto_ms..=max_rto_ms`, grows a
  congestion window by one fragment per ack up to `max_cwnd`, halves it on a
  timeout down to `MIN_CWND`, doubles the RTO on a timeout, and emits at most
  `pacing_fragments` frames per tick. Time is injected as `now_ms`; no timer or
  sleep is used.
- **Replay and duplicates.** Each `Reassembler` has a bounded per-stream replay
  window (`replay_window`, at most `MAX_REPLAY_WINDOW`). A duplicate inside the
  window is acked again and suppressed; a fragment older than the window is
  counted stale and refused instead of buffered.
- **Keepalive, idle, close.** Kind `2` is a keepalive and kind `3` a graceful
  close. The mux emits a keepalive on its interval, reports idleness from the
  last inbound datagram, and a close frame retires local stream state.
- **Telemetry.** `TransferStats` now carries `dropped_corrupt`, `duplicates`,
  `rtt_ms`, `cwnd`, and per-stream `stream_bytes`, alongside the existing
  `retransmits` and `reordered` counters.
- **Real UDP endpoint.** `mesh_endpoint::UdpCarrier` implements `DatagramIo`
  over `std::net::UdpSocket` (loopback by default, LAN opt-in), and
  `MeshServer`/`MeshClient` run the ZMST handshake and JSON RPCs over it for
  the Android client. Control is kind `4`; data streams carry one RPC request
  and one response per stream id.

The algorithm is deliberately simple and is **not** production congestion
control. It has no SACK, no accurate pacing clock, no path MTU discovery, and
no loss-based fast retransmit. A real overlay should still consider a proven
QUIC-style transport if measured paths demand it.

## Prototypes

| Prototype | Code | Evidence |
|---|---|---|
| Fragmentation, acks, retransmission, reassembly, and a byte-identical session JSONL transfer over a lossy/reordering/duplicating carrier | `zero-mesh::transport` (`SessionStream`, `Reassembler`, `move_stream`, `SimulatedNet`) | `$env:CARGO_INCREMENTAL='0'; cargo test -p zero-mesh -j 1 transport::` — 26 tests; the original Done criterion is still `a_session_jsonl_stream_moves_byte_identically` |
| Multiplexed streams with independent reassembly and adaptive congestion/RTT/pacing | `StreamMux`, `AdaptiveSender`, `move_streams`, `MuxSource` | `move_streams_moves_session_and_control_byte_identically`, `multiplexed_streams_progress_independently_under_loss`, `adaptive_cwnd_grows_on_ack_and_halves_on_timeout`, `pacing_limits_frames_per_tick` |
| Corrupt fragments are dropped and retransmitted; stale/duplicate fragments are bounded | `StreamMux::on_datagram`, `Reassembler` | `a_corrupt_fragment_is_dropped_and_retransmitted`, `replay_window_rejects_stale_and_suppresses_duplicates`, `keepalive_idle_and_close_frames_are_emitted` |
| Loss repairs by retransmission | `SessionStream::poll` / `on_ack` | `loss_is_repaired_by_retransmission` — the moved bytes are identical and `retransmits > 0` |
| Reordering is buffered, duplicates are suppressed | `Reassembler` | `reordered_fragments_are_buffered_and_ordered`, `duplicate_fragments_are_suppressed` |
| Bounds and failure modes | `StreamConfig`, `Reassembler`, `move_streams` | `oversized_streams_fragments_and_configs_are_rejected`, `the_reassembly_buffer_is_bounded`, `the_send_window_is_bounded`, `a_stalled_stream_times_out`, `stream_ids_are_bounded_and_control_is_reserved` |
| Real loopback UDP handshake and RPC | `mesh_endpoint` (`UdpCarrier`, `MeshServer`, `MeshClient`, `FileMeshHandler`) | `$env:CARGO_INCREMENTAL='0'; cargo test -p zero-mesh -j 1 mesh_endpoint::` — 7 tests, including pending-approval, lossy RPC, corruption, idle eviction, and file-handler coverage |
| No socket in the stream module | `src/transport.rs` | `the_module_opens_no_socket_and_reads_no_clock` scans the source; sockets live only in `src/mesh_endpoint.rs` |

The in-process prototype runs both endpoints in one call, so `move_streams`
can prove byte-identical reassembly without a network. `mesh_endpoint` is the
real loopback UDP path used by `zero-meshd`; it reuses the same ZMST framing and
the adaptive mux but is still plaintext and unauthenticated beyond the join
token/membership checks.

## Consequences

- The mesh owns retransmission and reassembly. The multistream path has a
  **bounded adaptive** scheme (EWMA RTT, derived RTO, cwnd that grows on ack and
  halves on timeout, per-tick pacing). It is deliberately simple: no SACK and no
  fast retransmit. Production still needs a real pacing clock, a path-aware
  sender, and a response to sustained loss on a metered or battery-powered link.
- Multiplexing is implemented: each stream id has its own sender/reassembler, so
  loss on one stream does not block another. Ordering is still enforced *inside*
  one stream (head-of-line blocking within a stream is intentional).
- The hardened mux drops and counts a corrupt datagram and lets retransmission
  repair it; an unauthenticated packet cannot end a healthy stream. The legacy
  `move_stream` driver remains strict for its original evidence test.
- Fragment size is a mesh choice, not a discovered path MTU. The 512-byte default
  is conservative; a larger value must stay under the overlay and outer path
  budgets, including any WireGuard and relay encapsulation.
- The layer carries no cryptography. Confidentiality and authentication come
  from the userspace overlay (the WireGuard-style carrier) before a frame
  reaches `DatagramIo`; a relay still forwards only ciphertext. The loopback UDP
  endpoint in `mesh_endpoint` is therefore **plaintext**: the join token and
  membership approval gate access, but a LAN observer sees the RPC bodies until
  transport encryption lands.
- The wire format is versioned (`PROTOCOL_VERSION`) and fixed for the spike. A
  future format change needs a version bump and a negotiation rule; there is no
  negotiation today.
- A stalled or oversized stream is a typed `StreamError` (`Corrupt`,
  `Oversized`, `Timeout`, `Invalid`, `Io`). It is not a `ZeroError`; callers map
  it to their own surface. Nothing is written to the destination unless the
  whole reassembled stream matches the source byte for byte.
- The ACK and fragment counters are diagnostics, not a billing or audit record.
  MESH-15 audit remains later work.
- Binding a non-loopback UDP address is an explicit opt-in
  (`allow_non_loopback` / `--lan`). The default loopback bind is the test and
  emulator path; LAN pairing is a deliberate action, not an ambient service.
- The `zero-meshd` file handler performs no model calls. `prompt` queues to
  `inbox.jsonl` for an agent/daemon; `share` writes an artifact, and
  `sessions.list`/`transcript` read JSONL. `steer`, `approval.respond`, and
  `secret.submit` are typed `unsupported_method` responses until their providers
  exist.

## What would change it

- **Carrying arbitrary IP traffic for unmodified applications.** Then a
  userspace TCP/IP stack is required, and it needs a packet interface — TUN,
  `VpnService`, or a platform equivalent. MESH-01 would have to change first.
- **Measured RTT, loss, and fairness that a fixed window cannot serve.** Adopt
  an existing transport (for example a QUIC-style multiplexed transport over the
  same datagram carrier) instead of growing this layer into a congestion-control
  implementation.
- **Many concurrent latency-sensitive streams**, where per-stream ordering is
  the bottleneck. Add stream multiplexing with independent windows and resets,
  or move to a transport that already provides it.
- **A platform that exposes a sanctioned userspace packet API with no admin
  rights and no VPN slot.** That would remove the strongest constraint against
  the userspace-stack option and justify revisiting the comparison.
- **A failure of the session layer under real paths** (NAT rebinding, long
  outages, middlebox reordering) that the in-memory harness cannot reproduce.
  That would push the work toward a proven transport rather than an expanded
  prototype.

## Links

- Overview and test evidence: [docs/mesh.md](../mesh.md#transport-t-mesh-07).
- Prior decision format: [0001 — Sandbox prototype](0001-sandbox.md).
- Requirements: MESH-01 (app-level overlay, no TUN/admin/`VpnService`), MESH-04
  (STUN, UDP punch, TCP/443 fallback), MESH-05 (ciphertext-only relay), MESH-07
  (easy defaults and join).
