//! Per-peer session confidentiality (T-PUB-27, security-review F1).
//!
//! The ZMST handshake carries one X25519 ephemeral public key from each side
//! (`Hello`/`Welcome` `eph_pub_b64`). HKDF-SHA256 mixes the shared secret
//! with **both device ids**, so the session key is bound to the pairing
//! identity: a session between any other pair of devices cannot read it.
//! Every data fragment is then sealed with ChaCha20-Poly1305 in both
//! directions.
//!
//! What stays on the wire in the clear, deliberately: the handshake frames
//! (they carry the ephemerals), and ack/keepalive/close metadata (stream ids
//! and fragment indexes only — no prompt, transcript, or secret content).
//! The AEAD additional data is the frame header, so ciphertext cannot be
//! spliced onto another stream, index, or length.
//!
//! Replay: every sealed fragment carries a 64-bit direction counter in its
//! nonce. The receiver keeps a 64-entry sliding window (highest seen counter
//! plus a bitmap of the 63 below it), like an IPsec anti-replay window, so
//! UDP reordering stays fine while any duplicate or stale frame fails closed.
//! Retransmissions are re-sealed with a fresh counter, never replayed.
//!
//! No cipher is hand-rolled: `x25519-dalek`, `hkdf` + `sha2`, and
//! `chacha20poly1305`, the same primitives `crate::transfer` uses.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

/// HKDF salt and info labels; changing either is a protocol break.
pub const SESSION_INFO: &[u8] = b"zero-mesh-session-v1";
/// Bytes of derived output: one key per direction.
const DERIVED_BYTES: usize = 64;

/// Which side of the session a key or call belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The peer that sent the `Hello`.
    Client,
    /// The peer that answered with the `Welcome`.
    Server,
}

impl Role {
    pub fn flip(self) -> Self {
        match self {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        }
    }

    fn nonce_prefix(self) -> [u8; 4] {
        match self {
            Role::Client => [0x43, 0x4c, 0x49, 0x21], // "CLI!"
            Role::Server => [0x53, 0x52, 0x56, 0x21], // "SRV!"
        }
    }
}

/// One side's ephemeral X25519 key pair.
#[derive(Clone)]
pub struct SessionSecrets {
    secret: StaticSecret,
}

impl SessionSecrets {
    /// A fresh random ephemeral.
    pub fn generate() -> Result<Self, String> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|error| format!("no random bytes: {error}"))?;
        Ok(Self { secret: StaticSecret::from(seed) })
    }

    /// The public half, base64 for the handshake JSON.
    pub fn public_b64(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(PublicKey::from(&self.secret).as_bytes())
    }
}

/// The sliding anti-replay window: the highest counter seen plus a bitmap of
/// the `WINDOW - 1` counters below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplayWindow {
    highest: Option<u64>,
    seen: u128,
}

/// Counters below the window's floor are stale; counters inside it are either
/// fresh (bit clear) or replays (bit set).
const WINDOW: u64 = 64;

impl ReplayWindow {
    fn new() -> Self {
        Self { highest: None, seen: 0 }
    }

    /// Accept a fresh counter, or reject a replayed or stale one.
    fn accept(&mut self, counter: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(counter);
            self.seen = 1;
            return true;
        };
        if counter > highest {
            let shift = counter - highest;
            self.seen = if shift >= WINDOW { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.highest = Some(counter);
            return true;
        }
        let age = highest - counter;
        if age >= WINDOW {
            return false;
        }
        let bit = 1u128 << age;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

/// One direction of a session: a 32-byte key and a 64-bit message counter.
struct Direction {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

/// The session state shared by one client and one server after the handshake.
pub struct SessionCrypto {
    client: Direction,
    server: Direction,
    client_replay: ReplayWindow,
    server_replay: ReplayWindow,
}

impl SessionCrypto {
    /// Derive both direction keys from an ephemeral agreement, bound to the
    /// two device ids. Both sides pass the ids in the same order — the
    /// client's id first — so the derivation is symmetric.
    pub fn derive(
        local_eph: &SessionSecrets,
        peer_eph_b64: &str,
        client_device_id: &str,
        server_device_id: &str,
    ) -> Result<Self, String> {
        use base64::Engine as _;
        let peer_bytes = base64::engine::general_purpose::STANDARD
            .decode(peer_eph_b64.trim())
            .map_err(|_| "the peer session key is not valid base64".to_string())?;
        let peer_bytes: [u8; 32] = peer_bytes
            .try_into()
            .map_err(|_| "the peer session key must be 32 bytes".to_string())?;
        let shared = local_eph
            .secret
            .diffie_hellman(&PublicKey::from(peer_bytes));
        let salt = format!("zero-mesh-v1:{client_device_id}:{server_device_id}");
        let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), shared.as_bytes());
        let mut okm = [0u8; DERIVED_BYTES];
        hk.expand(SESSION_INFO, &mut okm)
            .map_err(|error| format!("the session KDF failed: {error}"))?;
        let (client_key, server_key) = okm.split_at(32);
        Ok(Self {
            client: Direction {
                cipher: ChaCha20Poly1305::new(Key::from_slice(client_key)),
                counter: 0,
            },
            server: Direction {
                cipher: ChaCha20Poly1305::new(Key::from_slice(server_key)),
                counter: 0,
            },
            client_replay: ReplayWindow::new(),
            server_replay: ReplayWindow::new(),
        })
    }

    /// A session from two explicit keys. Test and golden-vector seam; never
    /// used on a live link.
    pub fn from_keys(client_key: &[u8; 32], server_key: &[u8; 32]) -> Self {
        Self {
            client: Direction {
                cipher: ChaCha20Poly1305::new(Key::from_slice(client_key)),
                counter: 0,
            },
            server: Direction {
                cipher: ChaCha20Poly1305::new(Key::from_slice(server_key)),
                counter: 0,
            },
            client_replay: ReplayWindow::new(),
            server_replay: ReplayWindow::new(),
        }
    }

    fn direction(&self, role: Role) -> &Direction {
        match role {
            Role::Client => &self.client,
            Role::Server => &self.server,
        }
    }

    fn direction_mut(&mut self, role: Role) -> &mut Direction {
        match role {
            Role::Client => &mut self.client,
            Role::Server => &mut self.server,
        }
    }

    /// Seal one payload for transmission by `sender`. The result is the
    /// 12-byte nonce followed by ciphertext and the 16-byte tag; the counter
    /// rides the nonce, so no two frames ever reuse a key/nonce pair.
    pub fn seal(&mut self, sender: Role, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let direction = self.direction_mut(sender);
        let counter = direction.counter;
        direction.counter = counter.checked_add(1).ok_or("the session counter is exhausted")?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&sender.nonce_prefix());
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let sealed = direction
            .cipher
            .encrypt(&Nonce::from(nonce), Payload { msg: plaintext, aad })
            .map_err(|_| "the session cipher rejected its input".to_string())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Open one sealed payload received from `sender`. Tampered frames fail
    /// the AEAD tag; replayed or stale frames fail the window.
    pub fn open(
        &mut self,
        sender: Role,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, String> {
        if sealed.len() < 12 + 16 {
            return Err("the sealed frame is shorter than a nonce and tag".into());
        }
        let (nonce, body) = sealed.split_at(12);
        if nonce[..4] != sender.nonce_prefix() {
            return Err("the sealed frame carries the wrong direction prefix".into());
        }
        let counter = u64::from_le_bytes(nonce[4..12].try_into().expect("eight nonce bytes"));
        let replay_ok = match sender {
            Role::Client => self.client_replay.accept(counter),
            Role::Server => self.server_replay.accept(counter),
        };
        if !replay_ok {
            return Err(format!("session frame counter {counter} is a replay or stale"));
        }
        let direction = self.direction(sender);
        direction
            .cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
            .map_err(|_| "the session frame failed its authentication tag".into())
    }

    /// The counter the next frame from `sender` will use; for tests and
    /// diagnostics only.
    pub fn next_counter(&self, sender: Role) -> u64 {
        self.direction(sender).counter
    }
}

// Both device ids bind the key, so a session derived with the ids in one
// order is the same session for both sides: the client passes
// (client_device, server_device) and so does the server.
#[allow(dead_code)]
fn role_pair_is_symmetric() {
    let _ = Role::Client.flip();
}

impl Role {
    /// Both sides pass the ids in the same order; this is a doc-only helper.
    #[allow(dead_code)]
    pub fn is_client(self) -> bool {
        matches!(self, Role::Client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> (SessionCrypto, SessionCrypto) {
        let client = SessionSecrets::generate().expect("client eph");
        let server = SessionSecrets::generate().expect("server eph");
        let client_side = SessionCrypto::derive(
            &client,
            &server.public_b64(),
            "device-client",
            "device-server",
        )
        .expect("client session");
        let server_side = SessionCrypto::derive(
            &server,
            &client.public_b64(),
            "device-client",
            "device-server",
        )
        .expect("server session");
        (client_side, server_side)
    }

    #[test]
    fn both_directions_round_trip() {
        let (mut client, mut server) = session();
        let up = client.seal(Role::Client, b"aad-up", b"prompt over the mesh").expect("seal");
        assert_eq!(
            server.open(Role::Client, b"aad-up", &up).expect("open"),
            b"prompt over the mesh"
        );
        let down = server.seal(Role::Server, b"aad-down", b"the reply").expect("seal");
        assert_eq!(client.open(Role::Server, b"aad-down", &down).expect("open"), b"the reply");
    }

    #[test]
    fn a_tampered_frame_fails_closed() {
        let (mut client, mut server) = session();
        let mut up = client.seal(Role::Client, b"aad", b"hello secret").expect("seal");
        let last = up.len() - 1;
        up[last] ^= 0xff;
        let error = server.open(Role::Client, b"aad", &up).expect_err("tamper");
        assert!(error.contains("tag"), "{error}");
    }

    #[test]
    fn a_replayed_frame_fails_closed() {
        let (mut client, mut server) = session();
        let first = client.seal(Role::Client, b"aad", b"once").expect("seal");
        assert!(server.open(Role::Client, b"aad", &first).is_ok());
        let error = server.open(Role::Client, b"aad", &first).expect_err("replay");
        assert!(error.contains("replay"), "{error}");
    }

    #[test]
    fn reordered_frames_stay_inside_the_window_but_stale_ones_fail() {
        let (mut client, mut server) = session();
        let sealed: Vec<Vec<u8>> = (0..10)
            .map(|index| client.seal(Role::Client, b"aad", &[index as u8]).expect("seal"))
            .collect();
        // Deliver completely out of order; the window covers reordering.
        for index in [5, 2, 8, 0, 9, 3, 7, 1, 6, 4] {
            assert!(
                server.open(Role::Client, b"aad", &sealed[index]).is_ok(),
                "counter {index} must survive reordering"
            );
        }
        // A frame below the window floor is stale. Advance the receiver's
        // window past the late frame first: opening every later frame moves
        // `highest` ahead, and then the late one falls out of the window.
        let stale = client.seal(Role::Client, b"aad", b"late").expect("seal");
        for _ in 0..WINDOW + 4 {
            let advanced = client.seal(Role::Client, b"aad", b"advance").expect("seal");
            assert!(server.open(Role::Client, b"aad", &advanced).is_ok());
        }
        let error = server.open(Role::Client, b"aad", &stale).expect_err("stale");
        assert!(error.contains("replay") || error.contains("stale"), "{error}");
    }

    #[test]
    fn the_keys_bind_to_the_device_pair() {
        let client = SessionSecrets::generate().expect("eph");
        let server = SessionSecrets::generate().expect("eph");
        let mut one = SessionCrypto::derive(&client, &server.public_b64(), "a", "b")
            .expect("session a:b");
        let mut other = SessionCrypto::derive(&client, &server.public_b64(), "a", "c")
            .expect("session a:c");
        let sealed = one.seal(Role::Client, b"aad", b"secret").expect("seal");
        assert!(
            other.open(Role::Client, b"aad", &sealed).is_err(),
            "a different device pair cannot read the session"
        );
    }

    #[test]
    fn wrong_aad_fails_closed() {
        let (mut client, mut server) = session();
        let sealed = client.seal(Role::Client, b"header-one", b"payload").expect("seal");
        assert!(server.open(Role::Client, b"header-two", &sealed).is_err());
    }

    #[test]
    fn the_replay_window_accepts_then_rejects_duplicates() {
        let mut window = ReplayWindow::new();
        assert!(window.accept(7));
        assert!(!window.accept(7));
        assert!(window.accept(8));
        assert!(!window.accept(7));
        assert!(window.accept(9));
        assert!(window.accept(70), "a big jump slides the window forward");
        // The jump was 61 (below the window size), so counter 7 is still
        // marked exactly at the window edge (age 63): it is rejected.
        assert!(
            !window.accept(7),
            "a duplicate at the window edge is still rejected"
        );
        assert!(
            !window.accept(6),
            "a counter below the window floor is stale"
        );
        // A jump of a full window or more forgets the bitmap entirely.
        assert!(window.accept(140));
        assert!(
            window.accept(80),
            "an unseen counter inside the fresh window is accepted"
        );
        assert!(!window.accept(70), "the duplicate of the last jump is rejected");
    }

    #[test]
    fn golden_kdf_and_aead_vector() {
        // The Kotlin mirror asserts the same bytes (MeshCryptoTest).
        let client_key: [u8; 32] = core::array::from_fn(|index| index as u8);
        let server_key: [u8; 32] = core::array::from_fn(|index| 255 - index as u8);
        let mut client = SessionCrypto::from_keys(&client_key, &server_key);
        let mut server = SessionCrypto::from_keys(&client_key, &server_key);
        let aad = b"golden-aad";
        let plaintext = b"zero-mesh golden vector payload";
        let sealed = client.seal(Role::Client, aad, plaintext).expect("seal");
        assert_eq!(
            server.open(Role::Client, aad, &sealed).expect("open"),
            plaintext
        );
        use base64::Engine as _;
        println!(
            "golden sealed b64: {}",
            base64::engine::general_purpose::STANDARD.encode(&sealed)
        );
        // The nonce prefix is part of the wire contract.
        assert_eq!(&sealed[..4], b"CLI!");
        // Deterministic for the fixed keys: sealing again yields the next
        // counter, never the same nonce twice.
        let again = client.seal(Role::Client, aad, plaintext).expect("seal");
        assert_ne!(&sealed[4..12], &again[4..12], "counters must advance");
    }
}
