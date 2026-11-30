package ai.zero.core.mesh

import ai.zero.core.model.ZeroError
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Per-peer session confidentiality (T-PUB-27), the Kotlin mirror of
 * `zero_mesh::session`.
 *
 * The handshake carries one X25519 ephemeral from each side. HKDF-SHA256 mixes
 * the shared secret with **both device ids** — the client's id first — and
 * every data fragment is sealed with ChaCha20-Poly1305 whose additional data
 * is the on-wire frame header, so ciphertext cannot be spliced onto another
 * stream, index, or length. A 64-entry sliding replay window (the highest
 * counter seen plus a bitmap of the 63 below it) rejects duplicates and stale
 * frames while tolerating UDP reordering. Retransmissions are re-sealed with
 * fresh counters, never replayed.
 *
 * Handshake control frames and ack/keepalive/close metadata stay in the clear
 * by design: they carry the ephemerals and stream bookkeeping, never prompt or
 * transcript content.
 */
object MeshSessionProtocol {
    /** HKDF info label; changing it is a protocol break. */
    val INFO: ByteArray = "zero-mesh-session-v1".toByteArray()
    const val NONCE_BYTES = 12
    const val TAG_BYTES = 16

    /** Direction prefixes inside every nonce, matching the Rust mirror. */
    val CLIENT_PREFIX = byteArrayOf('C'.code.toByte(), 'L'.code.toByte(), 'I'.code.toByte(), '!'.code.toByte())
    val SERVER_PREFIX = byteArrayOf('S'.code.toByte(), 'R'.code.toByte(), 'V'.code.toByte(), '!'.code.toByte())

    /** Counters this far below the highest seen are stale. */
    const val WINDOW: Long = 64
}

/** Which side of the session this endpoint is. */
enum class MeshSessionRole(val noncePrefix: ByteArray) {
    /** The peer that sent the hello. */
    Client(MeshSessionProtocol.CLIENT_PREFIX),

    /** The peer that answered with the welcome. */
    Server(MeshSessionProtocol.SERVER_PREFIX),
}

/** One side's ephemeral X25519 key pair. */
class MeshSessionSecrets private constructor(private val privateKey: X25519PrivateKeyParameters) {
    val publicKeyB64: String =
        Base64.getEncoder().encodeToString(privateKey.generatePublicKey().encoded)

    companion object {
        fun generate(random: SecureRandom = SecureRandom()): MeshSessionSecrets =
            MeshSessionSecrets(X25519PrivateKeyParameters(random))
    }

    internal fun sharedWith(peerEphB64: String): ByteArray {
        val peerBytes = try {
            Base64.getDecoder().decode(peerEphB64.trim())
        } catch (_: IllegalArgumentException) {
            throw ZeroError(ZeroError.PROTOCOL, "the peer session key is not valid base64")
        }
        if (peerBytes.size != 32) {
            throw ZeroError(ZeroError.PROTOCOL, "the peer session key must be 32 bytes")
        }
        val agreement = X25519Agreement()
        agreement.init(privateKey)
        val shared = ByteArray(32)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerBytes, 0), shared, 0)
        return shared
    }
}

/**
 * The session state shared by one client and one server after the handshake.
 * Not thread-safe by itself; the client drives it from its single connection
 * coroutine.
 */
class MeshSessionCrypto private constructor(
    private val clientKey: ByteArray,
    private val serverKey: ByteArray,
) {
    private val clientWindow = ReplayWindow()
    private val serverWindow = ReplayWindow()
    private var clientCounter: Long = 0
    private var serverCounter: Long = 0

    /** The sliding anti-replay window; mirrors `zero_mesh::session::ReplayWindow`. */
    private class ReplayWindow {
        var highest: Long? = null
        var seen: Long = 0L

        fun accept(counter: Long): Boolean {
            val current = highest ?: run {
                highest = counter
                seen = 1L
                return true
            }
            if (counter > current) {
                val shift = counter - current
                seen = if (shift >= MeshSessionProtocol.WINDOW) 0L else seen shl shift.toInt()
                seen = seen or 1L
                highest = counter
                return true
            }
            val age = current - counter
            if (age >= MeshSessionProtocol.WINDOW) return false
            val bit = 1L shl age.toInt()
            if (seen and bit != 0L) return false
            seen = seen or bit
            return true
        }
    }

    companion object {
        /**
         * Derive both direction keys from an ephemeral agreement, bound to the
         * two device ids. Both sides pass the ids in the same order — the
         * client's id first — so the derivation is symmetric with the Rust
         * endpoint.
         */
        fun derive(
            localEph: MeshSessionSecrets,
            peerEphB64: String,
            clientDeviceId: String,
            serverDeviceId: String,
        ): MeshSessionCrypto {
            val shared = localEph.sharedWith(peerEphB64)
            val salt = "zero-mesh-v1:$clientDeviceId:$serverDeviceId".toByteArray()
            val okm = hkdfSha256(shared, salt, MeshSessionProtocol.INFO, 64)
            return MeshSessionCrypto(okm.copyOfRange(0, 32), okm.copyOfRange(32, 64))
        }

        /** A session from two explicit keys; the golden-vector test seam. */
        fun fromKeys(clientKey: ByteArray, serverKey: ByteArray): MeshSessionCrypto {
            require(clientKey.size == 32 && serverKey.size == 32) { "session keys are 32 bytes" }
            return MeshSessionCrypto(clientKey.copyOf(), serverKey.copyOf())
        }

        /** RFC 5869 HKDF with HMAC-SHA256, matching the Rust `hkdf` crate. */
        private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
            val extract = Mac.getInstance("HmacSHA256")
            extract.init(SecretKeySpec(salt, "HmacSHA256"))
            val prk = extract.doFinal(ikm)
            val expand = Mac.getInstance("HmacSHA256")
            expand.init(SecretKeySpec(prk, "HmacSHA256"))
            val out = ByteArray(length)
            var block = ByteArray(0)
            var offset = 0
            var counter = 1
            while (offset < length) {
                expand.update(block)
                expand.update(info)
                expand.update(counter.toByte())
                block = expand.doFinal()
                val take = minOf(block.size, length - offset)
                System.arraycopy(block, 0, out, offset, take)
                offset += take
                counter++
            }
            return out
        }

        private fun nonce(role: MeshSessionRole, counter: Long): ByteArray {
            val nonce = ByteArray(MeshSessionProtocol.NONCE_BYTES)
            System.arraycopy(role.noncePrefix, 0, nonce, 0, 4)
            ByteBuffer.wrap(nonce, 4, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(counter)
            return nonce
        }
    }

    /** The counter the next frame from `sender` will use; tests and diagnostics. */
    fun nextCounter(sender: MeshSessionRole): Long = when (sender) {
        MeshSessionRole.Client -> clientCounter
        MeshSessionRole.Server -> serverCounter
    }

    /**
     * Seal one payload for transmission by `sender`. The result is the
     * 12-byte nonce followed by ciphertext and the 16-byte tag; the counter
     * rides the nonce, so no two frames ever reuse a key/nonce pair.
     */
    fun seal(sender: MeshSessionRole, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val counter = when (sender) {
            MeshSessionRole.Client -> clientCounter++
            MeshSessionRole.Server -> serverCounter++
        }
        val nonce = nonce(sender, counter)
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(keyFor(sender)), MeshSessionProtocol.TAG_BYTES * 8, nonce, aad))
        val sealed = ByteArray(plaintext.size + MeshSessionProtocol.TAG_BYTES)
        val written = cipher.processBytes(plaintext, 0, plaintext.size, sealed, 0)
        cipher.doFinal(sealed, written)
        return nonce + sealed
    }

    /**
     * Open one sealed payload received from `sender`. Tampered frames fail
     * the tag; replayed or stale frames fail the window.
     */
    fun open(sender: MeshSessionRole, aad: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size < MeshSessionProtocol.NONCE_BYTES + MeshSessionProtocol.TAG_BYTES) {
            throw ZeroError(ZeroError.PROTOCOL, "the sealed frame is shorter than a nonce and tag")
        }
        val nonce = sealed.copyOfRange(0, MeshSessionProtocol.NONCE_BYTES)
        if (!nonce.copyOfRange(0, 4).contentEquals(sender.noncePrefix)) {
            throw ZeroError(ZeroError.PROTOCOL, "the sealed frame carries the wrong direction prefix")
        }
        val counter = ByteBuffer.wrap(nonce, 4, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val window = when (sender) {
            MeshSessionRole.Client -> clientWindow
            MeshSessionRole.Server -> serverWindow
        }
        if (!window.accept(counter)) {
            throw ZeroError(ZeroError.DENIED, "session frame counter $counter is a replay or stale")
        }
        val body = sealed.copyOfRange(MeshSessionProtocol.NONCE_BYTES, sealed.size)
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(keyFor(sender)), MeshSessionProtocol.TAG_BYTES * 8, nonce, aad))
        val plain = ByteArray(body.size - MeshSessionProtocol.TAG_BYTES)
        return try {
            var written = cipher.processBytes(body, 0, body.size, plain, 0)
            written += cipher.doFinal(plain, written)
            plain.copyOf(written)
        } catch (_: org.bouncycastle.crypto.InvalidCipherTextException) {
            // B-16: a failed tag is a typed protocol refusal, so the frame
            // layer drops the datagram instead of crashing the receive loop.
            throw ZeroError(ZeroError.PROTOCOL, "the session frame failed its authentication tag")
        }
    }

    private fun keyFor(role: MeshSessionRole): ByteArray = when (role) {
        MeshSessionRole.Client -> clientKey
        MeshSessionRole.Server -> serverKey
    }
}

/**
 * Frame-level sealing: a `Data` frame becomes a `Secret` frame whose payload
 * is the AEAD seal of the original payload, with the on-wire secret header as
 * additional data. Byte-for-byte compatible with the Rust carrier's
 * `seal_frame`/`open_frame` translation.
 */
object MeshSessionFrames {

    /** Seal one data frame for the wire. `null` when the frame is not data. */
    fun seal(session: MeshSessionCrypto, sender: MeshSessionRole, frame: MeshFrame): MeshFrame? {
        if (frame.kind != FrameKind.Data) return null
        val sealedLen = frame.payload.size + MeshSessionProtocol.NONCE_BYTES + MeshSessionProtocol.TAG_BYTES
        // The AAD is the header as it appears on the wire, so the length field
        // must describe the sealed payload before the tag is computed.
        val header = ByteBuffer
            .allocate(MeshWire.HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .put(MeshWire.MAGIC)
            .put(MeshWire.VERSION.toByte())
            .put(FrameKind.Secret.code.toByte())
            .putLong(frame.streamId)
            .putInt(frame.fragmentIndex)
            .putInt(frame.totalFragments)
            .putShort(sealedLen.toShort())
            .array()
        val sealed = session.seal(sender, header, frame.payload)
        return MeshFrame(FrameKind.Secret, frame.streamId, frame.fragmentIndex, frame.totalFragments, sealed)
    }

    /**
     * Open one secret frame back into its data frame. `null` when the frame
     * is not sealed, when the tag fails, or when the nonce is a replay: the
     * caller drops the datagram and the retransmission budget repairs it.
     */
    fun open(session: MeshSessionCrypto, sender: MeshSessionRole, frame: MeshFrame): MeshFrame? {
        if (frame.kind != FrameKind.Secret) return null
        val header = ByteBuffer
            .allocate(MeshWire.HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .put(MeshWire.MAGIC)
            .put(MeshWire.VERSION.toByte())
            .put(FrameKind.Secret.code.toByte())
            .putLong(frame.streamId)
            .putInt(frame.fragmentIndex)
            .putInt(frame.totalFragments)
            .putShort(frame.payload.size.toShort())
            .array()
        return try {
            val plaintext = session.open(sender, header, frame.payload)
            MeshFrame(FrameKind.Data, frame.streamId, frame.fragmentIndex, frame.totalFragments, plaintext)
        } catch (_: ZeroError) {
            null
        }
    }
}
