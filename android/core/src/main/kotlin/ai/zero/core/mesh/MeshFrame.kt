package ai.zero.core.mesh

import org.bouncycastle.crypto.digests.Blake3Digest
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Shared Zero mesh datagram frame, byte-for-byte compatible with
 * `zero-mesh::transport` (T-MESH-07).
 *
 * ```text
 * magic "ZMST" (4) | version (1) | kind (1) | stream id (8) |
 * fragment index (4) | total fragments (4) | payload length (2) |
 * payload | blake3(body)[0..16]
 * ```
 *
 * All integers are big-endian. The hash covers every byte before the hash:
 * the header and the payload.
 *
 * Kind rules match `zero_mesh::transport::decode_frame` exactly (the Rust wire
 * is the source of truth): data and ack frames carry `fragment index < total`
 * with `total >= 1`; keepalive, close, and control frames carry `index = 0` and
 * **`total = 0`** (they are single datagrams, not fragments). Control frames
 * additionally use stream 0 and a non-empty JSON payload.
 */
object MeshWire {
    val MAGIC: ByteArray = byteArrayOf('Z'.code.toByte(), 'M'.code.toByte(), 'S'.code.toByte(), 'T'.code.toByte())
    const val VERSION: Int = 1
    const val HEADER_BYTES: Int = 4 + 1 + 1 + 8 + 4 + 4 + 2
    const val HASH_BYTES: Int = 16
    const val DEFAULT_FRAGMENT_BYTES: Int = 512
    const val MAX_FRAGMENT_BYTES: Int = 1200
    const val MAX_FRAGMENTS: Int = 16_384
    const val MAX_STREAM_BYTES: Int = 8 * 1024 * 1024
    const val CONTROL_STREAM_ID: Long = 0L
}

enum class FrameKind(val code: Int) {
    Data(0),
    Ack(1),
    Keepalive(2),
    Close(3),
    /** Handshake / control JSON. Added for the phone <-> Rust mesh listener contract. */
    Control(4),
    /**
     * An **encrypted** data fragment (T-PUB-27): the payload is a 12-byte
     * nonce, ciphertext, and the AEAD tag, exactly as
     * `zero_mesh::session` seals it. The session layer opens it back into a
     * `Data` frame before the reassembler sees it.
     */
    Secret(5);

    companion object {
        fun fromCode(code: Int): FrameKind? = entries.firstOrNull { it.code == code }
    }
}

data class MeshFrame(
    val kind: FrameKind,
    val streamId: Long,
    val fragmentIndex: Int,
    val totalFragments: Int,
    val payload: ByteArray,
) {
    init {
        require(streamId >= 0) { "a stream id is unsigned 64-bit" }
        require(fragmentIndex >= 0) { "fragment index must be non-negative" }
        require(payload.size <= MeshWire.MAX_FRAGMENT_BYTES) { "fragment payload is too large" }
        when (kind) {
            FrameKind.Data -> {
                require(totalFragments >= 1) { "a data frame belongs to at least one fragment" }
                require(fragmentIndex < totalFragments) { "fragment index is outside its stream" }
                require(payload.isNotEmpty()) { "a data frame needs a payload" }
            }
            FrameKind.Secret -> {
                require(totalFragments >= 1) { "a secret frame belongs to at least one fragment" }
                require(fragmentIndex < totalFragments) { "fragment index is outside its stream" }
                require(payload.isNotEmpty()) { "a secret frame needs a payload" }
            }
            FrameKind.Ack -> {
                require(totalFragments >= 1) { "an ack names the fragment count of its stream" }
                require(fragmentIndex < totalFragments) { "ack index is outside its stream" }
                require(payload.isEmpty()) { "an ack frame carries no payload" }
            }
            FrameKind.Keepalive -> {
                require(fragmentIndex == 0 && totalFragments == 0) {
                    "a keepalive frame carries no fragment fields"
                }
                require(payload.isEmpty()) { "a keepalive frame carries no payload" }
            }
            FrameKind.Close -> {
                require(fragmentIndex == 0 && totalFragments == 0) {
                    "a close frame carries no fragment fields"
                }
                require(payload.isEmpty()) { "a close frame carries no payload" }
            }
            FrameKind.Control -> {
                require(streamId == MeshWire.CONTROL_STREAM_ID) { "control frames use stream 0" }
                require(fragmentIndex == 0 && totalFragments == 0) {
                    "control frames are one datagram with no fragment fields"
                }
                require(payload.isNotEmpty()) { "a control frame carries JSON" }
            }
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MeshFrame) return false
        return kind == other.kind &&
            streamId == other.streamId &&
            fragmentIndex == other.fragmentIndex &&
            totalFragments == other.totalFragments &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = kind.hashCode()
        result = 31 * result + streamId.hashCode()
        result = 31 * result + fragmentIndex
        result = 31 * result + totalFragments
        result = 31 * result + payload.contentHashCode()
        return result
    }
}

object MeshFrameCodec {
    /**
     * Encode one frame. Returns `null` for a frame that cannot be represented on
     * the wire (payload over the fragment cap, or a payload over 65,535 bytes).
     */
    fun encode(frame: MeshFrame, maxPayload: Int = MeshWire.MAX_FRAGMENT_BYTES): ByteArray? {
        if (frame.payload.size > maxPayload || frame.payload.size > MeshWire.MAX_FRAGMENT_BYTES) return null
        if (frame.payload.size > 0xFFFF) return null
        val body = ByteBuffer
            .allocate(MeshWire.HEADER_BYTES + frame.payload.size)
            .order(ByteOrder.BIG_ENDIAN)
        body.put(MeshWire.MAGIC)
        body.put(MeshWire.VERSION.toByte())
        body.put(frame.kind.code.toByte())
        body.putLong(frame.streamId)
        body.putInt(frame.fragmentIndex)
        body.putInt(frame.totalFragments)
        body.putShort(frame.payload.size.toShort())
        body.put(frame.payload)
        val out = ByteArray(body.capacity() + MeshWire.HASH_BYTES)
        body.array().copyInto(out, 0, 0, body.capacity())
        val hash = Blake3.hash(body.array())
        hash.copyInto(out, body.capacity(), 0, MeshWire.HASH_BYTES)
        return out
    }

    /**
     * Decode one datagram. A malformed or corrupt frame is `null`; callers drop
     * it (and the sender's retransmission repairs it) rather than ending the
     * stream. The per-kind rules mirror `zero_mesh::transport::decode_frame`.
     */
    fun decode(bytes: ByteArray, maxPayload: Int = MeshWire.MAX_FRAGMENT_BYTES): MeshFrame? {
        if (bytes.size < MeshWire.HEADER_BYTES + MeshWire.HASH_BYTES) return null
        if (!bytes.copyOfRange(0, 4).contentEquals(MeshWire.MAGIC)) return null
        if (bytes[4].toInt() and 0xFF != MeshWire.VERSION) return null
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val kind = FrameKind.fromCode(bytes[5].toInt() and 0xFF) ?: return null
        buffer.position(6)
        val streamId = buffer.long
        val index = buffer.int
        val total = buffer.int
        val payloadLen = buffer.short.toInt() and 0xFFFF
        if (payloadLen > maxPayload || payloadLen > MeshWire.MAX_FRAGMENT_BYTES) return null
        if (bytes.size != MeshWire.HEADER_BYTES + payloadLen + MeshWire.HASH_BYTES) return null
        val bodyLen = MeshWire.HEADER_BYTES + payloadLen
        val computed = Blake3.hash(bytes.copyOfRange(0, bodyLen), MeshWire.HASH_BYTES)
        if (!MessageDigest.isEqual(computed, bytes.copyOfRange(bodyLen, bodyLen + MeshWire.HASH_BYTES))) return null
        if (index < 0) return null
        when (kind) {
            FrameKind.Data -> if (total < 1 || index >= total || payloadLen == 0) return null
            FrameKind.Secret -> if (total < 1 || index >= total || payloadLen == 0) return null
            FrameKind.Ack -> if (total < 1 || index >= total || payloadLen != 0) return null
            FrameKind.Keepalive -> if (index != 0 || total != 0 || payloadLen != 0) return null
            FrameKind.Close -> if (index != 0 || total != 0 || payloadLen != 0) return null
            FrameKind.Control ->
                if (streamId != MeshWire.CONTROL_STREAM_ID || index != 0 || total != 0 || payloadLen == 0) {
                    return null
                }
        }
        val payload = bytes.copyOfRange(MeshWire.HEADER_BYTES, bodyLen)
        return MeshFrame(kind, streamId, index, total, payload)
    }
}

object Blake3 {
    fun hash(input: ByteArray, outBytes: Int = 32): ByteArray {
        require(outBytes in 1..32 * 64) { "BLAKE3 output must be between 1 and 2048 bytes" }
        val digest = Blake3Digest(outBytes)
        digest.update(input, 0, input.size)
        val out = ByteArray(outBytes)
        digest.doFinal(out, 0)
        return out
    }

    fun hex(input: ByteArray): String = hash(input).joinToString("") { "%02x".format(it) }
}
