package ai.zero.core.mesh

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Cross-language golden vectors for the Zero mesh datagram.
 *
 * The Rust `zero-mesh` transport test `golden_frames_match_the_android_vectors`
 * (crates/zero-mesh/src/transport.rs) asserts the SAME literal hex strings, so
 * the two codecs cannot drift. Header layout:
 *
 *   magic "ZMST" (4) | version 1 (1) | kind (1) | stream id (8) |
 *   fragment index (4) | total fragments (4) | payload length (2)
 *
 * All integers are big-endian. A full datagram appends the payload and the
 * first 16 bytes of BLAKE3(header || payload).
 *
 * Control frames carry `index = 0` and `total = 0` (the Rust
 * `encode_control`/`decode_frame` rules): a control datagram is one UDP packet,
 * not a fragment. The golden control probe is `{"type":"hello"}`, the handshake
 * tag the two sides share.
 */

/** The 16-byte BLAKE3 trailer of the golden control frame. */
const val GOLDEN_CONTROL_TRAILER = "bc041328dd95539a50857654152298de"

/** BLAKE3-32 over the golden control body (header || payload). */
const val GOLDEN_CONTROL_BODY32 = "bc041328dd95539a50857654152298def6b059055cf6d3a9f3d938498d6da1bb"

/** BLAKE3-32 over the whole golden control datagram, trailer included. */
const val GOLDEN_CONTROL_FRAME32 = "daf9fd4230daaf4121737d76f6c0420b1034b7201841ee2f7ef24a81b03e138b"

class MeshGoldenVectorTest {
    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

    @Test
    fun golden_control_hello_frame() {
        val frame = MeshFrame(FrameKind.Control, 0, 0, 0, """{"type":"hello"}""".toByteArray())
        val encoded = MeshFrameCodec.encode(frame)!!
        val header = encoded.copyOfRange(0, MeshWire.HEADER_BYTES)
        val body = encoded.copyOfRange(0, encoded.size - MeshWire.HASH_BYTES)
        val trailer = encoded.copyOfRange(encoded.size - MeshWire.HASH_BYTES, encoded.size)

        assertEquals("5a4d53540104000000000000000000000000000000000010", header.hex())
        assertEquals(
            "5a4d535401040000000000000000000000000000000000107b2274797065223a2268656c6c6f227d" +
                GOLDEN_CONTROL_TRAILER,
            encoded.hex(),
        )
        assertEquals(GOLDEN_CONTROL_TRAILER, trailer.hex())
        assertEquals(GOLDEN_CONTROL_BODY32, Blake3.hash(body, 32).hex())
        assertEquals(GOLDEN_CONTROL_FRAME32, Blake3.hash(encoded, 32).hex())
        println("golden control header = ${header.hex()}")
        println("golden control frame  = ${encoded.hex()}")
        println("golden control body32 = ${Blake3.hash(body, 32).hex()}")
        println("golden control blake3 = ${Blake3.hash(encoded, 32).hex()}")
        assertEquals(frame, MeshFrameCodec.decode(encoded))
    }

    @Test
    fun golden_small_data_frame() {
        val frame = MeshFrame(FrameKind.Data, 1, 0, 1, "zero".toByteArray())
        val encoded = MeshFrameCodec.encode(frame)!!
        val header = encoded.copyOfRange(0, MeshWire.HEADER_BYTES)
        val body = encoded.copyOfRange(0, encoded.size - MeshWire.HASH_BYTES)
        val trailer = encoded.copyOfRange(encoded.size - MeshWire.HASH_BYTES, encoded.size)

        assertEquals("5a4d53540100000000000000000100000000000000010004", header.hex())
        assertEquals(24 + 4 + 16, encoded.size)
        assertEquals(
            "5a4d535401000000000000000001000000000000000100047a65726f1ac0d5c6e31b77ffccffbb5d3f3e253a",
            encoded.hex(),
        )
        assertEquals("1ac0d5c6e31b77ffccffbb5d3f3e253a", trailer.hex())
        assertEquals(
            "1ac0d5c6e31b77ffccffbb5d3f3e253a1c3824f6b7bf9c3524cbb3e286886333",
            Blake3.hash(body, 32).hex(),
        )
        assertEquals(
            "916f17bb50f85ed08518d13b9895334e560a68fd7e6890ae0a59239e49bb0a58",
            Blake3.hash(encoded, 32).hex(),
        )
        println("golden data header = ${header.hex()}")
        println("golden data frame  = ${encoded.hex()}")
        println("golden data body32 = ${Blake3.hash(body, 32).hex()}")
        println("golden data blake3 = ${Blake3.hash(encoded, 32).hex()}")
        assertEquals(frame, MeshFrameCodec.decode(encoded))
    }
}
