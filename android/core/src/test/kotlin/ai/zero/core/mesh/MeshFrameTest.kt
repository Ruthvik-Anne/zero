package ai.zero.core.mesh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshFrameTest {
    @Test
    fun blake3_matches_the_official_empty_vector() {
        assertEquals(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            Blake3.hash(ByteArray(0)).joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun control_frame_golden_vector_matches_the_rust_header() {
        // The Rust encode_control payload for the golden hello probe; control
        // frames carry index 0 and total 0 on the Rust wire.
        val payload = """{"type":"hello"}""".toByteArray()
        val frame = MeshFrame(FrameKind.Control, 0, 0, 0, payload)
        val encoded = MeshFrameCodec.encode(frame)!!
        assertEquals(
            "5a4d535401040000000000000000000000000000000000107b2274797065223a2268656c6c6f227d" +
                GOLDEN_CONTROL_TRAILER,
            encoded.joinToString("") { "%02x".format(it) },
        )
        assertEquals(24 + payload.size + 16, encoded.size)
        assertEquals(frame, MeshFrameCodec.decode(encoded))
    }

    @Test
    fun data_frames_round_trip_and_preserve_the_exact_bytes() {
        val frame = MeshFrame(FrameKind.Data, 0x0102030405060708L, 3, 9, "payload".toByteArray())
        val encoded = MeshFrameCodec.encode(frame)!!
        val decoded = MeshFrameCodec.decode(encoded)!!
        assertEquals(FrameKind.Data, decoded.kind)
        assertEquals(0x0102030405060708L, decoded.streamId)
        assertEquals(3, decoded.fragmentIndex)
        assertEquals(9, decoded.totalFragments)
        assertArrayEquals("payload".toByteArray(), decoded.payload)
    }

    @Test
    fun a_flipped_byte_is_dropped_not_accepted() {
        val encoded = MeshFrameCodec.encode(
            MeshFrame(FrameKind.Data, 9, 0, 1, "sensitive".toByteArray()),
        )!!
        encoded[encoded.size - MeshWire.HASH_BYTES - 1] = (encoded[encoded.size - MeshWire.HASH_BYTES - 1].toInt() xor 0xff).toByte()
        assertNull(MeshFrameCodec.decode(encoded))
    }

    @Test
    fun malformed_headers_are_dropped() {
        val encoded = MeshFrameCodec.encode(MeshFrame(FrameKind.Data, 1, 0, 1, "x".toByteArray()))!!
        assertNull(MeshFrameCodec.decode(encoded.copyOf(encoded.size - 1)))
        assertNull(MeshFrameCodec.decode(ByteArray(0)))
        val wrongMagic = encoded.copyOf()
        wrongMagic[0] = 0
        assertNull(MeshFrameCodec.decode(wrongMagic))
        val wrongVersion = encoded.copyOf()
        wrongVersion[4] = 2
        assertNull(MeshFrameCodec.decode(wrongVersion))
    }

    @Test
    fun ack_and_control_shapes_are_enforced() {
        val ack = MeshFrameCodec.encode(MeshFrame(FrameKind.Ack, 5, 2, 3, ByteArray(0)))!!
        val decoded = MeshFrameCodec.decode(ack)!!
        assertEquals(FrameKind.Ack, decoded.kind)
        assertEquals(2, decoded.fragmentIndex)

        // A control frame with a payload on a non-zero stream is rejected by the
        // decoder even if a peer hand-builds the bytes.
        val control = MeshFrameCodec.encode(MeshFrame(FrameKind.Control, 0, 0, 0, "{}".toByteArray()))!!
        val wrongStream = control.copyOf()
        wrongStream[13] = 9 // low byte of the big-endian stream id
        assertNull(MeshFrameCodec.decode(rehash(wrongStream)))
    }

    @Test
    fun keepalive_and_close_carry_no_fragment_fields_like_the_rust_wire() {
        // Rust encode_keepalive/encode_close use index 0 and total 0; the
        // Kotlin codec mirrors that exactly.
        for (kind in listOf(FrameKind.Keepalive, FrameKind.Close)) {
            val frame = MeshFrameCodec.encode(MeshFrame(kind, 0, 0, 0, ByteArray(0)))!!
            val decoded = MeshFrameCodec.decode(frame)!!
            assertEquals(kind, decoded.kind)
            assertEquals(0, decoded.streamId)
            assertEquals(0, decoded.fragmentIndex)
            assertEquals(0, decoded.totalFragments)
            assertTrue(decoded.payload.isEmpty())
        }

        // A hand-built keepalive/close with total 1 is not the Rust wire shape
        // and must be dropped, like a close carrying a payload.
        val keepalive = MeshFrameCodec.encode(MeshFrame(FrameKind.Keepalive, 0, 0, 0, ByteArray(0)))!!
        val fragmented = keepalive.copyOf()
        // total fragments sits at header offset 18..21; set it to 1 and rehash.
        fragmented[21] = 1
        assertNull(MeshFrameCodec.decode(rehash(fragmented)))

        // An ack must still name a fragment count: total 0 is refused.
        val ack = MeshFrameCodec.encode(MeshFrame(FrameKind.Ack, 5, 2, 3, ByteArray(0)))!!
        val ackNoTotal = ack.copyOf()
        for (offset in 18..21) ackNoTotal[offset] = 0
        assertNull(MeshFrameCodec.decode(rehash(ackNoTotal)))
    }

    private fun rehash(frame: ByteArray): ByteArray {
        val bodyLen = frame.size - MeshWire.HASH_BYTES
        val hash = Blake3.hash(frame.copyOf(bodyLen), MeshWire.HASH_BYTES)
        hash.copyInto(frame, bodyLen)
        return frame
    }

    @Test
    fun oversized_fragment_is_refused_before_encoding() {
        val tooBig = ByteArray(MeshWire.MAX_FRAGMENT_BYTES + 1) { 1 }
        try {
            MeshFrame(FrameKind.Data, 1, 0, 1, tooBig)
            throw AssertionError("expected the frame constructor to refuse an oversized payload")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("too large"))
        }
    }

    @Test
    fun backoff_is_capped_and_jitter_uses_the_full_range() {
        val backoff = Backoff(baseMs = 500, maxMs = 30_000, factor = 2.0, jitter = { 1.0 })
        assertEquals(500, backoff.delayFor(0))
        assertEquals(1_000, backoff.delayFor(1))
        assertEquals(30_000, backoff.delayFor(30))
        assertEquals(0, backoff.delayFor(2).let { Backoff(500, 30_000, 2.0) { 0.0 }.delayFor(2) })
    }
}
