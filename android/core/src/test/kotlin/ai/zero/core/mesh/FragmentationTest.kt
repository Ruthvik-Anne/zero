package ai.zero.core.mesh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class FragmentationTest {
    @Test
    fun fragments_cover_the_message_exactly_and_reassemble_out_of_order() {
        val payload = ByteArray(2_000) { (it % 251).toByte() }
        val plan = Fragmenter.plan(42, payload, 512)
        assertEquals(4, plan.frames.size)
        assertEquals(2_000, plan.totalBytes)

        val reassembler = FrameReassembler()
        assertNull(reassembler.offer(plan.frames[3]))
        assertNull(reassembler.offer(plan.frames[1]))
        assertNull(reassembler.offer(plan.frames[0]))
        val assembled = reassembler.offer(plan.frames[2])
        assertNotNull(assembled)
        assertArrayEquals(payload, assembled!!.payload)
    }

    @Test
    fun duplicates_are_ignored_and_a_late_duplicate_cannot_complete_a_stream() {
        val payload = "hello mesh".toByteArray()
        val plan = Fragmenter.plan(7, payload, 4)
        val reassembler = FrameReassembler()
        assertNull(reassembler.offer(plan.frames[0]))
        assertNull(reassembler.offer(plan.frames[1]))
        val assembled = reassembler.offer(plan.frames[2])
        assertNotNull(assembled)
        assertArrayEquals(payload, assembled!!.payload)
        // A late duplicate after the stream completed is ignored; it must not
        // resurrect a partial stream or produce a second message.
        assertNull(reassembler.offer(plan.frames.first()))
        assertEquals(0, reassembler.openStreams())
    }

    @Test
    fun a_fragment_count_mismatch_drops_the_partial_stream() {
        val reassembler = FrameReassembler()
        reassembler.offer(MeshFrame(FrameKind.Data, 3, 0, 2, "a".toByteArray()))
        reassembler.offer(MeshFrame(FrameKind.Data, 3, 1, 3, "b".toByteArray()))
        assertEquals(0, reassembler.openStreams())
    }

    @Test
    fun a_single_large_message_is_capped_by_the_stream_limit() {
        val tooLarge = ByteArray(MeshWire.MAX_STREAM_BYTES + 1)
        try {
            Fragmenter.plan(1, tooLarge)
            throw AssertionError("expected a limit failure")
        } catch (e: IllegalArgumentException) {
            assert(e.message!!.contains("8 MiB"))
        }
    }

    @Test
    fun reassembly_is_bounded_by_open_streams() {
        val reassembler = FrameReassembler(maxStreams = 1)
        reassembler.offer(MeshFrame(FrameKind.Data, 1, 0, 2, "a".toByteArray()))
        reassembler.offer(MeshFrame(FrameKind.Data, 2, 0, 2, "b".toByteArray()))
        assertEquals(1, reassembler.openStreams())
    }
}
