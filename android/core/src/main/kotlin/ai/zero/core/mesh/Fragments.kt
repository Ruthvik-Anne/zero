package ai.zero.core.mesh

import java.util.LinkedHashMap

/** A plan of data frames for one logical message. */
data class FragmentPlan(
    val streamId: Long,
    val frames: List<MeshFrame>,
) {
    val totalBytes: Int get() = frames.sumOf { it.payload.size }
}

object Fragmenter {
    /**
     * Split [payload] into data frames. The default fragment is 512 bytes, the
     * same conservative overlay datagram the Rust transport uses.
     */
    fun plan(
        streamId: Long,
        payload: ByteArray,
        fragmentBytes: Int = MeshWire.DEFAULT_FRAGMENT_BYTES,
    ): FragmentPlan {
        require(streamId > 0) { "data streams use a non-zero id" }
        require(payload.isNotEmpty()) { "cannot fragment an empty message" }
        require(payload.size <= MeshWire.MAX_STREAM_BYTES) { "message exceeds the 8 MiB stream limit" }
        require(fragmentBytes in 1..MeshWire.MAX_FRAGMENT_BYTES) {
            "fragment size must be 1..${MeshWire.MAX_FRAGMENT_BYTES}"
        }
        val total = (payload.size + fragmentBytes - 1) / fragmentBytes
        require(total <= MeshWire.MAX_FRAGMENTS) { "message needs too many fragments" }
        val frames = ArrayList<MeshFrame>(total)
        for (index in 0 until total) {
            val from = index * fragmentBytes
            val to = minOf(payload.size, from + fragmentBytes)
            frames += MeshFrame(
                kind = FrameKind.Data,
                streamId = streamId,
                fragmentIndex = index,
                totalFragments = total,
                payload = payload.copyOfRange(from, to),
            )
        }
        return FragmentPlan(streamId, frames)
    }
}

data class AssembledMessage(
    val streamId: Long,
    val payload: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is AssembledMessage && streamId == other.streamId && payload.contentEquals(other.payload)

    override fun hashCode(): Int = 31 * streamId.hashCode() + payload.contentHashCode()
}

/**
 * Bounded, out-of-order fragment reassembly keyed by stream id. Duplicate
 * fragments are ignored, a corrupt frame is dropped by the codec before it gets
 * here, and a fragment whose total disagrees with the stream already seen is
 * dropped.
 */
class FrameReassembler(
    private val maxStreams: Int = 64,
    private val maxStreamBytes: Int = MeshWire.MAX_STREAM_BYTES,
) {
    private data class Partial(
        val total: Int,
        val fragments: Array<ByteArray?>,
        var received: Int = 0,
        var bytes: Int = 0,
    )

    private val streams = object : LinkedHashMap<Long, Partial>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, Partial>?): Boolean =
            size > maxStreams
    }

    /**
     * Stream ids that already completed. A late duplicate of an acknowledged
     * stream must not resurrect a partial entry or be reassembled twice.
     */
    private val completed = object : LinkedHashMap<Long, Int>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, Int>?): Boolean =
            size > 256
    }

    @Synchronized
    fun offer(frame: MeshFrame): AssembledMessage? {
        if (frame.kind != FrameKind.Data) return null
        if (frame.totalFragments > MeshWire.MAX_FRAGMENTS) return null
        if (frame.totalFragments.toLong() * MeshWire.MAX_FRAGMENT_BYTES > maxStreamBytes) return null
        if (completed[frame.streamId] == frame.totalFragments) return null
        if (completed.containsKey(frame.streamId)) {
            completed.remove(frame.streamId)
        }
        val existing = streams[frame.streamId]
        if (existing != null && existing.total != frame.totalFragments) {
            streams.remove(frame.streamId)
            return null
        }
        val partial = existing ?: Partial(
            total = frame.totalFragments,
            fragments = arrayOfNulls(frame.totalFragments),
        ).also { streams[frame.streamId] = it }
        if (partial.fragments[frame.fragmentIndex] != null) return null
        if (partial.bytes + frame.payload.size > maxStreamBytes) {
            streams.remove(frame.streamId)
            return null
        }
        partial.fragments[frame.fragmentIndex] = frame.payload
        partial.received += 1
        partial.bytes += frame.payload.size
        if (partial.received < partial.total) return null
        val out = ByteArray(partial.bytes)
        var offset = 0
        for (fragment in partial.fragments) {
            val bytes = fragment ?: return null
            bytes.copyInto(out, offset)
            offset += bytes.size
        }
        streams.remove(frame.streamId)
        completed[frame.streamId] = frame.totalFragments
        return AssembledMessage(frame.streamId, out)
    }

    @Synchronized
    fun forget(streamId: Long) {
        streams.remove(streamId)
        completed.remove(streamId)
    }

    @Synchronized
    fun openStreams(): Int = streams.size
}
