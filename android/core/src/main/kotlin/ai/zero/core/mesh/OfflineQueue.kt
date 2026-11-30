package ai.zero.core.mesh

import ai.zero.core.model.ZeroError
import ai.zero.core.model.ZeroJson
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

@Serializable
enum class OfflineKind {
    @SerialName("prompt") Prompt,
    @SerialName("steer") Steer,
    @SerialName("cancel") Cancel,
}

@Serializable
data class OfflineInput(
    val id: String,
    val session: String,
    val text: String = "",
    @SerialName("queued_ms") val queuedMs: Long,
    val kind: OfflineKind,
)

@Serializable
private data class OfflineFile(
    val schema: Int = 1,
    val pending: List<OfflineInput> = emptyList(),
    @SerialName("delivered") val delivered: List<String> = emptyList(),
)

sealed interface EnqueueResult {
    data class Enqueued(val input: OfflineInput) : EnqueueResult
    data class Duplicate(val id: String) : EnqueueResult
    data class Full(val code: String, val message: String) : EnqueueResult
}

data class FlushFailure(val id: String, val code: String, val message: String)
data class FlushReport(
    val delivered: List<String>,
    val duplicatesSkipped: List<String>,
    val failed: List<FlushFailure>,
) {
    fun isClean(): Boolean = failed.isEmpty()
}

/**
 * Durable, bounded offline input queue (AND-04/AND-05), matching
 * `zero-agent::mobile_offline`:
 *
 * - JSON schema 1, temp-file write then rename, so a crash leaves the old or
 *   the new queue and never a torn one;
 * - 64 entries / 256 KiB by default, 16 KiB per input;
 * - the item id is the dedupe key and survives reload;
 * - a failed send stays queued and stops the flush so a later item cannot
 *   overtake it;
 * - an acknowledged id is kept in a bounded delivered ledger and never resent.
 */
class OfflineQueue(
    private val file: File? = null,
    private val maxEntries: Int = 64,
    private val maxBytes: Int = 256 * 1024,
    private val maxTextBytes: Int = 16 * 1024,
    private val maxDelivered: Int = 4096,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val lock = Any()
    private val pending = ArrayList<OfflineInput>()
    private val delivered = LinkedHashSet<String>()

    init {
        require(maxEntries > 0) { "entry cap must be positive" }
        require(maxBytes > 0) { "byte cap must be positive" }
        require(maxTextBytes > 0) { "text cap must be positive" }
        require(maxDelivered > 0) { "delivered cap must be positive" }
        load()
    }

    fun enqueue(
        session: String,
        text: String,
        kind: OfflineKind,
        id: String = "off-" + UUID.randomUUID(),
    ): EnqueueResult = synchronized(lock) {
        if (id.isBlank() || id.length > 128) {
            return EnqueueResult.Full(ZeroError.INVALID_INPUT, "invalid offline item id")
        }
        if (session.isBlank() || session.length > 128) {
            return EnqueueResult.Full(ZeroError.INVALID_INPUT, "invalid session id")
        }
        if (kind != OfflineKind.Cancel && text.isBlank()) {
            return EnqueueResult.Full(ZeroError.INVALID_INPUT, "a queued prompt or steer needs text")
        }
        if (text.toByteArray(Charsets.UTF_8).size > maxTextBytes) {
            return EnqueueResult.Full(ZeroError.LIMIT_EXCEEDED, "queued text exceeds 16 KiB")
        }
        if (delivered.contains(id) || pending.any { it.id == id }) {
            return EnqueueResult.Duplicate(id)
        }
        if (pending.size >= maxEntries) {
            return EnqueueResult.Full("zero.mon.queue_full", "the offline queue is full")
        }
        val input = OfflineInput(id, session, text, nowMs(), kind)
        if (serializedBytes(pending + input) > maxBytes) {
            return EnqueueResult.Full(ZeroError.LIMIT_EXCEEDED, "the offline queue is over 256 KiB")
        }
        pending += input
        persist()
        EnqueueResult.Enqueued(input)
    }

    fun pending(session: String? = null): List<OfflineInput> = synchronized(lock) {
        if (session == null) pending.toList() else pending.filter { it.session == session }
    }

    fun wasDelivered(id: String): Boolean = synchronized(lock) { delivered.contains(id) }

    /** Remove one delivered item and remember its id in the bounded ledger. */
    fun acknowledge(id: String): Boolean = synchronized(lock) {
        val index = pending.indexOfFirst { it.id == id }
        if (index < 0) return false
        pending.removeAt(index)
        rememberDelivered(id)
        persist()
        true
    }

    fun clearPending() = synchronized(lock) {
        pending.clear()
        persist()
    }

    /**
     * Deliver in queue order. [sender] must throw on failure; the item and every
     * later item stay queued, and the report names the failed id.
     */
    fun flush(sender: (OfflineInput) -> Unit): FlushReport = synchronized(lock) {
        val sent = ArrayList<String>()
        val duplicates = ArrayList<String>()
        val failures = ArrayList<FlushFailure>()
        while (pending.isNotEmpty()) {
            val head = pending.first()
            if (delivered.contains(head.id)) {
                pending.removeAt(0)
                duplicates += head.id
                persist()
                continue
            }
            try {
                sender(head)
            } catch (e: ZeroError) {
                failures += FlushFailure(head.id, e.code, e.message)
                break
            } catch (e: Exception) {
                failures += FlushFailure(head.id, ZeroError.OFFLINE, e.message ?: "offline")
                break
            }
            pending.removeAt(0)
            rememberDelivered(head.id)
            sent += head.id
            persist()
        }
        FlushReport(sent, duplicates, failures)
    }

    private fun rememberDelivered(id: String) {
        delivered += id
        while (delivered.size > maxDelivered) {
            val oldest = delivered.first()
            delivered.remove(oldest)
        }
    }

    private fun serializedBytes(items: List<OfflineInput>): Int =
        ZeroJson.encodeToString(OfflineFile.serializer(), OfflineFile(pending = items)).toByteArray().size

    private fun load() {
        val source = file ?: return
        if (!source.exists()) return
        val text = source.readText()
        if (text.isBlank()) return
        val parsed = try {
            ZeroJson.decodeFromString(OfflineFile.serializer(), text)
        } catch (e: Exception) {
            throw ZeroError("zero.fnd.schema_version", "offline queue is unreadable: ${e.message}")
        }
        if (parsed.schema != 1) {
            throw ZeroError("zero.fnd.schema_version", "offline queue schema ${parsed.schema} is not 1")
        }
        pending += parsed.pending
        parsed.delivered.forEach { delivered += it }
        while (delivered.size > maxDelivered) delivered.remove(delivered.first())
    }

    private fun persist() {
        val target = file ?: return
        val dir = target.parentFile ?: return
        dir.mkdirs()
        val temp = File(dir, target.name + ".tmp")
        val bytes = ZeroJson.encodeToString(OfflineFile.serializer(), OfflineFile(pending = pending, delivered = delivered.toList()))
            .toByteArray()
        temp.writeBytes(bytes)
        try {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: Exception) {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }
}
