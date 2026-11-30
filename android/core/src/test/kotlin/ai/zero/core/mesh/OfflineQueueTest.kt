package ai.zero.core.mesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class OfflineQueueTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun air_plane_mode_then_reconnect_delivers_queued_input_once() {
        val queue = OfflineQueue(maxEntries = 8, maxBytes = 64 * 1024, maxTextBytes = 1024)
        repeat(3) { index ->
            val result = queue.enqueue("s1", "text $index", OfflineKind.Prompt, id = "id-$index")
            assertTrue(result is EnqueueResult.Enqueued)
        }
        var fail = true
        val delivered = ArrayList<String>()
        val first = queue.flush {
            if (fail) throw RuntimeException("offline")
            delivered += it.id
        }
        assertEquals(1, first.failed.size)
        assertEquals(3, queue.pending().size)

        fail = false
        val second = queue.flush { delivered += it.id }
        assertTrue(second.isClean())
        assertEquals(listOf("id-0", "id-1", "id-2"), delivered)
        assertEquals(0, queue.pending().size)
        assertTrue(queue.flush { delivered += it.id }.delivered.isEmpty())
        assertEquals(3, delivered.size)
    }

    @Test
    fun a_failed_send_blocks_later_items_and_stays_in_order() {
        val queue = OfflineQueue()
        queue.enqueue("s", "one", OfflineKind.Prompt, id = "1")
        queue.enqueue("s", "two", OfflineKind.Prompt, id = "2")
        var attempts = 0
        val report = queue.flush {
            attempts++
            if (it.id == "1") throw RuntimeException("nope")
        }
        assertEquals(1, attempts)
        assertEquals("1", report.failed.single().id)
        assertEquals(listOf("1", "2"), queue.pending("s").map { it.id })
    }

    @Test
    fun ids_are_deduped_and_acknowledged_ids_are_not_resent() {
        val queue = OfflineQueue()
        queue.enqueue("s", "one", OfflineKind.Prompt, id = "same")
        assertEquals("same", (queue.enqueue("s", "one", OfflineKind.Prompt, id = "same") as EnqueueResult.Duplicate).id)
        queue.flush { }
        assertEquals("same", (queue.enqueue("s", "again", OfflineKind.Prompt, id = "same") as EnqueueResult.Duplicate).id)
    }

    @Test
    fun the_queue_is_persisted_with_a_schema_and_reloads() {
        val file = temp.newFile("queue.json")
        val queue = OfflineQueue(file)
        queue.enqueue("s", "persist me", OfflineKind.Prompt, id = "p1")
        queue.flush { }
        val reloaded = OfflineQueue(file)
        assertEquals(0, reloaded.pending().size)
        assertTrue(reloaded.wasDelivered("p1"))
        assertTrue(reloaded.enqueue("s", "new", OfflineKind.Prompt, id = "p2") is EnqueueResult.Enqueued)
    }

    @Test
    fun entry_and_byte_caps_refuse_new_items_without_dropping_old_ones() {
        val queue = OfflineQueue(maxEntries = 1, maxBytes = 64 * 1024, maxTextBytes = 1024)
        queue.enqueue("s", "first", OfflineKind.Prompt, id = "a")
        val full = queue.enqueue("s", "second", OfflineKind.Prompt, id = "b") as EnqueueResult.Full
        assertEquals("zero.mon.queue_full", full.code)
        assertEquals(listOf("a"), queue.pending().map { it.id })

        val byteCapped = OfflineQueue(maxEntries = 4, maxBytes = 80, maxTextBytes = 1024)
        assertTrue(byteCapped.enqueue("s", "x".repeat(200), OfflineKind.Prompt) is EnqueueResult.Full)
    }

    @Test
    fun cancel_can_be_empty_but_a_prompt_cannot() {
        val queue = OfflineQueue()
        assertTrue(queue.enqueue("s", "", OfflineKind.Cancel) is EnqueueResult.Enqueued)
        assertTrue(queue.enqueue("s", "", OfflineKind.Prompt) is EnqueueResult.Full)
    }

    @Test
    fun a_foreign_schema_is_refused_on_load() {
        val file = temp.newFile("queue.json")
        file.writeText("""{"schema":2,"pending":[]}""")
        try {
            OfflineQueue(file)
            throw AssertionError("expected schema refusal")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("schema"))
        }
    }

    @Test
    fun the_delivered_ledger_survives_reload_and_is_bounded() {
        val file = temp.newFile("queue.json")
        val queue = OfflineQueue(file, maxDelivered = 2)
        queue.enqueue("s", "a", OfflineKind.Prompt, id = "a")
        queue.flush { }
        queue.enqueue("s", "b", OfflineKind.Prompt, id = "b")
        queue.flush { }
        queue.enqueue("s", "c", OfflineKind.Prompt, id = "c")
        queue.flush { }
        val reloaded = OfflineQueue(file, maxDelivered = 2)
        assertFalse(reloaded.wasDelivered("a"))
        assertTrue(reloaded.wasDelivered("b"))
        assertTrue(reloaded.wasDelivered("c"))
    }

    @Test
    fun pending_for_a_session_filters_in_global_order() {
        val queue = OfflineQueue()
        queue.enqueue("a", "1", OfflineKind.Prompt, id = "1")
        queue.enqueue("b", "2", OfflineKind.Prompt, id = "2")
        queue.enqueue("a", "3", OfflineKind.Prompt, id = "3")
        assertEquals(listOf("1", "3"), queue.pending("a").map { it.id })
        assertTrue(queue.enqueue("a", "4", OfflineKind.Prompt) is EnqueueResult.Enqueued)
    }
}
