package ai.zero.app.ui.state

import org.junit.Assert.assertEquals
import org.junit.Test

class QueueRetryPolicyTest {
    @Test
    fun an_empty_queue_never_opens_a_connection() {
        assertEquals(QueueRetryDecision.NothingToDo, QueueRetryPolicy.decide(0, connected = false))
        assertEquals(QueueRetryDecision.NothingToDo, QueueRetryPolicy.decide(0, connected = true))
    }

    @Test
    fun a_queued_item_waits_for_the_mesh() {
        assertEquals(QueueRetryDecision.WaitForConnection, QueueRetryPolicy.decide(3, connected = false))
    }

    @Test
    fun a_queued_item_delivers_as_soon_as_the_mesh_is_connected() {
        assertEquals(QueueRetryDecision.Deliver, QueueRetryPolicy.decide(1, connected = true))
    }
}
