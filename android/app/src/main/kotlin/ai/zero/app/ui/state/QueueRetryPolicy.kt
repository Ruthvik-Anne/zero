package ai.zero.app.ui.state

/** What the queued-input retry worker should do next. */
enum class QueueRetryDecision { NothingToDo, WaitForConnection, Deliver }

object QueueRetryPolicy {
    fun decide(pending: Int, connected: Boolean): QueueRetryDecision = when {
        pending <= 0 -> QueueRetryDecision.NothingToDo
        !connected -> QueueRetryDecision.WaitForConnection
        else -> QueueRetryDecision.Deliver
    }
}
