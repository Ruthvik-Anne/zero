package ai.zero.app.ui.state

import kotlin.math.max

enum class ApprovalPhase { Pending, Expired, Handled, Sending }

/**
 * The one place that decides whether an approval can still be answered.
 *
 * `handled` means the phone already sent a decision or the host resolved the
 * challenge elsewhere. An expired challenge is never presented as actionable:
 * the host's verifier would refuse the decision anyway.
 */
data class ApprovalActionState(
    val phase: ApprovalPhase,
    val canAllow: Boolean,
    val canDeny: Boolean,
    val secondsRemaining: Long,
) {
    val isActionable: Boolean get() = canAllow
    val isTerminal: Boolean get() = phase == ApprovalPhase.Expired || phase == ApprovalPhase.Handled
}

object ApprovalActions {
    fun stateFor(
        expiresMs: Long,
        nowMs: Long,
        handled: Boolean,
        sending: Boolean,
    ): ApprovalActionState {
        val remaining = max(0L, expiresMs - nowMs)
        val seconds = (remaining + 999L) / 1000L
        if (handled) {
            return ApprovalActionState(ApprovalPhase.Handled, canAllow = false, canDeny = false, secondsRemaining = 0)
        }
        if (sending) {
            return ApprovalActionState(ApprovalPhase.Sending, canAllow = false, canDeny = false, secondsRemaining = seconds)
        }
        if (remaining <= 0L) {
            return ApprovalActionState(ApprovalPhase.Expired, canAllow = false, canDeny = false, secondsRemaining = 0)
        }
        return ApprovalActionState(ApprovalPhase.Pending, canAllow = true, canDeny = true, secondsRemaining = seconds)
    }

    /** `mm:ss` or `h:mm:ss` for the countdown label. */
    fun countdown(seconds: Long): String {
        val safe = max(0L, seconds)
        val hours = safe / 3600
        val minutes = (safe % 3600) / 60
        val secs = safe % 60
        return if (hours > 0) {
            "%d:%02d:%02d".format(hours, minutes, secs)
        } else {
            "%d:%02d".format(minutes, secs)
        }
    }
}
