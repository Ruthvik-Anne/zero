package ai.zero.app.ui.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApprovalActionStateTest {
    private val now = 1_000_000L

    @Test
    fun a_fresh_challenge_is_actionable_with_a_ceil_countdown() {
        val state = ApprovalActions.stateFor(
            expiresMs = now + 90_500,
            nowMs = now,
            handled = false,
            sending = false,
        )
        assertEquals(ApprovalPhase.Pending, state.phase)
        assertTrue(state.canAllow)
        assertTrue(state.canDeny)
        assertEquals(91, state.secondsRemaining)
        assertEquals("1:31", ApprovalActions.countdown(state.secondsRemaining))
    }

    @Test
    fun an_expired_challenge_cannot_be_answered_even_to_deny() {
        val state = ApprovalActions.stateFor(
            expiresMs = now,
            nowMs = now,
            handled = false,
            sending = false,
        )
        assertEquals(ApprovalPhase.Expired, state.phase)
        assertFalse(state.canAllow)
        assertFalse(state.canDeny)
        assertTrue(state.isTerminal)
    }

    @Test
    fun a_handled_challenge_reports_already_handled() {
        val state = ApprovalActions.stateFor(
            expiresMs = now + 60_000,
            nowMs = now,
            handled = true,
            sending = false,
        )
        assertEquals(ApprovalPhase.Handled, state.phase)
        assertFalse(state.isActionable)
    }

    @Test
    fun a_sending_decision_cannot_be_duplicated() {
        val state = ApprovalActions.stateFor(
            expiresMs = now + 60_000,
            nowMs = now,
            handled = false,
            sending = true,
        )
        assertEquals(ApprovalPhase.Sending, state.phase)
        assertFalse(state.canAllow)
        assertFalse(state.canDeny)
    }

    @Test
    fun countdown_covers_seconds_minutes_and_hours() {
        assertEquals("0:00", ApprovalActions.countdown(0))
        assertEquals("0:09", ApprovalActions.countdown(9))
        assertEquals("0:59", ApprovalActions.countdown(59))
        assertEquals("1:00", ApprovalActions.countdown(60))
        assertEquals("1:01:01", ApprovalActions.countdown(3_661))
        assertEquals("0:00", ApprovalActions.countdown(-5))
    }
}
