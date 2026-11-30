package ai.zero.app.ui.state

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ComposerActionStateTest {
    @Test
    fun a_connected_session_with_text_enables_every_action() {
        val actions = ComposerActions.forSession(
            connected = true,
            textNonBlank = true,
            busy = false,
            hasSession = true,
        )
        assertTrue(actions.promptEnabled)
        assertTrue(actions.steerEnabled)
        assertTrue(actions.queueEnabled)
        assertTrue(actions.cancelEnabled)
        assertFalse(actions.showOfflineHint)
    }

    @Test
    fun offline_leaves_only_queue_enabled() {
        val actions = ComposerActions.forSession(
            connected = false,
            textNonBlank = true,
            busy = false,
            hasSession = true,
        )
        assertFalse(actions.promptEnabled)
        assertFalse(actions.steerEnabled)
        assertTrue(actions.queueEnabled)
        assertFalse(actions.cancelEnabled)
        assertTrue(actions.showOfflineHint)
    }

    @Test
    fun blank_text_disables_sending_but_cancel_still_works_when_connected() {
        val actions = ComposerActions.forSession(
            connected = true,
            textNonBlank = false,
            busy = false,
            hasSession = true,
        )
        assertFalse(actions.promptEnabled)
        assertFalse(actions.steerEnabled)
        assertFalse(actions.queueEnabled)
        assertTrue(actions.cancelEnabled)
    }

    @Test
    fun a_busy_composer_disables_every_action() {
        val actions = ComposerActions.forSession(
            connected = true,
            textNonBlank = true,
            busy = true,
            hasSession = true,
        )
        assertFalse(actions.anyEnabled)
    }

    @Test
    fun no_session_disables_everything() {
        val actions = ComposerActions.forSession(
            connected = true,
            textNonBlank = true,
            busy = false,
            hasSession = false,
        )
        assertFalse(actions.anyEnabled)
    }
}
