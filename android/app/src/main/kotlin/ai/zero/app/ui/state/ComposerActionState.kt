package ai.zero.app.ui.state

/**
 * Per-action enablement for the transcript composer.
 *
 * Prompt and Steer need a live peer: a steer that cannot reach the running turn
 * is worse than a disabled button. Queue is deliberately usable offline because
 * the durable offline queue will deliver it after the handshake. Cancel needs a
 * live peer to mean anything.
 */
data class ComposerActionState(
    val promptEnabled: Boolean,
    val steerEnabled: Boolean,
    val queueEnabled: Boolean,
    val cancelEnabled: Boolean,
    val showOfflineHint: Boolean,
) {
    val anyEnabled: Boolean get() = promptEnabled || steerEnabled || queueEnabled || cancelEnabled
}

object ComposerActions {
    fun forSession(
        connected: Boolean,
        textNonBlank: Boolean,
        busy: Boolean,
        hasSession: Boolean,
    ): ComposerActionState {
        val canType = hasSession && !busy
        val canSendText = canType && textNonBlank
        return ComposerActionState(
            promptEnabled = connected && canSendText,
            steerEnabled = connected && canSendText,
            queueEnabled = canSendText,
            cancelEnabled = connected && canType,
            showOfflineHint = !connected,
        )
    }
}
