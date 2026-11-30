package ai.zero.app.ui.secrets

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.R
import ai.zero.app.mesh.ZeroGateway
import ai.zero.core.model.SecretPromptView
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface SecretFeedback {
    data object Sent : SecretFeedback
    data class Failed(val message: String) : SecretFeedback
}

class SecretsViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
) : ViewModel() {
    val prompts: StateFlow<List<SecretPromptView>> = gateway.secrets
    val connection = gateway.connection

    private val _submitting = MutableStateFlow<Set<String>>(emptySet())
    val submitting: StateFlow<Set<String>> = _submitting.asStateFlow()

    private val _feedback = MutableSharedFlow<SecretFeedback>(extraBufferCapacity = 8)
    val feedback: SharedFlow<SecretFeedback> = _feedback.asSharedFlow()

    /**
     * The value is passed straight to the mesh client and is never assigned to a
     * field, StateFlow, SavedStateHandle, log, or notification. The caller clears
     * its own text field after this call.
     */
    fun submit(prompt: SecretPromptView, value: String) {
        if (value.isBlank() || _submitting.value.contains(prompt.handle)) return
        _submitting.update { it + prompt.handle }
        viewModelScope.launch {
            try {
                gateway.submitSecret(prompt, value)
                gateway.dismissSecret(prompt.handle)
                _feedback.emit(SecretFeedback.Sent)
            } catch (e: Exception) {
                _feedback.emit(
                    SecretFeedback.Failed(e.message ?: appContext.getString(R.string.secret_send_failed_generic)),
                )
            } finally {
                _submitting.update { it - prompt.handle }
            }
        }
    }
}
