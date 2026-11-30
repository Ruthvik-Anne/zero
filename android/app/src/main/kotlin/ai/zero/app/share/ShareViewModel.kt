package ai.zero.app.share

import android.content.Context
import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.R
import ai.zero.app.mesh.ZeroGateway
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.SessionSummary
import ai.zero.core.model.ZeroError
import ai.zero.core.share.ShareAttachment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ShareUiState(
    val loading: Boolean = true,
    val attachment: ShareAttachment? = null,
    val sessions: List<SessionSummary> = emptyList(),
    val sessionsLoading: Boolean = false,
    val selected: String? = null,
    val sending: Boolean = false,
    val done: Boolean = false,
    val error: String? = null,
    val needsPairing: Boolean = false,
    val needsConnection: Boolean = false,
)

class ShareViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
    incoming: Intent,
) : ViewModel() {
    private val _state = MutableStateFlow(ShareUiState())
    val state: StateFlow<ShareUiState> = _state.asStateFlow()

    private var intent: Intent? = incoming

    init {
        val captured = intent
        intent = null
        viewModelScope.launch {
            if (captured == null) {
                _state.value = ShareUiState(
                    loading = false,
                    error = appContext.getString(R.string.share_intent_missing),
                )
                return@launch
            }
            if (!gateway.isPaired()) {
                _state.value = ShareUiState(loading = false, needsPairing = true)
                return@launch
            }
            val parsed = withContext(Dispatchers.IO) { ShareIngest.read(appContext, captured) }
            parsed.fold(
                onSuccess = { attachment ->
                    _state.value = ShareUiState(
                        loading = false,
                        attachment = attachment,
                        sessionsLoading = true,
                    )
                    loadSessions()
                },
                onFailure = { error ->
                    _state.value = ShareUiState(
                        loading = false,
                        error = error.message ?: appContext.getString(R.string.share_invalid_item),
                    )
                },
            )
        }
    }

    fun select(sessionId: String) {
        _state.update { it.copy(selected = sessionId, error = null) }
    }

    fun send() {
        val current = _state.value
        val session = current.selected ?: return
        val attachment = current.attachment ?: return
        if (current.sending) return
        _state.update { it.copy(sending = true, error = null, needsConnection = false) }
        viewModelScope.launch {
            try {
                gateway.share(session, attachment)
                _state.update { it.copy(sending = false, done = true) }
            } catch (e: ZeroError) {
                if (e.code == ZeroError.NOT_CONNECTED || e.code == ZeroError.OFFLINE || e.code == ZeroError.TIMEOUT) {
                    _state.update { it.copy(sending = false, needsConnection = true) }
                } else {
                    _state.update { it.copy(sending = false, error = e.message) }
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        sending = false,
                        error = e.message ?: appContext.getString(R.string.approval_send_failed_generic),
                    )
                }
            }
        }
    }

    fun retrySessions() {
        if (_state.value.sessionsLoading) return
        _state.update { it.copy(sessionsLoading = true, error = null) }
        loadSessions()
    }

    private fun loadSessions() {
        viewModelScope.launch {
            // A share is often the cold-start entry point. Give the service a
            // few seconds to handshake before declaring the mesh unavailable.
            for (attempt in 0 until 20) {
                if (gateway.connection.value is ConnectionState.Connected) break
                delay(250)
            }
            try {
                val sessions = gateway.sessions()
                _state.update {
                    it.copy(
                        sessions = sessions,
                        sessionsLoading = false,
                        selected = it.selected ?: sessions.firstOrNull()?.id,
                        error = null,
                    )
                }
            } catch (e: ZeroError) {
                if (e.code == ZeroError.NOT_CONNECTED || e.code == ZeroError.OFFLINE || e.code == ZeroError.TIMEOUT) {
                    _state.update { it.copy(sessionsLoading = false, needsConnection = true) }
                } else {
                    _state.update { it.copy(sessionsLoading = false, error = e.message) }
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        sessionsLoading = false,
                        error = e.message ?: appContext.getString(R.string.sessions_load_failed),
                    )
                }
            }
        }
    }
}
