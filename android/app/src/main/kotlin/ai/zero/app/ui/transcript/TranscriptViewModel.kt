package ai.zero.app.ui.transcript

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.R
import ai.zero.app.mesh.ZeroGateway
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.MeshEvent
import ai.zero.core.model.SubmitOutcome
import ai.zero.core.model.TranscriptEntry
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface ComposerOutcome {
    data object Sent : ComposerOutcome
    data object Queued : ComposerOutcome
    data class Failed(val message: String) : ComposerOutcome
}

data class TranscriptUiState(
    val entries: List<TranscriptEntry> = emptyList(),
    val loading: Boolean = true,
    val loadingMore: Boolean = false,
    val sending: Boolean = false,
    val error: String? = null,
    val nextCursor: String? = null,
)

class TranscriptViewModel(
    private val sessionId: String,
    val sessionName: String,
    private val appContext: Context,
    private val gateway: ZeroGateway,
) : ViewModel() {
    private val _state = MutableStateFlow(TranscriptUiState())
    val state: StateFlow<TranscriptUiState> = _state.asStateFlow()

    private val _feedback = MutableSharedFlow<ComposerOutcome>(extraBufferCapacity = 8)
    val feedback: SharedFlow<ComposerOutcome> = _feedback.asSharedFlow()

    val connection = gateway.connection

    init {
        reload()
        viewModelScope.launch {
            gateway.transcriptEvents.collect { event -> onEntry(event) }
        }
        viewModelScope.launch {
            gateway.snapshotRequests.collect { request ->
                if (request.session == null || request.session == sessionId) reload()
            }
        }
    }

    fun reload() {
        _state.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val page = gateway.transcript(sessionId, cursor = null)
                _state.update {
                    it.copy(
                        entries = page.entries,
                        loading = false,
                        error = null,
                        nextCursor = page.nextCursor,
                    )
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(loading = false, error = e.message ?: appContext.getString(R.string.transcript_load_failed))
                }
            }
        }
    }

    fun loadMore() {
        val cursor = _state.value.nextCursor ?: return
        if (_state.value.loadingMore) return
        _state.update { it.copy(loadingMore = true, error = null) }
        viewModelScope.launch {
            try {
                val page = gateway.transcript(sessionId, cursor = cursor)
                _state.update { current ->
                    val known = current.entries.map { it.cursor }.toHashSet()
                    val appended = page.entries.filterNot { it.cursor in known }
                    current.copy(
                        entries = current.entries + appended,
                        loadingMore = false,
                        nextCursor = page.nextCursor,
                    )
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(loadingMore = false, error = e.message ?: appContext.getString(R.string.transcript_load_failed))
                }
            }
        }
    }

    fun send(text: String, mode: DeliveryMode) {
        val trimmed = text.trim()
        if (trimmed.isEmpty() || _state.value.sending) return
        _state.update { it.copy(sending = true) }
        viewModelScope.launch {
            try {
                when (val outcome = gateway.submitPrompt(sessionId, trimmed, mode)) {
                    is SubmitOutcome.Sent -> _feedback.emit(ComposerOutcome.Sent)
                    is SubmitOutcome.QueuedLocally -> _feedback.emit(ComposerOutcome.Queued)
                }
            } catch (e: Exception) {
                _feedback.emit(ComposerOutcome.Failed(e.message ?: appContext.getString(R.string.composer_send_failed_generic)))
            } finally {
                _state.update { it.copy(sending = false) }
            }
        }
    }

    fun cancelTurn() {
        if (_state.value.sending) return
        _state.update { it.copy(sending = true) }
        viewModelScope.launch {
            try {
                when (gateway.submitCancel(sessionId)) {
                    is SubmitOutcome.Sent -> _feedback.emit(ComposerOutcome.Sent)
                    is SubmitOutcome.QueuedLocally -> _feedback.emit(ComposerOutcome.Queued)
                }
            } catch (e: Exception) {
                _feedback.emit(ComposerOutcome.Failed(e.message ?: appContext.getString(R.string.composer_cancel_failed_generic)))
            } finally {
                _state.update { it.copy(sending = false) }
            }
        }
    }

    private fun onEntry(event: MeshEvent.TranscriptEntryEvent) {
        if (event.session != sessionId) return
        _state.update { current ->
            if (current.entries.any { it.cursor == event.entry.cursor || it.id == event.entry.id }) {
                current
            } else {
                current.copy(entries = current.entries + event.entry)
            }
        }
    }
}
