package ai.zero.app.ui.sessions

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.R
import ai.zero.app.mesh.ZeroGateway
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.SessionSummary
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SessionsUiState(
    val sessions: List<SessionSummary> = emptyList(),
    val loading: Boolean = true,
    val refreshing: Boolean = false,
    val error: String? = null,
)

class SessionsViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
) : ViewModel() {
    private val _state = MutableStateFlow(SessionsUiState())
    val state: StateFlow<SessionsUiState> = _state.asStateFlow()

    val connection = gateway.connection

    init {
        reload(initial = true)
        viewModelScope.launch {
            gateway.connection.collect { state ->
                val wasConnected = state is ConnectionState.Connected
                if (wasConnected && _state.value.error != null && !_state.value.loading) {
                    reload(initial = false, refreshing = true)
                }
            }
        }
    }

    fun refresh() = reload(initial = false, refreshing = true)

    fun retry() = reload(initial = true)

    private fun reload(initial: Boolean, refreshing: Boolean = false) {
        if (_state.value.loading && !initial) return
        _state.update {
            it.copy(
                loading = initial,
                refreshing = refreshing,
                error = null,
            )
        }
        viewModelScope.launch {
            try {
                val sessions = gateway.sessions()
                _state.value = SessionsUiState(
                    sessions = sessions,
                    loading = false,
                    refreshing = false,
                    error = null,
                )
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        loading = false,
                        refreshing = false,
                        error = e.message ?: appContext.getString(R.string.sessions_load_failed),
                    )
                }
            }
        }
    }
}
