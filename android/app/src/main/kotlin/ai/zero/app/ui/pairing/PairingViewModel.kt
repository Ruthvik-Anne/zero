package ai.zero.app.ui.pairing

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.data.PairingStore
import ai.zero.app.mesh.ZeroGateway
import ai.zero.app.service.SessionService
import ai.zero.app.ui.state.PairingPresentation
import ai.zero.app.ui.state.PairingStage
import ai.zero.core.model.ConnectionState
import ai.zero.core.pairing.MeshPairing
import ai.zero.core.pairing.MeshPairingCodec
import ai.zero.core.pairing.PairingParse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class PairingViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
    private val pairingStore: PairingStore,
) : ViewModel() {
    val connection: StateFlow<ConnectionState> = gateway.connection
    val stage: StateFlow<PairingStage> = gateway.connection
        .map { PairingPresentation.stageFor(it) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, PairingPresentation.stageFor(gateway.connection.value))

    private val _formError = MutableStateFlow<String?>(null)
    val formError: StateFlow<String?> = _formError.asStateFlow()

    private val _needsEndpoint = MutableStateFlow(false)
    val needsEndpoint: StateFlow<Boolean> = _needsEndpoint.asStateFlow()

    private val _tokenReceived = MutableStateFlow(false)
    val tokenReceived: StateFlow<Boolean> = _tokenReceived.asStateFlow()

    /** Held only until the host:port is supplied; never rendered. */
    private var pendingToken: String? = null

    fun onQr(raw: String) {
        when (val parsed = MeshPairingCodec.parseQr(raw)) {
            is PairingParse.Ok -> apply(parsed.pairing)
            is PairingParse.NeedsEndpoint -> {
                pendingToken = parsed.joinToken
                _needsEndpoint.value = true
                _tokenReceived.value = true
                _formError.value = null
            }
            is PairingParse.Error -> _formError.value = parsed.message
        }
    }

    fun connectManual(hostPort: String, token: String, peerId: String) {
        val effectiveToken = token.ifBlank { pendingToken.orEmpty() }
        if (effectiveToken.isBlank()) {
            _formError.value = appContext.getString(ai.zero.app.R.string.pair_error_enter_token)
            return
        }
        when (val parsed = MeshPairingCodec.parseManual(hostPort, effectiveToken, peerId.ifBlank { null })) {
            is PairingParse.Ok -> apply(parsed.pairing)
            is PairingParse.NeedsEndpoint -> _formError.value =
                appContext.getString(ai.zero.app.R.string.pair_error_enter_endpoint)
            is PairingParse.Error -> _formError.value = parsed.message
        }
    }

    fun clearError() {
        _formError.value = null
    }

    private fun apply(pairing: MeshPairing) {
        _formError.value = null
        _tokenReceived.value = true
        viewModelScope.launch {
            withContext(Dispatchers.IO) { pairingStore.save(pairing) }
            gateway.clearRemoteState()
            ai.zero.app.push.PushRegistration.register(appContext)
            SessionService.start(appContext)
        }
    }
}
