package ai.zero.app.ui.settings

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.BuildConfig
import ai.zero.app.data.PairedHost
import ai.zero.app.data.PairingStore
import ai.zero.app.data.SettingsStore
import ai.zero.app.data.ThemeMode
import ai.zero.app.mesh.ZeroGateway
import ai.zero.app.push.PushRegistration
import ai.zero.app.service.SessionService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class SettingsViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
    private val pairing: PairingStore,
    private val settings: SettingsStore,
) : ViewModel() {
    val host: PairedHost? = pairing.paired()
    val pushEndpoint: StateFlow<String?> = gateway.pushEndpoint
    val versionName: String = BuildConfig.VERSION_NAME

    private val _theme = MutableStateFlow(settings.theme)
    val theme: StateFlow<ThemeMode> = _theme.asStateFlow()

    private val _notifications = MutableStateFlow(settings.notificationsEnabled)
    val notifications: StateFlow<Boolean> = _notifications.asStateFlow()

    private val _label = MutableStateFlow(settings.accountLabel)
    val label: StateFlow<String> = _label.asStateFlow()

    fun setTheme(mode: ThemeMode) {
        settings.theme = mode
        _theme.value = mode
    }

    fun setNotifications(enabled: Boolean) {
        settings.notificationsEnabled = enabled
        _notifications.value = enabled
    }

    fun saveLabel(value: String) {
        settings.accountLabel = value
        _label.value = settings.accountLabel
    }

    fun signOut(onDone: () -> Unit) {
        viewModelScope.launch {
            gateway.stop()
            SessionService.stop(appContext)
            PushRegistration.unregister(appContext)
            pairing.clearPairing()
            pairing.clearPushEndpoint()
            gateway.clearRemoteState()
            settings.accountLabel = ""
            _label.value = ""
            onDone()
        }
    }
}
