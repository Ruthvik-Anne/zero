package ai.zero.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import ai.zero.app.data.ThemeMode
import ai.zero.app.service.SessionService
import ai.zero.app.ui.navigation.ZeroNavHost
import ai.zero.app.ui.theme.ZeroTheme

class MainActivity : FragmentActivity() {
    private var routeRequest by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val app = application as ZeroApplication
        routeRequest = intent?.getStringExtra(EXTRA_ROUTE)
        setContent {
            var theme by remember { mutableStateOf(app.container.settings.theme) }
            ZeroTheme(theme) {
                ZeroNavHost(
                    app = app,
                    routeRequest = routeRequest,
                    onRouteHandled = { routeRequest = null },
                    onThemeChanged = { theme = it },
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val app = application as ZeroApplication
        if (app.container.pairing.paired() != null) {
            SessionService.start(this)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        routeRequest = intent.getStringExtra(EXTRA_ROUTE)
    }

    companion object {
        const val EXTRA_ROUTE = "ai.zero.app.extra.ROUTE"
        const val ROUTE_APPROVALS = "approvals"
        const val ROUTE_SECRETS = "secrets"
        const val ROUTE_SESSIONS = "sessions"
        const val ROUTE_SETTINGS = "settings"
    }
}
