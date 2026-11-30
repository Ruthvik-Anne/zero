package ai.zero.app.ui.navigation

import android.net.Uri
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import ai.zero.app.MainActivity
import ai.zero.app.ZeroApplication
import ai.zero.app.data.ThemeMode
import ai.zero.app.ui.approvals.ApprovalsScreen
import ai.zero.app.ui.approvals.ApprovalsViewModel
import ai.zero.app.ui.pairing.PairingScreen
import ai.zero.app.ui.pairing.PairingViewModel
import ai.zero.app.ui.secrets.SecretsScreen
import ai.zero.app.ui.secrets.SecretsViewModel
import ai.zero.app.ui.sessions.SessionsScreen
import ai.zero.app.ui.sessions.SessionsViewModel
import ai.zero.app.ui.settings.SettingsScreen
import ai.zero.app.ui.settings.SettingsViewModel
import ai.zero.app.ui.transcript.TranscriptScreen
import ai.zero.app.ui.transcript.TranscriptViewModel

object Routes {
    const val PAIRING = "pairing"
    const val SESSIONS = "sessions"
    const val APPROVALS = "approvals"
    const val SECRETS = "secrets"
    const val SETTINGS = "settings"
    const val TRANSCRIPT = "transcript/{sessionId}?name={name}"

    fun transcript(sessionId: String, name: String): String =
        "transcript/${Uri.encode(sessionId)}?name=${Uri.encode(name)}"
}

@Composable
fun ZeroNavHost(
    app: ZeroApplication,
    routeRequest: String?,
    onRouteHandled: () -> Unit,
    onThemeChanged: (ThemeMode) -> Unit,
) {
    val gateway = app.container.mesh
    val navController = rememberNavController()
    val start = remember {
        if (app.container.pairing.paired() != null) Routes.SESSIONS else Routes.PAIRING
    }
    val approvals by gateway.approvals.collectAsStateWithLifecycle()

    LaunchedEffect(routeRequest) {
        val target = when (routeRequest) {
            MainActivity.ROUTE_APPROVALS -> Routes.APPROVALS
            MainActivity.ROUTE_SECRETS -> Routes.SECRETS
            MainActivity.ROUTE_SETTINGS -> Routes.SETTINGS
            MainActivity.ROUTE_SESSIONS -> Routes.SESSIONS
            else -> null
        }
        if (target != null && navController.currentDestination?.route != target) {
            navController.navigate(target) { launchSingleTop = true }
        }
        if (routeRequest != null) onRouteHandled()
    }

    NavHost(navController = navController, startDestination = start) {
        composable(Routes.PAIRING) {
            val vm: PairingViewModel = viewModel(
                factory = viewModelFactory {
                    initializer {
                        PairingViewModel(app.applicationContext, gateway, app.container.pairing)
                    }
                },
            )
            PairingScreen(
                viewModel = vm,
                onPaired = {
                    navController.navigate(Routes.SESSIONS) {
                        popUpTo(Routes.PAIRING) { inclusive = true }
                        launchSingleTop = true
                    }
                },
            )
        }

        composable(Routes.SESSIONS) {
            val vm: SessionsViewModel = viewModel(
                factory = viewModelFactory {
                    initializer { SessionsViewModel(app.applicationContext, gateway) }
                },
            )
            SessionsScreen(
                viewModel = vm,
                pendingApprovals = approvals.size,
                onOpenSession = { session ->
                    navController.navigate(Routes.transcript(session.id, session.name))
                },
                onOpenApprovals = { navController.navigate(Routes.APPROVALS) },
                onOpenSettings = { navController.navigate(Routes.SETTINGS) },
            )
        }

        composable(
            route = Routes.TRANSCRIPT,
            arguments = listOf(
                navArgument("sessionId") { type = NavType.StringType },
                navArgument("name") {
                    type = NavType.StringType
                    defaultValue = ""
                },
            ),
        ) { entry ->
            val sessionId = entry.arguments?.getString("sessionId").orEmpty()
            val name = entry.arguments?.getString("name").orEmpty()
            val vm: TranscriptViewModel = viewModel(
                key = sessionId,
                factory = viewModelFactory {
                    initializer { TranscriptViewModel(sessionId, name, app.applicationContext, gateway) }
                },
            )
            TranscriptScreen(viewModel = vm, onBack = { navController.popBackStack() })
        }

        composable(Routes.APPROVALS) {
            val vm: ApprovalsViewModel = viewModel(
                factory = viewModelFactory { initializer { ApprovalsViewModel(app.applicationContext, gateway) } },
            )
            ApprovalsScreen(viewModel = vm, onBack = { navController.popBackStack() })
        }

        composable(Routes.SECRETS) {
            val vm: SecretsViewModel = viewModel(
                factory = viewModelFactory { initializer { SecretsViewModel(app.applicationContext, gateway) } },
            )
            SecretsScreen(viewModel = vm, onBack = { navController.popBackStack() })
        }

        composable(Routes.SETTINGS) {
            val vm: SettingsViewModel = viewModel(
                factory = viewModelFactory {
                    initializer {
                        SettingsViewModel(
                            app.applicationContext,
                            gateway,
                            app.container.pairing,
                            app.container.settings,
                        )
                    }
                },
            )
            SettingsScreen(
                viewModel = vm,
                onBack = { navController.popBackStack() },
                onThemeChanged = onThemeChanged,
                onOpenSecrets = { navController.navigate(Routes.SECRETS) },
                onSignedOut = {
                    navController.navigate(Routes.PAIRING) {
                        popUpTo(navController.graph.id) { inclusive = true }
                        launchSingleTop = true
                    }
                },
            )
        }
    }
}
