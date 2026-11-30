package ai.zero.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import ai.zero.app.data.ThemeMode

private val LightColors = lightColorScheme(
    primary = Color(0xFF0B6E4F),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFB9F0D6),
    onPrimaryContainer = Color(0xFF002114),
    secondary = Color(0xFF4A635A),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCDE8DB),
    onSecondaryContainer = Color(0xFF072018),
    tertiary = Color(0xFF3D6373),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF8FAF9),
    onBackground = Color(0xFF191C1A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF191C1A),
    surfaceVariant = Color(0xFFDCE5E0),
    onSurfaceVariant = Color(0xFF414944),
    outline = Color(0xFF717973),
    error = Color(0xFFB3261E),
    onError = Color(0xFFFFFFFF),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6FE3B4),
    onPrimary = Color(0xFF003824),
    primaryContainer = Color(0xFF005236),
    onPrimaryContainer = Color(0xFF8CFFD0),
    secondary = Color(0xFFB1CCBF),
    onSecondary = Color(0xFF1D352B),
    secondaryContainer = Color(0xFF334B41),
    onSecondaryContainer = Color(0xFFCDE8DB),
    tertiary = Color(0xFFA5CDDF),
    onTertiary = Color(0xFF073543),
    background = Color(0xFF0B1210),
    onBackground = Color(0xFFE1E9E4),
    surface = Color(0xFF111A17),
    onSurface = Color(0xFFE1E9E4),
    surfaceVariant = Color(0xFF24332D),
    onSurfaceVariant = Color(0xFFBFC9C3),
    outline = Color(0xFF89938D),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
)

@Composable
fun ZeroTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = when (mode) {
        ThemeMode.System -> isSystemInDarkTheme()
        ThemeMode.Light -> false
        ThemeMode.Dark -> true
    }
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        content = content,
    )
}
