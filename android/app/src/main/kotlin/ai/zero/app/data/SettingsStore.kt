package ai.zero.app.data

import android.content.Context

enum class ThemeMode { System, Light, Dark }

/**
 * Non-secret preferences. Tokens never live here: they belong to [SecurePrefs].
 */
class SettingsStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("zero_settings", Context.MODE_PRIVATE)

    var theme: ThemeMode
        get() = when (prefs.getString(KEY_THEME, null)) {
            "light" -> ThemeMode.Light
            "dark" -> ThemeMode.Dark
            else -> ThemeMode.System
        }
        set(value) {
            prefs.edit().putString(KEY_THEME, value.name.lowercase()).apply()
        }

    var notificationsEnabled: Boolean
        get() = prefs.getBoolean(KEY_NOTIFICATIONS, true)
        set(value) {
            prefs.edit().putBoolean(KEY_NOTIFICATIONS, value).apply()
        }

    var accountLabel: String
        get() = prefs.getString(KEY_ACCOUNT, "").orEmpty()
        set(value) {
            prefs.edit().putString(KEY_ACCOUNT, value.take(64)).apply()
        }

    private companion object {
        const val KEY_THEME = "theme"
        const val KEY_NOTIFICATIONS = "notifications"
        const val KEY_ACCOUNT = "account_label"
    }
}
