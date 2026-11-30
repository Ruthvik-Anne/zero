package ai.zero.app.mesh

import android.Manifest
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import ai.zero.app.MainActivity
import ai.zero.app.R
import ai.zero.app.data.SettingsStore

/** Posts approval and secret alerts when the user has enabled them. */
class Notifier(
    private val context: Context,
    private val settings: SettingsStore,
) {
    fun approvalRequested() {
        post(
            id = NOTIFY_APPROVAL,
            channel = CHANNEL_ALERTS,
            title = context.getString(R.string.notification_approval_title),
            body = context.getString(R.string.notification_approval_body),
            route = MainActivity.ROUTE_APPROVALS,
        )
    }

    fun secretRequested() {
        post(
            id = NOTIFY_SECRET,
            channel = CHANNEL_ALERTS,
            title = context.getString(R.string.notification_secret_title),
            body = context.getString(R.string.notification_secret_body),
            route = MainActivity.ROUTE_SECRETS,
        )
    }

    private fun post(id: Int, channel: String, title: String, body: String, route: String) {
        if (!settings.notificationsEnabled) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        val intent = Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(MainActivity.EXTRA_ROUTE, route)
        val pending = PendingIntent.getActivity(
            context,
            id,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_stat_zero)
            .setContentTitle(title)
            .setContentText(body)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(id, notification)
        } catch (_: SecurityException) {
            // The user revoked the notification permission between the check
            // and the post. Dropping the alert is the correct behaviour.
        }
    }

    companion object {
        const val CHANNEL_SESSION = "zero_session"
        const val CHANNEL_ALERTS = "zero_alerts"
        const val NOTIFY_APPROVAL = 4101
        const val NOTIFY_SECRET = 4102
    }
}
