package ai.zero.app.service

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import ai.zero.app.MainActivity
import ai.zero.app.R
import ai.zero.app.ZeroApplication
import ai.zero.app.mesh.MeshController
import ai.zero.core.model.ConnectionState
import kotlinx.coroutines.launch

/**
 * The only owner of the mesh connection.
 *
 * The UI starts this service after pairing and observes the repository's
 * `StateFlow`; it never calls `MeshClient.connect` itself. The service also
 * drives the persistent notification that shows the live connection state.
 */
class SessionService : LifecycleService() {
    private lateinit var controller: MeshController

    override fun onCreate() {
        super.onCreate()
        controller = (application as ZeroApplication).container.mesh
        startForegroundCompat(buildNotification(controller.connection.value))
        lifecycleScope.launch {
            controller.connection.collect { state ->
                val manager = getSystemService(android.app.NotificationManager::class.java)
                manager?.notify(NOTIFICATION_ID, buildNotification(state))
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        if (intent?.action == ACTION_STOP) {
            controller.stop()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (!controller.isPaired()) {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundCompat(buildNotification(controller.connection.value))
        controller.start()
        return START_STICKY
    }

    override fun onDestroy() {
        controller.stop()
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
        } catch (_: Exception) {
            // If the platform refuses the foreground promotion the service
            // still stays alive briefly; the worker retry path covers delivery.
        }
    }

    private fun buildNotification(state: ConnectionState): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, SessionService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, ai.zero.app.mesh.Notifier.CHANNEL_SESSION)
            .setSmallIcon(R.drawable.ic_stat_zero)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(stateLabel(state))
            .setOngoing(true)
            .setSilent(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(0, getString(R.string.notification_stop), stop)
            .build()
    }

    private fun stateLabel(state: ConnectionState): String = when (state) {
        is ConnectionState.Idle -> getString(R.string.conn_idle)
        is ConnectionState.Connecting -> getString(R.string.conn_connecting, state.endpoint)
        is ConnectionState.Handshaking -> getString(R.string.conn_handshaking, state.endpoint)
        is ConnectionState.WaitingForApproval -> getString(R.string.conn_waiting)
        is ConnectionState.Connected -> getString(R.string.conn_connected, state.endpoint)
        is ConnectionState.Reconnecting -> getString(R.string.conn_reconnecting, state.attempt, state.delayMs)
        is ConnectionState.Failed -> getString(R.string.conn_failed, state.code)
        is ConnectionState.Disconnected -> getString(R.string.conn_disconnected, state.reason)
    }

    companion object {
        const val ACTION_STOP = "ai.zero.app.action.STOP_SESSION"
        private const val NOTIFICATION_ID = 4001

        fun start(context: Context) {
            val app = context.applicationContext as? ZeroApplication ?: return
            if (app.container.pairing.paired() == null) return
            val intent = Intent(context, SessionService::class.java)
            try {
                ContextCompat.startForegroundService(context, intent)
            } catch (_: Exception) {
                // Android 12+ can refuse a background FGS start. The queued
                // input is still retried by WorkManager.
                QueueRetryWorker.retryNow(context)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, SessionService::class.java).setAction(ACTION_STOP)
            try {
                ContextCompat.startForegroundService(context, intent)
            } catch (_: Exception) {
                context.stopService(intent)
            }
        }
    }
}
