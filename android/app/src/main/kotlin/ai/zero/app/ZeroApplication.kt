package ai.zero.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import ai.zero.app.mesh.Notifier
import ai.zero.app.push.PushRegistration
import ai.zero.app.service.QueueRetryWorker

class ZeroApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        createChannels()
        QueueRetryWorker.schedule(this)
        PushRegistration.register(this)
    }

    private fun createChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val session = NotificationChannel(
            Notifier.CHANNEL_SESSION,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_description)
            setShowBadge(false)
        }
        val alerts = NotificationChannel(
            Notifier.CHANNEL_ALERTS,
            getString(R.string.notification_approval_channel),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = getString(R.string.notification_approval_channel_description)
        }
        manager.createNotificationChannel(session)
        manager.createNotificationChannel(alerts)
    }
}
