package ai.zero.app.push

import android.content.Context
import ai.zero.app.ZeroApplication
import ai.zero.app.mesh.MeshController
import ai.zero.app.service.SessionService
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.MessagingReceiver
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

/**
 * UnifiedPush wake receiver.
 *
 * A push is only a wake signal: the message content is never interpreted,
 * stored, or shown. Waking the foreground service makes the mesh client run its
 * handshake and flush the durable queue. If the OS refuses a background FGS
 * start, a one-shot WorkManager job takes over.
 */
class ZeroPushService : MessagingReceiver() {
    override fun onMessage(context: Context, message: PushMessage, instance: String) {
        SessionService.start(context)
    }

    override fun onNewEndpoint(context: Context, endpoint: PushEndpoint, instance: String) {
        container(context)?.container?.mesh?.updatePushEndpoint(endpoint.url)
    }

    override fun onRegistrationFailed(context: Context, reason: FailedReason, instance: String) {
        // No endpoint to persist; the settings screen shows the last known one.
    }

    override fun onUnregistered(context: Context, instance: String) {
        container(context)?.container?.mesh?.clearPushEndpoint()
    }

    private fun container(context: Context): ZeroApplication? =
        context.applicationContext as? ZeroApplication
}

object PushRegistration {
    const val INSTANCE = "zero-mesh"

    /**
     * Registration is best effort: a phone with no distributor still works on
     * the LAN while the app or foreground service is alive.
     */
    fun register(context: Context) {
        val app = context.applicationContext as? ZeroApplication ?: return
        if (app.container.pairing.paired() == null) return
        try {
            UnifiedPush.tryUseCurrentOrDefaultDistributor(context) { success ->
                if (!success) return@tryUseCurrentOrDefaultDistributor
                UnifiedPush.register(
                    context = context,
                    instance = INSTANCE,
                    messageForDistributor = context.getString(ai.zero.app.R.string.app_name),
                )
            }
        } catch (_: Exception) {
            // A missing or broken distributor must never crash app startup.
        }
    }

    fun unregister(context: Context) {
        try {
            UnifiedPush.unregister(context, INSTANCE)
        } catch (_: Exception) {
        }
    }
}
