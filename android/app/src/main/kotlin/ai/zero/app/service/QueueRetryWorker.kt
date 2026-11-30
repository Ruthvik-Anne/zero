package ai.zero.app.service

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.BackoffPolicy
import ai.zero.app.ZeroApplication
import ai.zero.app.ui.state.QueueRetryDecision
import ai.zero.app.ui.state.QueueRetryPolicy
import ai.zero.core.model.ConnectionState
import java.util.concurrent.TimeUnit

/**
 * Delivers the durable offline queue once a live mesh connection exists.
 * Nothing here opens a socket: it asks the repository, whose client is owned by
 * [SessionService].
 */
class QueueRetryWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as? ZeroApplication ?: return Result.success()
        val gateway = app.container.mesh
        val decision = QueueRetryPolicy.decide(
            pending = gateway.pendingQueueCount(),
            connected = gateway.connection.value is ConnectionState.Connected,
        )
        return when (decision) {
            QueueRetryDecision.NothingToDo -> Result.success()
            QueueRetryDecision.WaitForConnection -> {
                gateway.start()
                if (runAttemptCount >= MAX_ATTEMPTS) Result.success() else Result.retry()
            }
            QueueRetryDecision.Deliver -> {
                gateway.start()
                val report = gateway.flushQueue()
                if (report.failed.isEmpty() || runAttemptCount >= MAX_ATTEMPTS) {
                    Result.success()
                } else {
                    Result.retry()
                }
            }
        }
    }

    companion object {
        private const val PERIODIC = "zero-queue-retry-periodic"
        private const val ONE_SHOT = "zero-queue-retry-now"
        private const val MAX_ATTEMPTS = 6

        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = PeriodicWorkRequestBuilder<QueueRetryWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                PERIODIC,
                ExistingPeriodicWorkPolicy.KEEP,
                request,
            )
        }

        fun retryNow(context: Context) {
            val request = OneTimeWorkRequestBuilder<QueueRetryWorker>()
                .setConstraints(
                    Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build(),
                )
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                ONE_SHOT,
                ExistingWorkPolicy.KEEP,
                request,
            )
        }
    }
}
