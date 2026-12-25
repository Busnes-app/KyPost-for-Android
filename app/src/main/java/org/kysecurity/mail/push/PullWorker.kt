package org.kysecurity.mail.push

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkRequest
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import org.kysecurity.mail.security.SecurityWipe
import java.util.concurrent.TimeUnit

/** WorkManager periodic at the platform minimum, armed whenever the device is paired. In PULL
 *  mode every tick polls; in PUSH mode it is the heartbeat, and [PullSyncCoordinator] polls only
 *  once the transport has been quiet past its threshold. Cancelled by unpair and security wipe. */
class PullWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // Cancel, not skip: an abandoned wipe leaves credentials this worker turns into metadata.
        if (SecurityWipe.blockedByAbandonedWipe(applicationContext)) {
            android.util.Log.e("PullWorker", "Cancelling pull: a previous wipe was abandoned")
            PullScheduler.cancelPeriodic(applicationContext)
            return Result.success()
        }

        val graph = PushRuntime.graph(applicationContext)
        try {
            graph.access.recheck(AccountAccess.CONFIRM_IDLE_MS)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // The next one asks again; a pause it found holds until then.
            android.util.Log.e("PullWorker", "Could not recheck access", e)
        }
        if (graph.access.isPaused) return Result.success()
        val asked = inputData.getBoolean(PullScheduler.NOW, false)
        val puller = PullScheduler.pullerForTest ?: graph.pullCoordinator
        return when (puller.pullOnce(evenIfHealthy = asked)) {
            // Transient server/network failure — let WorkManager back off exponentially.
            is PullOutcome.Retry -> Result.retry()
            // Everything else (pulled, not paired, push healthy, 400/401) is terminal for this run;
            // the next periodic tick re-evaluates. 401 must not tight-loop, so never retry it here.
            else -> Result.success()
        }
    }
}

object PullScheduler {
    private const val PERIODIC_WORK_NAME = "kypost_pull_periodic"
    internal const val NOW_WORK_NAME = "kypost_pull_now"
    internal const val NOW = "now"

    // WorkManager's hard floor for periodic work; documented as the baseline pull cadence.
    private const val PERIOD_MINUTES = 15L

    fun ensurePeriodic(context: Context) {
        val request = PeriodicWorkRequestBuilder<PullWorker>(PERIOD_MINUTES, TimeUnit.MINUTES)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build(),
            )
            .build()

        WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            // KEEP: don't reset the schedule (or its backoff) every time we re-arm.
            ExistingPeriodicWorkPolicy.KEEP,
            request,
        )
    }

    /** Null in production. */
    @androidx.annotation.VisibleForTesting
    @Volatile
    var pullerForTest: PullSyncCoordinator? = null

    /** For a push that could not be used ([PushVerdict.PULL]). It says nothing by itself. A burst makes one pull
     *  at a time: one that has begun may have asked before this notification was queued, so it is followed by
     *  one more, after a pause ([PullSyncCoordinator.pullOnce]). One that has not begun, or waits to try again,
     *  gives way to this. */
    fun pullNow(context: Context) {
        WorkManager.getInstance(context.applicationContext)
            .enqueueUniqueWork(NOW_WORK_NAME, ExistingWorkPolicy.REPLACE, nowRequest())
    }

    /** Expedited, which is what Google recommends after a push for a phone that sleeps; without a network it
     *  waits for one. */
    internal fun nowRequest() = OneTimeWorkRequestBuilder<PullWorker>()
        .setInputData(workDataOf(NOW to true))
        .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
        .setBackoffCriteria(BackoffPolicy.LINEAR, WorkRequest.MIN_BACKOFF_MILLIS, TimeUnit.MILLISECONDS)
        .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
        .build()

    fun cancelNow(context: Context) {
        WorkManager.getInstance(context.applicationContext).cancelUniqueWork(NOW_WORK_NAME)
    }

    fun cancelPeriodic(context: Context) {
        WorkManager.getInstance(context.applicationContext).cancelUniqueWork(PERIODIC_WORK_NAME)
    }
}
