package org.kysecurity.mail.pgp

import android.content.Context
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import androidx.work.BackoffPolicy
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pinnedPairingCallFactory
import java.util.concurrent.TimeUnit

/** What to do after one attempt at reporting. Kept apart from `ListenableWorker.Result` so the
 *  decision can be asserted on the JVM, without a device. */
internal enum class EnrollmentReportOutcome { DONE, RETRY, GIVE_UP }

/** WorkManager imposes no retry ceiling of its own, so an unbounded RETRY never terminates. */
internal const val MAX_REPORT_ATTEMPTS = 8

/** Retry whenever the server's marker is wrong in the unsafe direction; give up otherwise. */
internal fun enrollmentReportOutcome(
    result: EnrollmentCallResult,
    runAttemptCount: Int = 0,
): EnrollmentReportOutcome =
    when (result) {
        is EnrollmentCallResult.Ok -> EnrollmentReportOutcome.DONE
        is EnrollmentCallResult.RateLimited, is EnrollmentCallResult.Failed ->
            if (runAttemptCount >= MAX_REPORT_ATTEMPTS) EnrollmentReportOutcome.GIVE_UP
            else EnrollmentReportOutcome.RETRY
        is EnrollmentCallResult.Unauthorized, is EnrollmentCallResult.NotFound -> EnrollmentReportOutcome.GIVE_UP
        // The server compared the claim with its delivery record and refused; repeating it cannot help.
        is EnrollmentCallResult.Conflict -> EnrollmentReportOutcome.GIVE_UP
        // Only fetchEnvelope produces this; reportState cannot. Not a retry: a response this route
        // has no way to send means the client is talking to something that is not this API.
        is EnrollmentCallResult.Envelope -> EnrollmentReportOutcome.GIVE_UP
    }

/** Whether a report attempt spends the teardown marker: only when the correction landed, or no
 *  device row remains to correct. Transient results keep it even past the attempt ceiling, which
 *  [enrollmentReportOutcome] deliberately folds into GIVE_UP: the worker is re-enqueued on every
 *  unlock, and with no record on disk the same "not enrolled" stays truthful however long it waits. */
internal fun teardownReportSpent(result: EnrollmentCallResult): Boolean = when (result) {
    is EnrollmentCallResult.Ok, is EnrollmentCallResult.Unauthorized, is EnrollmentCallResult.NotFound -> true
    is EnrollmentCallResult.RateLimited, is EnrollmentCallResult.Failed -> false
    // NotEnrolled cannot be refused, and this route never returns an envelope; nothing to keep waiting for.
    is EnrollmentCallResult.Conflict, is EnrollmentCallResult.Envelope -> true
}

/** The account's generation if the server's answer to [report] says it is newer than what this device
 *  holds, or null. Any other refusal says nothing about newer keys. */
internal fun newerGeneration(report: EnrollmentReport, result: EnrollmentCallResult): Long? {
    val conflict = result as? EnrollmentCallResult.Conflict ?: return null
    val current = conflict.materialGeneration ?: return null
    return when (report) {
        EnrollmentReport.NotEnrolled -> null
        EnrollmentReport.Legacy -> current.takeIf { conflict.generationRequired && it > 0 }
        is EnrollmentReport.Keyring -> current.takeIf { it > report.materialGeneration }
    }
}

/** What the server last answered to a state report, and when. In memory only: a new process may ask again. */
internal class LastReportAnswer(private val now: () -> Long = SystemClock::elapsedRealtime) {
    private var device: Any? = null
    private var report: EnrollmentReport? = null
    private var recentUntil = 0L
    private var limitedUntil = 0L

    @Synchronized
    fun remember(device: Any, report: EnrollmentReport, result: EnrollmentCallResult) {
        this.device = device
        this.report = report
        recentUntil = now() + if (result is EnrollmentCallResult.Failed) FAILURE_RECENT_MS else ANSWER_RECENT_MS
        val wait = (result as? EnrollmentCallResult.RateLimited)?.retryAfterSeconds ?: 0L
        limitedUntil = now() + wait.coerceIn(0L, MAX_RETRY_AFTER_S) * 1_000L
    }

    /** The seconds the server still doesn't want this very [report] again, or null. Another report is
     *  never held back: it may correct what the server believes about this device. */
    @Synchronized
    fun notBefore(device: Any, report: EnrollmentReport): Long? =
        (limitedUntil - now()).takeIf { device == this.device && report == this.report && it > 0L }?.let { (it + 999L) / 1_000L }

    /** Whether this very [report] was answered a short while ago. */
    @Synchronized
    fun isRecent(device: Any, report: EnrollmentReport): Boolean =
        device == this.device && report == this.report && now() < recentUntil

    @Synchronized
    fun forget() {
        device = null
    }

    companion object {
        const val ANSWER_RECENT_MS = 15 * 60_000L
        const val FAILURE_RECENT_MS = 60_000L
        const val MAX_RETRY_AFTER_S = 24 * 60 * 60L
    }
}

@VisibleForTesting
internal val lastReportAnswer = LastReportAnswer()

/** Tells the server once what this device holds and remembers what it answered. Null when there is
 *  nothing to say or nobody to say it to. */
internal suspend fun reportEnrollmentState(
    context: Context,
    /** False when a recent answer to the same report will do; see [LastReportAnswer]. */
    evenIfAnswered: Boolean = true,
    /** Test seam: null in production, where [EnrollmentClients] asks the paired server. */
    sendForTest: (suspend (EnrollmentReport) -> EnrollmentCallResult)? = null,
): EnrollmentCallResult? {
    // Before the credential is even read. This tells the server what key material this device
    // holds; after an abandoned wipe that is a claim the app has no business making, on a device
    // it failed to erase.
    if (org.kysecurity.mail.security.SecurityWipe.blockedByAbandonedWipe(context)) {
        android.util.Log.e("EnrollmentStateWorker", "Skipping state report: a previous wipe was abandoned")
        return null
    }

    val turn = EnrollmentTurn()
    // Read at run time, never carried in the worker's inputData: WorkManager writes input to its own
    // database in plaintext, and this is the credential every authenticated call uses.
    val pairing = PushRuntime.graph(context).repository.pairingForAuthenticatedCall()
        // Unpaired: there is no device row left to correct. SecurityWipe's path lands here.
        ?: return null
    val deviceId = pairing.deviceId
    val deviceSecret = pairing.deviceSecret
    // Gated and locked: only a PIN unlock helps, and UnlockActivity re-enqueues the worker.
    if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return null

    val vault = EnrollmentVault(context)
    val removal = vault.teardownReport()
    val ack = vault.keyringAck()
    val report = enrollmentReportFor(probeEnrollment(vault), ack, removal != null) ?: return null

    // The pinned factory, as every client carrying the device credential uses; the default is unpinned.
    val device = pairing.serverUrl to deviceId
    lastReportAnswer.notBefore(device, report)?.let { return EnrollmentCallResult.RateLimited(it) }
    if (!evenIfAnswered && lastReportAnswer.isRecent(device, report)) return null
    val result = EnrollmentStateWorker.sendReport(context, report) {
        sendForTest?.invoke(report)
            ?: EnrollmentClients(callFactory = pinnedPairingCallFactory(context))
                .reportState(pairing.serverUrl, deviceId, deviceSecret, report)
    }
    lastReportAnswer.remember(device, report, result)
    // Only the removal this was about: one marked meanwhile has its own run, which must find it.
    if (removal != null && teardownReportSpent(result)) vault.clearTeardownReport(removal)
    val newer = newerGeneration(report, result)
    // Only while the account and the record are still the ones the server answered about.
    turn.take {
        if (vault.keyringAck() == ack) {
            if (newer != null) vault.markKeysChanged(newer) else if (result is EnrollmentCallResult.Ok) vault.clearKeysChanged()
        }
    }
    return result
}

/** Whether the account's mail keys are newer than the ones here, for a message none of them opens.
 *  Opening one message after another doesn't ask the server each time. */
internal suspend fun accountKeysChanged(
    context: Context,
    sendForTest: (suspend (EnrollmentReport) -> EnrollmentCallResult)? = null,
): Boolean = withContext(Dispatchers.IO) {
    val vault = EnrollmentVault(context)
    vault.keysChanged() || run {
        reportEnrollmentState(context, evenIfAnswered = false, sendForTest)
        vault.keysChanged()
    }
}

/** Reports enrollment state durably; offline is expected, so it retries rather than drops. */
internal class EnrollmentStateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val result = reportEnrollmentState(applicationContext) ?: return Result.success()
        return when (enrollmentReportOutcome(result, runAttemptCount)) {
            EnrollmentReportOutcome.DONE -> Result.success()
            EnrollmentReportOutcome.RETRY -> Result.retry()
            EnrollmentReportOutcome.GIVE_UP -> Result.failure()
        }
    }

    companion object {
        const val UNIQUE_NAME = "kypost_enrollment_state_report"

        /** Separate from [enqueue] so a test can read what would be enqueued without a scheduler
         *  running it. The request carries no input data; see [doWork]. */
        @VisibleForTesting
        internal fun buildRequest(): OneTimeWorkRequest =
            OneTimeWorkRequestBuilder<EnrollmentStateWorker>()
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()

        /** [send]s [report]. A key stored while "not enrolled" was on its way makes that untrue, and the
         *  server may have taken it after the setup's own report: then the state now is sent once more,
         *  after this request. Also when this run was replaced, which does not call the request back. */
        internal suspend fun sendReport(
            context: Context,
            report: EnrollmentReport,
            send: suspend () -> EnrollmentCallResult,
        ): EnrollmentCallResult = try {
            send()
        } finally {
            if (report == EnrollmentReport.NotEnrolled) {
                val vault = EnrollmentVault(context)
                val now = enrollmentReportFor(probeEnrollment(vault), vault.keyringAck())
                if (now != null && now != EnrollmentReport.NotEnrolled) enqueue(context)
            }
        }

        fun enqueue(context: Context) {
            WorkManager.getInstance(context.applicationContext)
                // REPLACE, not KEEP: the worker re-probes live state on every run, so the newest
                // request is always the truthful one and a stale pending report is worth nothing.
                .enqueueUniqueWork(UNIQUE_NAME, ExistingWorkPolicy.REPLACE, buildRequest())
        }
    }
}
