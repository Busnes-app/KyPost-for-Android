package org.kysecurity.mail.pgp

import android.content.Context
import androidx.annotation.VisibleForTesting
import androidx.work.BackoffPolicy
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.kysecurity.mail.push.PairingData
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

/**
 * Keeps "not enrolled" away from a setup.
 *
 * Why the phone waits: the report makes the server forget what it delivered to this device. The server
 * confirms only what it delivered, and only a browser can deliver again. A report that arrives after the
 * delivery would leave a device that holds its keys refused. So it is answered before a setup publishes
 * its key, or sent after the setup has ended, and never while one is under way.
 *
 * What stays possible: a request the phone gave up on can still be taken by the server later than the
 * whole setup, the code typed in the browser included.
 *
 * How the person repairs that: encrypted sending is refused with a message to enroll again in the
 * Security settings. Doing so makes a new delivery, and nothing is lost.
 *
 * ponytail: ruling it out needs the server to know which delivery a removal is about.
 */
internal object RemovalReports {
    /** Held from the probe to the answer, also when the run that sends is replaced. */
    val turn = Mutex()

    @Volatile private var setup: Any? = null

    fun setupRunning(): Boolean = setup != null

    /** [settle] tells the server what is still owed; without a definite answer no setup begins. */
    suspend fun beginSetup(owner: Any, settle: suspend () -> EnrollmentCallResult): EnrollmentCallResult = turn.withLock {
        var ready = false
        // Before the request: a screen that closes meanwhile ends the setup, and nothing may begin it again.
        setup = owner
        try {
            settle().also { ready = it is EnrollmentCallResult.Ok }
        } finally {
            if (!ready) endSetup(owner)
        }
    }

    fun endSetup(owner: Any) {
        if (setup === owner) setup = null
    }

    /** For a removal that comes while [owner]'s own setup is ending. */
    suspend fun send(owner: Any, send: suspend () -> EnrollmentCallResult): EnrollmentCallResult = turn.withLock {
        if (setup != null && setup !== owner) EnrollmentCallResult.Failed("Another setup is running") else send()
    }
}

/** Reports enrollment state durably; offline is expected, so it retries rather than drops. */
internal class EnrollmentStateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        // Before the credential is even read. This worker exists to tell the server what key
        // material this device holds; after an abandoned wipe that is a claim the app has no
        // business making, on a device it failed to erase.
        if (org.kysecurity.mail.security.SecurityWipe.blockedByAbandonedWipe(applicationContext)) {
            android.util.Log.e("EnrollmentStateWorker", "Skipping state report: a previous wipe was abandoned")
            return Result.success()
        }

        // The pinned factory, as every client carrying the device credential uses; the default is unpinned.
        val clients = EnrollmentClients(callFactory = pinnedPairingCallFactory(applicationContext))
        return reportNow(
            applicationContext,
            runAttemptCount,
            // Read at run time, never carried in inputData: WorkManager writes input to its own
            // database in plaintext, and this is the credential every authenticated call uses.
            account = {
                PushRuntime.graph(applicationContext).repository.pairingForAuthenticatedCall()
                    ?.takeIf { !it.deviceId.isNullOrBlank() && !it.deviceSecret.isNullOrBlank() }
            },
        ) { pairing, report ->
            clients.reportState(pairing.serverUrl, pairing.deviceId!!, pairing.deviceSecret!!, report)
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

        /** Account and state are read inside the turn: a setup may have come and gone while this run waited.
         *
         *  No [account]: unpaired, so there is no device row left to correct (SecurityWipe's path lands
         *  here), or gated and locked. Then only a PIN unlock helps, and UnlockActivity re-enqueues us. */
        internal suspend fun reportNow(
            context: Context,
            runAttemptCount: Int,
            account: suspend () -> PairingData?,
            send: suspend (PairingData, EnrollmentReport) -> EnrollmentCallResult,
        ): Result = RemovalReports.turn.withLock {
            val pairing = account() ?: return Result.success()
            val vault = EnrollmentVault(context)
            val removal = vault.teardownReport()
            val report = enrollmentReportFor(probeEnrollment(vault), vault.keyringAck(), removal != null)
                ?: return Result.success()
            if (report == EnrollmentReport.NotEnrolled && RemovalReports.setupRunning()) return Result.retry()

            val result = send(pairing, report)
            // Only the removal this was about: one marked meanwhile has its own run, which must find it.
            if (removal != null && teardownReportSpent(result)) vault.clearTeardownReport(removal)
            when (enrollmentReportOutcome(result, runAttemptCount)) {
                EnrollmentReportOutcome.DONE -> Result.success()
                EnrollmentReportOutcome.RETRY -> Result.retry()
                EnrollmentReportOutcome.GIVE_UP -> Result.failure()
            }
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context.applicationContext).cancelUniqueWork(UNIQUE_NAME)
        }

        fun enqueue(context: Context) {
            WorkManager.getInstance(context.applicationContext)
                // REPLACE, not KEEP: the worker re-probes live state on every run, so the newest
                // request is always the truthful one and a stale pending report is worth nothing.
                .enqueueUniqueWork(UNIQUE_NAME, ExistingWorkPolicy.REPLACE, buildRequest())
        }
    }
}
