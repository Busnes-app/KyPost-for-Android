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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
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

/** One attempt at a state report. No [result]: there was nothing to say, or nobody to say it to. */
internal class StateReport(val result: EnrollmentCallResult?, val setupRunning: Boolean = false)

/** Read at run time, never carried in the worker's inputData: WorkManager writes input to its own
 *  database in plaintext, and this is the credential every authenticated call uses.
 *
 *  Null when unpaired: there is no device row left to correct (SecurityWipe's path lands here). Or gated
 *  and locked: then only a PIN unlock helps, and UnlockActivity re-enqueues the worker. */
private suspend fun reportingAccount(context: Context): PairingData? =
    PushRuntime.graph(context).repository.pairingForAuthenticatedCall()
        ?.takeIf { !it.deviceId.isNullOrBlank() && !it.deviceSecret.isNullOrBlank() }

internal typealias SendReport = suspend (PairingData, EnrollmentReport) -> EnrollmentCallResult

/** The pinned factory, as every client carrying the device credential uses; the default is unpinned. */
private fun toPairedServer(context: Context): SendReport = { pairing, report ->
    EnrollmentClients(callFactory = pinnedPairingCallFactory(context))
        .reportState(pairing.serverUrl, pairing.deviceId!!, pairing.deviceSecret!!, report)
}

/** Tells the server once what this device holds and remembers what it answered.
 *
 *  Account and state are read inside the turn: a setup may have come and gone while this one waited. */
internal suspend fun reportEnrollmentState(
    context: Context,
    /** False when a recent answer to the same report will do; see [LastReportAnswer]. */
    evenIfAnswered: Boolean = true,
    account: suspend () -> PairingData? = { reportingAccount(context) },
    send: SendReport = toPairedServer(context),
): StateReport {
    // Before the credential is even read. This tells the server what key material this device
    // holds; while a wipe is unfinished that is a claim the app has no business making, on a
    // device it has not erased.
    if (!org.kysecurity.mail.security.SecurityWipe.awaitOpen(context)) {
        android.util.Log.e("EnrollmentStateWorker", "Skipping state report: a wipe is not finished")
        return StateReport(null)
    }

    return RemovalReports.turn.withLock {
        val turn = EnrollmentTurn()
        val pairing = account() ?: return StateReport(null)
        val vault = EnrollmentVault(context)
        val removal = vault.teardownReport()
        val ack = vault.keyringAck()
        val report = enrollmentReportFor(probeEnrollment(vault), ack, removal != null) ?: return StateReport(null)
        if (report == EnrollmentReport.NotEnrolled && RemovalReports.setupRunning()) return StateReport(null, setupRunning = true)

        val device = pairing.serverUrl to pairing.deviceId
        lastReportAnswer.notBefore(device, report)?.let { return StateReport(EnrollmentCallResult.RateLimited(it)) }
        if (!evenIfAnswered && lastReportAnswer.isRecent(device, report)) return StateReport(null)
        val result = send(pairing, report)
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
        StateReport(result)
    }
}

/** Whether the account's mail keys are newer than the ones here, for a message none of them opens.
 *  Opening one message after another doesn't ask the server each time. */
internal suspend fun accountKeysChanged(
    context: Context,
    send: SendReport = toPairedServer(context),
): Boolean = withContext(Dispatchers.IO) {
    val vault = EnrollmentVault(context)
    vault.keysChanged() || run {
        reportEnrollmentState(context, evenIfAnswered = false, send = send)
        vault.keysChanged()
    }
}

/** Reports enrollment state durably; offline is expected, so it retries rather than drops. */
internal class EnrollmentStateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = reportNow(applicationContext, runAttemptCount)

    companion object {
        const val UNIQUE_NAME = "kypost_enrollment_state_report"

        /** Separate from [enqueue] so a test can read what would be enqueued without a scheduler
         *  running it. The request carries no input data; see [doWork]. */
        @VisibleForTesting
        internal fun buildRequest(): OneTimeWorkRequest =
            OneTimeWorkRequestBuilder<EnrollmentStateWorker>()
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()

        internal suspend fun reportNow(
            context: Context,
            runAttemptCount: Int,
            account: suspend () -> PairingData? = { reportingAccount(context) },
            send: SendReport = toPairedServer(context),
        ): Result {
            val report = reportEnrollmentState(context, account = account, send = send)
            if (report.setupRunning) return Result.retry()
            return when (enrollmentReportOutcome(report.result ?: return Result.success(), runAttemptCount)) {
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
