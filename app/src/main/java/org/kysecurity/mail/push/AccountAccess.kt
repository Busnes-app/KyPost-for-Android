package org.kysecurity.mail.push

import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.Call
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import org.kysecurity.mail.HEADER_DEVICE_ID
import org.kysecurity.mail.pairingAuthHeaders

/** Why access is paused. None of these deletes anything. */
enum class PauseReason {
    /** The hosted server has not confirmed this device since the phone started, or for
     *  [AccountAccess.OUTAGE_LIMIT_MS]. */
    OUTAGE,

    /** The server says this device's sign-in has expired. */
    SIGN_IN,

    /** The server says the account's organization is not active. It may be again. */
    ORG_INACTIVE,

    /** One endpoint says this device was removed. Not acted on until a second one agrees. */
    REVOKED,
}

/** [confirmed] is when the server last confirmed this device; null when that isn't known. */
data class AccessState(val confirmed: PhoneTime? = null, val pause: PauseReason? = null) {
    /** Counted on the clock nobody can set, which starts again with the phone: after a restart
     *  nothing is confirmed until the server is asked. The wall clock never decides. */
    internal fun confirmedWithin(limitMs: Long, now: PhoneTime): Boolean =
        confirmed != null && now.boot == confirmed.boot && now.elapsedMs - confirmed.elapsedMs in 0 until limitMs
}

/** What one answer says about this device's access. */
internal enum class ServerAnswer {
    VALID, EXPIRED, ORG_INACTIVE, REVOKED,

    /** A plain refusal, an outage or an unreadable page: nothing is known. */
    UNCLEAR,

    /** The server answered about the request, not about access. */
    NEUTRAL,
}

/** Marks a [AccountAccess.recheck] request: it goes out while paused and is judged by its caller. */
private object AccessProbe

private class AccessPausedException : IOException("Access to this account is paused")

/** The one place that decides whether this device may use its account.
 *
 *  Installed as an interceptor on every client that carries the device credential, so no screen or
 *  worker judges a status code alone. Pausing hides mail, contacts and notifications and stops
 *  requests; it keeps everything. Data is deleted from here in exactly one case: two different
 *  endpoints, both asked afresh, answer that the device was revoked.
 *
 *  A hosted account also needs the server's confirmation after each start of the phone, and once
 *  in [OUTAGE_LIMIT_MS]. That is counted on the phone's own clocks whenever [isPaused] is read, so it needs no request to fail. */
class AccountAccess internal constructor(
    val state: StateFlow<AccessState>,
    private val save: (AccessState) -> Unit,
    /** The pairing with its secret, or null while unpaired or locked. */
    private val credentials: () -> PairingData?,
    private val deviceId: () -> String?,
    private val calls: () -> Call.Factory,
    /** Deletes the account's local data. Reached only from a confirmed revocation. */
    private val endAccount: suspend (PairingData) -> Unit,
    /** Hides what is already on screen or posted. */
    private val onPaused: () -> Unit,
    private val clock: () -> PhoneTime,
    /** Whether the data on this phone belongs to a hosted account. Self-hosted mail stays open
     *  however long its server is away. */
    private val hosted: () -> Boolean,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) : Interceptor {
    private val writes = Any()
    private val rechecks = Mutex()

    /** Refusals so far, also those during a pause. Guarded by [writes]. */
    private var refusals = 0

    /** A recheck waits for the running one to finish. One is enough: it asks afresh. Changed
     *  together with [askedAtMs], under [writes]. */
    private var waiting = false

    /** When [recheck] last asked, on [PhoneTime.elapsedMs]. */
    @Volatile
    private var askedAtMs: Long? = null

    /** How often the app was left, and the last of these returns that was answered or given up on. */
    private val timesLeft = AtomicInteger()
    private val answeredReturn = MutableStateFlow(-1)

    /** How long [awaitReturn] keeps a screen covered at most: without a connection the mail stays readable. */
    internal var returnCoverMs = 3_000L

    init {
        // Mail posted just before the process ended may still be on the lock screen.
        if (state.value.pause != null) onPaused()
    }

    /** Whether nothing of the account may be shown now. Reading it is what ends an overdue
     *  confirmation, so ask this and not [state] before showing anything. */
    val isPaused: Boolean
        get() {
            synchronized(writes) {
                val current = state.value
                if (current.pause != null) return true
                // Asked after the state is read: an unpair clears the pairing first, so a cleared
                // state is never taken for an unconfirmed account.
                if (!hosted() || current.confirmedWithin(OUTAGE_LIMIT_MS, clock())) return false
                save(current.copy(pause = PauseReason.OUTAGE))
                // Not saved when the account went meanwhile.
                if (state.value.pause == null) return false
            }
            onPaused()
            recheckAsync()
            return true
        }

    /** How long the account may still be shown if the server is never heard again, on the clock nobody can
     *  set. Zero while paused, null when no limit applies. An open screen asks [isPaused] when it is over. */
    fun timeLeftMs(): Long? {
        val current = state.value
        if (current.pause != null) return 0L
        if (!hosted()) return null
        val now = clock()
        if (!current.confirmedWithin(OUTAGE_LIMIT_MS, now)) return 0L
        return OUTAGE_LIMIT_MS - (now.elapsedMs - requireNotNull(current.confirmed).elapsedMs)
    }

    /** What [use] returns, or null without running it while the account is paused. A pause that begins
     *  meanwhile waits for it, and then hides what it left. */
    fun <T : Any> ifOpen(use: () -> T?): T? {
        val open = !isPaused
        return withPause { pause -> if (open && pause == null) use() else null }
    }

    /** Runs [post] with the present pause. None can begin until it returns, so what it shows is
     *  there for [onPaused] to hide. [isPaused] is for the caller to read first. */
    fun <T> withPause(post: (PauseReason?) -> T): T = synchronized(writes) { post(state.value.pause) }

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val device = request.header(HEADER_DEVICE_ID)
        if (device.isNullOrBlank() || request.tag(AccessProbe::class.java) != null) return chain.proceed(request)
        if (isPaused && !worksWhilePaused(request)) throw AccessPausedException()
        val response = try {
            chain.proceed(request)
        } catch (e: IOException) {
            if (!chain.call().isCanceled()) note(device, ServerAnswer.UNCLEAR)
            throw e
        }
        note(device, answerOf(response))
        return response
    }

    /** An answer for a pairing that has since been replaced says nothing about this one. */
    private fun note(device: String, answer: ServerAnswer) {
        if (device != deviceId()) return
        when (answer) {
            ServerAnswer.EXPIRED -> pause(PauseReason.SIGN_IN)
            ServerAnswer.ORG_INACTIVE -> pause(PauseReason.ORG_INACTIVE)
            ServerAnswer.REVOKED -> pause(PauseReason.REVOKED)
            // Only a hint: any proxy can say 200. The confirmation is a probe with a known body.
            ServerAnswer.VALID -> if (confirmationDue()) recheckAsync()
            // An open screen may have outlived the limit meanwhile.
            ServerAnswer.UNCLEAR -> isPaused
            ServerAnswer.NEUTRAL -> Unit
        }
    }

    /** Only a recheck ends or changes a pause: this answer may be older than the one behind it. But
     *  it may also be newer than a recheck under way, which then can't end the pause. */
    private fun pause(reason: PauseReason) {
        val begins = synchronized(writes) {
            refusals++
            (state.value.pause == null).also { if (it) save(state.value.copy(pause = reason)) }
        }
        if (begins) onPaused()
        recheckAsync()
    }

    private fun confirmationDue(afterMs: Long = CONFIRM_EVERY_MS, selfHosted: Boolean = false): Boolean {
        if (!selfHosted && !hosted()) return false
        return !state.value.confirmedWithin(afterMs, clock()) && !askedLately()
    }

    private fun askedLately(): Boolean {
        val lastAsked = askedAtMs ?: return false
        return clock().elapsedMs - lastAsked < ASK_AGAIN_MS
    }

    /** For a push during a pause: the server is likely back, but many can come at once. */
    fun recheckOnPush() {
        startRecheck { !askedLately() }
    }

    /** One recheck runs and at most one waits, however often this is called. */
    fun recheckAsync() = startRecheck { true }

    private fun startRecheck(wanted: () -> Boolean) {
        synchronized(writes) {
            if (waiting || !wanted()) return
            waiting = true
        }
        scope.launch {
            try {
                rechecks.withLock { recheckLocked(CONFIRM_EVERY_MS, waited = true) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                android.util.Log.e("AccountAccess", "Could not recheck access", e)
            }
        }
    }

    /** While paused, or when a hosted account's confirmation is due: asks two different endpoints,
     *  then confirms, pauses, or ends a revoked account. */
    suspend fun recheck(confirmAfterMs: Long = CONFIRM_EVERY_MS): Unit = rechecks.withLock { recheckLocked(confirmAfterMs) }

    /** At the start and on each return to the app, for self-hosted accounts too: with push on, no other
     *  request may go out for hours that would learn of a removal. */
    suspend fun recheckOnReturn() {
        val thisReturn = timesLeft.get()
        try {
            rechecks.withLock {
                recheckLocked(if (hosted()) CONFIRM_EVERY_MS else ASK_SELF_HOSTED_MS, selfHosted = true)
            }
        } finally {
            answeredReturn.value = thisReturn
        }
    }

    /** The app went to the background: the next return waits for an answer of its own. */
    fun onLeft() {
        timesLeft.incrementAndGet()
    }

    /** Whether a screen must stay covered: the app was just opened, the last confirmation of its hosted
     *  account is older than [CONFIRM_EVERY_MS], and [recheckOnReturn] has no answer yet. Not while paused;
     *  [isPaused] covers the screen then. */
    val awaitsReturn: Boolean
        get() = answeredReturn.value != timesLeft.get() && state.value.pause == null && hosted() &&
            !state.value.confirmedWithin(CONFIRM_EVERY_MS, clock())

    /** Until [awaitsReturn] is over, by an answer of any kind, a failure or [returnCoverMs]. */
    suspend fun awaitReturn() {
        val thisReturn = timesLeft.get()
        val inTime = withTimeoutOrNull(returnCoverMs) { merge(answeredReturn, state).first { !awaitsReturn } }
        // For the screens opened after this one too.
        if (inTime == null) answeredReturn.value = thisReturn
    }

    /** [waited]: this is the one that was [waiting]. The next may wait only once this one's time is
     *  noted, or every push that comes in at this moment would ask again. */
    private suspend fun recheckLocked(confirmAfterMs: Long, waited: Boolean = false, selfHosted: Boolean = false) {
        var asked: PairingData? = null
        var askedAt = clock()
        var refusalsBefore = 0
        var missed = false
        try {
            val due = isPaused || confirmationDue(confirmAfterMs, selfHosted)
            if (due) asked = credentials()?.takeIf { it.hasCredential() }
            missed = !due
        } finally {
            synchronized(writes) {
                if (waited) waiting = false
                refusalsBefore = refusals
                askedAt = clock()
                if (asked != null) askedAtMs = askedAt.elapsedMs
                // A refusal that came in just now found this one waiting and asked for no other.
                missed = missed && state.value.pause != null
            }
        }
        if (missed) recheckAsync()
        if (asked == null) return
        val answers = PROBES.map { probe ->
            // One such answer pauses at once: the other may take longer than [awaitReturn] waits.
            probe(asked, probe).also { if (it == ServerAnswer.REVOKED && isStored(asked)) keepPaused(PauseReason.REVOKED) }
        }
        // The device was paired again, or locked, while the answers were on their way.
        if (!isStored(asked)) return
        val pause = state.value.pause
        when {
            answers.all { it == ServerAnswer.REVOKED } -> {
                // Closed and hidden before anything is deleted, and still so if the deletion is cut
                // short. Hidden again: another thread may have saved a pause and not hidden anything yet.
                synchronized(writes) { save(state.value.copy(pause = PauseReason.REVOKED)) }
                onPaused()
                endAccount(asked)
                // The device was paired again after all: that credential has its own answer coming.
                val left = credentials()
                if (left != null && (left.deviceId != asked.deviceId || left.deviceSecret != asked.deviceSecret)) recheckAsync()
            }
            ServerAnswer.REVOKED in answers -> keepPaused(PauseReason.REVOKED)
            ServerAnswer.EXPIRED in answers -> keepPaused(PauseReason.SIGN_IN)
            ServerAnswer.ORG_INACTIVE in answers -> keepPaused(PauseReason.ORG_INACTIVE)
            // Lifting a pause the server reported takes a clear answer from both. A refusal that came
            // in meanwhile is newer than these answers; it has asked for a recheck of its own.
            ServerAnswer.VALID in answers &&
                (pause == null || pause == PauseReason.OUTAGE || ServerAnswer.UNCLEAR !in answers) ->
                synchronized(writes) { if (refusals == refusalsBefore) save(AccessState(askedAt)) }
            else -> Unit
        }
    }

    private suspend fun isStored(asked: PairingData): Boolean =
        credentials()?.let { it.deviceId == asked.deviceId && it.deviceSecret == asked.deviceSecret } == true

    /** Saves even an unchanged reason, so a pause the disk refused earlier is written now. */
    private fun keepPaused(reason: PauseReason) {
        val opened = synchronized(writes) {
            state.value.also { save(it.copy(pause = reason)) }.pause == null
        }
        if (opened) onPaused()
    }

    private suspend fun probe(pairing: PairingData, probe: Probe): ServerAnswer = withContext(Dispatchers.IO) {
        val url = pairingEndpoint(pairing.serverUrl, probe.path) ?: return@withContext ServerAnswer.UNCLEAR
        val request = Request.Builder().url(url).get()
            .pairingAuthHeaders(pairing.deviceId.orEmpty(), pairing.deviceSecret.orEmpty())
            .tag(AccessProbe::class.java, AccessProbe)
            .build()
        try {
            calls().newCall(request).execute().use { response ->
                if (response.code != 200) {
                    val answer = answerOf(response)
                    val refusesEveryDevice = probe.olderServersRefuse && response.code == 401 && answer == ServerAnswer.UNCLEAR
                    return@use when {
                        refusesEveryDevice -> ServerAnswer.NEUTRAL
                        // Any server that reports a pause has both routes, so a missing one is no answer about access.
                        answer == ServerAnswer.NEUTRAL && response.code != 403 -> ServerAnswer.UNCLEAR
                        else -> answer
                    }
                }
                val body = jsonObject(response.body.string())
                if (body != null && probe.recognises(body)) ServerAnswer.VALID else ServerAnswer.UNCLEAR
            }
        } catch (_: IOException) {
            ServerAnswer.UNCLEAR
        }
    }

    private fun PairingData.hasCredential() = !deviceId.isNullOrBlank() && !deviceSecret.isNullOrBlank()

    private class Probe(
        val path: String,
        /** An older server answers a plain 401 to every paired device here, so it says nothing. */
        val olderServersRefuse: Boolean = false,
        val recognises: (JsonObject) -> Boolean,
    )

    companion object {
        const val OUTAGE_LIMIT_MS = 24 * 60 * 60 * 1000L

        /** How often a hosted account is confirmed while in use. */
        internal const val CONFIRM_EVERY_MS = 5 * 60 * 1000L

        /** The same for a phone that lies unused: often enough that it opens unlocked. */
        internal const val CONFIRM_IDLE_MS = 60 * 60 * 1000L

        /** How often a self-hosted account is asked about on a return to the app. */
        internal const val ASK_SELF_HOSTED_MS = 15 * 60 * 1000L

        /** The least time between two unasked-for confirmations, so a failing one is no burden. */
        internal const val ASK_AGAIN_MS = 60 * 1000L

        /** Two routes with their own handlers and access checks; both only read. */
        private val PROBES = listOf(
            Probe("/api/notifications/native/pull") {
                (it["cursor"] as? JsonPrimitive)?.longOrNull != null && it["notifications"] is JsonArray
            },
            Probe("/api/settings/mail", olderServersRefuse = true) { (it["conversations"] as? JsonPrimitive)?.booleanOrNull != null },
        )

        /** Registration and sign-in are the way out of a pause. Sign-in approvals guard the account
         *  itself, and show no mail. */
        private fun worksWhilePaused(request: Request): Boolean {
            val path = request.url.encodedPath
            return "/api/auth/" in path || "/api/mfa/" in path ||
                ("/api/notifications/native/" in path && !path.endsWith("/pull"))
        }

        internal fun answerOf(response: Response): ServerAnswer = when (response.code) {
            in 200..299 -> if (response.isWebPage()) ServerAnswer.UNCLEAR else ServerAnswer.VALID
            // Only these codes speak about access. Any other 401 may be a proxy, a fault or a
            // route's own rule, and is no reason to believe the device was removed.
            401 -> when (response.errorCode()) {
                "device_revoked" -> ServerAnswer.REVOKED
                "session_expired" -> ServerAnswer.EXPIRED
                else -> ServerAnswer.UNCLEAR
            }
            // With a code of its own it is an answer about the request (encryption setup owed).
            403 -> when (response.errorCode()) {
                null -> ServerAnswer.UNCLEAR
                "org_not_active" -> ServerAnswer.ORG_INACTIVE
                else -> ServerAnswer.NEUTRAL
            }
            408, 429, in 300..399, in 500..599 -> ServerAnswer.UNCLEAR
            else -> ServerAnswer.NEUTRAL
        }

        /** Every route answers JSON or an attachment, so a bare page is something in between. */
        private fun Response.isWebPage(): Boolean =
            body.contentType()?.subtype == "html" && header("Content-Disposition") == null

        private fun Response.errorCode(): String? {
            val fields = runCatching { peekBody(4096).string() }.getOrNull()?.let(::jsonObject) ?: return null
            return ((fields["code"] ?: fields["error"]) as? JsonPrimitive)?.contentOrNull
        }

        private fun jsonObject(text: String): JsonObject? =
            runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull()
    }
}
