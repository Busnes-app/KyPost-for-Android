package org.kysecurity.mail.push

import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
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
    /** The hosted server has not confirmed this device for [AccountAccess.OUTAGE_LIMIT_MS]. */
    OUTAGE,

    /** The server says this device's sign-in has expired. */
    SIGN_IN,

    /** The server says the account's organization is not active. It may be again. */
    ORG_INACTIVE,

    /** One endpoint says this device was removed. Not acted on until a second one agrees. */
    REVOKED,
}

/** [confirmed] is when the server last confirmed this device, or when the count began. [seenWallMs]
 *  is the latest wall clock seen: after a restart, an earlier one was set back. */
data class AccessState(val confirmed: PhoneTime? = null, val seenWallMs: Long = 0L, val pause: PauseReason? = null) {
    constructor(confirmedNow: PhoneTime) : this(confirmedNow, confirmedNow.wallMs)

    /** Until the phone restarts, setting its clock changes nothing. After that only the wall clock
     *  is left. Without a boot count on either side nothing can be said: false. */
    internal fun confirmedWithin(limitMs: Long, now: PhoneTime): Boolean {
        val then = confirmed ?: return false
        return when {
            now.boot == then.boot -> now.elapsedMs - then.elapsedMs in 0 until limitMs
            now.boot < 0 || then.boot < 0 -> false
            else -> now.wallMs >= seenWallMs && now.wallMs - then.wallMs in 0 until limitMs
        }
    }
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
 *  A hosted account also needs the server's confirmation once in [OUTAGE_LIMIT_MS]. That is
 *  counted on the phone's own clocks whenever [isPaused] is read, so it needs no request to fail. */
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

    /** When [recheck] last asked, on [PhoneTime.elapsedMs]. */
    @Volatile
    private var askedAtMs: Long? = null

    /** Whether nothing of the account may be shown now. Reading it is what ends an overdue
     *  confirmation, so ask this and not [state] before showing anything. */
    val isPaused: Boolean
        get() {
            if (state.value.pause != null) return true
            if (!hosted()) return false
            val now = clock()
            synchronized(writes) {
                val current = state.value
                if (current.pause != null) return true
                val next = when {
                    current.confirmed == null -> AccessState(now)
                    !current.confirmedWithin(OUTAGE_LIMIT_MS, now) -> current.copy(pause = PauseReason.OUTAGE)
                    now.wallMs - current.seenWallMs >= CONFIRM_EVERY_MS -> current.copy(seenWallMs = now.wallMs)
                    else -> return false
                }
                save(next)
                if (next.pause == null) return false
            }
            onPaused()
            recheckAsync()
            return true
        }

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

    /** Only a recheck ends or changes a pause: this answer may be older than the one behind it. */
    private fun pause(reason: PauseReason) {
        synchronized(writes) {
            if (state.value.pause != null) return
            save(state.value.copy(pause = reason))
        }
        onPaused()
        recheckAsync()
    }

    private fun confirmationDue(afterMs: Long = CONFIRM_EVERY_MS): Boolean {
        if (!hosted()) return false
        val now = clock()
        val lastAsked = askedAtMs
        return !state.value.confirmedWithin(afterMs, now) &&
            (lastAsked == null || now.elapsedMs - lastAsked >= ASK_AGAIN_MS)
    }

    fun recheckAsync() {
        scope.launch {
            try {
                recheck()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                android.util.Log.e("AccountAccess", "Could not recheck access", e)
            }
        }
    }

    /** While paused, or when a hosted account's confirmation is due: asks two different endpoints,
     *  then confirms, pauses, or ends a revoked account. */
    suspend fun recheck(confirmAfterMs: Long = CONFIRM_EVERY_MS): Unit = rechecks.withLock {
        if (!isPaused && !confirmationDue(confirmAfterMs)) return
        val asked = credentials()?.takeIf { it.hasCredential() } ?: return
        val askedAt = clock()
        askedAtMs = askedAt.elapsedMs
        val answers = PROBES.map { probe(asked, it) }
        // The device was paired again, or locked, while the answers were on their way.
        val now = credentials() ?: return
        if (now.deviceId != asked.deviceId || now.deviceSecret != asked.deviceSecret) return
        val pause = state.value.pause
        when {
            answers.all { it == ServerAnswer.REVOKED } -> endAccount(asked)
            ServerAnswer.REVOKED in answers -> keepPaused(PauseReason.REVOKED)
            ServerAnswer.EXPIRED in answers -> keepPaused(PauseReason.SIGN_IN)
            ServerAnswer.ORG_INACTIVE in answers -> keepPaused(PauseReason.ORG_INACTIVE)
            // An older server refuses paired devices on the settings route, so one good answer is
            // enough here. Lifting a pause the server reported takes a clear answer from both.
            ServerAnswer.VALID in answers &&
                (pause == null || pause == PauseReason.OUTAGE || ServerAnswer.UNCLEAR !in answers) ->
                synchronized(writes) { save(AccessState(askedAt)) }
            else -> Unit
        }
    }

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
                if (response.code != 200) return@use answerOf(response)
                val body = jsonObject(response.body.string())
                if (body != null && probe.recognises(body)) ServerAnswer.VALID else ServerAnswer.UNCLEAR
            }
        } catch (_: IOException) {
            ServerAnswer.UNCLEAR
        }
    }

    private fun PairingData.hasCredential() = !deviceId.isNullOrBlank() && !deviceSecret.isNullOrBlank()

    private class Probe(val path: String, val recognises: (JsonObject) -> Boolean)

    companion object {
        const val OUTAGE_LIMIT_MS = 24 * 60 * 60 * 1000L

        /** How often a hosted account is confirmed, and its clock written, while in use. */
        internal const val CONFIRM_EVERY_MS = 5 * 60 * 1000L

        /** The same for a phone that lies unused: often enough that it opens unlocked. */
        internal const val CONFIRM_IDLE_MS = 60 * 60 * 1000L

        /** The least time between two unasked-for confirmations, so a failing one is no burden. */
        internal const val ASK_AGAIN_MS = 60 * 1000L

        /** Two routes with their own handlers and access checks; both only read. */
        private val PROBES = listOf(
            Probe("/api/notifications/native/pull") {
                (it["cursor"] as? JsonPrimitive)?.longOrNull != null && it["notifications"] is JsonArray
            },
            Probe("/api/settings/mail") { (it["conversations"] as? JsonPrimitive)?.booleanOrNull != null },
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
