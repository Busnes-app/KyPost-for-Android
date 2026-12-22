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
    /** No usable answer from the server for [AccountAccess.OUTAGE_LIMIT_MS]. */
    OUTAGE,

    /** The server says this device's sign-in has expired. */
    SIGN_IN,

    /** One endpoint says this device was removed. Not acted on until a second one agrees. */
    REVOKED,
}

/** [failingSinceEpochMs] is the first unusable answer since the last good one. */
data class AccessState(val failingSinceEpochMs: Long? = null, val pause: PauseReason? = null)

/** What one answer says about this device's access. */
internal enum class ServerAnswer {
    VALID, EXPIRED, REVOKED,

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
 *  endpoints, both asked afresh, answer that the device was revoked. */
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
    private val clock: () -> Long = System::currentTimeMillis,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) : Interceptor {
    private val writes = Any()
    private val rechecks = Mutex()

    val isPaused: Boolean get() = state.value.pause != null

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
        if (answer == ServerAnswer.NEUTRAL || device != deviceId()) return
        val paused = synchronized(writes) {
            val current = state.value
            // Only a recheck ends a pause: this answer may be older than the one that caused it.
            if (current.pause != null) return
            val next = when (answer) {
                ServerAnswer.VALID -> AccessState()
                ServerAnswer.EXPIRED -> current.copy(pause = PauseReason.SIGN_IN)
                ServerAnswer.REVOKED -> current.copy(pause = PauseReason.REVOKED)
                else -> current.afterFailure(clock())
            }
            if (next != current) save(next)
            next.pause != null
        }
        if (paused) {
            onPaused()
            recheckAsync()
        }
    }

    fun recheckAsync() {
        if (!isPaused) return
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

    /** Asks two different endpoints, then resumes, stays paused, or ends a revoked account. */
    suspend fun recheck(): Unit = rechecks.withLock {
        if (!isPaused) return
        val asked = credentials()?.takeIf { it.hasCredential() } ?: return
        val answers = PROBES.map { probe(asked, it) }
        // The device was paired again, or locked, while the answers were on their way.
        val now = credentials() ?: return
        if (now.deviceId != asked.deviceId || now.deviceSecret != asked.deviceSecret) return
        when {
            answers.all { it == ServerAnswer.REVOKED } -> endAccount(asked)
            ServerAnswer.REVOKED in answers -> update(AccessState(pause = PauseReason.REVOKED))
            ServerAnswer.EXPIRED in answers -> update(AccessState(pause = PauseReason.SIGN_IN))
            // An older server refuses paired devices on the settings route, so one good answer ends
            // an outage. Lifting a reported expiry or revocation takes a clear answer from both.
            ServerAnswer.VALID in answers &&
                (state.value.pause == PauseReason.OUTAGE || ServerAnswer.UNCLEAR !in answers) -> update(AccessState())
            else -> Unit
        }
    }

    private fun update(next: AccessState) = synchronized(writes) {
        if (next != state.value) save(next)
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

        internal fun AccessState.afterFailure(now: Long): AccessState {
            // A clock set back would otherwise stretch the limit; one set forward pauses early,
            // which the next answer undoes.
            val since = failingSinceEpochMs?.takeIf { it <= now } ?: now
            return AccessState(since, PauseReason.OUTAGE.takeIf { now - since >= OUTAGE_LIMIT_MS })
        }

        internal fun answerOf(response: Response): ServerAnswer = when (response.code) {
            in 200..299 -> if (response.isWebPage()) ServerAnswer.UNCLEAR else ServerAnswer.VALID
            // Only these two codes speak about access. Any other 401 may be a proxy, a fault or a
            // route's own rule, and is no reason to believe the device was removed.
            401 -> when (response.errorCode()) {
                "device_revoked" -> ServerAnswer.REVOKED
                "session_expired" -> ServerAnswer.EXPIRED
                else -> ServerAnswer.UNCLEAR
            }
            // With a code of its own it is an answer about the request (encryption setup owed).
            403 -> if (response.errorCode() != null) ServerAnswer.NEUTRAL else ServerAnswer.UNCLEAR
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
