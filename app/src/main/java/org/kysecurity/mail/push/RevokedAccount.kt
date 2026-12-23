package org.kysecurity.mail.push

import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import okhttp3.Call
import okhttp3.Request
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.executeSync
import org.kysecurity.mail.pairingAuthHeaders

private const val MAX_ANSWER_BYTES = 4L * 1024
private const val ASK_EVERY_MS = 15 * 60 * 1000L

/** Only the server's own code counts. A 401 without it, or with any other, says nothing about the account. */
internal fun saysDeviceRevoked(status: Int, body: String): Boolean = status == 401 && runCatching {
    val code = Json.parseToJsonElement(body).jsonObject["code"] as? JsonPrimitive
    code != null && code.isString && code.content == "device_revoked"
}.getOrDefault(false)

/**
 * The one place that deletes an account because of what a server answered. One answer is never
 * enough: both [ENDPOINTS] must say `401 device_revoked` for the credentials this phone has now.
 * Everything else, also no answer, keeps mail, contacts and keys.
 */
class RevokedAccount(
    private val callFactory: Call.Factory,
    private val currentPairing: suspend () -> PairingData?,
    /** Runs a block with no registration in flight ([PushSyncCoordinator.withRegistrationsHeld]). */
    private val held: suspend (suspend () -> Boolean) -> Boolean,
    /** Every screen of the account goes, whoever asked: it still shows mail, contacts or a draft. */
    private val closeScreens: suspend () -> Unit,
    /** Runs its argument once the deletion is certain and before anything is deleted. */
    private val unpair: suspend (begun: suspend () -> Unit) -> UnpairOutcome,
    /** For what [unpair] could not delete: the next account must not find it. True when all of it is gone;
     *  otherwise the next start tries again, and no account is paired before that. */
    private val wipe: suspend () -> Boolean,
    private val tellPerson: (allDeleted: Boolean) -> Unit,
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
) {
    private val asking = Mutex()

    /** The device ID and secret the server last accepted, and when. Guarded by [asking]. */
    private var accepted: Pair<Pair<String?, String?>, Long>? = null

    /**
     * Asks by itself whether this phone was removed: with push on, no other request may go out for
     * hours. Called at the start and on every return to the app; does nothing within 15 minutes of an
     * answer that all is well. Without a clear answer nothing happens, and the next call asks again.
     */
    suspend fun ask() = asking.withLock {
        val session = ProcessState.generation()
        val pairing = currentPairing() ?: return@withLock
        val credential = pairing.deviceId to pairing.deviceSecret
        if (accepted?.let { (who, at) -> who == credential && elapsedMs() - at in 0 until ASK_EVERY_MS } == true) return@withLock
        accepted = null
        when (answerOf(ENDPOINTS.last(), pairing)) {
            Answer.ACCEPTED -> accepted = credential to elapsedMs()
            Answer.REMOVED -> eraseIfRevoked(pairing, session)
            Answer.OTHER -> Unit
        }
    }

    /** True once the account of [pairing] is gone. [session] is [ProcessState.generation] from before the first answer. */
    suspend fun eraseIfRevoked(pairing: PairingData, session: Long): Boolean {
        if (!ENDPOINTS.all { answerOf(it, pairing) == Answer.REMOVED }) return false
        // Leaving the screen, or the unpair ending the worker that asked, must not stop it halfway.
        return withContext(NonCancellable) {
            held {
                val now = currentPairing()
                if (!ProcessState.isCurrent(session) || now?.deviceId != pairing.deviceId || now?.deviceSecret != pairing.deviceSecret) {
                    return@held false
                }
                val outcome = unpair(closeScreens)
                if (outcome === UnpairOutcome.NotStarted) return@held false
                val allDeleted = !outcome.cleanupIncomplete || runCatching { wipe() }
                    .onFailure { android.util.Log.e("RevokedAccount", "The wipe did not finish", it) }
                    .getOrDefault(false)
                closeScreens() // one that was opened meanwhile
                tellPerson(allDeleted)
                true
            }
        }
    }

    private enum class Answer { ACCEPTED, REMOVED, OTHER }

    private suspend fun answerOf(path: String, pairing: PairingData): Answer {
        val url = pairingEndpoint(pairing.serverUrl, path) ?: return Answer.OTHER
        val request = Request.Builder().url(url).get()
            .pairingAuthHeaders(pairing.deviceId ?: return Answer.OTHER, pairing.deviceSecret ?: return Answer.OTHER)
            .build()
        return withContext(Dispatchers.IO) {
            callFactory.executeSync(request) { response ->
                when {
                    response.request.url != url -> Answer.OTHER
                    response.isSuccessful -> Answer.ACCEPTED
                    saysDeviceRevoked(response.code, response.peekBody(MAX_ANSWER_BYTES).string()) -> Answer.REMOVED
                    else -> Answer.OTHER
                }
            }
        }.getOrDefault(Answer.OTHER)
    }

    internal companion object {
        val ENDPOINTS = listOf("/api/pgp/bootstrap", "/api/client/version")
    }
}
