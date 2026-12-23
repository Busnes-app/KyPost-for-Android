package org.kysecurity.mail.push

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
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
    private val unpair: suspend () -> UnpairOutcome,
    /** For what [unpair] could not delete: the next account must not find it. */
    private val wipe: suspend () -> Unit,
    private val tellPerson: () -> Unit,
) {
    /** True once the account of [pairing] is gone. [session] is [ProcessState.generation] from before the first answer. */
    suspend fun eraseIfRevoked(pairing: PairingData, session: Long): Boolean {
        if (!ENDPOINTS.all { isRefusedBy(it, pairing) }) return false
        // Leaving the screen, or the unpair ending the worker that asked, must not stop it halfway.
        return withContext(NonCancellable) {
            held {
                val now = currentPairing()
                if (!ProcessState.isCurrent(session) || now?.deviceId != pairing.deviceId || now?.deviceSecret != pairing.deviceSecret) {
                    return@held false
                }
                val outcome = unpair()
                if (outcome === UnpairOutcome.NotStarted) return@held false
                if (outcome.cleanupIncomplete) wipe()
                tellPerson()
                true
            }
        }
    }

    private suspend fun isRefusedBy(path: String, pairing: PairingData): Boolean {
        val url = pairingEndpoint(pairing.serverUrl, path) ?: return false
        val request = Request.Builder().url(url).get()
            .pairingAuthHeaders(pairing.deviceId ?: return false, pairing.deviceSecret ?: return false)
            .build()
        return withContext(Dispatchers.IO) {
            callFactory.executeSync(request) { response ->
                response.request.url == url && saysDeviceRevoked(response.code, response.peekBody(MAX_ANSWER_BYTES).string())
            }
        }.getOrDefault(false)
    }

    internal companion object {
        val ENDPOINTS = listOf("/api/pgp/bootstrap", "/api/client/version")
    }
}
