package org.kysecurity.mail.pgp

import org.kysecurity.mail.executeSync
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.push.pairingEndpoint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

private val JSON_MEDIA_TYPE = "application/json".toMediaType()

/** The OpenPGP formats this build reads. Sent on every key and state write: the server reads an
 *  omitted list as `["v4"]`, so one write without it downgrades the device and blocks the v6 switch. */
internal val OPENPGP_CAPABILITIES = listOf("v4", "v6", "rfc9980")

@Serializable
private data class PublishEnrollmentKeyRequest(
    @SerialName("publicKey") val publicKey: String,
    @SerialName("envelopeVersions") val envelopeVersions: List<Int>,
    @SerialName("openpgp") val openpgp: List<String>,
)

/** The three metadata fields go together: absent for the legacy boolean, all present for a
 *  keyring acknowledgement. The server answers 400 to any other combination. [openpgp] has no
 *  default on purpose: `Json` drops default values, which would silently omit it. */
@Serializable
private data class EnrollmentStateRequest(
    @SerialName("encryptionEnrolled") val encryptionEnrolled: Boolean,
    @SerialName("envelopeVersion") val envelopeVersion: Int? = null,
    @SerialName("materialGeneration") val materialGeneration: Long? = null,
    @SerialName("fingerprint") val fingerprint: String? = null,
    @SerialName("openpgp") val openpgp: List<String>,
)

@Serializable
private data class KeyringStateDto(
    @SerialName("primaryFingerprints") val primaryFingerprints: List<String> = emptyList(),
    @SerialName("keyFingerprints") val keyFingerprints: List<String> = emptyList(),
)

@Serializable
private data class DeviceEnvelopeResponse(
    @SerialName("envelope") val envelope: String? = null,
    /** Absent from servers before KyPost-Server #210; an envelope without it is refused. */
    @SerialName("version") val version: Int? = null,
    @SerialName("fingerprint") val fingerprint: String? = null,
    @SerialName("materialGeneration") val materialGeneration: Long? = null,
    @SerialName("keyring") val keyring: KeyringStateDto? = null,
)

@Serializable
private data class ConflictResponse(
    @SerialName("materialGeneration") val materialGeneration: Long? = null,
    /** The account has a keyring, and the claim was for the one key it had before. */
    @SerialName("generationRequired") val generationRequired: Boolean = false,
)

/** What the server recorded when it delivered the envelope; the ring that opens must match it. */
internal data class DeliveryMetadata(
    val version: Int,
    val fingerprint: String,
    /** Null on a legacy account, where the server omits the field. */
    val materialGeneration: Long?,
    val primaryFingerprints: List<String>?,
    val keyFingerprints: List<String>?,
)

/** What this device tells the server it holds. */
internal sealed class EnrollmentReport {
    /** Clears the marker and the server's delivery record: a fresh delivery is needed afterwards. */
    object NotEnrolled : EnrollmentReport()

    /** The bare boolean, for a one-key (v4) delivery. A converted account refuses it. */
    object Legacy : EnrollmentReport()

    /** Confirms the keyring delivery the server recorded for this device, and nothing else. The
     *  server matches [envelopeVersion] against the version it delivered: 5, or 3 restated from a
     *  record stored before v5 existed. */
    data class Keyring(val materialGeneration: Long, val fingerprint: String, val envelopeVersion: Int) : EnrollmentReport()
}

internal sealed class EnrollmentCallResult {
    object Ok : EnrollmentCallResult()
    /** [delivery] is null when the reply does not name the recorded delivery; the ceremony refuses it. */
    data class Envelope(val envelope: String, val delivery: DeliveryMetadata?) : EnrollmentCallResult()

    /** 409: the server compared the claim with its own record and refused. Never retried.
     *  [materialGeneration] is the account's current one, null when the reply doesn't say. */
    data class Conflict(val materialGeneration: Long? = null, val generationRequired: Boolean = false) : EnrollmentCallResult()
    /** 404 covers both "never sealed" and "expired" — indistinguishable by design, and both mean
     *  re-run the ceremony. One result so a caller cannot accidentally split them. */
    object NotFound : EnrollmentCallResult()
    object Unauthorized : EnrollmentCallResult()
    data class RateLimited(val retryAfterSeconds: Long?) : EnrollmentCallResult()
    data class Failed(val message: String) : EnrollmentCallResult()
}

/** The three device-authenticated enrollment calls. Endpoints come from the paired origin only. */
internal class EnrollmentClients(
    // Injected Call.Factory; see PairingAuthHeaders.kt for why every credentialed client takes one.
    private val callFactory: Call.Factory,
    private val json: Json = Json { ignoreUnknownKeys = true },
    /** A state report holds up a setup until it has an answer, and a socket read can't be cancelled. OkHttp's
     *  own limits are per read, so a server that sends a little at a time would never end one. */
    private val stateTimeoutMillis: Long = 30_000,
) {

    suspend fun publishKey(
        serverUrl: String,
        deviceId: String,
        deviceSecret: String,
        encodedPublicKey: String,
    ): EnrollmentCallResult {
        val key = strictBase64(encodedPublicKey)
            ?: return EnrollmentCallResult.Failed("Invalid enrollment public key")
        val versions = enrollmentVersions(key)
        if (versions.isEmpty()) return EnrollmentCallResult.Failed("Unsupported enrollment public key")
        val body = json.encodeToString(PublishEnrollmentKeyRequest(encodedPublicKey, versions, OPENPGP_CAPABILITIES))
        return call(serverUrl, "/api/pgp/device/enrollment-key", deviceId, deviceSecret, body) {
            EnrollmentCallResult.Ok
        }
    }

    suspend fun fetchEnvelope(
        serverUrl: String,
        deviceId: String,
        deviceSecret: String,
    ): EnrollmentCallResult =
        // No slot parameter: the server builds it from the verified credential, and a test there
        // asserts a ?slot= query is ignored so the route cannot quietly grow one.
        call(serverUrl, "/api/pgp/device/envelope", deviceId, deviceSecret, body = null) { raw ->
            val parsed = runCatching { json.decodeFromString<DeviceEnvelopeResponse>(raw) }.getOrNull()
            val envelope = parsed?.envelope
            when {
                parsed == null || envelope.isNullOrBlank() -> EnrollmentCallResult.Failed("Malformed envelope response")
                parsed.version == null || parsed.fingerprint == null -> EnrollmentCallResult.Envelope(envelope, null)
                else -> EnrollmentCallResult.Envelope(
                    envelope,
                    DeliveryMetadata(
                        version = parsed.version,
                        fingerprint = parsed.fingerprint,
                        materialGeneration = parsed.materialGeneration,
                        primaryFingerprints = parsed.keyring?.primaryFingerprints,
                        keyFingerprints = parsed.keyring?.keyFingerprints,
                    ),
                )
            }
        }

    suspend fun reportState(
        serverUrl: String,
        deviceId: String,
        deviceSecret: String,
        report: EnrollmentReport,
    ): EnrollmentCallResult {
        // Always written explicitly. This route requires the field — unlike the tri-state pointer
        // on registration, an absent value here is a 400, not "no opinion".
        val request = when (report) {
            EnrollmentReport.NotEnrolled -> EnrollmentStateRequest(false, openpgp = OPENPGP_CAPABILITIES)
            EnrollmentReport.Legacy -> EnrollmentStateRequest(true, openpgp = OPENPGP_CAPABILITIES)
            is EnrollmentReport.Keyring -> EnrollmentStateRequest(
                true, report.envelopeVersion, report.materialGeneration, report.fingerprint, OPENPGP_CAPABILITIES,
            )
        }
        val body = json.encodeToString(request)
        return call(serverUrl, "/api/pgp/device/enrollment-state", deviceId, deviceSecret, body, stateTimeoutMillis) {
            EnrollmentCallResult.Ok
        }
    }

    private suspend fun call(
        serverUrl: String,
        path: String,
        deviceId: String,
        deviceSecret: String,
        body: String?,
        timeoutMillis: Long? = null,
        onSuccess: (String) -> EnrollmentCallResult,
    ): EnrollmentCallResult {
        val url = pairingEndpoint(serverUrl, path)
            ?: return EnrollmentCallResult.Failed("Server URL is not valid")
        val request = Request.Builder()
            .url(url)
            .apply { if (body == null) get() else post(body.toRequestBody(JSON_MEDIA_TYPE)) }
            .pairingAuthHeaders(deviceId, deviceSecret)
            .build()

        val result = withContext(Dispatchers.IO) {
            val calls = Call.Factory { r ->
                callFactory.newCall(r).also { if (timeoutMillis != null) it.timeout().timeout(timeoutMillis, TimeUnit.MILLISECONDS) }
            }
            calls.executeSync(request) { response ->
                Triple(response.code, response.body.string(), response.header("Retry-After"))
            }
        }
        val (code, raw, retryAfter) = result.getOrNull()
            ?: return EnrollmentCallResult.Failed(result.exceptionOrNull()?.message ?: "Request failed")

        return when (code) {
            200 -> onSuccess(raw)
            401 -> EnrollmentCallResult.Unauthorized
            404 -> EnrollmentCallResult.NotFound
            409 -> runCatching { json.decodeFromString<ConflictResponse>(raw) }.getOrDefault(ConflictResponse())
                .let { EnrollmentCallResult.Conflict(it.materialGeneration, it.generationRequired) }
            429 -> EnrollmentCallResult.RateLimited(retryAfter?.toLongOrNull())
            else -> EnrollmentCallResult.Failed("Request failed ($code)")
        }
    }
}
