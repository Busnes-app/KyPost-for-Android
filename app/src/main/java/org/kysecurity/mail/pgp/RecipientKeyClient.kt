package org.kysecurity.mail.pgp

import org.kysecurity.mail.executeSync
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.push.pairingEndpoint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

private val JSON_MEDIA_TYPE = "application/json".toMediaType()

/** [Failed] never means "everyone has a key" — a failed lookup is not `Success(emptyList())`. */
sealed class RecipientKeyResult {
    /** A lower bound from contacts only — the send path also runs WKD/keyserver. Never promise. */
    data class Success(
        val keyless: List<String>,
        /** Have a key on a hosted server, which takes mail to them only encrypted to it. */
        val mustEncrypt: List<String> = emptyList(),
        /** On that server without a key this app can use, while it takes nothing readable for them. */
        val refused: List<String> = emptyList(),
        /** Have a key, but the server doesn't count them among its own addresses. */
        val outsideWithKey: List<String> = emptyList(),
        /** Asked about, but not in the answer. */
        val unanswered: List<String> = emptyList(),
    ) : RecipientKeyResult()

    data class Failed(val message: String) : RecipientKeyResult()

    /** 429 `key_lookup_limit`: too many new addresses today. */
    object LookupLimit : RecipientKeyResult()

    /** 413: more addresses than one request takes. */
    object TooMany : RecipientKeyResult()
}

@Serializable
private data class RecipientCheckRequestDto(val addresses: List<String>, val sign: Boolean, val acceptsV6: Boolean)

/** `revoked`/`expired`/`tier` are parsed but unused — do not re-derive keyless from them. */
@Serializable
private data class RecipientKeyStatusDto(
    val address: String = "",
    val hasKey: Boolean = false,
    val revoked: Boolean = false,
    val expired: Boolean = false,
    val tier: String = "",
    /** On the server's own domains; its answer is final, not a lower bound. */
    val hosted: Boolean = false,
)

@Serializable
private data class RecipientCheckResponseDto(
    val results: List<RecipientKeyStatusDto> = emptyList(),
    /** The server refuses anything readable to a [RecipientKeyStatusDto.hosted] address. */
    val encryptedOnly: Boolean = false,
)

/** True for the 429 that counts new addresses. Any other 429 is the lockout after bad credentials. */
internal fun isKeyLookupLimit(code: Int, body: String): Boolean = code == 429 &&
    ((runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()?.get("code") as? JsonPrimitive)?.contentOrNull == "key_lookup_limit")

/** Cheap contacts-only preflight; [RecipientResolveClient] returns actual key material. */
class RecipientKeyClient(
    private val json: Json = Json { ignoreUnknownKeys = true },
    // Injected Call.Factory; see PairingAuthHeaders.kt for why every credentialed client takes one.
    private val callFactory: Call.Factory,
) {
    suspend fun check(
        serverUrl: String,
        deviceId: String,
        deviceSecret: String,
        addresses: List<String>,
        /** Whether the message will be signed: a v6 key then counts only if this account has one too. */
        sign: Boolean,
    ): RecipientKeyResult {
        // No addresses is a local answer, not a round trip.
        if (addresses.isEmpty()) return RecipientKeyResult.Success(emptyList())
        val url = pairingEndpoint(serverUrl, "/api/pgp/recipients/check")
            ?: return RecipientKeyResult.Failed("Server URL is not valid")
        val payload = json.encodeToString(RecipientCheckRequestDto(addresses, sign, acceptsV6 = true))
        val request = Request.Builder().url(url).post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .pairingAuthHeaders(deviceId, deviceSecret)
            .build()

        val result = withContext(Dispatchers.IO) {
            callFactory.executeSync(request) { response -> response.code to response.body?.string().orEmpty() }
        }
        val (code, rawBody) = result.getOrNull()
            ?: return RecipientKeyResult.Failed(result.exceptionOrNull()?.message ?: "Network error")

        if (isKeyLookupLimit(code, rawBody)) return RecipientKeyResult.LookupLimit
        if (code == 413) return RecipientKeyResult.TooMany
        // Every other status than 200 returns plain text, so no decoder runs over it.
        if (code != 200) return RecipientKeyResult.Failed("Recipient key check failed ($code)")
        val parsed = runCatching { json.decodeFromString<RecipientCheckResponseDto>(rawBody) }.getOrNull()
            ?: return RecipientKeyResult.Failed("Malformed recipient key response")
        val answered = parsed.results.map { it.address.trim().lowercase() }.toSet()
        return RecipientKeyResult.Success(
            keyless = parsed.results.filter { !it.hasKey }.map { it.address },
            mustEncrypt = parsed.results.filter { it.hosted && it.hasKey }.map { it.address },
            refused = parsed.results.filter { parsed.encryptedOnly && it.hosted && !it.hasKey }.map { it.address },
            outsideWithKey = parsed.results.filter { !it.hosted && it.hasKey }.map { it.address },
            unanswered = addresses.filter { it.trim().lowercase() !in answered },
        )
    }
}
