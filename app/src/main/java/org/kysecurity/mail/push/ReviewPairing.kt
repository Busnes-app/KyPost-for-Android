package org.kysecurity.mail.push

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.ProcessScopedState
import org.kysecurity.mail.ProcessState

/**
 * Store-review pairing codes: `KR-` prefix followed by 100+ bits of Crockford base32
 * (at least 20 symbols, 5 bits each). Normalized to canonical `KR-XXXXX-...` groups.
 */
object ReviewCode {
    const val PREFIX = "KR-"
    const val MIN_SYMBOLS = 20 // 100 bits
    const val MAX_SYMBOLS = 64
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** True when user input begins with the reserved review-code prefix (case-insensitive). */
    fun hasPrefix(raw: String): Boolean = raw.trim().startsWith(PREFIX, ignoreCase = true)

    /**
     * Normalizes a review code (trim, uppercase, Crockford lookalikes `I/L -> 1`, `O -> 0`,
     * hyphens/spaces stripped after `KR-`). Returns canonical `KR-XXXXX-...` or null if invalid
     * or under 100 bits.
     */
    fun normalize(raw: String): String? {
        val trimmed = raw.trim().uppercase()
        if (!trimmed.startsWith(PREFIX)) return null
        val rest = trimmed.substring(PREFIX.length)
            .replace(Regex("[-\\s]"), "")
            .replace('I', '1')
            .replace('L', '1')
            .replace('O', '0')
        if (rest.length !in MIN_SYMBOLS..MAX_SYMBOLS) return null
        if (rest.any { it !in ALPHABET }) return null
        return PREFIX + rest.chunked(5).joinToString("-")
    }
}

sealed class ManualPairingRoute {
    data class Review(
        val canonicalCode: String,
        val endpoint: String,
        val expectedOrigin: String,
    ) : ManualPairingRoute() {
        /** Redacted: carries the store-review pairing code. Enforced by `SourceRulesTest`. */
        override fun toString(): String = "ManualPairingRoute.Review(redacted)"
    }

    data class Normal(val pairing: PairingData) : ManualPairingRoute()

    data class Rejected(val reason: String) : ManualPairingRoute()
}

/**
 * Separates review codes from normal pairing links so that:
 * - A review code is routed ONLY to the compiled-in demo review endpoint, never to production or
 *   any user-supplied server (and a malformed `KR-` code fails closed locally).
 * - A normal pairing link is NEVER routed to the demo origin.
 */
object ManualPairingRouter {
    internal const val INVALID_REVIEW_CODE = "Invalid pairing code"
    internal const val NORMAL_CODE_FOR_DEMO_REFUSED = "A review code is required for this server"

    fun route(
        rawInput: String,
        reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
        reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    ): ManualPairingRoute {
        val trimmed = rawInput.trim()
        if (trimmed.isBlank()) return ManualPairingRoute.Rejected("Enter a pairing link or code")

        if (reviewPairUrl.isNotBlank() && ReviewCode.hasPrefix(trimmed)) {
            val canonical = ReviewCode.normalize(trimmed)
                ?: return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            val endpoint = pairingUrl(reviewPairUrl)
                ?: return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            if (!isBareOrigin(reviewAppOrigin)) {
                return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            }
            return ManualPairingRoute.Review(
                canonicalCode = canonical,
                endpoint = endpoint.toString(),
                expectedOrigin = reviewAppOrigin.trim().trimEnd('/'),
            )
        }

        val parsed = NativePairingDeepLinkParser.parse(trimmed)
        return when (parsed) {
            is PairingParseResult.Error -> ManualPairingRoute.Rejected(parsed.reason)
            is PairingParseResult.Success -> {
                if (reviewAppOrigin.isNotBlank() && sameOrigin(parsed.pairing.serverUrl, reviewAppOrigin)) {
                    ManualPairingRoute.Rejected(NORMAL_CODE_FOR_DEMO_REFUSED)
                } else {
                    ManualPairingRoute.Normal(parsed.pairing)
                }
            }
        }
    }
}

internal fun isBareOrigin(candidate: String): Boolean {
    val parsed = pairingUrl(candidate) ?: return false
    val path = parsed.encodedPath
    return path.isEmpty() || path == "/"
}

/**
 * Exchanges a store-review code at the compiled-in demo `/review/pair` endpoint and validates that
 * the returned `kypost://native-pair` payload names the exact demo origin before handing it to the
 * normal pairing pipeline.
 */
class ReviewPairingClient(private val callFactory: Call.Factory) {
    fun exchange(route: ManualPairingRoute.Review): PairingParseResult {
        val canonical = ReviewCode.normalize(route.canonicalCode)
            ?: return PairingParseResult.Error(ManualPairingRouter.INVALID_REVIEW_CODE)
        val endpoint = pairingUrl(route.endpoint)
            ?: return PairingParseResult.Error(ManualPairingRouter.INVALID_REVIEW_CODE)
        if (!isBareOrigin(route.expectedOrigin)) {
            return PairingParseResult.Error("Invalid demo origin")
        }

        val payload = buildJsonObject {
            put("code", canonical)
            put("app", "kypost")
        }.toString()
        val request = Request.Builder()
            .url(endpoint)
            .header("Accept", "application/json")
            .post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()

        return try {
            callFactory.newCall(request).execute().use { response ->
                val body = response.body.string()
                if (!response.isSuccessful) {
                    return PairingParseResult.Error("Pairing code was not recognized or has expired.")
                }
                parseAndVerify(body, route.expectedOrigin)
            }
        } catch (_: Exception) {
            PairingParseResult.Error("Could not reach the pairing server. Check your connection and try again.")
        }
    }

    internal fun parseAndVerify(body: String, expectedOrigin: String): PairingParseResult {
        if (!isBareOrigin(expectedOrigin)) {
            return PairingParseResult.Error("Invalid expected origin")
        }
        val root = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()
            ?: return PairingParseResult.Error("The server returned an invalid pairing response.")

        val returnedOrigin = (root["origin"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (!isBareOrigin(returnedOrigin) || !sameOrigin(returnedOrigin, expectedOrigin)) {
            return PairingParseResult.Error("Pairing response origin did not match.")
        }

        val link = (root["payload"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (link.isBlank()) {
            return PairingParseResult.Error("Pairing response is missing its payload.")
        }

        val parsed = NativePairingDeepLinkParser.parse(link)
        if (parsed !is PairingParseResult.Success) return parsed

        val pairing = parsed.pairing
        if (!isBareOrigin(pairing.serverUrl) || !sameOrigin(pairing.serverUrl, expectedOrigin)) {
            return PairingParseResult.Error("Pairing payload server did not match the demo server.")
        }
        if (!sameOrigin(pairing.registrationUrl, expectedOrigin)) {
            return PairingParseResult.Error("Pairing registration URL did not match the demo server.")
        }
        return parsed
    }

    private companion object {
        val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}

/**
 * Process-scoped observable state for an in-flight review-code exchange so an Activity recreated
 * before completion immediately updates its button state and receives the outcome on resume or
 * while already resumed.
 */
object ReviewExchangeState : ProcessScopedState {
    private val _inFlight = MutableStateFlow(false)
    val inFlight: StateFlow<Boolean> = _inFlight.asStateFlow()

    private val _pendingOutcome = MutableStateFlow<PairingParseResult?>(null)
    val pendingOutcome: StateFlow<PairingParseResult?> = _pendingOutcome.asStateFlow()

    init {
        ProcessState.register(this)
    }

    fun tryBegin(): Boolean = _inFlight.compareAndSet(false, true)

    fun finish(generation: Long, outcome: PairingParseResult?) {
        if (outcome != null && ProcessState.isCurrent(generation)) {
            _pendingOutcome.value = outcome
        }
        _inFlight.value = false
    }

    fun takeOutcome(): PairingParseResult? = _pendingOutcome.getAndUpdate { null }

    override fun resetForNewSession() {
        _pendingOutcome.value = null
    }
}
