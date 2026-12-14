package org.kysecurity.mail.hosted

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import kotlinx.serialization.json.*
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.bouncycastle.crypto.hpke.HPKE
import org.kysecurity.mail.pgp.xwingKeyPair
import org.kysecurity.mail.pgp.xwingPublicKey

internal fun JsonObject.string(name: String) = getValue(name).jsonPrimitive.let {
    require(it.isString && it.content.isNotBlank() && it.content.none { c -> c.code < 32 })
    it.content
}

internal fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal class MailScope(
    val origin: String, val issuer: String, val client: String, val org: String, val subject: String,
    val generation: String, val version: Int,
) {
    fun encode() = buildJsonArray {
        add(origin); add(issuer); add(client); add(org); add(subject); add(generation); add(version)
    }.toString()
}

internal fun canonicalTranscript(parts: JsonArray): ByteArray {
    parts.forEach { part ->
        val value = part.jsonPrimitive
        if (value.isString) value.content.encodeToByteArray(throwOnInvalidSequence = true)
        else require(value.intOrNull != null)
    }
    return parts.toString().encodeToByteArray()
}

internal fun openHandoff(seed: ByteArray, binding: JsonObject, generation: String, version: Int, packet: ByteArray): ByteArray {
    require(version > 0 && generation.matches(Regex("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")))
    require(packet.size == 1169 && packet[0] == 1.toByte())
    require(binding["handoff_expected"] == JsonPrimitive(true))
    require(binding.string("keyring_pk") == b64url(xwingPublicKey(seed)))
    val aad = canonicalTranscript(buildJsonArray {
        add("ky-keyring/1"); add("handoff-xwing/2"); add(binding.string("issuer"))
        add(binding.string("org_id")); add(binding.string("user_id")); add(generation)
        add(binding.string("client_id")); add(version); add(binding.string("code"))
        add(binding.string("redirect_uri")); add(binding.string("keyring_pk")); add(binding.string("nonce"))
    })
    val info = "kyidentity/keyring-handoff/2\u0000".toByteArray() + aad
    val hpke = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
    return hpke.setupBaseR(packet.copyOfRange(1, 1121), xwingKeyPair(seed), info)
        .open(aad, packet.copyOfRange(1121, packet.size))
}

/** Lives only between the verified browser launch and the matching callback. */
internal class MailHandoff(val origin: String, val issuer: String, val client: String, val session: Long) {
    private val random = SecureRandom()
    val seed = ByteArray(32).also(random::nextBytes)
    val pk = b64url(xwingPublicKey(seed))
    private val verifier = ByteArray(32).also(random::nextBytes)
    private val challenge = b64url(MessageDigest.getInstance("SHA-256").digest(b64url(verifier).toByteArray()))
    private val redirect = "$origin/auth/android/callback"
    private var state = ""
    private var nonce = ""

    fun clear() { seed.fill(0); verifier.fill(0); state = ""; nonce = "" }

    fun start() = buildJsonObject {
        put("keyring_pk", pk); put("code_challenge", challenge); put("code_challenge_method", "S256")
    }

    fun authorize(reply: JsonObject): String {
        val url = reply.string("authorize_url").toHttpUrl()
        require(url.newBuilder().encodedPath("/").query(null).build() == issuer.toHttpUrl())
        fun single(name: String) = requireNotNull(url.queryParameterValues(name).single()).also { require(it.isNotBlank()) }
        require(single("state") == reply.string("state") && single("client_id") == client)
        require(single("redirect_uri") == redirect && single("keyring_pk") == pk)
        require(single("code_challenge") == challenge && single("code_challenge_method") == "S256")
        require(url.queryParameterValues("prompt").none { it.orEmpty().split(' ').contains("none") })
        nonce = single("nonce")
        state = reply.string("state")
        return url.toString()
    }

    fun matches(raw: String): Boolean = runCatching {
        val uri = java.net.URI(raw.substringBefore('#'))
        state.isNotEmpty() && raw.substringBefore('?') == redirect && uri.rawQuery != null &&
            raw.substringBefore('#').toHttpUrl().queryParameterValues("state") == listOf(state)
    }.getOrDefault(false)

    fun exchange(raw: String): JsonObject {
        require(matches(raw))
        val code = requireNotNull(raw.toHttpUrl().queryParameterValues("code").single())
        require(code.isNotBlank() && raw.toHttpUrl().queryParameter("error") == null)
        return buildJsonObject {
            put("code", code); put("state", state); put("keyring_pk", pk); put("code_verifier", b64url(verifier))
        }
    }

    fun finish(raw: String, reply: JsonObject, binding: JsonObject): Pair<MailScope, ByteArray> {
        require(reply["handoffExpected"] == JsonPrimitive(true) && reply.string("orgId") == binding.string("org_id"))
        require(binding.string("code") == exchange(raw).string("code") && binding.string("nonce") == nonce)
        require(binding.string("issuer").trimEnd('/') == issuer && binding.string("client_id") == client)
        require(binding.string("redirect_uri") == redirect)
        val fragment = origin.toHttpUrl().newBuilder().encodedQuery(raw.substringAfter('#', "")).build()
        fun one(name: String) = requireNotNull(fragment.queryParameterValues(name).single())
        require(one("kh_pk") == "xwing:1")
        val scope = MailScope(origin, issuer, client, binding.string("org_id"), binding.string("user_id"),
            one("kh_rv"), one("kh_kv").toInt())
        val packet = Base64.getUrlDecoder().decode(one("kh"))
        return scope to openHandoff(seed, binding, scope.generation, scope.version, packet)
    }
}
