package org.kysecurity.mail.hosted

import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.kysecurity.mail.BodyLimit
import org.kysecurity.mail.LinkPin
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.TlsPin
import org.kysecurity.mail.security.SpkiPinner

internal class BookResponse(val status: Int, val reason: String) : IOException("Mail request declined ($status)")

internal class HostedTransport(private val calls: Call.Factory, val origin: String) {
    init { require(origin in setOf("https://mail.krotri.app", "https://mail.staging.krotri.app")) }
    var observed: TlsPin? = null
        private set

    suspend fun post(path: String, body: JsonObject, setup: String? = null): JsonObject {
        val request = Request.Builder().url(origin + path)
        if (setup != null) {
            request.header("Authorization", "Bearer $setup")
            // Over the certificate the calls before it saw, also while none is stored.
            observed?.let { request.tag(LinkPin::class.java, LinkPin(it.host, it.spkiSha256.first())) }
        }
        return send(request.post(body.toString().toRequestBody(jsonType)).build(), 128 * 1024)
    }

    suspend fun book(pair: PairingData, body: JsonObject? = null): JsonObject {
        require(pair.serverUrl == origin)
        val request = Request.Builder().url("$origin/api/native/contact-book")
            .header("Accept-Encoding", "identity")
            .pairingAuthHeaders(requireNotNull(pair.deviceId), requireNotNull(pair.deviceSecret))
        if (body == null) request.tag(BodyLimit::class.java, BodyLimit(limit.toLong()))
        if (body != null) {
            val bytes = body.toString().encodeToByteArray()
            require(bytes.size <= limit)
            request.put(bytes.toRequestBody(jsonType))
        }
        return send(request.build(), if (body == null) limit else 4096)
    }

    private suspend fun send(request: Request, max: Int): JsonObject = withContext(Dispatchers.IO) {
        calls.newCall(request).execute().use { response ->
            check(response.request.url == request.url && !response.isRedirect)
            val source = response.body.source()
            if (!response.isSuccessful) {
                val code = if (source.request(4097)) "" else runCatching {
                    Json.parseToJsonElement(source.readUtf8()).jsonObject["code"]?.jsonPrimitive?.content
                }.getOrNull().orEmpty()
                throw BookResponse(response.code, code)
            }
            require(!source.request(max.toLong() + 1))
            val leaf = SpkiPinner.pinsForChain(response.handshake?.peerCertificates.orEmpty())
            require(leaf.isNotEmpty())
            val pin = TlsPin(request.url.host, leaf)
            require(observed == null || observed == pin)
            observed = pin
            Json.parseToJsonElement(source.readByteArray().decodeToString(throwOnInvalidSequence = true)).jsonObject
        }
    }

    private companion object {
        const val limit = 32 * 1024 * 1024
        val jsonType = "application/json".toMediaType()
    }
}
