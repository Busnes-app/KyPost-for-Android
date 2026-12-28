package org.kysecurity.mail

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromStream
import okhttp3.Call
import okhttp3.Request
import okhttp3.Response

/** [Result] failure is a thrown network exception; body decoding stays the caller's job. */
fun <T> Call.Factory.executeSync(request: Request, map: (Response) -> T): Result<T> = runCatching {
    newCall(request).execute().use(map)
}

/** How much of a failure response may be read. These strings reach a Toast; a hostile relay does
 *  not get to make one of them megabytes long just because the status code was not 200. */
private const val MAX_ERROR_BODY_BYTES = 4L * 1024

/** A consumed response: the decoded value on success, bounded text on failure. */
class DecodedResponse<T>(
    val code: Int,
    /** Non-null only when [code] was 200 and the body decoded. */
    val decoded: T?,
    /** Bounded failure text; empty on success. */
    val errorBody: String,
    val retryAfter: String?,
    /** [decoded] is null because the body went over its [BodyLimit], not because it was malformed. */
    val tooLarge: Boolean = false,
)

/**
 * Decodes a 200 body straight off the socket, without ever materialising it as a `String`.
 *
 * `ResponseBody.string()` costs two bytes of heap per byte of response — ART stores `String` as
 * UTF-16 — and that copy stays live while the object graph is decoded from it, so a JSON reply
 * peaked at roughly three times its wire size. Streaming removes the intermediate copy entirely;
 * only the decoded objects remain. See [MemoryBudget].
 */
fun <T> Call.Factory.executeDecoding(
    request: Request,
    json: Json,
    deserializer: DeserializationStrategy<T>,
    retryAfterHeader: String = "Retry-After",
): Result<DecodedResponse<T>> = runCatching { newCall(request) }
    .fold({ it.executeDecoding(json, deserializer, retryAfterHeader) }, { Result.failure(it) })

/** The same, off the main thread, and cancelling the coroutine ends the request with it. */
suspend fun <T> Call.Factory.executeDecodingCancellable(
    request: Request,
    json: Json,
    deserializer: DeserializationStrategy<T>,
): Result<DecodedResponse<T>> = withContext(Dispatchers.IO) {
    val call = runCatching { newCall(request) }.getOrElse { return@withContext Result.failure(it) }
    val answer = async { call.executeDecoding(json, deserializer) }
    try {
        answer.await()
    } catch (e: CancellationException) {
        // `execute` blocks its thread and does not see the cancellation; the scope waits for it.
        call.cancel()
        throw e
    }
}

@OptIn(ExperimentalSerializationApi::class)
private fun <T> Call.executeDecoding(
    json: Json,
    deserializer: DeserializationStrategy<T>,
    retryAfterHeader: String = "Retry-After",
): Result<DecodedResponse<T>> = runCatching {
    execute().use { response ->
        val retryAfter = response.header(retryAfterHeader)
        if (response.code != 200) {
            val text = runCatching { response.peekBody(MAX_ERROR_BODY_BYTES).string() }.getOrDefault("")
            return@use DecodedResponse(response.code, null, text, retryAfter)
        }
        var tooLarge = false
        val decoded = response.body?.byteStream()?.let { stream ->
            // Null on a malformed body, exactly as the decodeFromString callers treated it. The
            // stream is closed by `use` on the response either way.
            runCatching { json.decodeFromStream(deserializer, stream) }
                .onFailure { tooLarge = it is BodyTooLargeException }.getOrNull()
        }
        DecodedResponse(response.code, decoded, "", retryAfter, tooLarge)
    }
}
