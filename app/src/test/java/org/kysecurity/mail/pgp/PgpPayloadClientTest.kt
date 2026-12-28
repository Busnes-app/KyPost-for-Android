package org.kysecurity.mail.pgp

import org.kysecurity.mail.HEADER_DEVICE_ID
import org.kysecurity.mail.HEADER_DEVICE_SECRET
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.ThrowingCallFactory
import org.kysecurity.mail.testing.response
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class PgpPayloadClientTest {

    private fun fetchWith(code: Int, body: String): PgpPayloadResult = runBlocking {
        val callFactory = FakeCallFactory { request -> response(request, body, code) }
        PgpPayloadClient(callFactory = callFactory)
            .fetch("https://relay.example", "dev-1", "secret", "INBOX", "42")
    }

    /** Over the client's own limit is as final as the server's 413, whether or not the length was sent. */
    @Test
    fun aReplyOverTheLimitIsTooLargeAndNotAFailureToRetry() = runBlocking {
        val json = "{\"encryptedPayload\":\"" + "A".repeat(4_000) + "\"}"
        listOf(true, false).forEach { declared ->
            // The real limit, in front of an answer that never comes from a network.
            val factory = okhttp3.OkHttpClient.Builder()
                .addInterceptor(org.kysecurity.mail.BodySizeLimitInterceptor())
                .addInterceptor { chain ->
                    val bytes = okio.Buffer().writeUtf8(json)
                    val body = object : okhttp3.ResponseBody() {
                        override fun contentType() = null
                        override fun contentLength() = if (declared) json.length.toLong() else -1L
                        override fun source() = bytes
                    }
                    response(chain.request(), "", 200).newBuilder().body(body).build()
                }.build()
            assertTrue(PgpPayloadClient(factory, 1_000).fetch("https://relay.example", "d", "s", "INBOX", "1") is PgpPayloadResult.TooLarge)
            assertTrue(PgpPayloadClient(factory, 100_000).fetch("https://relay.example", "d", "s", "INBOX", "1") is PgpPayloadResult.Success)
        }
    }

    /** The thread that waits for the server sees no cancellation: the request itself must end. */
    @Test
    fun aCancelledFetchEndsItsRequest() = runBlocking {
        val server = java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())
        server.use {
            val client = okhttp3.OkHttpClient.Builder()
                .readTimeout(60, java.util.concurrent.TimeUnit.SECONDS).build()
            val factory = okhttp3.Call.Factory { client.newCall(it.newBuilder().url("http://127.0.0.1:${server.localPort}/").build()) }
            val fetch = launch(kotlinx.coroutines.Dispatchers.Default) {
                PgpPayloadClient(factory).fetch("https://relay.example", "d", "s", "INBOX", "1")
            }
            // The request has come and is never answered.
            withContext(kotlinx.coroutines.Dispatchers.IO) { server.accept() }.use { socket ->
                withContext(kotlinx.coroutines.Dispatchers.IO) { socket.getInputStream().read() }
                withTimeout(10_000) { fetch.cancelAndJoin() }
            }
        }
    }

    @Test
    fun anUnknownSignerKeySourceParses() {
        val result = fetchWith(
            200,
            """{"encryptedPayload":"X","signaturePayload":"","body":"",
                "signerKeys":[{"addresses":["bob@example.com"],"publicKey":"KEY","source":"expired"},
                              {"addresses":["bob@example.com"],"publicKey":"KEY2","source":"source-from-the-future","conflict":true}]}""",
        )

        val ok = result as PgpPayloadResult.Success
        assertEquals(listOf("expired", "source-from-the-future"), ok.signerKeys.map { it.source })
        assertTrue(ok.signerKeys[1].conflict)
    }

    @Test
    fun parsesAPayloadWithItsSignerKeys() {
        val result = fetchWith(
            200,
            """
            {"messageId":42,"mailbox":"INBOX","encryptedPayload":"-----BEGIN PGP MESSAGE-----",
             "signaturePayload":"","body":"",
             "signerKeys":[{"addresses":["bob@example.com"],"publicKey":"KEY",
                            "verified":true,"source":"qr"}]}
            """.trimIndent(),
        )

        val ok = result as? PgpPayloadResult.Success
            ?: throw AssertionError("expected Success, got $result")
        assertEquals("-----BEGIN PGP MESSAGE-----", ok.encryptedPayload)
        assertEquals(1, ok.signerKeys.size)
        assertTrue(ok.signerKeys[0].verified)
        assertEquals("qr", ok.signerKeys[0].source)
    }

    /** THE REGRESSION THIS TEST EXISTS FOR. `Json { ignoreUnknownKeys = true }` means a field the
     *  DTO does not declare is dropped without a parse error, a log line, or any other trace. The
     *  server added `signedPartBase64` and began emptying `body` alongside it; the DTO did not
     *  follow, so signed-only mail arrived carrying nothing and rendered as nothing. */
    @Test
    fun readsTheSignedPartAndTheEmptyBodyThatComesWithIt() {
        val result = fetchWith(
            200,
            """
            {"messageId":42,"mailbox":"INBOX","encryptedPayload":"",
             "signaturePayload":"-----BEGIN PGP SIGNATURE-----","signedPartBase64":"cGFydA==",
             "body":"","signerKeys":[]}
            """.trimIndent(),
        )

        val ok = result as? PgpPayloadResult.Success
            ?: throw AssertionError("expected Success, got $result")
        assertEquals("cGFydA==", ok.signedPartBase64)
        assertEquals("", ok.body)
    }

    /** An older server sends no `signedPartBase64` at all. Empty means "could not check", and the
     *  reader shows `body` with no verdict rather than treating it as a failure. */
    @Test
    fun anOlderServerWithoutTheSignedPartFieldStillParses() {
        val result = fetchWith(
            200,
            """{"encryptedPayload":"","signaturePayload":"SIG","body":"readable","signerKeys":[]}""",
        )

        val ok = result as? PgpPayloadResult.Success
            ?: throw AssertionError("expected Success, got $result")
        assertEquals("", ok.signedPartBase64)
        assertEquals("readable", ok.body)
    }

    @Test
    fun absentProvenanceFieldsDefaultToTheWeakerClaim() {
        // omitempty: an older server sends neither field. Defaulting verified to false is the safe
        // direction — it degrades a badge, where the opposite would invent a confirmation.
        val result = fetchWith(
            200,
            """{"encryptedPayload":"X","signaturePayload":"","body":"",
                "signerKeys":[{"addresses":["bob@example.com"],"publicKey":"KEY"}]}""",
        )

        val ok = result as PgpPayloadResult.Success
        assertEquals(false, ok.signerKeys[0].verified)
        assertEquals(false, ok.signerKeys[0].conflict)
    }

    @Test
    fun readsAConflictMarker() {
        val result = fetchWith(
            200,
            """{"encryptedPayload":"X","signaturePayload":"","body":"",
                "signerKeys":[{"addresses":["bob@example.com"],"publicKey":"","conflict":true}]}""",
        )

        assertTrue((result as PgpPayloadResult.Success).signerKeys[0].conflict)
    }

    @Test
    fun mapsTheThreeStatusCodesThatMeanSomethingSpecific() {
        assertTrue(fetchWith(409, "{}") is PgpPayloadResult.NotClientProtected)
        assertTrue(fetchWith(413, "{}") is PgpPayloadResult.TooLarge)
        assertTrue(fetchWith(404, "{}") is PgpPayloadResult.NoPayload)
    }

    @Test
    fun anyOtherErrorIsAPlainFailure() {
        assertTrue(fetchWith(500, "{}") is PgpPayloadResult.Failed)
    }

    /** A dropped or mistyped query parameter here would silently fetch the wrong message's
     *  ciphertext, and nothing else in this test class would notice. */
    @Test
    fun getsWithMailboxAndMessageIdQueryParamsAndAuthHeaders() = runBlocking {
        val callFactory = FakeCallFactory { request ->
            response(request, """{"encryptedPayload":"X","signaturePayload":"","body":"","signerKeys":[]}""", 200)
        }
        val client = PgpPayloadClient(callFactory = callFactory)

        client.fetch("https://relay.example.com/", "dev-1", "secret-1", "INBOX", "42")

        val sent = callFactory.requests.single()
        assertEquals("/api/mail/pgp-payload", sent.url.encodedPath)
        assertEquals("GET", sent.method)
        assertEquals("INBOX", sent.url.queryParameter("mailbox"))
        assertEquals("42", sent.url.queryParameter("messageId"))
        assertEquals("dev-1", sent.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sent.header(HEADER_DEVICE_SECRET))
    }

    @Test
    fun unusableServerUrlIsFailed() = runBlocking {
        val client = PgpPayloadClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) })

        val result = client.fetch("not a url", "d", "s", "INBOX", "42")

        assertTrue("expected Failed, got $result", result is PgpPayloadResult.Failed)
    }

    @Test
    fun networkThrowIsFailed() = runBlocking {
        val client = PgpPayloadClient(callFactory = ThrowingCallFactory(IOException("offline")))

        val result = client.fetch("https://relay.example.com", "d", "s", "INBOX", "42")

        assertTrue("expected Failed, got $result", result is PgpPayloadResult.Failed)
    }

    @Test
    fun malformedBodyIsFailed() = runBlocking {
        val client = PgpPayloadClient(callFactory = FakeCallFactory { request -> response(request, "not json", 200) })

        val result = client.fetch("https://relay.example.com", "d", "s", "INBOX", "42")

        assertTrue("expected Failed, got $result", result is PgpPayloadResult.Failed)
    }
}
