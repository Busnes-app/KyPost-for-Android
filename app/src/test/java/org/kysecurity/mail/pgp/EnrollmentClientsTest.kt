package org.kysecurity.mail.pgp

import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentClientsTest {
    private val testKey = java.util.Base64.getEncoder().encodeToString(org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("secp256r1").g.getEncoded(false))

    @Test
    fun publishKey_sendsDeviceHeadersAndTheKey() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }
        val clients = EnrollmentClients(callFactory = factory)

        val result = clients.publishKey("https://relay.example.com/", "dev-1", "secret-1", testKey)

        assertEquals(EnrollmentCallResult.Ok, result)
        val sent = factory.requests.single()
        assertEquals("https://relay.example.com/api/pgp/device/enrollment-key", sent.url.toString())
        assertEquals("POST", sent.method)
        assertEquals("dev-1", sent.header("X-Kypost-Device-Id"))
        assertEquals("secret-1", sent.header("X-Kypost-Device-Secret"))
        val body = okio.Buffer().also { sent.body!!.writeTo(it) }.readUtf8()
        assertTrue("the key must actually be sent: $body", body.contains("\"publicKey\":\"$testKey\""))
    }

    /** Exactly the RFC 9180 HPKE forms. The retired v2/v3 are never claimed, and omitting the
     *  list is no claim at all (KyPost-Server #492), so the browser would seal nothing. */
    @Test
    fun publishKey_advertisesOnlyHpkeVersions() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }

        EnrollmentClients(callFactory = factory).publishKey("https://relay.example.com", "d", "s", testKey)

        val body = okio.Buffer().also { factory.requests.single().body!!.writeTo(it) }.readUtf8()
        val versions = Json.parseToJsonElement(body).jsonObject["envelopeVersions"]!!.jsonArray.map { it.jsonPrimitive.int }
        assertEquals(body, listOf(4, 5), versions)
    }

    @Test
    fun xwingPublicationClaimsOnlyItsSuiteAndV6OpenPgpReads() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }
        val key = java.util.Base64.getEncoder().encodeToString(xwingPublicKey(ByteArray(32) { 0x65 }))
        EnrollmentClients(factory).publishKey("https://relay.example.com", "d", "s", key)
        val body = Json.parseToJsonElement(okio.Buffer().also { factory.requests.single().body!!.writeTo(it) }.readUtf8()).jsonObject
        assertEquals(listOf(6), body["envelopeVersions"]!!.jsonArray.map { it.jsonPrimitive.int })
        assertEquals(listOf("v4", "v6", "rfc9980"), body["openpgp"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(key, body["publicKey"]!!.jsonPrimitive.content)
    }

    @Test
    fun invalidPublicationNeverReachesTheRelay() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, "{}", 200) }
        for (key in listOf("garbage", "AQI=", "")) {
            assertTrue(EnrollmentClients(factory).publishKey("https://relay.example.com", "d", "s", key) is EnrollmentCallResult.Failed)
        }
        assertTrue(factory.requests.isEmpty())
    }

    /** The delivery metadata the server records beside the envelope; the ceremony validates the
     *  ring it opens against exactly these values. */
    @Test
    fun fetchEnvelope_carriesTheDeliveryMetadata() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(
                req,
                """{"slot":"device:dev-1","envelope":"ENV","version":3,"fingerprint":"5F117951610CAF01500FA059CDE63F0EBEC934A2",
                   "materialGeneration":2,"pgpRevision":7,
                   "keyring":{"version":1,"materialGeneration":2,"primaryFingerprints":["A","B"],"keyFingerprints":["A","B","C"]},
                   "publicKey":"-----BEGIN PGP PUBLIC KEY BLOCK-----"}""",
                200,
            )
        }

        val result = EnrollmentClients(callFactory = factory).fetchEnvelope("https://relay.example.com", "d", "s")

        assertEquals(
            EnrollmentCallResult.Envelope(
                "ENV",
                DeliveryMetadata(
                    version = 3,
                    fingerprint = "5F117951610CAF01500FA059CDE63F0EBEC934A2",
                    materialGeneration = 2L,
                    primaryFingerprints = listOf("A", "B"),
                    keyFingerprints = listOf("A", "B", "C"),
                ),
            ),
            result,
        )
    }

    /** A legacy delivery has no generation and a null keyring; the fields are absent, not zero. */
    @Test
    fun fetchEnvelope_legacyDeliveryHasNoGeneration() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(req, """{"envelope":"ENV","version":2,"fingerprint":"AB","pgpRevision":1,"keyring":null,"publicKey":""}""", 200)
        }

        val result = EnrollmentClients(callFactory = factory).fetchEnvelope("https://relay.example.com", "d", "s")

        assertEquals(EnrollmentCallResult.Envelope("ENV", DeliveryMetadata(2, "AB", null, null, null)), result)
    }

    @Test
    fun reportState_keyringAcknowledgementNamesVersionGenerationAndFingerprint() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }

        EnrollmentClients(callFactory = factory).reportState(
            "https://relay.example.com", "d", "s",
            EnrollmentReport.Keyring(materialGeneration = 2L, fingerprint = "5F117951610CAF01500FA059CDE63F0EBEC934A2", envelopeVersion = ENVELOPE_VERSION_KEYRING),
        )

        val body = okio.Buffer().also { factory.requests.single().body!!.writeTo(it) }.readUtf8()
        assertEquals(
            """{"encryptionEnrolled":true,"envelopeVersion":3,"materialGeneration":2,"fingerprint":"5F117951610CAF01500FA059CDE63F0EBEC934A2","openpgp":["v4","v6","rfc9980"]}""",
            body,
        )
    }

    /** The server confirms only the version it delivered, so a v5 import must not say 3. */
    @Test
    fun reportState_v5AcknowledgementNamesVersion5() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }

        EnrollmentClients(callFactory = factory).reportState(
            "https://relay.example.com", "d", "s",
            EnrollmentReport.Keyring(materialGeneration = 2L, fingerprint = "5F117951610CAF01500FA059CDE63F0EBEC934A2", envelopeVersion = ENVELOPE_VERSION_HPKE_KEYRING),
        )

        val body = okio.Buffer().also { factory.requests.single().body!!.writeTo(it) }.readUtf8()
        assertTrue(body, body.contains("\"envelopeVersion\":5,"))
    }

    /** A bare true is what a legacy account accepts; a converted one refuses it with 409. The
     *  three metadata fields go together, so none of them may leak into the legacy body. The
     *  capability list rides along on every state body: the server reads its absence as v4-only. */
    @Test
    fun reportState_legacyBodyIsTheBareBoolean() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }

        EnrollmentClients(callFactory = factory).reportState("https://relay.example.com", "d", "s", EnrollmentReport.Legacy)

        val body = okio.Buffer().also { factory.requests.single().body!!.writeTo(it) }.readUtf8()
        assertEquals("""{"encryptionEnrolled":true,"openpgp":["v4","v6","rfc9980"]}""", body)
    }

    /** The server records nothing on 409 and returns the current values; the same claim cannot
     *  become true later, so this is its own result rather than a retryable failure. */
    @Test
    fun reportState_mapsConflict() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(req, """{"error":"...","pgpStateChanged":true,"materialGeneration":3,"fingerprint":"AB"}""", 409)
        }

        assertEquals(
            EnrollmentCallResult.Conflict(materialGeneration = 3L),
            EnrollmentClients(callFactory = factory).reportState("https://relay.example.com", "d", "s", EnrollmentReport.Legacy),
        )
    }

    @Test
    fun reportState_readsWhatARefusalSaysAndToleratesOneThatSaysNothing() = runBlocking {
        val answers = mapOf(
            """{"error":"...","generationRequired":true,"materialGeneration":1,"fingerprint":"AB"}""" to
                EnrollmentCallResult.Conflict(1L, generationRequired = true),
            "conflict" to EnrollmentCallResult.Conflict(),
            """{"materialGeneration":"x"}""" to EnrollmentCallResult.Conflict(),
        )
        for ((body, expected) in answers) {
            val factory = FakeCallFactory { req -> response(req, body, 409) }
            assertEquals(expected, EnrollmentClients(callFactory = factory)
                .reportState("https://relay.example.com", "d", "s", EnrollmentReport.Legacy))
        }
    }

    /** No slot parameter exists on this route — the server builds it from the verified credential.
     *  A client that invented one would be coding against a contract that does not exist. */
    @Test
    fun fetchEnvelope_takesNoSlotParameter() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(req, """{"slot":"device:dev-1","envelope":"ENV"}""", 200)
        }
        val clients = EnrollmentClients(callFactory = factory)

        val result = clients.fetchEnvelope("https://relay.example.com", "dev-1", "secret-1")

        assertEquals(EnrollmentCallResult.Envelope("ENV", null), result)
        val sent = factory.requests.single()
        assertEquals("https://relay.example.com/api/pgp/device/envelope", sent.url.toString())
        assertTrue("no query string may be sent", sent.url.querySize == 0)
    }

    /** 404 covers both "never sealed" and "expired", indistinguishable by design. Both mean
     *  re-run the ceremony, so they must map to one result the caller cannot accidentally split. */
    @Test
    fun fetchEnvelope_mapsNotFound() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(req, """{"error":"no envelope sealed for this device"}""", 404)
        }

        assertEquals(
            EnrollmentCallResult.NotFound,
            EnrollmentClients(callFactory = factory).fetchEnvelope("https://relay.example.com", "d", "s"),
        )
    }

    /** A 200 that carries no envelope is a failure, not an empty success: treating it as one would
     *  hand the ceremony a blank string to open. */
    @Test
    fun fetchEnvelope_refusesAMalformedBody() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"slot":"device:dev-1"}""", 200) }

        assertTrue(
            EnrollmentClients(callFactory = factory)
                .fetchEnvelope("https://relay.example.com", "d", "s") is EnrollmentCallResult.Failed,
        )
    }

    @Test
    fun reportState_sendsTheBooleanAsRequired() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }
        val clients = EnrollmentClients(callFactory = factory)

        clients.reportState("https://relay.example.com", "dev-1", "secret-1", EnrollmentReport.NotEnrolled)

        val sent = factory.requests.single()
        assertEquals("https://relay.example.com/api/pgp/device/enrollment-state", sent.url.toString())
        val body = okio.Buffer().also { sent.body!!.writeTo(it) }.readUtf8()
        assertEquals("""{"encryptionEnrolled":false,"openpgp":["v4","v6","rfc9980"]}""", body)
    }

    /** Treated exactly as MfaResponseClient treats it — both come from the same shared
     *  writeDeviceAuthFailure on the server. */
    @Test
    fun rateLimited_carriesRetryAfter() = runBlocking {
        val factory = FakeCallFactory { req ->
            response(req, "", 429, headers = mapOf("Retry-After" to "42"))
        }

        assertEquals(
            EnrollmentCallResult.RateLimited(42L),
            EnrollmentClients(callFactory = factory).reportState("https://relay.example.com", "d", "s", EnrollmentReport.Legacy),
        )
    }

    @Test
    fun unauthorized_isDistinctFromAGenericFailure() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, "", 401) }

        assertEquals(
            EnrollmentCallResult.Unauthorized,
            EnrollmentClients(callFactory = factory).reportState("https://relay.example.com", "d", "s", EnrollmentReport.Legacy),
        )
    }

    /** The endpoint is built from the paired origin. A URL that could not have come from a pairing
     *  must not reach the network carrying this device's credential. */
    @Test
    fun aNonHttpsServerUrlIsRefusedBeforeAnyCallIsMade() = runBlocking {
        val factory = FakeCallFactory { req -> response(req, """{"ok":true}""", 200) }

        val result = EnrollmentClients(callFactory = factory)
            .reportState("http://relay.example.com", "d", "s", EnrollmentReport.Legacy)

        assertTrue(result is EnrollmentCallResult.Failed)
        assertTrue("no request may be sent", factory.requests.isEmpty())
    }

    /** One server never says anything, one sends a byte now and then, which satisfies OkHttp's own limits. */
    @Test
    fun aStateReportEndsWhenTheServerNeverFinishesAnswering() {
        for (trickles in listOf(false, true)) {
            java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress()).use { server ->
                kotlin.concurrent.thread(isDaemon = true) {
                    runCatching {
                        server.accept().use { socket ->
                            if (trickles) socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n".toByteArray())
                            while (true) {
                                if (trickles) socket.getOutputStream().write(' '.code)
                                Thread.sleep(50)
                            }
                        }
                    }
                }
                // The routes are https only, so the test's own client turns them to the local socket.
                val http = okhttp3.OkHttpClient.Builder().addInterceptor { chain ->
                    val url = chain.request().url.newBuilder().scheme("http").host("127.0.0.1").port(server.localPort).build()
                    chain.proceed(chain.request().newBuilder().url(url).build())
                }.build()
                val clients = EnrollmentClients(callFactory = http, stateTimeoutMillis = 500)
                val started = System.nanoTime()
                val result = runBlocking { clients.reportState("https://relay.example.com", "d", "s", EnrollmentReport.NotEnrolled) }
                assertTrue("trickles=$trickles: $result", result is EnrollmentCallResult.Failed)
                assertTrue("trickles=$trickles", System.nanoTime() - started < 5_000_000_000)
            }
        }
    }
}
