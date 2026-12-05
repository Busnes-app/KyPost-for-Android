package org.kysecurity.mail.push

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.ProcessState

class ReviewPairingTest {
    private val validCode = "KR-23456-789AB-CDEFG-HJKMN"
    private val demoPairUrl = "https://id.demo.krotri.app/review/pair"
    private val demoMailOrigin = "https://mail.demo.krotri.app"
    private val prodMailOrigin = "https://mail.krotri.app"

    @Test
    fun reviewCodeNormalizes100PlusBitsAndCrockfordLookalikes() {
        assertEquals(validCode, ReviewCode.normalize(validCode))
        assertEquals(
            "KR-11011-00000-23456-789AB",
            ReviewCode.normalize("  kr-ilO1l 00000-23456 789ab  "),
        )
        assertEquals(
            "KR-23456-789AB-CDEFG-HJKMN-PQRST",
            ReviewCode.normalize("KR-23456789ABCDEFGHJKMNPQRST"),
        )
    }

    @Test
    fun reviewCodeRejectsShortInvalidOrNonPrefixedInputs() {
        assertNull(ReviewCode.normalize("KR-23456-789AB-CDEFG-HJKM")) // 95 bits
        assertNull(ReviewCode.normalize("KR-23456-789AB-CDEFG-HJKMU")) // 'U' invalid
        assertNull(ReviewCode.normalize("23456-789AB-CDEFG-HJKMN"))
        assertNull(ReviewCode.normalize(""))
        assertNull(ReviewCode.normalize("KR-" + "2".repeat(65)))
    }

    @Test
    fun reviewCodeRoutesOnlyToDemoOriginNeverProduction() {
        val route = ManualPairingRouter.route(
            rawInput = "kr-23456 789ab cdefg hjkmn",
            reviewPairUrl = demoPairUrl,
            reviewAppOrigin = demoMailOrigin,
        )
        assertTrue(route is ManualPairingRoute.Review)
        val review = route as ManualPairingRoute.Review
        assertEquals(validCode, review.canonicalCode)
        assertEquals(demoPairUrl, review.endpoint)
        assertEquals(demoMailOrigin, review.expectedOrigin)
        assertFalse("toString must redact code", review.toString().contains(validCode))
    }

    @Test
    fun malformedReviewCodeFailsClosedLocally() {
        val route = ManualPairingRouter.route(
            rawInput = "KR-SHORT",
            reviewPairUrl = demoPairUrl,
            reviewAppOrigin = demoMailOrigin,
        )
        assertTrue(route is ManualPairingRoute.Rejected)
        assertEquals(ManualPairingRouter.INVALID_REVIEW_CODE, (route as ManualPairingRoute.Rejected).reason)
    }

    @Test
    fun normalPairingLinkNeverGoesToDemoOrigin() {
        val prodLink = "kypost://native-pair?sub=user1&srv=https%3A%2F%2Fmail.krotri.app&pt=tok123"
        val ok = ManualPairingRouter.route(prodLink, demoPairUrl, demoMailOrigin)
        assertTrue(ok is ManualPairingRoute.Normal)
        assertEquals(prodMailOrigin, (ok as ManualPairingRoute.Normal).pairing.serverUrl)

        val demoLink = "kypost://native-pair?sub=user1&srv=https%3A%2F%2Fmail.demo.krotri.app&pt=tok123"
        val blocked = ManualPairingRouter.route(demoLink, demoPairUrl, demoMailOrigin)
        assertTrue(blocked is ManualPairingRoute.Rejected)
        assertEquals(ManualPairingRouter.NORMAL_CODE_FOR_DEMO_REFUSED, (blocked as ManualPairingRoute.Rejected).reason)
    }

    @Test
    fun kyFlavorNeverUsesDemoOrigin() {
        val route = ManualPairingRouter.route(validCode, reviewPairUrl = "", reviewAppOrigin = "")
        assertTrue(route is ManualPairingRoute.Rejected)
    }

    @Test
    fun currentFlavorBuildConfigRoutingMatchesContract() {
        val route = ManualPairingRouter.route(validCode)
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertTrue(route is ManualPairingRoute.Review)
            assertEquals(demoPairUrl, (route as ManualPairingRoute.Review).endpoint)
            assertEquals(demoMailOrigin, route.expectedOrigin)
        } else {
            assertTrue(route is ManualPairingRoute.Rejected)
        }
    }

    @Test
    fun exchangePostsOnlyToDemoEndpointAndAcceptsMatchingDemoPayload() {
        val requests = mutableListOf<Request>()
        var sentBody = ""
        val client = ReviewPairingClient { req ->
            requests += req
            val buf = Buffer()
            req.body!!.writeTo(buf)
            sentBody = buf.readUtf8()
            fakeCall(req, 200, validResponse(demoMailOrigin, demoMailOrigin, "$demoMailOrigin/api/notifications/native/register"))
        }

        val result = client.exchange(ManualPairingRoute.Review(validCode, demoPairUrl, demoMailOrigin))
        assertTrue(result is PairingParseResult.Success)
        assertEquals(listOf(demoPairUrl), requests.map { it.url.toString() })

        val reqObj = Json.parseToJsonElement(sentBody).jsonObject
        assertEquals(validCode, reqObj["code"]!!.jsonPrimitive.content)
        assertEquals("kypost", reqObj["app"]!!.jsonPrimitive.content)

        val pairing = (result as PairingParseResult.Success).pairing
        assertEquals(demoMailOrigin, pairing.serverUrl)
        assertEquals("$demoMailOrigin/api/notifications/native/register", pairing.registrationUrl)
        assertEquals("sub-tester01", pairing.subscriberId)
        assertEquals("pt-demo-123", pairing.pairingToken)
    }

    @Test
    fun exchangeRefusesPayloadNamingAnotherOrigin() {
        val client = ReviewPairingClient { req -> error("should not execute: ${req.url}") }
        val badBodies = listOf(
            validResponse("https://mail.krotri.app", demoMailOrigin, "$demoMailOrigin/api/notifications/native/register"),
            validResponse("https://evil.example", demoMailOrigin, "$demoMailOrigin/api/notifications/native/register"),
            validResponse("http://mail.demo.krotri.app", demoMailOrigin, "$demoMailOrigin/api/notifications/native/register"),
            validResponse("https://mail.demo.krotri.app/extra", demoMailOrigin, "$demoMailOrigin/api/notifications/native/register"),
            validResponse(demoMailOrigin, "https://mail.krotri.app", "https://mail.krotri.app/api/notifications/native/register"),
            validResponse(demoMailOrigin, "https://evil.example", "https://evil.example/api/notifications/native/register"),
            validResponse(demoMailOrigin, "https://mail.demo.krotri.app:8443", "https://mail.demo.krotri.app:8443/api/notifications/native/register"),
            validResponse(demoMailOrigin, demoMailOrigin, "https://evil.example/api/notifications/native/register"),
            validResponse(demoMailOrigin, demoMailOrigin, "https://mail.krotri.app/api/notifications/native/register"),
        )
        badBodies.forEachIndexed { idx, body ->
            val res = client.parseAndVerify(body, demoMailOrigin)
            assertTrue("bad case #$idx must be refused: $res", res is PairingParseResult.Error)
        }
    }

    @Test
    fun exchangeRefusesNonOkResponseWithoutEchoingCode() {
        val client = ReviewPairingClient { req ->
            fakeCall(req, 404, """{"error":"not_found"}""")
        }
        val res = client.exchange(ManualPairingRoute.Review(validCode, demoPairUrl, demoMailOrigin))
        assertTrue(res is PairingParseResult.Error)
        assertFalse((res as PairingParseResult.Error).reason.contains(validCode))
    }

    @Test
    fun reviewExchangeStatePublishesOutcomeAndDropsStaleGeneration() {
        ProcessState.resetAll()
        assertFalse(ReviewExchangeState.inFlight.value)
        assertEquals(null, ReviewExchangeState.pendingOutcome.value)

        assertTrue(ReviewExchangeState.tryBegin())
        assertTrue(ReviewExchangeState.inFlight.value)
        assertFalse(ReviewExchangeState.tryBegin())

        val gen = ProcessState.generation()
        val err = PairingParseResult.Error("expired")
        ReviewExchangeState.finish(gen, err)
        assertFalse(ReviewExchangeState.inFlight.value)
        assertEquals(err, ReviewExchangeState.pendingOutcome.value)
        assertEquals(err, ReviewExchangeState.takeOutcome())
        assertEquals(null, ReviewExchangeState.takeOutcome())

        assertTrue(ReviewExchangeState.tryBegin())
        val staleGen = ProcessState.generation()
        ProcessState.resetAll()
        ReviewExchangeState.finish(staleGen, PairingParseResult.Error("stale"))
        assertFalse(ReviewExchangeState.inFlight.value)
        assertEquals(null, ReviewExchangeState.pendingOutcome.value)
    }

    private fun validResponse(topOrigin: String, srv: String, reg: String): String {
        val link = "kypost://native-pair?sub=sub-tester01&srv=${enc(srv)}&reg=${enc(reg)}&pt=pt-demo-123"
        return buildJsonObject {
            put("app", "kypost")
            put("origin", topOrigin)
            put("payload", link)
        }.toString()
    }

    private fun enc(v: String): String = java.net.URLEncoder.encode(v, "UTF-8")

    private fun fakeCall(req: Request, code: Int, body: String): Call =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(code)
                    .message(if (code == 200) "OK" else "Error")
                    .body(body.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()
            .newCall(req)
}
