package org.kysecurity.mail

import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.PgpFingerprint
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.pgp.TestPgpPrivateKey
import org.kysecurity.mail.pgp.TestPgpSecondKey
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.Before
import org.junit.Test

private fun testPairing(deviceId: String = "d", deviceSecret: String = "s") = PairingData(
    subscriberId = "sub-1",
    serverUrl = "https://relay.example.com",
    registrationUrl = "",
    pairingToken = "",
    deviceId = deviceId,
    deviceSecret = deviceSecret,
    pairedAtEpochMs = 0L,
)

private const val HOSTED = "https://mail.krotri.app"

class ComposePgpControllerTest {

    /** The bootstrap cache is process-scoped, so it has to be cleared between tests. */
    @Before
    fun clearCache() = ComposePgpController.resetSessionCache()

    @Test
    fun draftHandoffFailsClosedExceptForKnownClientCustody() {
        val refused = org.kysecurity.mail.pgp.DraftHandoffMode.REFUSE
        for (protection in listOf(null, "server", "future")) {
            assertEquals(refused, org.kysecurity.mail.pgp.draftHandoffMode(true, protection, true, "me@example.com"))
        }
        assertEquals(refused, org.kysecurity.mail.pgp.draftHandoffMode(false, "client", true, "me@example.com"))
        assertEquals(refused, org.kysecurity.mail.pgp.draftHandoffMode(true, "client", true, ""))
        assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.OPEN_WITHOUT_SAVE,
            org.kysecurity.mail.pgp.draftHandoffMode(true, "client", false, ""))
        assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.ENCRYPT_AND_SAVE,
            org.kysecurity.mail.pgp.draftHandoffMode(true, "client", true, "me@example.com"))
    }

    @Test
    fun splitAddresses_flattensTheThreeCommaJoinedFields() {
        assertEquals(
            listOf("a@example.com", "b@example.com", "c@example.com"),
            splitAddresses("a@example.com, b@example.com", "", "c@example.com"),
        )
    }

    @Test
    fun splitAddresses_deduplicatesCaseInsensitively() {
        assertEquals(
            listOf("a@example.com"),
            splitAddresses("a@example.com", "A@Example.com", ""),
        )
    }

    @Test
    fun splitAddresses_dropsBlanksAndTrimsWhitespace() {
        assertEquals(listOf("a@example.com"), splitAddresses(" a@example.com , , ", "", ""))
    }

    @Test
    fun composeState_mapsBootstrapThroughPgpComposeStateOf() = runBlocking {
        val controller = controllerWith(bootstrapBody = """{"hasIdentity":true,"protection":"server"}""")

        assertEquals(
            PgpComposeState(canEncrypt = true, canSign = true, handoffToWebmail = false),
            controller.composeState(),
        )
    }

    @Test
    fun composeState_withoutPairing_isUnknown() = runBlocking {
        val controller = ComposePgpController(
            pairingProvider = { null },
            bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
        )

        assertNull(controller.composeState())
    }

    @Test
    fun composeState_whenBootstrapFails_isUnknownNotNoIdentity() = runBlocking {
        // Valid pairing, failed fetch: all-false flags here would read as "no identity" and let a
        // client-custody account send in the clear.
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, "unavailable", 503) }),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
        )

        assertNull(controller.composeState())
    }

    @Test
    fun composeState_withoutIdentity_isKnown() = runBlocking {
        val controller = controllerWith(bootstrapBody = """{"hasIdentity":false,"protection":""}""")

        assertEquals(
            PgpComposeState(canEncrypt = false, canSign = false, handoffToWebmail = false),
            controller.composeState(),
        )
    }

    @Test
    fun composeState_cachesASuccessForTheProcess() = runBlocking {
        var calls = 0
        val callFactory = FakeCallFactory { request ->
            calls++
            response(request, """{"hasIdentity":true,"protection":"server"}""", 200)
        }
        val firstController = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )
        val secondController = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )

        firstController.composeState()
        secondController.composeState()

        assertEquals(1, calls)
    }

    /** A bootstrap still in flight when the account is purged must not seed the next account's
     *  composer with the old account's custody and addresses. */
    @Test
    fun composeState_dropsABootstrapThatOutlivedItsSession() = runBlocking {
        var calls = 0
        val callFactory = FakeCallFactory { request ->
            calls++
            // The purge lands while the reply is on its way.
            if (calls == 1) {
                ProcessState.advanceGeneration()
                ComposePgpController.resetSessionCache()
            }
            response(request, """{"hasIdentity":true,"protection":"server"}""", 200)
        }
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )

        assertNull(controller.composeState())
        controller.composeState()

        assertEquals(2, calls)
    }

    /** Asked fresh each time and computed from the key, never the cached or claimed value. */
    @Test
    fun accountFingerprint_isTheServersKeyRightNow() = runBlocking {
        var status = 200
        var key = TestPgpPrivateKey.ARMORED_PUBLIC
        val callFactory = FakeCallFactory { request ->
            val body = buildJsonObject {
                put("hasIdentity", true)
                put("protection", "client")
                put("publicKey", key)
                put("fingerprint", "claimed")
            }
            response(request, body.toString(), status)
        }
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )

        controller.composeState()
        assertEquals(PgpFingerprint.compute(TestPgpPrivateKey.ARMORED_PUBLIC), controller.accountFingerprint())
        key = TestPgpSecondKey.ARMORED_PUBLIC
        assertEquals(PgpFingerprint.compute(TestPgpSecondKey.ARMORED_PUBLIC), controller.accountFingerprint())
        key = ""
        assertNull(controller.accountFingerprint())
        status = 503
        assertNull(controller.accountFingerprint())
    }

    @Test
    fun composeState_doesNotCacheAFailure() = runBlocking {
        var calls = 0
        val callFactory = FakeCallFactory { request ->
            calls++
            response(request, "unavailable", 503)
        }
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )

        controller.composeState()
        controller.composeState()

        assertEquals(2, calls)
    }

    @Test
    fun composeState_cachesBootstrapButReprobesEnrollment() = runBlocking {
        var calls = 0
        var enrolled = false
        val callFactory = FakeCallFactory { request ->
            calls++
            response(
                request,
                """{"hasIdentity":true,"protection":"client","suggestedUserIDs":["me@example.com"]}""",
                200,
            )
        }
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
            enrollmentProbe = { enrolled },
        )

        assertTrue(controller.composeState()!!.handoffToWebmail, "unenrolled device hands off")
        assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.OPEN_WITHOUT_SAVE, controller.draftHandoffMode())

        enrolled = true

        assertTrue(controller.composeState()!!.clientSide, "enrolling mid-session must take effect")
        assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.ENCRYPT_AND_SAVE, controller.draftHandoffMode())
        enrolled = false
        assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.OPEN_WITHOUT_SAVE, controller.draftHandoffMode())
        assertEquals(1, calls, "bootstrap itself is still cached")
    }

    @Test
    fun accountAddress_comesFromSuggestedUserIds() = runBlocking {
        val controller = controllerWith(
            bootstrapBody = """{"hasIdentity":true,"protection":"client","suggestedUserIDs":["me@example.com","alias@example.com"]}""",
        )

        assertEquals("me@example.com", controller.accountAddress())
    }

    @Test
    fun accountAddress_isBlankWhenBootstrapFails() = runBlocking {
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(
                callFactory = FakeCallFactory { request -> response(request, "boom", 503) },
            ),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
        )

        assertEquals("", controller.accountAddress())
    }

    @Test
    fun keylessRecipients_returnsTheAddressesWithNoKeyOnFile() = runBlocking {
        val body = """{"results":[
            {"address":"a@example.com","hasKey":true,"revoked":false,"expired":false,"tier":"contact-verified"},
            {"address":"b@example.com","hasKey":false,"revoked":false,"expired":false,"tier":"none"}
        ]}"""
        val controller = controllerWith(recipientBody = body)

        assertEquals(
            listOf("b@example.com"),
            controller.keylessRecipients(listOf("a@example.com", "b@example.com")),
        )
    }

    /** The server's 409 is the real gate, so a failed lookup must never force the fallback. */
    @Test
    fun keylessRecipients_isEmptyOnFailure() = runBlocking {
        val controller = controllerWith(recipientStatus = 500, recipientBody = "boom")

        assertTrue(controller.keylessRecipients(listOf("a@example.com")).isEmpty())
    }

    @Test
    fun keylessRecipients_withoutPairing_isEmpty() = runBlocking {
        val controller = ComposePgpController(
            pairingProvider = { null },
            bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
        )

        assertTrue(controller.keylessRecipients(listOf("a@example.com")).isEmpty())
    }

    @Test
    fun composeState_inDemoModeWithoutPairing_enablesLocalSendWithoutCaching() = runBlocking {
        var calls = 0
        val callFactory = FakeCallFactory { request ->
            calls++
            response(request, "should not be contacted in demo mode", 500)
        }
        val demoController = ComposePgpController(
            pairingProvider = { null },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
            demoModeProvider = { true },
        )

        assertEquals(
            PgpComposeState(canEncrypt = false, canSign = false, handoffToWebmail = false),
            demoController.composeState(),
        )
        assertEquals(org.kysecurity.mail.demo.DemoMode.DEMO_ADDRESS, demoController.accountAddress())
        assertEquals(listOf(org.kysecurity.mail.demo.DemoMode.DEMO_ADDRESS), demoController.accountAddresses())
        assertEquals(0, calls, "demo mode must not contact any server")

        // Demo bootstrap must never poison the process cache: a real/non-demo unpaired controller
        // immediately after must still fail closed.
        val realUnpairedController = ComposePgpController(
            pairingProvider = { null },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
            demoModeProvider = { false },
        )
        assertNull(realUnpairedController.composeState())
    }

    @Test
    fun composeState_pairedAccountFailsClosedEvenIfDemoProviderWereTrue() = runBlocking {
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, "unavailable", 503) }),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
            demoModeProvider = { true },
        )

        assertNull(controller.composeState(), "paired accounts must always fail closed when bootstrap fails")
    }

    /** The four kinds of recipient a hosted server tells apart, with and without its rule. */
    @Test
    fun hostedCheck_sortsRecipientsByWhatTheyMayGet() = runBlocking {
        fun body(encryptedOnly: Boolean) = """{"encryptedOnly":$encryptedOnly,"results":[
            {"address":"key@krotri.example","hasKey":true,"hosted":true},
            {"address":"none@krotri.example","hasKey":false,"hosted":true},
            {"address":"out@far.example","hasKey":false}
        ]}"""
        val asked = listOf("key@krotri.example", "None@krotri.example", "out@far.example")

        assertEquals(
            HostedCheck.Known(listOf("key@krotri.example"), listOf("none@krotri.example"), listOf("out@far.example")),
            controllerWith(recipientBody = body(true), serverUrl = HOSTED).hostedCheck(asked),
        )
        assertEquals(
            HostedCheck.Known(listOf("key@krotri.example"), emptyList(), listOf("none@krotri.example", "out@far.example")),
            controllerWith(recipientBody = body(false), serverUrl = HOSTED).hostedCheck(asked),
        )
        assertEquals(HostedCheck.NotHosted, controllerWith(recipientBody = body(true)).hostedCheck(asked))
    }

    /** A server that calls everyone an outsider changes nothing for our domain and the account's. */
    @Test
    fun hostedCheck_knowsItsOwnDomainsWithoutTheServer() = runBlocking {
        val asked = listOf("a@krotrimail.com", "b@company.example", "c@alias.example", "d@far.example")
        val controller = controllerWith(
            bootstrapBody = """{"hasIdentity":true,"protection":"client","accountAddresses":["me@company.example","me@alias.example"]}""",
            recipientBody = asked.joinToString(",", """{"results":[""", "]}") { """{"address":"$it","hasKey":false}""" },
            serverUrl = HOSTED,
        )
        assertEquals(HostedCheck.Known(emptyList(), asked.take(3), asked.drop(3)), controller.hostedCheck(asked))
        // Without the account's addresses the answer can't be checked against them.
        ComposePgpController.resetSessionCache()
        assertEquals(HostedCheck.Unknown, controllerWith(bootstrapBody = "no", recipientBody = """{"results":[{"address":"d@far.example"}]}""", serverUrl = HOSTED).hostedCheck(listOf("d@far.example")))
    }

    /** The lookup, the domain rule and the message all use one form of an address. */
    @Test
    fun hostedCheck_asksForEachAddressInItsOneForm() = runBlocking {
        val controller = controllerWith(
            bootstrapBody = """{"hasIdentity":true,"protection":"client","accountAddresses":["me@company.example"]}""",
            recipientBody = """{"results":[{"address":"bob@company.example","hasKey":false},{"address":"out@far.example","hasKey":false}]}""",
            serverUrl = HOSTED,
        )
        val written = listOf("bob@company.example (Bob)", "Bob <\"bob\"@COMPANY.example>", "out@far.example(Out)")
        assertEquals(HostedCheck.Known(emptyList(), listOf("bob@company.example"), listOf("out@far.example")), controller.hostedCheck(written))
        assertEquals(HostedCheck.NotAddresses(listOf("bob@company.example eve")), controller.hostedCheck(written + "bob@company.example eve"))
        assertEquals("bob@company.example,out@far.example", oneFormOf(written.joinToString(", ")))
    }

    /** Not an answer, so never "nobody has a key". */
    @Test
    fun hostedCheck_isUnknownWhenTheLookupFailsOrLeavesSomeoneOut() = runBlocking {
        val failed = controllerWith(recipientStatus = 503, recipientBody = "later", serverUrl = HOSTED)
        assertEquals(HostedCheck.Unknown, failed.hostedCheck(listOf("a@krotri.example")))
        val partial = controllerWith(recipientBody = """{"results":[{"address":"a@krotri.example"}]}""", serverUrl = HOSTED)
        assertEquals(HostedCheck.Unknown, partial.hostedCheck(listOf("a@krotri.example", "b@krotri.example")))
    }

    private fun controllerWith(
        bootstrapBody: String = """{"hasIdentity":true,"protection":"server"}""",
        recipientBody: String = """{"results":[]}""",
        recipientStatus: Int = 200,
        serverUrl: String = testPairing().serverUrl,
    ) = ComposePgpController(
        pairingProvider = { testPairing().copy(serverUrl = serverUrl) },
        bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, bootstrapBody, 200) }),
        recipientKeyClient = RecipientKeyClient(
            callFactory = FakeCallFactory { request -> response(request, recipientBody, recipientStatus) },
        ),
    )
}
