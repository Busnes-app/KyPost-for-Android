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
        for (protection in listOf(null, "future")) {
            assertEquals(refused, org.kysecurity.mail.pgp.draftHandoffMode(true, protection, true, "me@example.com"))
        }
        assertEquals(refused, org.kysecurity.mail.pgp.draftHandoffMode(null, null, true, "me@example.com"))
        // Nothing to encrypt a copy with here: webmail opens without one.
        for ((hasIdentity, protection) in listOf(false to "", false to "client", true to "server")) {
            assertEquals(org.kysecurity.mail.pgp.DraftHandoffMode.OPEN_WITHOUT_SAVE,
                org.kysecurity.mail.pgp.draftHandoffMode(hasIdentity, protection, true, "me@example.com"))
        }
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

    /** The cached rule can be older than a payment; an old refusal must not outlive it. */
    @Test
    fun theFileRuleIsAskedAgainForAMessageWithFiles() = runBlocking {
        var allowed = false
        var granted = ""
        var online = true
        var calls = 0
        val callFactory = FakeCallFactory { request ->
            calls++
            val body = """{"hasIdentity":false,"outboundFiles":{"localDomains":["example.test"],"allowed":$allowed$granted}}"""
            if (online) response(request, body, 200) else response(request, "unavailable", 503)
        }
        val controller = ComposePgpController(
            pairingProvider = { testPairing() },
            bootstrapClient = PgpBootstrapClient(callFactory = callFactory),
            recipientKeyClient = RecipientKeyClient(callFactory = callFactory),
        )
        val inside = listOf("ann@example.test")
        controller.composeState()
        assertNull(controller.fileRefusal(inside, files = 0))
        assertEquals(1, calls, "a message without files asks nothing")
        assertEquals(FileRefusal.NotYet, controller.fileRefusal(inside, files = 1))
        assertEquals(true, controller.filesNotAllowedYet())

        allowed = true
        assertEquals(false, controller.filesNotAllowedYet())
        assertNull(controller.fileRefusal(inside, files = 1))

        online = false
        assertEquals(
            FileRefusal.Outside(listOf("bob@outside.test")),
            controller.fileRefusal(inside + "bob@outside.test", files = 1),
            "without an answer the last known rule counts",
        )

        online = true
        granted = ""","granted":true"""
        assertEquals(
            FileRefusal.Outside(listOf("bob@outside.test"), granted = true),
            controller.fileRefusal(listOf("bob@outside.test"), files = 1),
        )
    }

    @Test
    fun aServerWithoutAFileRuleRefusesNothing() = runBlocking {
        val controller = controllerWith()
        assertNull(controller.fileRefusal(listOf("bob@outside.test"), files = 3))
        assertEquals(false, controller.filesNotAllowedYet())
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
    fun accountKeys_areTheServersRightNow() = runBlocking {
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
        assertEquals(org.kysecurity.mail.pgp.AccountKeys(setOf(PgpFingerprint.compute(TestPgpPrivateKey.ARMORED_PUBLIC)!!)), controller.accountKeys())
        key = TestPgpSecondKey.ARMORED_PUBLIC
        assertEquals(org.kysecurity.mail.pgp.AccountKeys(setOf(PgpFingerprint.compute(TestPgpSecondKey.ARMORED_PUBLIC)!!)), controller.accountKeys())
        key = ""
        assertNull(controller.accountKeys())
        status = 503
        assertNull(controller.accountKeys())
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
            controller.keylessRecipients(listOf("a@example.com", "b@example.com"), sign = false),
        )
    }

    /** The server's 409 is the real gate, so a failed lookup must never force the fallback. */
    @Test
    fun keylessRecipients_isEmptyOnFailure() = runBlocking {
        val controller = controllerWith(recipientStatus = 500, recipientBody = "boom")

        assertTrue(controller.keylessRecipients(listOf("a@example.com"), sign = false).isEmpty())
    }

    @Test
    fun keylessRecipients_withoutPairing_isEmpty() = runBlocking {
        val controller = ComposePgpController(
            pairingProvider = { null },
            bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
            recipientKeyClient = RecipientKeyClient(callFactory = FakeCallFactory { request -> response(request, "{}", 200) }),
        )

        assertTrue(controller.keylessRecipients(listOf("a@example.com"), sign = false).isEmpty())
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
            controllerWith(recipientBody = body(true), serverUrl = HOSTED).hostedCheck(asked, sign = false).check,
        )
        assertEquals(
            HostedCheck.Known(listOf("key@krotri.example"), emptyList(), listOf("none@krotri.example", "out@far.example")),
            controllerWith(recipientBody = body(false), serverUrl = HOSTED).hostedCheck(asked, sign = false).check,
        )
        assertEquals(HostedCheck.NotHosted, controllerWith(recipientBody = body(true)).hostedCheck(asked, sign = false).check)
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
        assertEquals(HostedCheck.Known(emptyList(), asked.take(3), asked.drop(3)), controller.hostedCheck(asked, sign = false).check)
        // Without the account's addresses the answer can't be checked against them.
        ComposePgpController.resetSessionCache()
        assertEquals(HostedCheck.Unknown, controllerWith(bootstrapBody = "no", recipientBody = """{"results":[{"address":"d@far.example"}]}""", serverUrl = HOSTED).hostedCheck(listOf("d@far.example"), sign = false).check)
    }

    /** The lookup, the domain rule and the message all use one form of an address. */
    @Test
    fun hostedCheck_asksForEachAddressInItsOneForm() = runBlocking {
        val requests = mutableListOf<String>()
        val controller = controllerWith(
            bootstrapBody = """{"hasIdentity":true,"protection":"client","accountAddresses":["me@company.example"]}""",
            recipientBody = """{"results":[{"address":"bob@company.example","hasKey":false},{"address":"out@far.example","hasKey":false}]}""",
            serverUrl = HOSTED,
            onLookup = { requests += okio.Buffer().also { body -> it.body!!.writeTo(body) }.readUtf8() },
        )
        val written = listOf("bob@company.example (Bob)", "Bob <\"bob\"@COMPANY.example>", "out@far.example(Out)")
        assertEquals(HostedCheck.Known(emptyList(), listOf("bob@company.example"), listOf("out@far.example")), controller.hostedCheck(written, sign = false).check)
        assertEquals(listOf("""{"addresses":["bob@company.example","out@far.example"],"sign":false,"acceptsV6":true}"""), requests)
        assertEquals(HostedCheck.NotAddresses(listOf("bob@company.example eve")), controller.hostedCheck(written + "bob@company.example eve", sign = false).check)
        assertEquals(1, requests.size, "nobody is looked up while an entry is unusable")
        assertEquals("bob@company.example,out@far.example", oneFormOf(written.joinToString(", ")))
    }

    /** During "Reconnect to server" the next account may be a hosted one: nothing may leave unasked. */
    @Test
    fun hostedCheck_withoutAPairingCannotTell() = runBlocking {
        val nobody = FakeCallFactory { error("no request without a pairing") }
        fun unpaired(demo: Boolean) =
            ComposePgpController({ null }, PgpBootstrapClient(callFactory = nobody), RecipientKeyClient(callFactory = nobody), demoModeProvider = { demo })
        assertEquals(org.kysecurity.mail.pgp.CheckedRecipients(HostedCheck.Unknown), unpaired(demo = false).hostedCheck(listOf("a@b.example"), sign = false))
        assertEquals(HostedCheck.NotHosted, unpaired(demo = true).hostedCheck(listOf("a@b.example"), sign = false).check)
        assertEquals(org.kysecurity.mail.demo.DemoMode.demoAccount(), unpaired(demo = true).hostedCheck(listOf("a@b.example"), sign = false).account)
    }

    /** An answer holds for the account that was asked, whichever kind of server it is on. */
    @Test
    fun hostedCheck_saysWhoseAnswerItIs() = runBlocking {
        for (server in listOf(HOSTED, testPairing().serverUrl)) {
            val answer = controllerWith(serverUrl = server).hostedCheck(emptyList(), sign = false)
            assertEquals(org.kysecurity.mail.mail.MailAccount("sub-1", server), answer.account)
        }
    }

    /** The bootstrap names only the primary address on a hosted server. */
    @Test
    fun hostedCheck_countsTheDomainsOfEveryMailbox() = runBlocking {
        val asked = listOf("a@company.example", "b@second.example", "c@far.example")
        fun controller(mailboxes: List<String>?) = controllerWith(
            bootstrapBody = """{"hasIdentity":true,"protection":"client","accountAddresses":["me@company.example"]}""",
            recipientBody = asked.joinToString(",", """{"results":[""", "]}") { """{"address":"$it","hasKey":false}""" },
            serverUrl = HOSTED,
            mailboxes = mailboxes,
        )
        for (unread in listOf(null, emptyList<String>())) assertEquals(HostedCheck.Unknown, controller(unread).hostedCheck(asked, sign = false).check)
        assertEquals(
            HostedCheck.Known(emptyList(), asked.take(2), asked.drop(2)),
            controller(listOf("me@company.example", "team@second.example")).hostedCheck(asked, sign = false).check,
        )
    }

    /** "Reconnect to server" can bring another account without a new session. */
    @Test
    fun whatIsCachedBelongsToOneAccount() = runBlocking {
        val asked = listOf("a@second.example")
        val body = """{"results":[{"address":"a@second.example","hasKey":false}]}"""
        controllerWith(recipientBody = body, serverUrl = HOSTED, mailboxes = listOf("me@second.example")).hostedCheck(asked, sign = false)
        val next = controllerWith(
            bootstrapBody = """{"hasIdentity":false,"suggestedUserIDs":["next@far.example"]}""",
            recipientBody = body, serverUrl = HOSTED, mailboxes = listOf("next@far.example"), subscriber = "sub-2",
        )
        assertEquals("next@far.example", next.accountAddress())
        assertEquals(HostedCheck.Known(emptyList(), emptyList(), asked), next.hostedCheck(asked, sign = false).check)
    }

    @Test
    fun hostedCheck_saysWhyItCannotTellWhenItKnows() = runBlocking {
        val asked = listOf("a@krotri.example")
        val limit = """{"code":"key_lookup_limit","error":"later"}"""
        assertEquals(HostedCheck.LookupLimit, controllerWith(recipientStatus = 429, recipientBody = limit, serverUrl = HOSTED).hostedCheck(asked, sign = false).check)
        assertEquals(HostedCheck.Unknown, controllerWith(recipientStatus = 429, recipientBody = "locked out", serverUrl = HOSTED).hostedCheck(asked, sign = false).check)
        assertEquals(HostedCheck.TooMany, controllerWith(recipientStatus = 413, recipientBody = "{}", serverUrl = HOSTED).hostedCheck(asked, sign = false).check)
    }

    @Test
    fun aCommaInsideAQuotedNameSplitsNobody() {
        assertEquals(listOf("\"Smith, Bob\" <bob@a.example>", "c@d.example"), splitAddresses("\"Smith, Bob\" <bob@a.example>, c@d.example"))
        assertEquals("bob@a.example,c@d.example", oneFormOf("\"Smith, Bob\" <bob@a.example>, c@d.example"))
    }

    /** Not an answer, so never "nobody has a key". */
    @Test
    fun hostedCheck_isUnknownWhenTheLookupFailsOrLeavesSomeoneOut() = runBlocking {
        val failed = controllerWith(recipientStatus = 503, recipientBody = "later", serverUrl = HOSTED)
        assertEquals(HostedCheck.Unknown, failed.hostedCheck(listOf("a@krotri.example"), sign = false).check)
        val partial = controllerWith(recipientBody = """{"results":[{"address":"a@krotri.example"}]}""", serverUrl = HOSTED)
        assertEquals(HostedCheck.Unknown, partial.hostedCheck(listOf("a@krotri.example", "b@krotri.example"), sign = false).check)
    }

    @Test
    fun aHostedAccountHasNoReadableDrafts() = runBlocking {
        assertEquals(false, controllerWith(serverUrl = HOSTED).composeState()?.readableDrafts)
        ComposePgpController.resetSessionCache()
        assertEquals(true, controllerWith().composeState()?.readableDrafts)
    }

    private fun controllerWith(
        bootstrapBody: String = """{"hasIdentity":true,"protection":"server"}""",
        recipientBody: String = """{"results":[]}""",
        recipientStatus: Int = 200,
        serverUrl: String = testPairing().serverUrl,
        mailboxes: List<String>? = listOf("me@primary.example"),
        subscriber: String = "sub-1",
        onLookup: (okhttp3.Request) -> Unit = {},
    ) = ComposePgpController(
        mailboxAddresses = { mailboxes },
        pairingProvider = { testPairing().copy(serverUrl = serverUrl, subscriberId = subscriber) },
        bootstrapClient = PgpBootstrapClient(callFactory = FakeCallFactory { request -> response(request, bootstrapBody, 200) }),
        recipientKeyClient = RecipientKeyClient(
            callFactory = FakeCallFactory { request -> response(request, recipientBody, recipientStatus).also { onLookup(request) } },
        ),
    )
}
