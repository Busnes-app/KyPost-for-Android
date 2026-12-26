package org.kysecurity.mail.mail

import org.kysecurity.mail.OfflineCall
import org.kysecurity.mail.HEADER_DEVICE_ID
import org.kysecurity.mail.HEADER_DEVICE_SECRET
import org.kysecurity.mail.pgp.OUTER_PLACEHOLDER_SUBJECT
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.testing.streamingResponse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private fun testPairing() = PairingData(
    subscriberId = "sub-1",
    serverUrl = "https://relay.example.com",
    registrationUrl = "",
    pairingToken = "",
    deviceId = "device-1",
    deviceSecret = "secret-1",
    pairedAtEpochMs = 0L,
)

/** In-memory fake matching this repo's hand-rolled-fake test style (no mocking framework).
 *
 *  [RelayMailSource] only ever *reads* the checkpoint (to build `since`); advancing it is
 *  MailRepository's job, after Room is durable. The write counters exist to keep it that way. */
private class FakeMailCursorProvider(
    var storedCursor: String? = null,
    var forceDue: Boolean = false,
) : MailCursorProvider {
    var savedCursor: String? = null
        private set
    var fullResyncRecorded = false
        private set

    override fun cursor(subscriberId: String, folder: String): String? = storedCursor
    override fun saveCursor(subscriberId: String, folder: String, cursor: String) {
        savedCursor = cursor
        storedCursor = cursor
    }
    override fun shouldForceFullResync(subscriberId: String, folder: String): Boolean = forceDue
    override fun recordFullResync(subscriberId: String, folder: String) {
        fullResyncRecorded = true
    }
}

private fun MailOutcome<MailFetchResult>.checkpoint(): MailCheckpoint =
    requireNotNull((this as MailOutcome.Success).value.checkpoint) { "fetchInbox must report a checkpoint" }

/** Fakes OkHttp's [Call.Factory] so RelayMailSource can be exercised without a real network call
 *  or a MockWebServer dependency — this repo has neither and prefers hand-rolled fakes. */
private class FakeCallFactory(private val responder: (Request) -> Response) : Call.Factory {
    val requests = mutableListOf<Request>()

    override fun newCall(request: Request): Call {
        requests.add(request)
        return FakeCall(request, responder(request))
    }
}

/** Records request bodies as well as requests — [FakeCallFactory] keeps only the latter, and the
 *  PGP send flags are body fields. Mirrors MfaResponseClientTest's body-capturing fake. */
private class BodyRecordingCallFactory(private val responder: (Request) -> Response) : Call.Factory {
    val bodies = mutableListOf<String>()
    val urls = mutableListOf<String>()

    override fun newCall(request: Request): Call {
        val buffer = okio.Buffer()
        request.body?.writeTo(buffer)
        bodies.add(buffer.readUtf8())
        urls.add(request.url.toString())
        return FakeCall(request, responder(request))
    }
}

/** A [Call.Factory] whose call always fails with [exception] — used to verify RelayMailSource's
 *  exception-to-[MailOutcome] mapping (e.g. a TLS pin mismatch) without a real network/TLS stack. */
private class ThrowingCallFactory(private val exception: Throwable) : Call.Factory {
    override fun newCall(request: Request): Call = object : OfflineCall(request) {
        override fun execute(): Response = throw exception
        override fun enqueue(responseCallback: Callback) = responseCallback.onFailure(this, java.io.IOException(exception))
        override fun cancel() {}
        override fun isExecuted(): Boolean = false
        override fun isCanceled(): Boolean = false
        override fun clone(): Call = this
    }
}

private class FakeCall(private val req: Request, private val response: Response) : OfflineCall(req) {
    private var executed = false
    private var canceled = false
    override fun execute(): Response {
        executed = true
        return response
    }
    override fun enqueue(responseCallback: Callback) = responseCallback.onResponse(this, response)
    override fun cancel() { canceled = true }
    override fun isExecuted(): Boolean = executed
    override fun isCanceled(): Boolean = canceled
    override fun clone(): Call = FakeCall(req, response)
}

private fun jsonResponse(request: Request, body: String, code: Int = 200): Response = Response.Builder()
    .request(request)
    .protocol(Protocol.HTTP_1_1)
    .code(code)
    .message("OK")
    .body(body.toResponseBody("application/json".toMediaType()))
    .build()

class RelayMailSourceTest {

    @Test
    fun freshPairing_noPersistedCursor_sendsSinceZero() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = null)
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "c1", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertTrue(outcome is MailOutcome.Success)
        assertEquals("0", callFactory.requests.single().url.queryParameter("since"))
        assertEquals("c1", outcome.checkpoint().cursor)
        assertEquals("sub-1", outcome.checkpoint().subscriberId)
    }

    /** The list rows render no bodies; only the opened message does, and it fetches its own from
     *  /api/mail/body. Measured against this client's own request shape (limit=50, since= always
     *  present, gzip): a since=0 window costs 151.4 KiB with bodies and 571 B without, and a poll
     *  carrying five new messages costs 15.9 KiB against 295 B. */
    @Test
    fun inboxRequest_optsOutOfMessageBodies() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "c1", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(storedCursor = null),
            callFactory = callFactory,
        )

        source.fetchInbox("INBOX", 50)

        assertEquals("0", callFactory.requests.single().url.queryParameter("bodies"))
    }

    @Test
    fun fetchMessageBody_addressesOneMessageByMailboxAndId() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"body": "<p>hi</p>", "bodyMode": "html"}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.fetchMessageBody("42", "Archive")

        val url = callFactory.requests.single().url
        assertEquals("/api/mail/body", url.encodedPath)
        assertEquals("42", url.queryParameter("messageId"))
        assertEquals("Archive", url.queryParameter("mailbox"))
    }

    @Test
    fun fetchMessageBody_carriesThisDevicesCredentials() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"body": "hi", "bodyMode": "plain"}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.fetchMessageBody("42", "INBOX")

        val request = callFactory.requests.single()
        assertEquals("device-1", request.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", request.header(HEADER_DEVICE_SECRET))
    }

    /** bodyMode travels with the body and is never sniffed from the text: a plain-text message
     *  containing an RFC 5322 address literal like <user@example.com> parses as an unknown tag and
     *  the address disappears from what the user is shown. The server knows from the MIME parse. */
    @Test
    fun fetchMessageBody_carriesTheServersBodyModeVerbatim() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"body": "mail <user@example.com> now", "bodyMode": "plain"}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val body = (source.fetchMessageBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals("mail <user@example.com> now", body.html)
        assertEquals("plain", body.bodyMode)
    }

    /** The endpoint carries body and bodyMode and nothing else; recipients live only in the Room
     *  row, and MailRepository merges them back. Empty here, never a fabricated single address. */
    @Test
    fun fetchMessageBody_reportsNoRecipientsRatherThanGuessingThem() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"body": "hi", "bodyMode": "plain"}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val body = (source.fetchMessageBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals(emptyList<String>(), body.toAddresses)
        assertEquals(emptyList<String>(), body.ccAddresses)
    }

    /** The request arrived and the server answered definitively. Wording it as a network problem
     *  sends the user to check their signal over a message that will never open. */
    @Test
    fun fetchMessageBody_missingMessageIsNotWordedAsAConnectivityFailure() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, "message not found", code = 404) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchMessageBody("42", "INBOX")

        assertFalse(outcome is MailOutcome.UpstreamFailure)
        assertFalse(outcome.userFacingMessage().orEmpty().contains("Couldn't reach"))
    }

    /** Same rule for a message too large for the server to hold in memory: a definite answer, and
     *  the 413 body is JSON, which must not reach a toast raw. */
    @Test
    fun fetchMessageBody_oversizeMessageIsNotWordedAsAConnectivityFailure() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"error": "message exceeds the maximum size"}""", code = 413)
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchMessageBody("42", "INBOX")

        assertFalse(outcome is MailOutcome.UpstreamFailure)
        val shown = outcome.userFacingMessage().orEmpty()
        assertFalse(shown.contains("Couldn't reach"))
        assertFalse(shown.contains("{"))
    }

    /** 502 IS the upstream failure the generic wording exists for — IMAP is down, retrying works. */
    @Test
    fun fetchMessageBody_imapFailureStaysAnUpstreamFailure() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, "failed to fetch message", code = 502) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        assertTrue(source.fetchMessageBody("42", "INBOX") is MailOutcome.UpstreamFailure)
    }

    @Test
    fun sinceZeroResponse_isFlaggedAsAFullWindow() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = null)
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "c1", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertEquals("0", callFactory.requests.single().url.queryParameter("since"))
        assertTrue((outcome as MailOutcome.Success).value.isFullWindow)
    }

    @Test
    fun cursorResponse_isNotFlaggedAsAFullWindow() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-42")
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "cursor-43", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertEquals(false, (outcome as MailOutcome.Success).value.isFullWindow)
    }

    /** Advancing the checkpoint here would acknowledge mail that has not reached Room yet; the
     *  relay would then never resend it. MailRepository commits it after reconciliation instead. */
    @Test
    fun fetchInbox_reportsTheCheckpointWithoutPersistingIt() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = null, forceDue = true)
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "c1", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertEquals("c1", outcome.checkpoint().cursor)
        assertTrue(outcome.checkpoint().wasFullResync)
        assertNull("the source must not write the cursor", cursorProvider.savedCursor)
        assertFalse("the source must not stamp the full resync", cursorProvider.fullResyncRecorded)
    }

    @Test
    fun subsequentPoll_sendsPersistedCursor() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-42")
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "cursor-43", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertEquals("cursor-42", callFactory.requests.single().url.queryParameter("since"))
        assertEquals("cursor-43", outcome.checkpoint().cursor)
    }

    @Test
    fun deltaPoll_parsesNewUpdatedAndRemoved() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-1")
        val body = """
            {
              "tabs": ["Work"],
              "byTab": {
                "Work": [
                  {"messageId": "m1", "sender": "a@example.com", "subject": "New", "body": "Full body", "label": "Work", "status": "unread", "changeType": "new"},
                  {"messageId": "m2", "sender": "b@example.com", "subject": "Updated", "label": "Work", "status": "read", "changeType": "updated", "wokenAt": "2026-10-12T09:00:00Z"}
                ]
              },
              "cursor": "cursor-2",
              "delta": true,
              "removed": ["m3"]
            }
        """.trimIndent()
        val callFactory = FakeCallFactory { request -> jsonResponse(request, body) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        val result = (outcome as MailOutcome.Success).value
        assertTrue(result.isDelta)
        assertEquals(setOf("m2"), result.updatedMessageIds)
        assertEquals(listOf("m3"), result.removedMessageIds)
        assertEquals(2, result.messages.size)
        assertNull(result.messages.first { it.id == "m2" }.body)
        assertEquals("Full body", result.messages.first { it.id == "m1" }.body)
        assertEquals("2026-10-12T09:00:00Z", result.messages.first { it.id == "m2" }.wokenAt)
        assertNull(result.messages.first { it.id == "m1" }.wokenAt)
        assertEquals("cursor-2", outcome.checkpoint().cursor)
    }

    /** Encrypted rows can arrive without bodies while preserving the relay's delta classification. */
    @Test
    fun deltaPoll_keepsEncryptedRowsFlagsWithoutBodies() {
        val body = """
            {
              "tabs": ["Work"],
              "byTab": {"Work": [
                {"messageId": "e1", "sender": "a@example.com", "subject": "New", "label": "Work",
                 "status": "unread", "changeType": "new", "pgpEncrypted": true, "pgpSigned": true},
                {"messageId": "e2", "sender": "b@example.com", "subject": "Updated", "label": "Work",
                 "status": "read", "changeType": "updated", "pgpEncrypted": true, "pgpSigned": true}
              ]},
              "cursor": "cursor-2", "delta": true, "removed": []
            }
        """.trimIndent()
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-1"),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val result = (source.fetchInbox("INBOX", 50) as MailOutcome.Success).value

        assertEquals(setOf("e2"), result.updatedMessageIds)
        assertEquals(setOf("e1", "e2"), result.messages.map { it.id }.toSet())
        result.messages.forEach { row ->
            assertTrue(row.pgpEncrypted)
            assertTrue(row.pgpSigned)
            assertNull(row.body)
        }
    }

    @Test
    fun explicitForceFullResync_sendsSinceZero_regardlessOfPersistedCursor() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-99")
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "cursor-100", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50, forceFullResync = true)

        assertEquals("0", callFactory.requests.single().url.queryParameter("since"))
        assertTrue(outcome.checkpoint().wasFullResync)
    }

    @Test
    fun cadenceDue_sendsSinceZero_evenWithoutExplicitForce() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = "cursor-5", forceDue = true)
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "cursor-6", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertEquals("0", callFactory.requests.single().url.queryParameter("since"))
        assertTrue(outcome.checkpoint().wasFullResync)
    }

    @Test
    fun fetchInbox_sendsPairingHeaders_notQueryParams() {
        val cursorProvider = FakeMailCursorProvider(storedCursor = null)
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"tabs": [], "byTab": {}, "cursor": "c1", "delta": true, "removed": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = cursorProvider,
            callFactory = callFactory,
        )

        source.fetchInbox("INBOX", 50)

        val sentRequest = callFactory.requests.single()
        assertEquals("device-1", sentRequest.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sentRequest.header(HEADER_DEVICE_SECRET))
        assertNull(sentRequest.url.queryParameter("sub"))
        assertNull(sentRequest.url.queryParameter("hash"))
    }

    @Test
    fun listFolders_sendsPairingHeaders_notQueryParams() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, """{"parent": null, "folders": []}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.listFolders(null)

        val sentRequest = callFactory.requests.single()
        assertEquals("device-1", sentRequest.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sentRequest.header(HEADER_DEVICE_SECRET))
        assertNull(sentRequest.url.queryParameter("sub"))
        assertNull(sentRequest.url.queryParameter("hash"))
    }

    @Test
    fun listFolders_carriesTheSpecialUseRole() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(
                request,
                """{"parent": "", "folders": [{"path": "Gesendet", "deletable": false, "special": "sent"}, {"path": "Work"}]}""",
            )
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val folders = (source.listFolders(null) as MailOutcome.Success).value.folders

        assertEquals(listOf(FolderInfo("Gesendet", false, "sent"), FolderInfo("Work", true, null)), folders)
    }

    @Test
    fun searchMail_queriesOneMailboxWithThisDevicesCredentials() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, """{"results": []}""") }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.searchMail("invoice & co", "INBOX.Sent", 50)

        val request = callFactory.requests.single()
        assertEquals("GET", request.method)
        assertEquals("/api/mail/search", request.url.encodedPath)
        assertEquals("invoice & co", request.url.queryParameter("q"))
        assertEquals("INBOX.Sent", request.url.queryParameter("mailbox"))
        assertEquals("50", request.url.queryParameter("limit"))
        assertEquals("device-1", request.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", request.header(HEADER_DEVICE_SECRET))
    }

    @Test
    fun searchMail_stampsResultsWithTheSearchedMailbox() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(
                request,
                """{"results": [{"messageId": "42", "sender": "a@example.com", "subject": "Invoice",
                    "label": "Billing", "keywords": ["${'$'}Phishing"], "status": "read",
                    "atUtc": "2026-10-09T12:00:00Z"}]}""",
            )
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val email = (source.searchMail("invoice", "Archive", 50) as MailOutcome.Success).value.single()

        assertEquals("42", email.id)
        assertEquals("Archive", email.folder)
        assertEquals("read", email.status)
        assertEquals("2026-10-09T12:00:00Z", email.atUtc)
        assertEquals(setOf("${'$'}Phishing", "Billing"), email.keywords)
        assertNull(email.body)
    }

    @Test
    fun searchMail_failuresAreOutcomesNotExceptions() {
        fun searchAgainst(code: Int, body: String): MailOutcome<List<org.kysecurity.mail.Email>> =
            RelayMailSource(
                pairingProvider = { testPairing() },
                cursorProvider = FakeMailCursorProvider(),
                callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
            ).searchMail("x", "INBOX", 50)

        assertTrue(searchAgainst(503, "search failed") is MailOutcome.ServiceUnavailable)
        assertTrue(searchAgainst(401, "") is MailOutcome.Unauthorized)
        assertTrue(searchAgainst(200, "<html>") is MailOutcome.UpstreamFailure)
    }

    @Test
    fun createFolder_sendsPairingHeaders_notQueryParams() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, "", code = 200) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.createFolder("INBOX", "New Folder")

        val sentRequest = callFactory.requests.single()
        assertEquals("device-1", sentRequest.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sentRequest.header(HEADER_DEVICE_SECRET))
        assertNull(sentRequest.url.queryParameter("sub"))
        assertNull(sentRequest.url.queryParameter("hash"))
    }

    @Test
    fun renameFolder_putsTheFolderAndItsNewLeaf() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, "", code = 200) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        assertTrue(source.renameFolder("Archive/Old", "New") is MailOutcome.Success)

        val sent = callFactory.requests.single()
        assertEquals("PUT", sent.method)
        assertEquals("/api/inbox/folders", sent.url.encodedPath)
        val body = okio.Buffer().also { sent.body!!.writeTo(it) }.readUtf8()
        val fields = Json.parseToJsonElement(body).jsonObject
        assertEquals("Archive/Old", fields["folder"]!!.jsonPrimitive.content)
        assertEquals("New", fields["name"]!!.jsonPrimitive.content)
        assertEquals("secret-1", sent.header(HEADER_DEVICE_SECRET))
    }

    @Test
    fun folderMutations_surfaceTheServersRefusal() {
        fun renameAgainst(code: Int, body: String) = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
        ).renameFolder("Archive/Old", "New")

        val refused = renameAgainst(400, "built-in folders cannot be renamed")
        assertEquals("built-in folders cannot be renamed", (refused as MailOutcome.BadRequest).message)
        assertTrue(renameAgainst(502, "imap rename failed") is MailOutcome.UpstreamFailure)
        assertTrue(renameAgainst(401, "") is MailOutcome.Unauthorized)
    }

    @Test
    fun deleteFolder_sendsPairingHeaders_notQueryParams() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, "", code = 200) }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.deleteFolder("INBOX/Old")

        val sentRequest = callFactory.requests.single()
        assertEquals("device-1", sentRequest.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sentRequest.header(HEADER_DEVICE_SECRET))
        assertNull(sentRequest.url.queryParameter("sub"))
        assertNull(sentRequest.url.queryParameter("hash"))
        assertEquals("INBOX/Old", sentRequest.url.queryParameter("folder"))
    }

    @Test
    fun downloadAttachment_sendsPairingHeaders_notQueryParams() {
        val callFactory = FakeCallFactory { request ->
            Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .header("Content-Disposition", "attachment; filename=\"file.pdf\"")
                .header("Content-Type", "application/pdf")
                .body("bytes".toResponseBody("application/pdf".toMediaType()))
                .build()
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.downloadAttachment("m1", "INBOX", 0)

        val sentRequest = callFactory.requests.single()
        assertEquals("device-1", sentRequest.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", sentRequest.header(HEADER_DEVICE_SECRET))
        assertNull(sentRequest.url.queryParameter("sub"))
        assertNull(sentRequest.url.queryParameter("hash"))
    }

    @Test
    fun downloadAttachment_readsBodiesLargerThanOneOkioSegment() {
        // Deliberately not a round multiple of 8192, so a truncation to any segment boundary shows.
        val payload = ByteArray(200_000) { (it % 251).toByte() }
        val callFactory = FakeCallFactory { request ->
            streamingResponse(
                request,
                payload,
                contentType = "application/pdf",
                headers = mapOf(
                    "Content-Disposition" to "attachment; filename=\"big.pdf\"",
                    "Content-Type" to "application/pdf",
                ),
            )
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.downloadAttachment("m1", "INBOX", 0)

        assertTrue("expected Success, got $outcome", outcome is MailOutcome.Success)
        val downloaded = (outcome as MailOutcome.Success).value
        assertEquals(payload.size, downloaded.bytes.size)
        assertTrue("attachment bytes were altered in transit", payload.contentEquals(downloaded.bytes))
        assertEquals("big.pdf", downloaded.name)
    }

    /** A small limit stands in for the real 25 MB bound; bodies read one segment at a time. */
    private fun readBoundedFrom(bytes: ByteArray, limit: Long): ByteArray {
        val body = streamingResponse(Request.Builder().url("https://relay.example.com/a").build(), bytes).body!!
        return readBounded(body, limit)
    }

    @Test
    fun readBounded_throwsRatherThanTruncatingAnOversizedBody() {
        val oversized = ByteArray(10_001) { (it % 251).toByte() }
        try {
            readBoundedFrom(oversized, 10_000L)
            fail("expected an IOException for a body past the limit")
        } catch (expected: java.io.IOException) {
            assertTrue(expected.message.orEmpty().contains("larger than"))
        }
    }

    /** The declared length now refuses the body before a byte is read, rather than reading `limit`
     *  of them and then discovering there was more. */
    @Test
    fun readBounded_refusesAnOversizedBodyWithoutReadingIt() {
        val oversized = ByteArray(10_001) { (it % 251).toByte() }
        val response = streamingResponse(
            Request.Builder().url("https://relay.example.com/a").build(),
            oversized,
        )
        try {
            readBounded(response.body!!, 10_000L)
            fail("expected an IOException for a body past the limit")
        } catch (expected: java.io.IOException) {
            assertTrue(expected.message.orEmpty().contains("declared"))
        }
    }

    @Test
    fun readBounded_acceptsABodyExactlyAtTheLimit() {
        // The boundary the truncation check must not over-reject: a body of exactly the limit is
        // legitimate, and `exhausted()` has to report end-of-stream rather than "more to come".
        val exact = ByteArray(10_000) { (it % 251).toByte() }
        assertTrue(exact.contentEquals(readBoundedFrom(exact, 10_000L)))
    }

    @Test
    fun readBounded_readsAMultiSegmentBodyUnderTheLimitWhole() {
        // Not a round multiple of 8192, so a truncation to any Okio segment boundary shows.
        val payload = ByteArray(200_000) { (it % 251).toByte() }
        assertTrue(payload.contentEquals(readBoundedFrom(payload, 25L * 1024 * 1024)))
    }

    @Test
    fun relayRequests_refuseAPersistedNonHttpsServerUrl() {
        // A pairing saved before the https gate existed; its requests carry X-Kypost-Device-Secret.
        var called = false
        val callFactory = FakeCallFactory { request ->
            called = true
            streamingResponse(request, ByteArray(0))
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing().copy(serverUrl = "http://relay.example") },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50, forceFullResync = false)

        assertTrue("expected BadRequest, got $outcome", outcome is MailOutcome.BadRequest)
        assertFalse("the request must never reach the network", called)
    }

    @Test
    fun tlsPinMismatch_mapsToCertificateMismatch_notGenericNetworkError() {
        val callFactory = ThrowingCallFactory(javax.net.ssl.SSLPeerUnverifiedException("pin mismatch"))
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertTrue(outcome is MailOutcome.CertificateMismatch)
        assertEquals("pin mismatch", (outcome as MailOutcome.CertificateMismatch).message)
    }

    @Test
    fun tlsPinMismatch_onDownloadAttachment_alsoMapsToCertificateMismatch() {
        val callFactory = ThrowingCallFactory(javax.net.ssl.SSLPeerUnverifiedException("pin mismatch"))
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.downloadAttachment("m1", "INBOX", 0)

        assertTrue(outcome is MailOutcome.CertificateMismatch)
    }

    /** A hosted server's rule. The plain route adds clientSideNeeded for older apps; the code wins. */
    @Test
    fun send409EncryptionRequired_winsOverClientSideNeeded() {
        for ((noKey, clientSide) in listOf("""["b@example.com"]""" to "", "[]" to ""","clientSideNeeded":true""")) {
            val body = """{"error":"Nothing was sent.","code":"encryption_required","recipients":["a@example.com","b@example.com"],"noKey":$noKey$clientSide}"""
            val source = RelayMailSource(
                pairingProvider = { testPairing() },
                cursorProvider = FakeMailCursorProvider(),
                callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
            )

            val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

            val expected = if (clientSide.isEmpty()) listOf("b@example.com") else emptyList()
            assertEquals(
                MailOutcome.EncryptionRequired(listOf("a@example.com", "b@example.com"), expected, "Nothing was sent."),
                outcome,
            )
            assertTrue("nothing went out, so asking again is safe", outcome.refusedBeforeSending())
        }
    }

    @Test
    fun send409WithClientSideNeeded_mapsToClientSideNeeded() {
        val body = """{"error":"this account's PGP key is end-to-end protected, so the server cannot sign or encrypt on your behalf","clientSideNeeded":true}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
        )

        val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        assertTrue("expected ClientSideNeeded, got $outcome", outcome is MailOutcome.ClientSideNeeded)
    }

    /** No answer means "maybe sent" only once the whole message has gone out. */
    @Test
    fun aSendWithoutAnAnswerMayHaveBeenSent() {
        fun sends(writesTheBody: Boolean, answer: (Request) -> Response): List<MailOutcome<MailSendOutcome>> {
            val source = RelayMailSource(
                pairingProvider = { testPairing() },
                cursorProvider = FakeMailCursorProvider(),
                callFactory = Call.Factory { request ->
                    object : OfflineCall(request) {
                        override fun execute(): Response {
                            if (writesTheBody) request.body!!.writeTo(okio.Buffer())
                            return answer(request)
                        }
                        override fun enqueue(responseCallback: Callback) = error("not used")
                        override fun cancel() = Unit
                        override fun isExecuted() = false
                        override fun isCanceled() = false
                        override fun clone(): Call = this
                    }
                },
            )
            val draft = MailDraft(to = "a@example.com", subject = "s", body = "b")
            val encrypted = ClientEncryptedMessage(
                from = "me@example.com", to = listOf("a@example.com"), cc = emptyList(), bcc = emptyList(),
                deliveries = emptyList(), sentCopy = "x", signed = false,
            )
            return listOf(source.sendMail(draft), source.sendMail(draft.copy(sendDelay = true)), source.sendClientEncrypted(encrypted))
        }
        val maybe = listOf(false, true, false).map { MailOutcome.SendUnanswered(held = it) }
        val timeout = { _: Request -> throw java.net.SocketTimeoutException("timeout") }

        assertEquals(maybe, sends(writesTheBody = true, timeout))
        assertEquals(List(3) { MailOutcome.UpstreamFailure("timeout") }, sends(writesTheBody = false, timeout))
        for (code in listOf(504, 524)) assertEquals(maybe, sends(writesTheBody = true) { jsonResponse(it, "<html>", code) })
        // An answer from the server itself is one, also when it says no.
        for (code in listOf(400, 429, 502, 503)) {
            assertTrue(sends(writesTheBody = true) { jsonResponse(it, "no", code) }.none { it is MailOutcome.SendUnanswered })
        }
        assertTrue(sends(writesTheBody = true) { jsonResponse(it, setupRequired, 403) }.all { it is MailOutcome.EncryptionSetupRequired })
    }

    /** What still waits in this app has not gone out. */
    @Test
    fun aMessageCountsAsWrittenOnlyOnceItLeftTheApp() {
        val stuck = object : okio.Sink {
            override fun write(source: okio.Buffer, byteCount: Long): Unit = throw java.io.IOException("broken pipe")
            override fun flush() = Unit
            override fun timeout() = okio.Timeout.NONE
            override fun close() = Unit
        }
        val body = SendBody("short".toRequestBody(null))
        assertThrows(java.io.IOException::class.java) { body.writeTo(stuck.buffer()) }
        assertFalse(body.written)

        body.writeTo(okio.Buffer())
        assertTrue(body.written)
    }

    /** These wait for mail servers behind the relay, longer than an ordinary answer may take. */
    @Test
    fun callsThatWaitForAnotherServerMayTakeLonger() {
        val slow = mutableListOf<String>()
        val quick = mutableListOf<String>()
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                (if (request.tag(org.kysecurity.mail.SlowReply::class.java) != null) slow else quick) += request.url.encodedPath
                jsonResponse(request, "{}")
            },
        )
        val draft = MailDraft(to = "a@example.com", subject = "s", body = "b")
        source.sendMail(draft)
        source.sendClientEncrypted(
            ClientEncryptedMessage(
                from = "me@example.com", to = listOf("a@example.com"), cc = emptyList(), bcc = emptyList(),
                deliveries = emptyList(), sentCopy = "x", signed = false,
            ),
        )
        source.saveDraft(draft)
        source.saveClientEncryptedDraft(ClientEncryptedDraft("a@example.com", "x"))
        source.downloadAttachment("1", "INBOX", 0)
        source.answerInvite("1", "INBOX", 0, Rsvp.entries.first(), testPairing().mailAccount())
        source.fetchInbox("INBOX", 50)

        assertEquals(
            listOf("/api/mail/send", "/api/mail/send-pgp", "/api/mail/draft", "/api/mail/draft", "/api/mail/attachment", "/api/calendar/rsvp"),
            slow,
        )
        assertEquals(listOf("/api/inbox"), quick)
    }

    /** OkHttp re-sends an ordinary POST whose connection failed after the request went out. */
    @Test
    fun sendBodyIsOneShot_soOkHttpNeverResendsIt() {
        var oneShot: Boolean? = null
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                oneShot = request.body?.isOneShot()
                jsonResponse(request, """{"ok":true}""")
            },
        )

        source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        assertEquals(true, oneShot)
    }

    /** A replayed draft POST leaves two drafts in the user's Drafts folder. */
    @Test
    fun clientEncryptedDraftBodyIsOneShot_soOkHttpNeverResendsIt() {
        var oneShot: Boolean? = null
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                oneShot = request.body?.isOneShot()
                jsonResponse(request, """{"ok":true}""")
            },
        )

        source.saveClientEncryptedDraft(ClientEncryptedDraft("a@example.com", "MIME"))

        assertEquals(true, oneShot)
    }

    @Test
    fun send409WithoutMarker_staysBadRequest() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, """{"error":"conflict"}""", code = 409) },
        )

        val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        assertTrue("expected BadRequest, got $outcome", outcome is MailOutcome.BadRequest)
    }

    /** The keyless-recipient refusal. Nothing was delivered — the 409 happens before any SMTP —
     *  so re-sending with allowPickupFallback cannot duplicate the message. */
    @Test
    fun send409WithKeylessRecipients_mapsToPickupFallbackNeeded() {
        val body = """{"error":"some recipients have no usable PGP key","keylessRecipients":["carol@example.com"],"pickupFallbackAvailable":true}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
        )

        val outcome = source.sendMail(
            MailDraft(to = "carol@example.com", subject = "s", body = "b", encrypt = true),
        )

        assertTrue("expected PickupFallbackNeeded, got $outcome", outcome is MailOutcome.PickupFallbackNeeded)
        assertEquals(
            listOf("carol@example.com"),
            (outcome as MailOutcome.PickupFallbackNeeded).keylessRecipients,
        )
    }

    @Test
    fun send409WithBothMarkers_prefersClientSideNeeded() {
        val body = """{"error":"e2e","clientSideNeeded":true,"keylessRecipients":["carol@example.com"]}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
        )

        val outcome = source.sendMail(
            MailDraft(to = "carol@example.com", subject = "s", body = "b", encrypt = true),
        )

        assertTrue("expected ClientSideNeeded, got $outcome", outcome is MailOutcome.ClientSideNeeded)
    }

    @Test
    fun send409WithNeitherField_isGenericBadRequest() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, """{"error":"conflict"}""", code = 409) },
        )

        val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        assertTrue("expected BadRequest, got $outcome", outcome is MailOutcome.BadRequest)
        assertTrue(
            "raw JSON must not reach the user: $outcome",
            !(outcome as MailOutcome.BadRequest).message.contains("{"),
        )
    }

    @Test
    fun send409WithEmptyKeylessList_isGenericBadRequest() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory {
                request -> jsonResponse(request, """{"error":"x","keylessRecipients":[]}""", code = 409)
            },
        )

        val outcome = source.sendMail(
            MailDraft(to = "a@example.com", subject = "s", body = "b", encrypt = true),
        )

        assertTrue("expected BadRequest, got $outcome", outcome is MailOutcome.BadRequest)
    }

    @Test
    fun send502_carriesTheServersPlainTextReason() {
        val reason = "failed to deliver a pickup link to any recipient; nothing was sent"
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, reason, code = 502) },
        )

        val outcome = source.sendMail(
            MailDraft(to = "a@example.com", subject = "s", body = "b", encrypt = true),
        )

        assertEquals(reason, (outcome as MailOutcome.UpstreamFailure).message)
    }

    @Test
    fun send422FromTheSafetyChecks_showsTheServersSentence() {
        fun answer(body: String) = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 422) },
        ).sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        val refused = answer("""{"ok":false,"code":"send_safety","error":"Files can't go there."}""")
        assertEquals("Files can't go there.", (refused as MailOutcome.BadRequest).message)
        assertTrue(answer("""{"code":"something_else","error":"x"}""") is MailOutcome.UpstreamFailure)
        assertTrue(answer("no JSON") is MailOutcome.UpstreamFailure)
    }

    @Test
    fun resendWithFallback_differsOnlyInAllowPickupFallback() {
        val callFactory = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )
        val draft = MailDraft(
            to = "carol@example.com", cc = "bob@example.com", subject = "hi", body = "<p>hello</p>",
            mode = "html", encrypt = true, sign = true,
        )

        source.sendMail(draft)
        source.sendMail(draft.copy(allowPickupFallback = true))

        // Compared structurally, not as strings: kotlinx.serialization's encodeDefaults is false,
        // so the refused attempt omits allowPickupFallback entirely rather than sending false.
        val wireJson = Json { ignoreUnknownKeys = true }
        val first = wireJson.decodeFromString<RelayMailRequestDto>(callFactory.bodies[0])
        val second = wireJson.decodeFromString<RelayMailRequestDto>(callFactory.bodies[1])
        assertEquals(false, first.allowPickupFallback)
        assertEquals(true, second.allowPickupFallback)
        assertEquals(first, second.copy(allowPickupFallback = false))
    }

    @Test
    fun send200WithWarning_isSuccessCarryingTheWarning() {
        val body = """{"ok":true,"sentSaved":false,"warning":"failed to deliver a pickup link to 1 of 3 recipient(s)"}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val outcome = source.sendMail(
            MailDraft(to = "a@example.com", subject = "s", body = "b", encrypt = true),
        )

        val sent = (outcome as MailOutcome.Success).value
        assertEquals("failed to deliver a pickup link to 1 of 3 recipient(s)", sent.warning)
        assertEquals(false, sent.sentSaved)
    }

    @Test
    fun rateLimit429_carriesRetryAfterSeconds() {
        val callFactory = FakeCallFactory { request ->
            Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(429)
                .message("Too Many Requests")
                .header("Retry-After", "120")
                .body("too many requests".toResponseBody("text/plain".toMediaType()))
                .build()
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertTrue("expected RateLimited, got $outcome", outcome is MailOutcome.RateLimited)
        assertEquals(120L, (outcome as MailOutcome.RateLimited).retryAfterSeconds)
    }

    @Test
    fun rateLimit429_withoutUsableRetryAfter_hasNullDelay() {
        val callFactory = FakeCallFactory { request ->
            Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(429)
                .message("Too Many Requests")
                .header("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT")
                .body("too many requests".toResponseBody("text/plain".toMediaType()))
                .build()
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertTrue("expected RateLimited, got $outcome", outcome is MailOutcome.RateLimited)
        assertNull((outcome as MailOutcome.RateLimited).retryAfterSeconds)
    }

    @Test
    fun rateLimit429_onDownloadAttachment_alsoMapsToRateLimited() {
        val callFactory = FakeCallFactory { request ->
            Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(429)
                .message("Too Many Requests")
                .header("Retry-After", "30")
                .body("too many requests".toResponseBody("text/plain".toMediaType()))
                .build()
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        val outcome = source.downloadAttachment("m1", "INBOX", 0)

        assertTrue("expected RateLimited, got $outcome", outcome is MailOutcome.RateLimited)
        assertEquals(30L, (outcome as MailOutcome.RateLimited).retryAfterSeconds)
    }

    @Test
    fun inboxResponse_carriesPgpFieldsThroughToUiEmail() {
        val body = """
            {"tabs":["Inbox"],"byTab":{"Inbox":[
              {"messageId":"1","sender":"a@example.com","subject":"[Encrypted] Email Sent by KyPost",
               "pgpEncrypted":true,"pgpSigned":true,"pgpVerified":true,"pgpSignerFingerprint":"ABCD"},
              {"messageId":"2","sender":"b@example.com","subject":"plain"}
            ]},"cursor":"7","delta":false,"removed":[]}
        """.trimIndent()
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val outcome = source.fetchInbox("INBOX", 50)

        assertTrue("expected Success, got $outcome", outcome is MailOutcome.Success)
        val messages = (outcome as MailOutcome.Success).value.messages
        val encrypted = messages.first { it.id == "1" }
        assertTrue(encrypted.pgpEncrypted)
        assertTrue(encrypted.pgpSigned)
        assertTrue(encrypted.pgpVerified)
        assertEquals("ABCD", encrypted.pgpSignerFingerprint)
        assertEquals("", encrypted.pgpDecryptError)
        // Absent fields are omitempty server-side, so their defaults are the contract for
        // ordinary mail — not an unknown state.
        val plain = messages.first { it.id == "2" }
        assertEquals(false, plain.pgpEncrypted)
        assertEquals("", plain.pgpSignerFingerprint)
    }

    @Test
    fun sendMail_putsPgpFlagsOnTheWire() {
        val callFactory = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.sendMail(
            MailDraft(
                to = "bob@example.com", subject = "hi", body = "hello",
                sign = true, encrypt = true, allowPickupFallback = true,
            ),
        )

        val sent = callFactory.bodies.single()
        assertTrue("expected sign in $sent", sent.contains("\"sign\":true"))
        assertTrue("expected encrypt in $sent", sent.contains("\"encrypt\":true"))
        assertTrue("expected allowPickupFallback in $sent", sent.contains("\"allowPickupFallback\":true"))
    }

    @Test
    fun encryptedDraft_postsOnlyRecipientAndCiphertext() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true}""") }
        val source = RelayMailSource(
            pairingProvider = { testPairing() }, cursorProvider = FakeMailCursorProvider(), callFactory = calls,
        )
        val draft = ClientEncryptedDraft("alice@example.com", "encrypted MIME")
        assertTrue(source.saveClientEncryptedDraft(draft) is MailOutcome.Success)
        assertEquals("https://relay.example.com/api/mail/draft", calls.urls.single())
        val fields = Json.parseToJsonElement(calls.bodies.single()) as kotlinx.serialization.json.JsonObject
        assertEquals(setOf("to", "pgpDraft"), fields.keys)
        assertEquals(Json.parseToJsonElement("\"alice@example.com\""), fields["to"])
        assertEquals(Json.parseToJsonElement("\"encrypted MIME\""), fields["pgpDraft"])
        assertEquals("ClientEncryptedDraft(redacted)", draft.toString())
    }

    @Test
    fun encryptedDraftRejectsUnacknowledgedSuccessResponses() {
        for (body in listOf("{\"ok\":false}", "{}", "not JSON", "{\"ok\":\"true\"}")) {
            val calls = BodyRecordingCallFactory { request -> jsonResponse(request, body) }
            val source = RelayMailSource(
                pairingProvider = { testPairing() }, cursorProvider = FakeMailCursorProvider(), callFactory = calls,
            )
            assertTrue("unacknowledged 200 accepted: $body",
                source.saveClientEncryptedDraft(ClientEncryptedDraft("a@example.com", "MIME")) is MailOutcome.UpstreamFailure)
        }
    }

    @Test
    fun saveDraft_omitsPgpFlags() {
        val callFactory = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true}""") }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.saveDraft(
            MailDraft(to = "bob@example.com", subject = "hi", body = "hello", encrypt = true, sign = true),
        )

        val wireJson = Json { ignoreUnknownKeys = true }
        val sent = wireJson.decodeFromString<RelayMailRequestDto>(callFactory.bodies.single())
        assertEquals(false, sent.sign)
        assertEquals(false, sent.encrypt)
        assertEquals(false, sent.allowPickupFallback)
    }

    @Test
    fun calendarReply_ridesOnSendOnly_andIsAbsentOtherwise() {
        val callFactory = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )
        val rsvp = MailDraft(
            to = "boss@example.com", subject = "Accepted: x", body = "b",
            from = "alias@example.com", calendarReply = "BEGIN:VCALENDAR\r\n",
        )

        assertTrue(source.sendMail(rsvp) is MailOutcome.Success)
        source.sendMail(rsvp.copy(calendarReply = null))
        source.saveDraft(rsvp)

        val wire = Json.parseToJsonElement(callFactory.bodies[0]).jsonObject
        assertEquals("https://relay.example.com/api/mail/send", callFactory.urls[0])
        assertEquals("BEGIN:VCALENDAR\r\n", wire["calendarReply"]!!.jsonObject["ics"]!!.jsonPrimitive.content)
        assertEquals("alias@example.com", wire["from"]!!.jsonPrimitive.content)
        // The relay refuses calendarReply beside either flag; encodeDefaults=false omits them.
        assertNull(wire["encrypt"])
        assertNull(wire["sign"])
        assertFalse("calendarReply" in Json.parseToJsonElement(callFactory.bodies[1]).jsonObject)
        assertFalse("calendarReply" in Json.parseToJsonElement(callFactory.bodies[2]).jsonObject)
    }

    @Test
    fun calendarReplyAck_isReadOnlyAsAJsonTrue() {
        fun send(body: String) = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        ).sendMail(MailDraft(to = "boss@example.com", subject = "s", body = "b", calendarReply = "x"))

        val acked = send("""{"ok":true,"sentSaved":true,"warning":"","calendarReply":true}""")
        assertTrue((acked as MailOutcome.Success).value.calendarReplySent)
        // An older relay ignores the field and still answers 200: the organizer got plain mail.
        val ignored = send("""{"ok":true,"sentSaved":true,"warning":""}""")
        assertFalse((ignored as MailOutcome.Success).value.calendarReplySent)
        assertFalse(send("""{"ok":true,"calendarReply":false}""").let { (it as MailOutcome.Success).value.calendarReplySent })
        // Not a JSON boolean: the reply is not understood, so it is not a success either.
        assertEquals(MailOutcome.SendUnanswered(held = false), send("""{"ok":true,"calendarReply":"yes"}"""))
        // A quoted boolean is a string, not the ack; kotlinx would otherwise coerce it.
        listOf("\"true\"", "\"false\"", "1", "null").forEach { value ->
            val outcome = send("""{"ok":true,"calendarReply":$value}""")
            assertEquals(value, MailOutcome.SendUnanswered(held = false), outcome)
        }
    }

    @Test
    fun queuedRsvp_neverReachesAReplacementAccountsRelay() {
        var pairing = testPairing()
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"calendarReply":true}""") }
        val source = RelayMailSource(pairingProvider = { pairing }, cursorProvider = FakeMailCursorProvider(), callFactory = calls)
        val rsvp = MailDraft(to = "boss@example.com", subject = "Accepted: x", body = "b", calendarReply = "ics")

        // Queued under the first account...
        val account = assertNotNullAccount(source.currentAccount())
        val session = org.kysecurity.mail.ProcessState.generation()
        // ...then the pairing is replaced before the worker runs: first the staged window, where
        // the new pairing is saved but the purge has not yet advanced the generation.
        pairing = testPairing().copy(subscriberId = "sub-2", serverUrl = "https://other-relay.example.org")
        assertTrue(sendBoundRsvp(rsvp, account, session, source::sendMail) is MailOutcome.Unauthorized)
        // ...and after the purge, when the session itself has ended.
        org.kysecurity.mail.ProcessState.advanceGeneration()
        assertNull(sendBoundRsvp(rsvp, account, session, source::sendMail))

        assertEquals(emptyList<String>(), calls.urls)
        // The same account in the same session still sends.
        pairing = testPairing()
        val now = org.kysecurity.mail.ProcessState.generation()
        assertTrue(sendBoundRsvp(rsvp, account, now, source::sendMail) is MailOutcome.Success)
        assertEquals(listOf("https://relay.example.com/api/mail/send"), calls.urls)
    }

    private fun assertNotNullAccount(account: MailAccount?): MailAccount {
        assertTrue(account != null)
        return account!!
    }

    @Test
    fun calendarReplyRefusal_surfacesTheRelaysReason() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(400).message("Bad Request")
                    .body("invalid calendar reply: calendar reply needs exactly one VEVENT".toResponseBody("text/plain".toMediaType()))
                    .build()
            },
        )

        val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b", calendarReply = "x"))

        assertEquals(
            "invalid calendar reply: calendar reply needs exactly one VEVENT",
            (outcome as MailOutcome.BadRequest).message,
        )
    }

    @Test
    fun listAttachments_carriesTheCalendarMethod() {
        val body = """{"ok":true,"attachments":[{"index":0,"name":"a.pdf","mimeType":"application/pdf","size":3},""" +
            """{"index":1,"name":"invite.ics","mimeType":"text/calendar","size":9,"calendarMethod":"REQUEST"}]}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val infos = (source.listAttachments("7", "INBOX") as MailOutcome.Success).value

        assertEquals(listOf("", "REQUEST"), infos.map { it.calendarMethod })
    }

    @Test
    fun sendClientEncrypted_postsCiphertextToTheSendPgpEndpoint() {
        val callFactory = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""")
        }
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )

        source.sendClientEncrypted(
            ClientEncryptedMessage(
                from = "me@example.com",
                to = listOf("alice@example.com"),
                cc = emptyList(),
                bcc = listOf("carol@example.com"),
                deliveries = listOf(
                    ClientEncryptedDelivery(listOf("alice@example.com"), "MIME-A"),
                    ClientEncryptedDelivery(listOf("carol@example.com"), "MIME-B"),
                ),
                sentCopy = "MIME-SENT",
                signed = false,
            ),
        )

        val wireJson = Json { ignoreUnknownKeys = true }
        val sent = wireJson.decodeFromString<RelayClientEncryptedRequestDto>(callFactory.bodies.single())
        assertEquals("https://relay.example.com/api/mail/send-pgp", callFactory.urls.single())
        assertEquals(2, sent.deliveries.size)
        assertEquals(listOf("carol@example.com"), sent.deliveries[1].recipients)
        assertEquals("MIME-SENT", sent.sentCopy)
        assertEquals(true, sent.sentCopyEncrypted)
        assertEquals(OUTER_PLACEHOLDER_SUBJECT, sent.subject)
        // From a masked address the server takes only mail that says it is unsigned: never left out.
        assertTrue(callFactory.bodies.single(), "\"signed\":false" in callFactory.bodies.single())
    }

    private fun clientEncrypted(materialGeneration: Long? = null) = ClientEncryptedMessage(
        from = "me@example.com",
        to = listOf("alice@example.com"),
        cc = emptyList(),
        bcc = emptyList(),
        deliveries = listOf(ClientEncryptedDelivery(listOf("alice@example.com"), "MIME")),
        sentCopy = "SENT",
        signed = true,
        materialGeneration = materialGeneration,
    )

    /** KyPost-Server #210: a converted account requires the generation; a legacy one must not see
     *  a made-up value, so the field is absent rather than zero. */
    @Test
    fun sendClientEncrypted_sendsTheMaterialGenerationOnlyWhenHeld() {
        val callFactory = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""") }
        val source = RelayMailSource(pairingProvider = { testPairing() }, cursorProvider = FakeMailCursorProvider(), callFactory = callFactory)

        source.sendClientEncrypted(clientEncrypted(materialGeneration = 2L))
        source.sendClientEncrypted(clientEncrypted(materialGeneration = null))

        assertTrue(callFactory.bodies[0], callFactory.bodies[0].contains("\"materialGeneration\":2"))
        assertFalse(callFactory.bodies[1], callFactory.bodies[1].contains("materialGeneration"))
    }

    /** The account's keys moved on since this device enrolled. Only re-enrolling helps; the user
     *  is told that rather than "Conflicting request". */
    @Test
    fun sendClientEncrypted_409PgpStateChanged_tellsTheUserToEnrollAgain() {
        val body = """{"error":"the account's key material changed; reload and send again","pgpStateChanged":true,"materialGeneration":3}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
        )

        val outcome = source.sendClientEncrypted(clientEncrypted(materialGeneration = 2L))

        assertEquals(MailOutcome.BadRequest(PGP_STATE_CHANGED_MESSAGE), outcome)
    }

    @Test
    fun sendClientEncrypted_409ReenrollmentRequired_tellsTheUserToEnrollAgain() {
        val body = """{"error":"this device holds retired key material; enroll it again before sending","reenrollmentRequired":true,"materialGeneration":2}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code = 409) },
        )

        val outcome = source.sendClientEncrypted(clientEncrypted(materialGeneration = 2L))

        assertEquals(MailOutcome.BadRequest(REENROLLMENT_REQUIRED_MESSAGE), outcome)
    }

    @Test
    fun sendClientEncrypted_200WithWarning_isSuccessCarryingIt() {
        val body = """{"ok":true,"sentSaved":false,"warning":"1 bcc delivery(s) failed"}"""
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val outcome = source.sendClientEncrypted(
            ClientEncryptedMessage(
                from = "me@example.com",
                to = listOf("alice@example.com"),
                cc = emptyList(),
                bcc = emptyList(),
                deliveries = listOf(ClientEncryptedDelivery(listOf("alice@example.com"), "MIME")),
                sentCopy = "SENT",
                signed = true,
            ),
        )

        val value = (outcome as MailOutcome.Success).value
        assertEquals("1 bcc delivery(s) failed", value.warning)
        assertEquals(false, value.sentSaved)
    }

    @Test
    fun forbidden_carriesTheServersProse() {
        val reason = "the from address is not a verified send-as alias for this account"
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, reason, code = 403) },
        )

        val outcome = source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b"))

        assertEquals(reason, (outcome as MailOutcome.BadRequest).message)
    }

    private fun sourceRefusing(body: String, code: Int = 403) = RelayMailSource(
        pairingProvider = { testPairing() },
        cursorProvider = FakeMailCursorProvider(),
        callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
    )

    private val setupRequired =
        """{"error":"encryption_setup_required","message":"Finish email encryption setup in KyPost on the web before using mail here."}"""

    /** Every request path (streamed, string, binary) decodes it, before any route's own mapping. */
    @Test
    fun encryptionSetupRequired_isRecognisedOnEveryRequestPath() {
        val expected = MailOutcome.EncryptionSetupRequired(
            "Finish email encryption setup in KyPost on the web before using mail here.",
        )
        val source = sourceRefusing(setupRequired)

        assertEquals(expected, source.fetchInbox("INBOX", 50))
        assertEquals(expected, source.sendMail(MailDraft(to = "a@example.com", subject = "s", body = "b")))
        assertEquals(expected, source.fetchMessageBody("1", "INBOX"))
        assertEquals(expected, source.listScheduled())
        assertEquals(expected, source.downloadAttachment("1", "INBOX", 0))
    }

    /** It is not a sign-out: nothing tells the user to re-pair, so pairing is kept. */
    @Test
    fun encryptionSetupRequired_isNotAnAuthFailure() {
        val outcome = sourceRefusing(setupRequired).fetchInbox("INBOX", 50)

        assertFalse(outcome is MailOutcome.Unauthorized)
        assertFalse(outcome.userFacingMessage().orEmpty().contains("pair", ignoreCase = true))
        assertTrue(outcome.refusedBeforeSending())
    }

    @Test
    fun encryptionSetupRequired_withoutAMessageLeavesTheWordingToTheApp() {
        val outcome = sourceRefusing("""{"error":"encryption_setup_required"}""").fetchInbox("INBOX", 50)

        assertEquals(MailOutcome.EncryptionSetupRequired(null), outcome)
        assertEquals("Finish email encryption setup in ${org.kysecurity.mail.BuildConfig.BRAND_NAME} on the web, then come back.", outcome.userFacingMessage())
    }

    /** Matched on the code only: other 403s, prose naming it, and the code on another status stay as they were. */
    @Test
    fun otherRefusals_areNotEncryptionSetup() {
        val draft = MailDraft(to = "a@example.com", subject = "s", body = "b")
        assertTrue(sourceRefusing("""{"error":"forbidden"}""").sendMail(draft) is MailOutcome.BadRequest)
        assertTrue(sourceRefusing("encryption_setup_required").sendMail(draft) is MailOutcome.BadRequest)
        assertTrue(sourceRefusing(setupRequired, code = 409).sendMail(draft) is MailOutcome.BadRequest)
    }

    private fun sourceAnswering(body: String, cursor: String? = null): Pair<RelayMailSource, FakeCallFactory> {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, body) }
        return RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(storedCursor = cursor),
            callFactory = callFactory,
        ) to callFactory
    }

    @Test
    fun fetchOlder_asksForMetadataBeforeTheGivenRowWithoutACursor() {
        val (source, calls) = sourceAnswering(
            """{"tabs": ["Uncategorized"], "byTab": {"Uncategorized": [{"messageId": "40", "subject": "S", "status": "read"}]}, "hasMore": true, "nextBefore": "40"}""",
            cursor = "c-9",
        )

        val page = (source.fetchOlder("Archive", 50, "41") as MailOutcome.Success).value

        val url = calls.requests.single().url
        assertEquals("/api/inbox", url.encodedPath)
        assertEquals("41", url.queryParameter("before"))
        assertEquals("50", url.queryParameter("limit"))
        assertEquals("Archive", url.queryParameter("mailbox"))
        assertEquals("0", url.queryParameter("bodies"))
        assertNull("a page never sends or moves the cursor", url.queryParameter("since"))
        assertEquals(listOf("40"), page.messages.map { it.id })
        assertEquals(true, page.hasMore)
        assertEquals("40", page.nextBefore)
    }

    /** A pre-#348 server ignores before= and answers with its window, without hasMore. */
    @Test
    fun fetchOlder_reportsAServerThatIgnoredBefore() {
        val (source, _) = sourceAnswering("""{"tabs": [], "byTab": {}, "cursor": "c1", "delta": false, "removed": []}""")

        val page = (source.fetchOlder("INBOX", 50, "41") as MailOutcome.Success).value

        assertNull(page.hasMore)
    }

    @Test
    fun fetchOlder_staleReferenceIsTheServersBadRequest() {
        val callFactory = FakeCallFactory { request ->
            jsonResponse(request, "invalid before message reference; refresh the mailbox", code = 400)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = callFactory)

        val outcome = source.fetchOlder("INBOX", 50, "x")

        assertEquals("invalid before message reference; refresh the mailbox", (outcome as MailOutcome.BadRequest).message)
    }

    @Test
    fun presentIn_asksWhichIdsRemainAndReadsTheAnswer() {
        val (source, calls) = sourceAnswering("""{"present": ["4", "n1:g:6"]}""", cursor = "c-9")

        val present = (source.presentIn("Archive", listOf("4", "5", "n1:g:6")) as MailOutcome.Success).value

        val url = calls.requests.single().url
        assertEquals("/api/inbox", url.encodedPath)
        assertEquals("4,5,n1:g:6", url.queryParameter("present"))
        assertEquals("Archive", url.queryParameter("mailbox"))
        assertEquals("1", url.queryParameter("limit"))
        assertEquals("0", url.queryParameter("bodies"))
        assertNull("a presence check never sends or moves the cursor", url.queryParameter("since"))
        assertEquals(setOf("4", "n1:g:6"), present)
    }

    /** An older server ignores present= and lists its window: that is "cannot tell", not "none". */
    @Test
    fun presentIn_serverWithoutItCannotTell() {
        val (source, _) = sourceAnswering(
            """{"tabs": ["Uncategorized"], "byTab": {"Uncategorized": [{"messageId": "9", "subject": "S"}]}}""",
        )

        assertNull((source.presentIn("INBOX", listOf("4")) as MailOutcome.Success).value)
    }

    @Test
    fun deltaPoll_parsesAgedOutAndOverflow() {
        val (source, _) = sourceAnswering(
            """{"tabs": [], "byTab": {}, "cursor": "c2", "delta": true, "removed": ["r1"], "agedOut": ["a1"], "hasMore": true, "nextBefore": "77"}""",
            cursor = "c1",
        )

        val result = (source.fetchInbox("INBOX", 50) as MailOutcome.Success).value

        assertEquals(listOf("r1"), result.removedMessageIds)
        assertEquals(listOf("a1"), result.agedOutMessageIds)
        assertTrue(result.hasMore)
        assertEquals("77", result.nextBefore)
    }

    /** `delta: false` answering a cursor means the window did not recognise it: a full snapshot. */
    @Test
    fun unrecognisedCursorAnswerIsASnapshotNotADelta() {
        val (source, calls) = sourceAnswering(
            """{"tabs": [], "byTab": {}, "cursor": "c-new", "delta": false, "removed": []}""",
            cursor = "c-foreign",
        )

        val result = (source.fetchInbox("INBOX", 50) as MailOutcome.Success).value

        assertEquals("c-foreign", calls.requests.single().url.queryParameter("since"))
        assertFalse(result.isDelta)
    }

    @Test
    fun unreadAction_postsTheUnreadWireValue() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"processed":1}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        source.performAction(MailAction.UNREAD, listOf("42"), "INBOX")

        assertTrue(calls.urls.single().endsWith("/api/inbox/actions"))
        assertTrue(calls.bodies.single(), calls.bodies.single().contains("\"action\":\"unread\""))
    }

    @Test
    fun snoozeAction_carriesAWholeSecondUtcWakeTime() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"processed":1}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        source.performAction(
            MailAction.SNOOZE, listOf("42"), "INBOX",
            wakeAt = java.time.Instant.parse("2026-10-14T12:00:00.750Z"),
        )

        val fields = Json.parseToJsonElement(calls.bodies.single()).jsonObject
        assertEquals("snooze", fields["action"]!!.jsonPrimitive.content)
        assertEquals("2026-10-14T12:00:00Z", fields["wakeAt"]!!.jsonPrimitive.content)
    }

    @Test
    fun otherActions_sendNoWakeTime() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"processed":1}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        source.performAction(MailAction.ARCHIVE, listOf("42"), "INBOX")

        assertFalse(calls.bodies.single(), calls.bodies.single().contains("wakeAt"))
    }

    @Test
    fun scheduledSend_carriesItsTimeAndDraft_andReadsTheHold() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"scheduled":true,"id":"s1","sendAt":"2026-10-20T08:00:00Z"}""", code = 202)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val outcome = source.sendMail(
            MailDraft(
                to = "a@example.invalid", subject = "S", body = "B",
                sendAt = java.time.Instant.parse("2026-10-20T08:00:00.400Z"), pgpDraft = "ARMORED",
            ),
        )

        val fields = Json.parseToJsonElement(calls.bodies.single()).jsonObject
        assertEquals("2026-10-20T08:00:00Z", fields["sendAt"]!!.jsonPrimitive.content)
        assertEquals("ARMORED", fields["pgpDraft"]!!.jsonPrimitive.content)
        assertEquals(
            java.time.Instant.parse("2026-10-20T08:00:00Z"),
            (outcome as MailOutcome.Success).value.scheduledAt,
        )
    }

    @Test
    fun aHoldIsNeverReadAsSent_andAnIgnoredScheduleIsReportedAsSent() {
        fun sendAnswering(code: Int, body: String, sendAt: java.time.Instant?) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
        ).sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B", sendAt = sendAt))

        val later = java.time.Instant.parse("2026-10-20T08:00:00Z")
        assertTrue(sendAnswering(202, """{"scheduled":true,"sendAt":"2026-10-20T08:00:00Z"}""", null) is MailOutcome.SendUnanswered)
        assertTrue(sendAnswering(202, """{"scheduled":false}""", later) is MailOutcome.SendUnanswered)
        // A relay older than #388 sends at once. It went, so it is not a failure to retry.
        val sentNow = (sendAnswering(200, """{"ok":true,"sentSaved":true}""", later) as MailOutcome.Success).value
        assertNull(sentNow.scheduledAt)
        assertEquals(SCHEDULE_IGNORED_WARNING, sentNow.warning)
        val plainSend = sendAnswering(200, """{"ok":true,"sentSaved":true}""", null)
        assertNull((plainSend as MailOutcome.Success).value.scheduledAt)
    }

    @Test
    fun scheduledClientEncryptedSend_carriesItsTimeAndDraftCopy() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"scheduled":true,"id":"s1","sendAt":"2026-10-20T08:00:00Z"}""", code = 202)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val outcome = source.sendClientEncrypted(
            clientEncrypted().copy(sendAt = java.time.Instant.parse("2026-10-20T08:00:00Z"), draftCopy = "DRAFT"),
        )

        val fields = Json.parseToJsonElement(calls.bodies.single()).jsonObject
        assertEquals("2026-10-20T08:00:00Z", fields["sendAt"]!!.jsonPrimitive.content)
        assertEquals("DRAFT", fields["draftCopy"]!!.jsonPrimitive.content)
        assertTrue(outcome is MailOutcome.Success)
    }

    @Test
    fun aDelayedSend_asksForTheDelay_andReadsTheHoldItsCancelNames() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"scheduled":true,"id":"h-1","sendAt":"2026-10-20T08:00:30Z","delayed":true}""", code = 202)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val outcome = source.sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B", sendDelay = true))

        val fields = Json.parseToJsonElement(calls.bodies.single()).jsonObject
        assertEquals("true", fields["sendDelay"]!!.jsonPrimitive.content)
        assertNull("no chosen time", fields["sendAt"])
        val held = (outcome as MailOutcome.Success).value
        assertEquals("h-1", held.heldId)
        assertEquals(java.time.Instant.parse("2026-10-20T08:00:30Z"), held.scheduledAt)
    }

    @Test
    fun withoutTheDelay_theFlagIsNotSent_andA200IsAnOrdinarySend() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"sentSaved":true}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        source.sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B"))
        // Delay Off on the server, or a calendar reply: it went now, with no warning.
        val sent = (source.sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B", sendDelay = true)) as MailOutcome.Success).value

        assertFalse(calls.bodies[0], calls.bodies[0].contains("sendDelay"))
        assertNull(sent.heldId)
        assertNull(sent.scheduledAt)
        assertEquals("", sent.warning)
    }

    @Test
    fun aHoldWithoutAUsableIdIsNotReadAsSent() {
        fun holdAnswering(body: String) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, 202) },
        ).sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B", sendDelay = true))

        assertTrue(holdAnswering("""{"scheduled":true,"sendAt":"2026-10-20T08:00:30Z","delayed":true}""") is MailOutcome.SendUnanswered)
        assertTrue(holdAnswering("""{"scheduled":true,"id":"../x","sendAt":"2026-10-20T08:00:30Z","delayed":true}""") is MailOutcome.SendUnanswered)
        assertTrue(holdAnswering("""{"scheduled":true,"id":"h-1","sendAt":"2026-10-20T08:00:30Z"}""") is MailOutcome.SendUnanswered)
    }

    @Test
    fun aDelayedClientEncryptedSend_carriesTheFlagAndItsDraftCopy() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, """{"scheduled":true,"id":"h-2","sendAt":"2026-10-20T08:00:30Z","delayed":true}""", code = 202)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val outcome = source.sendClientEncrypted(clientEncrypted().copy(sendDelay = true, draftCopy = "DRAFT"))

        val fields = Json.parseToJsonElement(calls.bodies.single()).jsonObject
        assertEquals("true", fields["sendDelay"]!!.jsonPrimitive.content)
        assertEquals("DRAFT", fields["draftCopy"]!!.jsonPrimitive.content)
        assertEquals("h-2", (outcome as MailOutcome.Success).value.heldId)
    }

    @Test
    fun sendDelaySeconds_readsTheSetting_andAnOlderServerHasNone() {
        fun delayAnswering(code: Int, body: String) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                assertEquals("/api/mail/send-delay", request.url.encodedPath)
                jsonResponse(request, body, code)
            },
        ).sendDelaySeconds()

        assertEquals(30, (delayAnswering(200, """{"seconds":30}""") as MailOutcome.Success).value)
        assertEquals(0, (delayAnswering(200, """{"seconds":0}""") as MailOutcome.Success).value)
        assertEquals(0, (delayAnswering(404, "404 page not found") as MailOutcome.Success).value)
        assertTrue(delayAnswering(200, """{"seconds":-1}""") is MailOutcome.UpstreamFailure)
        assertTrue(delayAnswering(200, """{"seconds":3600}""") is MailOutcome.UpstreamFailure)
        assertTrue(delayAnswering(200, "{}") is MailOutcome.UpstreamFailure)
    }

    @Test
    fun aFullScheduleAndAnOversizedMessageSayWhatToDo() {
        fun sendAnswering(code: Int, body: String) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
        ).sendMail(MailDraft(to = "a@example.invalid", subject = "S", body = "B", sendAt = java.time.Instant.parse("2026-10-20T08:00:00Z")))

        val full = "too many scheduled messages, or too much scheduled data; send or cancel one first"
        assertEquals(full, (sendAnswering(409, full) as MailOutcome.BadRequest).message)
        val large = "this message is too large to schedule; send it now instead"
        assertEquals(large, (sendAnswering(413, large) as MailOutcome.BadRequest).message)
    }

    @Test
    fun anIdThatIsNotTheServersIsNeverSent() {
        val calls = FakeCallFactory { request -> jsonResponse(request, """{"ok":true}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        for (id in listOf("..", "a/b", "", "a?b")) {
            assertTrue(id, source.cancelScheduled(id) is MailOutcome.BadRequest)
        }
        assertTrue(calls.requests.isEmpty())
    }

    @Test
    fun anOlderRelayWithoutSchedulingSaysSo() {
        val source = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, "404 page not found", 404) },
        )

        assertEquals(SCHEDULING_UNSUPPORTED_MESSAGE, (source.listScheduled() as MailOutcome.BadRequest).message)
    }

    @Test
    fun messageBody_readsWhereTheServerDeliveredIt_andAbsentIsUnknown() {
        fun bodyAnswering(body: String) = (RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        ).fetchMessageBody("1", "INBOX") as MailOutcome.Success).value.deliveredTo

        assertEquals(listOf("x7k2@mask.example.invalid"), bodyAnswering("""{"body":"","deliveredTo":["x7k2@mask.example.invalid"," "]}"""))
        assertEquals(emptyList<String>(), bodyAnswering("""{"body":"","deliveredTo":[]}"""))
        assertNull(bodyAnswering("""{"body":""}"""))
    }

    @Test
    fun ownAddresses_areThePrimaryMailboxes_andNoneWithoutNativeMail() {
        fun addressesAnswering(code: Int, body: String) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request ->
                assertEquals("/api/mailboxes", request.url.encodedPath)
                jsonResponse(request, body, code)
            },
        ).ownAddresses()

        val both = """{"mailboxes":[{"id":"b","kind":"extra","addresses":[{"address":"team@example.invalid"}]},
            {"id":"a","kind":"primary","addresses":[{"address":"x7k2@mask.example.invalid","kind":"alias","masked":true},{"address":"me@example.invalid","kind":"primary"}]}]}"""
        val own = (addressesAnswering(200, both) as MailOutcome.Success).value
        assertEquals("primary first", listOf("me@example.invalid", "x7k2@mask.example.invalid"), own.addresses)
        assertTrue(own.isMasked("X7K2+a@mask.example.invalid"))
        assertFalse(own.isMasked("me@example.invalid"))
        assertEquals(emptyList<String>(), (addressesAnswering(200, """{"mailboxes":[]}""") as MailOutcome.Success).value.addresses)
        assertEquals(emptyList<String>(), (addressesAnswering(404, "404 page not found") as MailOutcome.Success).value.addresses)
        assertFalse(addressesAnswering(503, "mailbox authority is unavailable") is MailOutcome.Success)
    }

    @Test
    fun listScheduled_readsEachRow() {
        val body = """{"scheduled":[{"id":"s1","status":"scheduled","reason":"","sendAt":"2026-10-20T08:00:00Z","subject":"Hi","to":["a@example.invalid"]},
            {"id":"s2","status":"failed","reason":"late","sendAt":"bogus","subject":"","to":[]}]}"""
        val source = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        )

        val rows = (source.listScheduled() as MailOutcome.Success).value

        assertEquals(listOf("s1", "s2"), rows.map { it.id })
        assertEquals(java.time.Instant.parse("2026-10-20T08:00:00Z"), rows[0].sendAt)
        assertEquals(listOf("a@example.invalid"), rows[0].to)
        assertNull("an unreadable time is unknown, not a crash", rows[1].sendAt)
        assertEquals("late", rows[1].reason)
    }

    @Test
    fun cancelScheduled_postsToItsOwnPath_andMapsEachAnswer() {
        fun cancelAnswering(code: Int, body: String): Pair<MailOutcome<String>, String> {
            val calls = FakeCallFactory { request -> jsonResponse(request, body, code) }
            val outcome = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)
                .cancelScheduled("a-b")
            return outcome to calls.requests.single().url.encodedPath
        }

        val (returned, path) = cancelAnswering(200, """{"ok":true,"status":"returned"}""")
        assertEquals("", (returned as MailOutcome.Success).value)
        assertEquals("/api/scheduled/a-b/cancel", path)
        val delayed = cancelAnswering(202, """{"ok":true,"status":"returning","warning":"canceled; it will be saved to Drafts shortly"}""").first
        assertEquals("canceled; it will be saved to Drafts shortly", (delayed as MailOutcome.Success).value)
        assertEquals(SCHEDULED_CLAIMED_MESSAGE, (cancelAnswering(409, """{"error":"x","status":"sending"}""").first as MailOutcome.BadRequest).message)
        assertEquals(SCHEDULED_GONE_MESSAGE, (cancelAnswering(404, "scheduled message not found").first as MailOutcome.BadRequest).message)
    }

    @Test
    fun fetchConversations_readsGroupsAndYourRepliesInTheirOwnFolder() {
        val body = """{"conversations":[
            {"id":"1","messageIds":["1","3"],"sent":[
                {"messageId":"7","sender":"me@example.invalid","subject":"Re: Hi","atUtc":"2026-11-02T09:00:00Z","mailbox":"Sent"},
                {"messageId":"8","subject":"no mailbox"},
                {"subject":"no id","mailbox":"Sent"}]},
            {"id":"x","messageIds":[]}]}"""
        val calls = FakeCallFactory { request -> jsonResponse(request, body) }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val groups = (source.fetchConversations("INBOX", 9000) as MailOutcome.Success).value

        val url = calls.requests.single().url
        assertEquals("/api/inbox/conversations", url.encodedPath)
        assertEquals("INBOX", url.queryParameter("mailbox"))
        assertEquals("the server's maximum", "500", url.queryParameter("limit"))
        assertEquals("an empty group is dropped", listOf("1"), groups.map { it.id })
        assertEquals(listOf("1", "3"), groups.single().messageIds)
        val reply = groups.single().sent.single()
        assertEquals("7" to "Sent", reply.id to reply.folder)
        assertEquals("Re: Hi", reply.subject)
    }

    @Test
    fun fetchConversations_onAServerWithoutTheRoute_isAFailureNotAnEmptyList() {
        val calls = FakeCallFactory { request -> jsonResponse(request, "404 page not found", code = 404) }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        assertFalse(source.fetchConversations("INBOX", 50) is MailOutcome.Success)
    }

    @Test
    fun mailSettings_readsAndWritesTheConversationsSwitch() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, if (request.method == "PUT") """{"conversations":false}""" else """{"conversations":true}""")
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        assertEquals(true, (source.conversationsEnabled() as MailOutcome.Success).value)
        assertEquals(false, (source.setConversationsEnabled(false) as MailOutcome.Success).value)

        assertEquals(listOf("https://relay.example.com/api/settings/mail", "https://relay.example.com/api/settings/mail"), calls.urls)
        assertEquals("""{"conversations":false}""", calls.bodies[1])
        // true must be written too, though it is the default.
        source.setConversationsEnabled(true)
        assertEquals("""{"conversations":true}""", calls.bodies[2])
    }

    @Test
    fun mailSettings_aMissingOrStringValueIsNotTrustedAsOff() {
        fun reading(body: String) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, body) },
        ).conversationsEnabled()

        assertEquals("on unless turned off", true, (reading("{}") as MailOutcome.Success).value)
        assertFalse(reading("""{"conversations":"false"}""") is MailOutcome.Success)
        assertTrue(reading("unauthorized") is MailOutcome.UpstreamFailure)
    }

    /** Pre-#350 relays refuse the action with plain-text 400; that text is what the user sees. */
    @Test
    fun unreadAction_onAServerWithoutIt_isTheServersBadRequest() {
        val calls = FakeCallFactory { request -> jsonResponse(request, "unsupported action\n", code = 400) }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        val outcome = source.performAction(MailAction.UNREAD, listOf("42"), "INBOX")

        assertEquals("unsupported action", (outcome as MailOutcome.BadRequest).message)
    }

    // --- an action belongs to the account it was created under ------------------------------------

    private fun actionSource(callFactory: FakeCallFactory) = RelayMailSource(
        pairingProvider = { testPairing() },
        cursorProvider = FakeMailCursorProvider(),
        callFactory = callFactory,
    )

    @Test
    fun anActionCreatedUnderAnotherAccountSendsNoRequest() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, """{"processed":1,"failed":[]}""") }

        val outcome = actionSource(callFactory).performAction(
            MailAction.DELETE,
            listOf("42"),
            "INBOX",
            account = MailAccount(subscriberId = "sub-0", serverUrl = "https://relay.example.com"),
        )

        assertTrue(callFactory.requests.isEmpty())
        assertTrue(outcome is MailOutcome.Unauthorized)
    }

    @Test
    fun anActionCreatedUnderTheCurrentAccountIsSent() {
        val callFactory = FakeCallFactory { request -> jsonResponse(request, """{"processed":1,"failed":[]}""") }

        val outcome = actionSource(callFactory).performAction(
            MailAction.DELETE,
            listOf("42"),
            "INBOX",
            account = testPairing().mailAccount(),
        )

        assertEquals(1, callFactory.requests.size)
        assertTrue(outcome is MailOutcome.Success)
    }

    // --- Preview snippet (KyPost-Server #351) ----------------------------------------------------

    @Test
    fun inboxRequest_asksForPreviews() {
        val (source, calls) = sourceAnswering("""{"tabs": [], "byTab": {}, "cursor": "c1", "delta": false, "removed": []}""")

        source.fetchInbox("INBOX", 50)

        assertEquals("1", calls.requests.single().url.queryParameter("preview"))
    }

    @Test
    fun preview_isTheServersSnippetBoundedAndNeverTheBody() {
        val long = "x".repeat(500)
        val (source, _) = sourceAnswering(
            """{"tabs": ["T"], "byTab": {"T": [
                {"messageId": "1", "subject": "s", "preview": "Lunch at noon?"},
                {"messageId": "2", "subject": "s", "preview": "$long"},
                {"messageId": "3", "subject": "s", "body": "<b>legacy body</b>"}
            ]}, "cursor": "c1", "delta": false, "removed": []}""",
        )

        val byId = (source.fetchInbox("INBOX", 50) as MailOutcome.Success).value.messages.associateBy { it.id }

        assertEquals("Lunch at noon?", byId.getValue("1").preview)
        assertEquals("bounded at the most a conforming preview can be", 400, byId.getValue("2").preview.length)
        assertEquals("a body is not a preview", "", byId.getValue("3").preview)
    }

    /** Encrypted mail must never leave a snippet in Room, whatever the server sends. */
    @Test
    fun preview_isDroppedForEncryptedMail() {
        val (source, _) = sourceAnswering(
            """{"tabs": ["T"], "byTab": {"T": [
                {"messageId": "1", "subject": "s", "pgpEncrypted": true, "preview": "decrypted words"}
            ]}, "cursor": "c1", "delta": false, "removed": []}""",
        )

        val email = (source.fetchInbox("INBOX", 50) as MailOutcome.Success).value.messages.single()

        assertEquals("", email.preview)
    }

    /** A right-to-left override in a snippet can make it display something it does not say. */
    @Test
    fun preview_dropsFormatCharacters() {
        assertEquals("abc", previewText("a\u202Eb\u2066c\u200D"))
    }

    /** U+E0001 (LANGUAGE TAG) is a format character outside the BMP: classifying its two
     *  surrogates one at a time let it through. */
    @Test
    fun preview_dropsSupplementaryFormatCharacters() {
        assertEquals("ab", previewText("a\uDB40\uDC01b"))
    }

    /** The bound never cuts a code point in half. */
    @Test
    fun preview_boundNeverSplitsASurrogatePair() {
        val bounded = previewText("x".repeat(399) + "\uD83D\uDE00")

        assertEquals("x".repeat(399), bounded)
    }

    // --- Reply threading (KyPost-Server #352) ----------------------------------------------------

    private val reply = MailDraft(
        to = "bob@example.com", subject = "Re: hi", body = "hello",
        replyToMessageId = "42", replyToMailbox = "Archive",
    )

    private fun sendAnswering(code: Int, body: String, draft: MailDraft = reply): MailOutcome<MailSendOutcome> {
        val calls = FakeCallFactory { request -> jsonResponse(request, body, code) }
        return RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls).sendMail(draft)
    }

    @Test
    fun reply_namesTheAnsweredMessageOnSendButNeverOnADraft() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)

        source.sendMail(reply)
        source.sendMail(reply.copy(replyToMessageId = null, replyToMailbox = null))
        source.saveDraft(reply)

        val (threaded, unthreaded, draft) = calls.bodies
        assertTrue(threaded, threaded.contains("\"replyToMessageId\":\"42\""))
        assertTrue(threaded, threaded.contains("\"replyToMailbox\":\"Archive\""))
        // An older relay must see the request it always did.
        assertFalse(unthreaded, unthreaded.contains("replyTo"))
        assertFalse(draft, draft.contains("replyTo"))
    }

    @Test
    fun reply_threadingRefusalsAreTheirOwnOutcome() {
        val refusals = listOf(
            400 to "invalid replyToMessageId; refresh the mailbox",
            400 to "invalid replyToMailbox",
            404 to "the message being replied to was not found; nothing was sent",
            502 to "could not read the message being replied to; nothing was sent",
        )
        for ((code, body) in refusals) {
            val outcome = sendAnswering(code, "$body\n")
            assertEquals("$code", body, (outcome as MailOutcome.ReplyThreadingRefused).message)
        }
    }

    /** A 502 that is not a threading refusal may have delivered something (SMTP failure, partial
     *  pickup delivery); offering a re-send there risks a double send. */
    @Test
    fun reply_otherFailuresAreNeverOfferedAsSafeToResend() {
        val afterDelivery = listOf(
            "failed to send email: 554 rejected",
            // The server's own post-delivery wordings.
            "failed to send email: smtp: message was accepted but the session did not close cleanly: 421 bye",
            "delivery could not be confirmed for 1 of 1 secure links; some may already have arrived; " +
                "check provider evidence before retrying to avoid duplicates",
            // SMTP text quoting a recipient whose address merely contains the words.
            "failed to send email: 550 replyto@corp.example: the message being replied to is unknown",
        )
        for (body in afterDelivery) {
            assertTrue(body, sendAnswering(502, body) is MailOutcome.UpstreamFailure)
        }
        assertTrue(sendAnswering(400, "invalid from address") is MailOutcome.BadRequest)
        assertTrue(sendAnswering(404, "404 page not found") !is MailOutcome.ReplyThreadingRefused)
        val unthreaded = reply.copy(replyToMessageId = null)
        assertTrue(sendAnswering(404, "the message being replied to was not found; nothing was sent", unthreaded) !is MailOutcome.ReplyThreadingRefused)
    }

    /** Owner decision (Q3 A): an encrypted or signed reply threads like a plain one, and a
     *  threading refusal is offered as "send without threading?", never a plain resend. */
    @Test
    fun encryptedReply_sendsTheReferenceAndMapsTheThreadingRefusal() {
        val calls = BodyRecordingCallFactory { request ->
            jsonResponse(request, "the message being replied to was not found; nothing was sent\n", 404)
        }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = calls)
        val threaded = clientEncrypted().copy(replyToMessageId = "42", replyToMailbox = "Archive")

        val outcome = source.sendClientEncrypted(threaded)
        val unthreaded = source.sendClientEncrypted(clientEncrypted())

        assertTrue(calls.bodies[0], calls.bodies[0].contains("\"replyToMessageId\":\"42\""))
        assertTrue(calls.bodies[0], calls.bodies[0].contains("\"replyToMailbox\":\"Archive\""))
        assertFalse(calls.bodies[1], calls.bodies[1].contains("replyTo"))
        assertTrue(outcome is MailOutcome.ReplyThreadingRefused)
        assertTrue(unthreaded !is MailOutcome.ReplyThreadingRefused)
    }

    /** A timeout says nothing about whether the relay sent the message. */
    @Test
    fun reply_aTimeoutIsNotARefusal() {
        val source = RelayMailSource(
            { testPairing() },
            FakeMailCursorProvider(),
            callFactory = ThrowingCallFactory(java.net.SocketTimeoutException("timeout")),
        )

        assertTrue(source.sendMail(reply) is MailOutcome.UpstreamFailure)
    }

    /** What lets a session reset cancel an encrypted send or draft save mid-request. */
    @Test
    fun theEncryptedSendAndDraftSaveHandOverTheirCall() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true,"sentSaved":true,"warning":""}""") },
        )
        val handed = mutableListOf<String>()

        source.sendClientEncrypted(clientEncrypted()) { handed += it.request().url.encodedPath }
        source.saveClientEncryptedDraft(ClientEncryptedDraft("a@example.com", "MIME")) { handed += it.request().url.encodedPath }

        assertEquals(listOf("/api/mail/send-pgp", "/api/mail/draft"), handed)
    }

    @Test
    fun answerInvite_postsThePartIndexAndNeverTheIcs() {
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"outcome":"answered"}""") }
        val requests = mutableListOf<Request>()
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = Call.Factory { requests += it; calls.newCall(it) },
        )

        val answer = source.answerInvite("n1:abc/42", "INBOX", 3, Rsvp.TENTATIVE, source.currentAccount())

        assertEquals(CalendarAnswer.Answered, answer)
        assertEquals(listOf("https://relay.example.com/api/calendar/rsvp"), calls.urls)
        assertEquals("POST", requests.single().method)
        assertEquals("device-1", requests.single().header(HEADER_DEVICE_ID))
        assertEquals("secret-1", requests.single().header(HEADER_DEVICE_SECRET))
        // Exactly the four fields: no ics, no recurrenceId (always the series master).
        assertEquals(
            Json.parseToJsonElement("""{"messageId":"n1:abc/42","mailbox":"INBOX","index":3,"partstat":"TENTATIVE"}"""),
            Json.parseToJsonElement(calls.bodies.single()),
        )
    }

    @Test
    fun answerInvite_mapsTheRelaysRefusals() {
        fun answer(code: Int, body: String) = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = FakeCallFactory { jsonResponse(it, body, code) },
        ).answerInvite("m", "", 1, Rsvp.ACCEPTED, null)

        assertEquals(CalendarAnswer.ByMail(noEvent = false), answer(409, """{"error":"KyCalendar is off","code":"kycalendar_off"}"""))
        assertEquals(CalendarAnswer.ByMail(noEvent = true), answer(404, """{"error":"no event","code":"no_event"}"""))
        assertEquals(CalendarAnswer.Conflict, answer(409, """{"error":"changed","code":"conflict"}"""))
        assertEquals(CalendarAnswer.Failed("KyCalendar is unavailable"), answer(502, """{"error":"KyCalendar is unavailable","code":"kycalendar_unavailable"}"""))
        // 429 is handled before the body: the wait is the one thing the user can act on.
        val limited = answer(429, """{"error":"slow down","code":"rate_limited"}""")
        assertTrue(limited is CalendarAnswer.Failed && limited.message.startsWith("Too many failed attempts"))
    }

    @Test
    fun answerInvite_networkErrorIsShownAndNothingElseIsTried() {
        val source = RelayMailSource(
            pairingProvider = { testPairing() },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = ThrowingCallFactory(java.io.IOException("timeout")),
        )
        assertEquals(CalendarAnswer.Failed(KYCALENDAR_UNREACHABLE), source.answerInvite("m", "", 1, Rsvp.DECLINED, null))
    }

    @Test
    fun answerInvite_neverReachesAReplacementAccountsRelay() {
        var pairing = testPairing()
        val calls = BodyRecordingCallFactory { request -> jsonResponse(request, """{"outcome":"answered"}""") }
        val source = RelayMailSource(pairingProvider = { pairing }, cursorProvider = FakeMailCursorProvider(), callFactory = calls)
        val account = assertNotNullAccount(source.currentAccount())
        pairing = testPairing().copy(subscriberId = "sub-2")

        assertTrue(source.answerInvite("m", "", 1, Rsvp.ACCEPTED, account) is CalendarAnswer.Failed)
        assertEquals(emptyList<String>(), calls.urls)
    }

    /** A partial answer is not "the mailbox is empty": the reconcile that follows would delete it. */
    @Test
    fun fetchInbox_refusesAnAnswerMissingASyncField() {
        val whole = mapOf(
            "tabs" to "[]", "byTab" to """{"T": [{"messageId": "1", "subject": "s"}]}""",
            "cursor" to "\"c1\"", "delta" to "false", "removed" to "[]",
        )
        fun answer(fields: Map<String, String>) = fields.entries.joinToString(",", "{", "}") { "\"${it.key}\": ${it.value}" }
        assertTrue(sourceAnswering(answer(whole)).first.fetchInbox("INBOX", 50) is MailOutcome.Success)

        for (body in whole.keys.map { answer(whole - it) } + "{}" + """{"error": "maintenance"}""" +
            answer(whole + ("byTab" to """{"T": [{"subject": "s"}]}"""))) {
            val outcome = sourceAnswering(body).first.fetchInbox("INBOX", 50)
            assertTrue("$body gave $outcome", outcome is MailOutcome.UpstreamFailure)
        }
    }

    /** The server's answer while the account has no mailbox: nothing about the mail held here. */
    @Test
    fun fetchInbox_anUnconfiguredMailboxIsNotAnEmptyOne() {
        val outcome = sourceAnswering("""{"tabs": ["T"], "byTab": {"T": []}}""").first.fetchInbox("INBOX", 50)

        assertTrue("got $outcome", outcome is MailOutcome.NotConfigured)
    }

    @Test
    fun fetchOlder_refusesAnAnswerWithoutAListing() {
        for (body in listOf("{}", """{"byTab": {"T": [{"subject": "s"}]}, "hasMore": false}""")) {
            val outcome = sourceAnswering(body).first.fetchOlder("INBOX", 50, "41")
            assertTrue("$body gave $outcome", outcome is MailOutcome.UpstreamFailure)
        }
    }

    @Test
    fun mailboxAddresses_areThoseOfEveryMailboxOfThatAccount_andAnErrorIsNotNone() {
        val account = testPairing().mailAccount()
        fun answering(code: Int, body: String, of: MailAccount = account) = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(), callFactory = FakeCallFactory { request -> jsonResponse(request, body, code) },
        ).mailboxAddresses(of)

        val both = """{"mailboxes":[{"id":"b","kind":"extra","addresses":[{"address":"team@second.invalid"}]},
            {"id":"a","kind":"primary","addresses":[{"address":"me@example.invalid","kind":"primary"}]}]}"""
        assertEquals(listOf("team@second.invalid", "me@example.invalid"), (answering(200, both) as MailOutcome.Success).value)
        assertTrue(answering(404, "404 page not found") !is MailOutcome.Success)
        assertTrue(answering(200, both, account.copy(subscriberId = "another")) !is MailOutcome.Success)
    }

    @Test
    fun aFullLookupLimitIsNotALockout() {
        val outcome = RelayMailSource(
            { testPairing() }, FakeMailCursorProvider(),
            callFactory = FakeCallFactory { request -> jsonResponse(request, """{"code":"key_lookup_limit"}""", 429) },
        ).sendMail(MailDraft(to = "a@example.invalid", subject = "s", body = "b"), null)
        assertEquals(KEY_LOOKUP_LIMIT_MESSAGE, outcome.userFacingMessage())
    }

    /** Checked on the pairing that signs the request, so a pairing swapped in meanwhile sends nothing. */
    @Test
    fun anEncryptedMessageLeavesOnlyAsTheAccountItWasCheckedFor() {
        val factory = FakeCallFactory { request -> jsonResponse(request, """{"sentSaved":true}""") }
        val source = RelayMailSource({ testPairing() }, FakeMailCursorProvider(), callFactory = factory)
        val message = ClientEncryptedMessage("me@example.invalid", listOf("a@example.invalid"), emptyList(), emptyList(), emptyList(), "", signed = true)
        val another = message.copy(account = testPairing().mailAccount().copy(serverUrl = "https://another.example.com"))
        assertTrue(source.sendClientEncrypted(another) is MailOutcome.Unauthorized)
        assertEquals(0, factory.requests.size)
        assertTrue(source.sendClientEncrypted(message.copy(account = testPairing().mailAccount())) is MailOutcome.Success)
    }

    @Test
    fun aReadableDraftNeverGoesToAHostedServer() {
        val callFactory = BodyRecordingCallFactory { request -> jsonResponse(request, """{"ok":true}""") }
        val source = RelayMailSource(
            pairingProvider = { testPairing().copy(serverUrl = "https://mail.krotri.app") },
            cursorProvider = FakeMailCursorProvider(),
            callFactory = callFactory,
        )
        assertTrue(source.saveDraft(MailDraft(to = "bob@example.com", subject = "hi", body = "hello")) is MailOutcome.BadRequest)
        assertEquals(0, callFactory.bodies.size)
    }
}
