package org.kysecurity.mail.push

import java.io.IOException
import java.util.Collections
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.pairingAuthHeaders

class AccountAccessTest {

    private class Answer(val code: Int, val body: String, val type: String = "application/json")

    private val revoked = Answer(401, """{"error":"device_revoked","code":"device_revoked"}""")
    private val expired = Answer(401, """{"error":"session_expired","code":"session_expired"}""")
    private val pulled = Answer(200, """{"deliveryMode":"push","cursor":0,"notifications":[]}""")
    private val settings = Answer(200, """{"conversations":true}""")

    private var pairing: PairingData? = PairingData(
        subscriberId = "sub-1",
        serverUrl = "https://relay.example.com",
        registrationUrl = "https://relay.example.com/register",
        pairingToken = "token",
        deviceId = "device-1",
        deviceSecret = "secret-1",
        pairedAtEpochMs = 0L,
    )
    private val state = MutableStateFlow(AccessState())
    private val rechecks = Job()
    private val now = AtomicLong(1_000_000L)
    private val ended = Collections.synchronizedList(mutableListOf<String?>())
    private var hidden = 0

    /** Path suffix to answer; null throws as an unreachable server does. */
    private val answers = mutableMapOf<String, Answer?>()
    private val requests = Collections.synchronizedList(mutableListOf<String>())
    private var duringProbe: () -> Unit = {}

    private val access: AccountAccess = AccountAccess(
        state = state,
        save = { state.value = it },
        credentials = { pairing },
        deviceId = { pairing?.deviceId },
        calls = { client },
        endAccount = {
            ended += it.deviceId
            state.value = AccessState()
        },
        onPaused = { hidden++ },
        clock = now::get,
        scope = CoroutineScope(rechecks + Dispatchers.Unconfined),
    )

    private val client: OkHttpClient = OkHttpClient.Builder().addInterceptor(access).addInterceptor { chain ->
        val path = chain.request().url.encodedPath
        requests += path
        if (path.endsWith("/pull")) duringProbe()
        val answer = answers.entries.firstOrNull { path.endsWith(it.key) }?.value ?: throw IOException("unreachable")
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(answer.code).message("")
            .body(answer.body.toResponseBody(answer.type.toMediaType())).build()
    }.build()

    private fun call(path: String = "/api/inbox", device: String = "device-1") {
        val request = Request.Builder().url("https://relay.example.com$path").pairingAuthHeaders(device, "secret-1").build()
        runCatching { client.newCall(request).execute().close() }
        // The recheck a pause starts.
        runBlocking { rechecks.children.forEach { it.join() } }
    }

    private fun answer(inbox: Answer?, pull: Answer? = null, mail: Answer? = null) {
        answers["/api/inbox"] = inbox
        answers["/pull"] = pull
        answers["/api/settings/mail"] = mail
    }

    @Test
    fun unusableAnswersPauseOnlyAfterADayAndDeleteNothing() {
        val unusable = listOf(
            null,
            Answer(401, "invalid device credentials", "text/plain"),
            Answer(401, """{"error":"unauthorized"}"""),
            Answer(403, "forbidden", "text/plain"),
            Answer(429, ""),
            Answer(500, "device_revoked"),
            Answer(503, """{"code":"unavailable"}"""),
            Answer(200, "<html>sign in</html>", "text/html"),
        )
        for (each in unusable) {
            state.value = AccessState()
            answer(each, each, each)
            call()
            assertNull("${each?.code} ${each?.body}", state.value.pause)
            now.addAndGet(AccountAccess.OUTAGE_LIMIT_MS - 1)
            call()
            assertNull("${each?.code} ${each?.body}", state.value.pause)
            now.addAndGet(1)
            call()
            assertEquals("${each?.code} ${each?.body}", PauseReason.OUTAGE, state.value.pause)
        }
        assertEquals(emptyList<String?>(), ended)
    }

    @Test
    fun aGoodAnswerRestartsTheOutageClock() {
        answer(null)
        call()
        now.addAndGet(AccountAccess.OUTAGE_LIMIT_MS - 1)
        answer(Answer(200, "{}"))
        call()
        answer(null)
        now.addAndGet(1)
        call()

        assertNull(state.value.pause)
    }

    @Test
    fun aClockSetBackRestartsTheOutageRatherThanExtendingIt() {
        answer(null)
        call()
        now.addAndGet(-5_000)
        call()

        assertEquals(now.get(), state.value.failingSinceEpochMs)
    }

    /** A code of its own is an answer about the request, such as encryption setup being owed. */
    @Test
    fun anAnswerAboutTheRequestIsNoOutage() {
        for (each in listOf(Answer(403, """{"error":"encryption_setup_required"}"""), Answer(404, ""), Answer(409, ""))) {
            answer(each)
            call()
        }

        assertEquals(AccessState(), state.value)
    }

    @Test
    fun revocationIsActedOnOnlyWhenTwoEndpointsAgree() {
        for ((pull, mail) in listOf(revoked to null, null to revoked, revoked to settings, pulled to revoked, revoked to Answer(401, ""))) {
            state.value = AccessState()
            answer(revoked, pull, mail)
            call()
            assertEquals(PauseReason.REVOKED, state.value.pause)
        }
        assertEquals("one endpoint is not enough", emptyList<String?>(), ended)

        state.value = AccessState()
        answer(revoked, revoked, revoked)
        call()

        assertEquals(listOf<String?>("device-1"), ended)
    }

    @Test
    fun aRevocationTheOtherEndpointsDoNotShareIsLifted() {
        answer(revoked, pulled, settings)
        call()

        assertNull(state.value.pause)
        assertEquals("shown content was hidden meanwhile", 1, hidden)
        assertEquals(emptyList<String?>(), ended)
    }

    @Test
    fun anExpiredSignInPausesAndKeepsEverything() {
        answer(expired, expired, expired)
        call()

        assertEquals(PauseReason.SIGN_IN, state.value.pause)
        assertEquals(emptyList<String?>(), ended)
    }

    /** The answers belong to the credential they were asked with. */
    @Test
    fun aRevocationOfAReplacedCredentialEndsNothing() {
        answer(revoked, revoked, revoked)
        duringProbe = { pairing = pairing?.copy(deviceSecret = "secret-2") }
        call()
        assertEquals(emptyList<String?>(), ended)

        state.value = AccessState()
        call(device = "device-0")
        assertEquals("an earlier device's answer", AccessState(), state.value)
    }

    @Test
    fun aPauseStopsAccountRequestsButNotTheWayOut() {
        state.value = AccessState(pause = PauseReason.OUTAGE)
        val request = { path: String ->
            Request.Builder().url("https://relay.example.com$path").pairingAuthHeaders("device-1", "secret-1").build()
        }
        for (path in listOf("/api/inbox", "/api/contacts/sync", "/api/pgp/bootstrap", "/api/notifications/native/pull")) {
            assertThrows(path, IOException::class.java) { client.newCall(request(path)).execute() }
        }
        assertEquals(emptyList<String>(), requests)

        val open = listOf("/api/notifications/native/refresh", "/api/mfa/push/respond", "/api/auth/sso-config")
        open.forEach(::call)
        assertEquals(open, requests)
    }

    @Test
    fun aRecheckResumesOnlyOnAnswersItRecognises() = runBlocking {
        val oldServer = Answer(404, "")
        for ((pull, mail, resumes) in listOf(
            Triple(pulled, settings, true),
            Triple(pulled, oldServer, true),
            Triple(pulled, Answer(401, "unauthorized", "text/plain"), true),
            Triple(null, null, false),
            Triple(Answer(200, "{}"), Answer(200, "{}"), false),
            Triple(oldServer, oldServer, false),
        )) {
            state.value = AccessState(1L, PauseReason.OUTAGE)
            answer(null, pull, mail)
            access.recheck()
            assertEquals("${pull?.body} ${mail?.body}", !resumes, access.isPaused)
        }

        // A reported expiry or revocation is not lifted while one of the two is still unclear.
        for (reason in listOf(PauseReason.SIGN_IN, PauseReason.REVOKED)) {
            state.value = AccessState(pause = reason)
            answer(null, pulled, null)
            access.recheck()
            assertEquals(reason, state.value.pause)
            answer(null, pulled, settings)
            access.recheck()
            assertFalse(access.isPaused)
        }
    }

    @Test
    fun aLockedDeviceKeepsItsPause() = runBlocking {
        state.value = AccessState(pause = PauseReason.REVOKED)
        answer(revoked, revoked, revoked)
        pairing = pairing?.copy(deviceSecret = null)

        access.recheck()

        assertTrue(access.isPaused)
        assertEquals(emptyList<String?>(), ended)
        assertFalse(requests.any { it.endsWith("/pull") })
    }
}
