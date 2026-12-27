package org.kysecurity.mail.push

import java.io.IOException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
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
    private val inactive = Answer(403, """{"error":"org_not_active","code":"org_not_active"}""")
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
    private var now = PhoneTime(wallMs = 1_000_000_000L, elapsedMs = 1_000_000L, boot = 7)
    private val state = MutableStateFlow(AccessState(now))
    private val rechecks = Job()
    private var hosted = true
    private val ended = Collections.synchronizedList(mutableListOf<String?>())
    private var hidden = 0
    private var hiddenBeforeEnd = 0
    private var endsAccount = true

    /** Path suffix to answer; null throws as an unreachable server does. */
    private val answers = mutableMapOf<String, Answer?>()
    private val requests = Collections.synchronizedList(mutableListOf<String>())
    private var duringProbe: () -> Unit = {}
    private var duringSecondProbe: () -> Unit = {}
    private var whenCredentialsAreRead: () -> Unit = {}
    private var onHide: () -> Unit = {}

    private val access: AccountAccess = AccountAccess(
        state = state,
        save = { state.value = it },
        credentials = {
            whenCredentialsAreRead()
            pairing
        },
        deviceId = { pairing?.deviceId },
        calls = { client },
        endAccount = {
            assertEquals("paused before anything is deleted", PauseReason.REVOKED, state.value.pause)
            hiddenBeforeEnd = hidden
            ended += it.deviceId
            if (endsAccount) state.value = AccessState()
        },
        onPaused = {
            hidden++
            onHide()
        },
        clock = { now },
        hosted = { hosted },
        scope = CoroutineScope(rechecks + Dispatchers.Unconfined),
    )

    private val client: OkHttpClient = OkHttpClient.Builder().addInterceptor(access).addInterceptor { chain ->
        val path = chain.request().url.encodedPath
        requests += path
        if (path.endsWith("/pull")) duringProbe()
        if (path.endsWith("/api/settings/mail")) duringSecondProbe()
        val answer = answers.entries.firstOrNull { path.endsWith(it.key) }?.value ?: throw IOException("unreachable")
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(answer.code).message("")
            .body(answer.body.toResponseBody(answer.type.toMediaType())).build()
    }.build()

    private fun pass(ms: Long) {
        now = now.copy(wallMs = now.wallMs + ms, elapsedMs = now.elapsedMs + ms)
    }

    private fun call(path: String = "/api/inbox", device: String = "device-1") {
        val request = Request.Builder().url("https://relay.example.com$path").pairingAuthHeaders(device, "secret-1").build()
        runCatching { client.newCall(request).execute().close() }
        // The recheck a pause starts.
        runBlocking { rechecks.children.forEach { it.join() } }
    }

    /** A refusal on a route that stays open during a pause. */
    private fun refuseLate() {
        answers["/api/mfa/push/respond"] = expired
        val request = Request.Builder().url("https://relay.example.com/api/mfa/push/respond").pairingAuthHeaders("device-1", "secret-1").build()
        client.newCall(request).execute().close()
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
            // Good enough for a status code, but not an answer of this server.
            Answer(200, "{}"),
        )
        for (each in unusable) {
            state.value = AccessState(now)
            answer(each, each, each)
            pass(AccountAccess.OUTAGE_LIMIT_MS - 1)
            call()
            assertNull("${each?.code} ${each?.body}", state.value.pause)
            pass(1)
            call()
            assertEquals("${each?.code} ${each?.body}", PauseReason.OUTAGE, state.value.pause)
        }
        assertEquals(emptyList<String?>(), ended)
    }

    @Test
    fun aHostedAccountOfflineForADayIsClosedWithoutAnyRequest() {
        state.value = AccessState(now)
        pass(25 * 60 * 60 * 1000L)

        assertTrue(access.isPaused)
        assertEquals(PauseReason.OUTAGE, state.value.pause)
        assertEquals("what is posted or open is hidden", 1, hidden)

        // Back online: the screen's own check opens it again.
        answer(null, pulled, settings)
        runBlocking { access.recheck() }
        assertFalse(access.isPaused)
        assertEquals(AccessState(now), state.value)
    }

    /** What an open screen waits for: it asks when the time is over, and no sooner. */
    @Test
    fun theTimeLeftIsCountedFromTheLastConfirmation() {
        state.value = AccessState(now)
        pass(AccountAccess.OUTAGE_LIMIT_MS - 1)
        assertEquals(1L, access.timeLeftMs())
        assertEquals("open", access.ifOpen { "open" })
        state.value = AccessState(now)
        assertEquals("a confirmation starts it again", AccountAccess.OUTAGE_LIMIT_MS, access.timeLeftMs())
        now = now.copy(wallMs = 0L)
        assertEquals("not the clock a person can set", AccountAccess.OUTAGE_LIMIT_MS, access.timeLeftMs())

        pass(AccountAccess.OUTAGE_LIMIT_MS)
        assertEquals(0L, access.timeLeftMs())
        assertEquals(null, access.ifOpen { "open" })
        assertEquals(PauseReason.OUTAGE, state.value.pause)
        assertEquals(0L, access.timeLeftMs())

        hosted = false
        state.value = AccessState()
        assertEquals(null, access.timeLeftMs())
    }

    @Test
    fun aSelfHostedAccountStaysOpenHoweverLongItsServerIsAway() {
        hosted = false
        state.value = AccessState(now)
        answer(null)
        repeat(7) {
            pass(24 * 60 * 60 * 1000L)
            call()
            assertFalse(access.isPaused)
        }
        // What the server itself says still counts.
        answer(expired, expired, expired)
        call()
        assertEquals(PauseReason.SIGN_IN, state.value.pause)
    }

    @Test
    fun aReturnToTheAppAsksAboutASelfHostedAccountEveryFifteenMinutes() {
        hosted = false
        state.value = AccessState()
        answer(null, pulled, settings)
        runBlocking { access.recheck() }
        assertEquals("nothing else asks", emptyList<String>(), requests)

        repeat(2) { runBlocking { access.recheckOnReturn() } }
        assertEquals(1, requests.count { it.endsWith("/pull") })
        pass(AccountAccess.ASK_SELF_HOSTED_MS - 1)
        runBlocking { access.recheckOnReturn() }
        assertEquals(1, requests.count { it.endsWith("/pull") })

        pass(1)
        answer(null, revoked, revoked)
        runBlocking { access.recheckOnReturn() }
        assertEquals(listOf<String?>("device-1"), ended)
    }

    @Test
    fun aReturnStaysCoveredUntilItIsAnswered() {
        assertFalse("just confirmed", access.awaitsReturn)
        pass(AccountAccess.CONFIRM_EVERY_MS)
        assertTrue("just started", access.awaitsReturn)
        answer(null, pulled, settings)
        duringProbe = { assertTrue(access.awaitsReturn) }
        runBlocking { access.recheckOnReturn() }
        assertFalse(access.awaitsReturn)

        pass(AccountAccess.CONFIRM_EVERY_MS)
        assertFalse("in use since, so nothing on the screen is covered", access.awaitsReturn)
        access.onLeft()
        assertTrue(access.awaitsReturn)

        // No connection: the question fails, and the mail is shown again without a confirmation.
        answer(null)
        runBlocking { access.recheckOnReturn() }
        assertFalse(access.awaitsReturn)
        assertNull(state.value.pause)
        assertFalse(access.isPaused)
    }

    @Test
    fun anAnswerToAnEarlierReturnDoesNotUncoverTheNext() {
        pass(AccountAccess.CONFIRM_EVERY_MS)
        answer(null)
        duringProbe = { access.onLeft() }
        runBlocking { access.recheckOnReturn() }
        assertTrue(access.awaitsReturn)
    }

    @Test
    fun oneRemovedAnswerPausesBeforeTheSecondOneIsThere() {
        pass(AccountAccess.CONFIRM_EVERY_MS)
        answer(null, revoked, null)
        var paused: PauseReason? = null
        duringSecondProbe = { paused = state.value.pause }
        runBlocking { access.recheckOnReturn() }
        assertEquals(PauseReason.REVOKED, paused)
        assertTrue("the cover gives way to the pause", access.isPaused && !access.awaitsReturn)
        assertEquals("one answer deletes nothing", emptyList<String?>(), ended)
    }

    @Test
    fun theCoverEndsByItselfAndAlsoForTheNextScreen() {
        pass(AccountAccess.CONFIRM_EVERY_MS)
        access.returnCoverMs = 50
        runBlocking { access.awaitReturn() }
        assertFalse(access.awaitsReturn)
        assertEquals("nothing was asked", emptyList<String>(), requests)
        assertNull(state.value.pause)
    }

    @Test
    fun aSelfHostedAccountIsNeverCoveredForAReturn() {
        hosted = false
        state.value = AccessState()
        assertFalse(access.awaitsReturn)
    }

    @Test
    fun anAccountFromAnEarlierVersionOpensAfterOneCheck() {
        state.value = AccessState()
        assertTrue(access.isPaused)
        assertEquals(AccessState(pause = PauseReason.OUTAGE), state.value)
        assertEquals(emptyList<String?>(), ended)

        answer(null, pulled, settings)
        runBlocking { access.recheck() }
        assertFalse(access.isPaused)
        assertEquals(AccessState(now), state.value)
    }

    @Test
    fun settingTheClockNeitherLengthensNorShortensTheDay() {
        val start = now
        val days = 5 * AccountAccess.OUTAGE_LIMIT_MS
        for (wall in listOf(start.wallMs + days, start.wallMs - days)) {
            state.value = AccessState(start)
            now = start.copy(wallMs = wall, elapsedMs = start.elapsedMs + AccountAccess.OUTAGE_LIMIT_MS - 1)
            assertFalse(access.isPaused)
        }
        // Set back by a day, the wall clock says no time has passed.
        now = start.copy(elapsedMs = start.elapsedMs + AccountAccess.OUTAGE_LIMIT_MS)
        assertTrue(access.isPaused)
    }

    @Test
    fun aRestartedPhoneOpensOnlyOnceTheServerConfirms() {
        val start = now
        // A minute later by either clock: only the count of starts tells. Without one, the number
        // of another process is no match either.
        for ((then, boot) in listOf(7 to 8, -5 to -6)) {
            hidden = 0
            state.value = AccessState(start.copy(boot = then))
            answer(null)
            now = start.copy(wallMs = start.wallMs + 60_000, elapsedMs = start.elapsedMs + 60_000, boot = boot)
            assertTrue(access.isPaused)
            assertEquals(PauseReason.OUTAGE, state.value.pause)
            assertEquals("what is posted or open is hidden", 1, hidden)

            answer(null, pulled, settings)
            runBlocking { access.recheck() }
            assertFalse(access.isPaused)
            assertEquals(AccessState(now), state.value)
            answer(null)
            pass(AccountAccess.OUTAGE_LIMIT_MS - 1)
            assertFalse("until the next restart it opens offline", access.isPaused)
        }
        assertEquals(emptyList<String?>(), ended)
    }

    @Test
    fun useKeepsAHostedAccountConfirmed() {
        state.value = AccessState(now)
        answer(Answer(200, "{}"), pulled, settings)
        call()
        assertEquals("confirmed a moment ago", listOf("/api/inbox"), requests)

        pass(AccountAccess.CONFIRM_EVERY_MS)
        call()
        assertEquals(AccessState(now), state.value)

        pass(AccountAccess.CONFIRM_IDLE_MS - 1)
        requests.clear()
        runBlocking { access.recheck(AccountAccess.CONFIRM_IDLE_MS) }
        assertEquals("an unused phone asks less often", emptyList<String>(), requests)
        pass(1)
        runBlocking { access.recheck(AccountAccess.CONFIRM_IDLE_MS) }
        assertEquals(AccessState(now), state.value)

        pass(AccountAccess.OUTAGE_LIMIT_MS - 1)
        assertFalse(access.isPaused)
    }

    @Test
    fun aConfirmationThatFailsIsNotAskedForWithEveryRequest() {
        state.value = AccessState(now)
        answer(Answer(200, "{}"), Answer(200, "{}"), Answer(200, "{}"))
        pass(AccountAccess.CONFIRM_EVERY_MS)
        repeat(5) { call() }
        assertEquals(1, requests.count { it.endsWith("/pull") })
        pass(AccountAccess.ASK_AGAIN_MS)
        call()
        assertEquals(2, requests.count { it.endsWith("/pull") })
    }

    @Test
    fun anInactiveOrganizationPausesUntilItIsActiveAgain() {
        for ((pull, mail) in listOf(inactive to null, null to inactive, inactive to settings, inactive to inactive, inactive to Answer(401, ""))) {
            state.value = AccessState(now)
            answer(inactive, pull, mail)
            call()
            assertEquals(PauseReason.ORG_INACTIVE, state.value.pause)
        }
        // Later one route calls the phone removed: still nothing is deleted.
        answer(null, revoked, inactive)
        runBlocking { access.recheck() }
        assertEquals(PauseReason.REVOKED, state.value.pause)
        assertEquals(emptyList<String?>(), ended)

        answer(null, inactive, inactive)
        runBlocking { access.recheck() }
        assertEquals(PauseReason.ORG_INACTIVE, state.value.pause)
        answer(null, pulled, null)
        runBlocking { access.recheck() }
        assertTrue("one route is not enough to open it", access.isPaused)
        answer(null, pulled, settings)
        runBlocking { access.recheck() }
        assertFalse(access.isPaused)
        assertEquals(emptyList<String?>(), ended)
    }

    /** A confirmation nobody was paused for can bring the same news as any other answer. */
    @Test
    fun aDueConfirmationIsJudgedLikeARecheck() {
        for ((news, reason) in listOf(expired to PauseReason.SIGN_IN, inactive to PauseReason.ORG_INACTIVE, revoked to PauseReason.REVOKED)) {
            hidden = 0
            state.value = AccessState(now)
            pass(AccountAccess.CONFIRM_EVERY_MS)
            answer(Answer(200, "{}"), pulled, news)
            call()
            assertEquals(reason, state.value.pause)
            assertEquals(1, hidden)
        }
        assertEquals(emptyList<String?>(), ended)
    }

    /** A code of its own is an answer about the request, such as encryption setup being owed. */
    @Test
    fun anAnswerAboutTheRequestIsNoOutage() {
        for (each in listOf(Answer(403, """{"error":"encryption_setup_required"}"""), Answer(404, ""), Answer(409, ""))) {
            answer(each)
            call()
        }

        assertEquals(AccessState(now), state.value)
    }

    @Test
    fun revocationIsActedOnOnlyWhenTwoEndpointsAgree() {
        for ((pull, mail) in listOf(revoked to null, null to revoked, revoked to settings, pulled to revoked, revoked to Answer(401, ""))) {
            state.value = AccessState(now)
            answer(revoked, pull, mail)
            call()
            assertEquals(PauseReason.REVOKED, state.value.pause)
        }
        assertEquals("one endpoint is not enough", emptyList<String?>(), ended)

        state.value = AccessState(now)
        answer(revoked, revoked, revoked)
        call()

        assertEquals(listOf<String?>("device-1"), ended)
    }

    @Test
    fun aRevokedAccountIsHiddenBeforeItIsDeletedAndStaysPausedIfItIsNot() = runBlocking {
        endsAccount = false
        for (start in listOf(null, PauseReason.OUTAGE, PauseReason.REVOKED)) {
            state.value = AccessState(now, start)
            if (start == null) pass(AccountAccess.CONFIRM_EVERY_MS)
            answer(null, revoked, revoked)
            val before = hidden
            access.recheck()

            assertTrue("$start", hiddenBeforeEnd > before)
            assertEquals("$start", PauseReason.REVOKED, state.value.pause)
        }
        assertEquals(3, ended.size)
    }

    /** The phone's storage may refuse the deletion: then it is tried again, not forgotten. */
    @Test
    fun aRevokedAccountThatCouldNotBeDeletedIsDeletedAtTheNextRecheck() = runBlocking {
        endsAccount = false
        state.value = AccessState(now)
        pass(AccountAccess.CONFIRM_EVERY_MS)
        answer(null, revoked, revoked)
        access.recheck()
        assertEquals(PauseReason.REVOKED, state.value.pause)

        endsAccount = true
        access.recheck()

        assertEquals(2, ended.size)
        assertEquals(AccessState(), state.value)
    }

    @Test
    fun aPauseFoundAtTheStartHidesWhatIsStillPosted() {
        fun start(pause: PauseReason?): Int {
            var hides = 0
            AccountAccess(
                MutableStateFlow(AccessState(now, pause)), {}, { pairing }, { null }, { client }, {}, { hides++ }, { now }, { true },
            )
            return hides
        }
        for (reason in PauseReason.entries) assertEquals("$reason", 1, start(reason))
        assertEquals(0, start(null))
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

        state.value = AccessState(now)
        call(device = "device-0")
        assertEquals("an earlier device's answer", AccessState(now), state.value)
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
            state.value = AccessState(pause = PauseReason.OUTAGE)
            answer(null, pull, mail)
            access.recheck()
            assertEquals("${pull?.body} ${mail?.body}", !resumes, access.isPaused)
        }

        // A reported expiry or revocation is not lifted while one of the two is still unclear.
        for (reason in listOf(PauseReason.SIGN_IN, PauseReason.ORG_INACTIVE, PauseReason.REVOKED)) {
            state.value = AccessState(pause = reason)
            answer(null, pulled, null)
            access.recheck()
            assertEquals(reason, state.value.pause)
            answer(null, pulled, oldServer)
            access.recheck()
            assertEquals("a missing route is no answer", reason, state.value.pause)
            answer(null, pulled, settings)
            access.recheck()
            assertFalse(access.isPaused)
        }
    }

    @Test
    fun anOlderCheckNeverLiftsANewerRefusal() {
        // During the check another request, sent before the pause, is refused.
        for (start in listOf(PauseReason.OUTAGE, PauseReason.SIGN_IN, null)) {
            state.value = AccessState(now, start)
            if (start == null) pass(AccountAccess.CONFIRM_EVERY_MS)
            answer(expired, pulled, settings)
            var checks = 0
            duringProbe = {
                // The refusal's own check, which comes second, finds the server away.
                if (++checks == 1) refuseLate() else answer(null)
            }
            runBlocking {
                access.recheck()
                rechecks.children.forEach { it.join() }
            }
            assertEquals(2, checks)
            assertEquals("$start", start ?: PauseReason.SIGN_IN, state.value.pause)

            duringProbe = {}
            answer(null, pulled, settings)
            runBlocking { access.recheck() }
            assertNull("a check begun after it does", state.value.pause)
        }
    }

    @Test
    fun manyRefusalsAtOnceAskOnlyOnceMore() {
        val firstAsks = CountDownLatch(1)
        val goOn = CountDownLatch(1)
        state.value = AccessState(now, PauseReason.SIGN_IN)
        answer(expired, expired, expired)
        duringProbe = {
            firstAsks.countDown()
            goOn.await(10, TimeUnit.SECONDS)
        }
        access.recheckAsync()
        assertTrue(firstAsks.await(10, TimeUnit.SECONDS))
        repeat(20) { refuseLate() }
        goOn.countDown()
        runBlocking { rechecks.children.forEach { it.join() } }

        assertEquals("the running one and one after it", 2, requests.count { it.endsWith("/pull") })
    }

    @Test
    fun pushesDuringAPauseAskAtMostOnceAMinute() {
        state.value = AccessState(now, PauseReason.ORG_INACTIVE)
        answer(null, inactive, inactive)
        fun push() {
            access.recheckOnPush()
            runBlocking { rechecks.children.forEach { it.join() } }
        }
        repeat(5) { push() }
        assertEquals(1, requests.count { it.endsWith("/pull") })
        pass(AccountAccess.ASK_AGAIN_MS)
        push()
        assertEquals(2, requests.count { it.endsWith("/pull") })
    }

    /** The next push may come in while the check is only about to begin. */
    @Test
    fun aPushWhileACheckBeginsAsksNoSecondTime() {
        state.value = AccessState(now, PauseReason.ORG_INACTIVE)
        answer(null, inactive, inactive)
        whenCredentialsAreRead = {
            whenCredentialsAreRead = {}
            repeat(5) { access.recheckOnPush() }
        }
        duringProbe = { repeat(5) { access.recheckOnPush() } }
        access.recheckOnPush()
        runBlocking { rechecks.children.forEach { it.join() } }

        assertEquals(1, requests.count { it.endsWith("/pull") })
    }

    /** A server from before the settings route took paired devices must be able to end its pause. */
    @Test
    fun anOlderServersPlainRefusalOfTheSettingsRouteKeepsNoPause() = runBlocking {
        val refusesDevices = Answer(401, "unauthorized", "text/plain")
        for (reason in PauseReason.entries) {
            state.value = AccessState(now, reason)
            answer(null, refusesDevices, settings)
            access.recheck()
            // The same words on the pull route are no reason to open a pause the server reported.
            if (reason != PauseReason.OUTAGE) assertEquals(reason, state.value.pause)

            state.value = AccessState(now, reason)
            answer(null, null, refusesDevices)
            access.recheck()
            assertEquals("the pull route must answer", reason, state.value.pause)

            answer(null, pulled, refusesDevices)
            access.recheck()
            assertNull("$reason", state.value.pause)
        }
        answer(null, revoked, refusesDevices)
        state.value = AccessState(now, PauseReason.REVOKED)
        access.recheck()
        assertEquals("nor is it a second revocation", emptyList<String?>(), ended)
        assertTrue(access.isPaused)
    }

    @Test
    fun aPauseWaitsForWhatIsBeingPostedAndThenHidesIt() {
        answer(expired, expired, expired)
        val order = Collections.synchronizedList(mutableListOf<String>())
        onHide = { order += "hidden" }
        lateinit var refusal: Thread
        access.withPause { pause ->
            assertNull(pause)
            refusal = thread { refuseLate() }
            refusal.join(300)
            assertTrue("the pause has to wait", refusal.isAlive)
            order += "posted"
        }
        refusal.join(10_000)
        assertEquals(listOf("posted", "hidden"), order)
        assertEquals(PauseReason.SIGN_IN, access.withPause { it })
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
