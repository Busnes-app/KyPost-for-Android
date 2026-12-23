package org.kysecurity.mail.push

import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import okhttp3.Request
import okhttp3.Response
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.HEADER_DEVICE_ID
import org.kysecurity.mail.HEADER_DEVICE_SECRET
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response

/** Only two answers that both say `401 device_revoked` may delete what this phone holds. */
class RevokedAccountTest {
    private val pairing = PairingData(
        subscriberId = "sub-1",
        serverUrl = "https://relay.example.com",
        registrationUrl = "https://relay.example.com/api/notifications/native/register",
        pairingToken = "tok",
        deviceId = "dev-1",
        deviceSecret = "secret-1",
        pairedAtEpochMs = 0L,
    )
    private val revoked = 401 to """{"error":"device_revoked","code":"device_revoked"}"""
    private val done = mutableListOf<String>()
    private var current: PairingData? = pairing
    private var outcome = UnpairOutcome(DeregisterResult.Success, emptyList())
    private var unpairing: suspend () -> Unit = {}
    private var wiping: () -> Boolean = { true }
    private var now = 0L

    private fun calls(bootstrap: Pair<Int, String>?, version: Pair<Int, String>?) = FakeCallFactory { request ->
        val answer = when (request.url.encodedPath) {
            "/api/pgp/bootstrap" -> bootstrap
            "/api/client/version" -> version
            else -> error("asked ${request.url}")
        } ?: throw IOException("no network")
        response(request, answer.second, answer.first)
    }

    private fun account(calls: okhttp3.Call.Factory) = RevokedAccount(
        callFactory = calls,
        currentPairing = { current },
        held = { block -> done += "held"; block() },
        closeScreens = { done += "close" },
        unpair = { begun ->
            if (outcome !== UnpairOutcome.NotStarted) begun()
            unpairing()
            done += "unpair"
            outcome
        },
        wipe = { done += "wipe"; wiping() },
        tellPerson = { allDeleted -> done += if (allDeleted) "tell" else "tell: not all" },
        elapsedMs = { now },
    )

    private fun erases(calls: okhttp3.Call.Factory): Boolean = runBlocking {
        account(calls).eraseIfRevoked(pairing, ProcessState.generation())
    }

    @Test
    fun twoConfirmationsDeleteTheAccountAndTellThePerson() {
        val calls = calls(revoked, revoked)
        assertTrue(erases(calls))
        assertEquals(listOf("held", "close", "unpair", "close", "tell"), done)
        assertEquals(listOf("/api/pgp/bootstrap", "/api/client/version"), calls.requests.map { it.url.encodedPath })
        for (request in calls.requests) {
            assertEquals("dev-1", request.header(HEADER_DEVICE_ID))
            assertEquals("secret-1", request.header(HEADER_DEVICE_SECRET))
        }
    }

    @Test
    fun anyOtherAnswerFromEitherEndpointKeepsEverything() {
        val others = listOf(
            null,
            200 to "{}",
            200 to revoked.second,
            401 to "invalid device credentials",
            401 to "",
            401 to """{"error":"device_revoked"}""",
            401 to """{"code":["device_revoked"]}""",
            401 to """{"code":"session_expired"}""",
            401 to "device_revoked",
            403 to revoked.second,
            403 to """{"code":"org_not_active"}""",
            404 to "404 page not found",
            429 to """{"code":"too_many_requests"}""",
            500 to revoked.second,
            503 to """{"code":"device_revoked"}""",
        )
        for (other in others) {
            assertFalse("$other first", erases(calls(other, revoked)))
            assertFalse("$other second", erases(calls(revoked, other)))
        }
        assertEquals(emptyList<String>(), done)
    }

    @Test
    fun anAnswerFromAnotherAddressCountsForNothing() {
        val elsewhere = Request.Builder().url("https://portal.example.net/login").build()
        assertFalse(erases(FakeCallFactory { response(elsewhere, revoked.second, 401) }))
        assertEquals(emptyList<String>(), done)
    }

    @Test
    fun aPairingThatChangedMeanwhileIsNotTouched() {
        for (now in listOf(null, pairing.copy(deviceId = "dev-2"), pairing.copy(deviceSecret = "secret-2"))) {
            current = now
            assertFalse("$now", erases(calls(revoked, revoked)))
        }
        current = pairing
        val earlier = ProcessState.generation() - 1
        assertFalse(runBlocking { account(calls(revoked, revoked)).eraseIfRevoked(pairing, earlier) })
        assertFalse("unpair" in done || "tell" in done)
    }

    @Test
    fun anUnpairThatCouldNotStartIsNotReportedAsDone() {
        outcome = UnpairOutcome.NotStarted
        assertFalse(erases(calls(revoked, revoked)))
        assertEquals(listOf("held", "unpair"), done)
    }

    @Test
    fun whatCouldNotBeDeletedIsWiped() {
        outcome = UnpairOutcome(DeregisterResult.Success, listOf("mail"))
        assertTrue(erases(calls(revoked, revoked)))
        assertEquals(listOf("held", "close", "unpair", "wipe", "close", "tell"), done)
    }

    @Test
    fun whatIsStillThereAfterTheWipeIsNotCalledDeleted() {
        outcome = UnpairOutcome(DeregisterResult.Success, listOf("mail"))
        for (failure in listOf<() -> Boolean>({ false }, { error("no storage") })) {
            done.clear()
            wiping = failure
            assertTrue(erases(calls(revoked, revoked)))
            assertEquals(listOf("held", "close", "unpair", "wipe", "close", "tell: not all"), done)
        }
    }

    @Test
    fun aDeletionThatBeganIsFinished() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val goOn = CompletableDeferred<Unit>()
        unpairing = { started.complete(Unit); goOn.await() }
        val job = launch { account(calls(revoked, revoked)).eraseIfRevoked(pairing, ProcessState.generation()) }
        started.await()
        job.cancel()
        goOn.complete(Unit)
        job.cancelAndJoin()
        assertEquals(listOf("held", "close", "unpair", "close", "tell"), done)
    }

    @Test
    fun theAppAsksByItselfButRarelyWhileAllIsWell() = runBlocking {
        var bootstrap: Pair<Int, String>? = revoked
        var version: Pair<Int, String>? = null
        var asks = 0
        val account = account(
            FakeCallFactory { request ->
                asks++
                val answer = (if (request.url.encodedPath == "/api/client/version") version else bootstrap) ?: throw IOException("no network")
                response(request, answer.second, answer.first)
            },
        )
        for (unclear in listOf(null, 401 to "", 403 to revoked.second, 503 to "")) {
            version = unclear
            asks = 0
            account.ask()
            assertEquals("$unclear: asked again at once", 1, asks)
        }
        version = 200 to "{}"
        account.ask()
        version = revoked
        asks = 0
        now += 15 * 60_000 - 1
        account.ask()
        assertEquals(0, asks)
        // Another sign-in was never accepted.
        current = pairing.copy(deviceSecret = "secret-2")
        bootstrap = 200 to "{}"
        account.ask()
        assertTrue(asks > 0)
        assertEquals("one endpoint alone deletes nothing", emptyList<String>(), done)

        bootstrap = revoked
        account.ask()
        assertEquals(listOf("held", "close", "unpair", "close", "tell"), done)
        current = null
        asks = 0
        account.ask()
        assertEquals(0, asks)
    }

    /** The pull only starts the question, and only on the server's own code. */
    @Test
    fun aPullAsksOnlyAfterTheServersOwnCode() = runBlocking {
        for ((answer, asks) in listOf(revoked to 1, (401 to "invalid device credentials") to 0, (403 to revoked.second) to 0, (503 to "") to 0)) {
            for (erased in listOf(true, false)) {
                var asked = 0
                val store = FakePushStore(pairing = pairing)
                store.updateDelivery(DeliveryMode.PULL, null)
                val result = PullSyncCoordinator(
                    repository = store,
                    pullClient = PullNotificationClient(callFactory = FakeCallFactory { response(it, answer.second, answer.first) }),
                    notifier = { _, _ -> },
                    ensurePeriodic = {},
                    eraseIfRevoked = { asking, _ -> asked++; assertEquals(pairing.deviceId, asking.deviceId); erased },
                ).pullOnce()
                assertEquals("$answer", asks, asked)
                if (asks == 1) assertEquals(if (erased) PullOutcome.NotPaired else PullOutcome.Unauthorized, result)
            }
        }
    }
}
