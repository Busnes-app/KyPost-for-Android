package org.kysecurity.mail.push

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.testing.BodyRecordingCallFactory
import org.kysecurity.mail.testing.response
import kotlin.coroutines.CoroutineContext

/** A UnifiedPush endpoint is distributor state, not registration state: the distributor usually
 *  delivers it before the device is paired, and pairing has to register it. */
class UnifiedPushEndpointTest {

    private val pairing = PairingData(
        subscriberId = "sub-1",
        serverUrl = "https://relay.example",
        registrationUrl = "https://relay.example/api/notifications/native/register",
        pairingToken = "tok-1",
        deviceId = null,
        deviceSecret = null,
        pairedAtEpochMs = 0L,
    )

    private val endpoint = "https://ntfy.example/up-topic"

    private var fcmFetches = 0
    private val calls = BodyRecordingCallFactory { req ->
        response(req, """{"ok":true,"synced":true,"deviceId":"dev-1","deviceSecret":"s-1"}""", 200)
    }

    /** Stands in for the gms channel: every fetch is an FCM token, and is counted. */
    private fun coordinator(
        store: FakePushStore,
        events: CoroutineScope = CoroutineScope(ManualDispatcher()),
        wipeOwed: () -> Boolean = { false },
        cutOwed: suspend () -> Unit = {},
    ) =
        PushSyncCoordinator(
            repository = store,
            registrationClient = NativeRegistrationClient(callFactory = calls),
            wipeOnIncompletePurge = {},
            wipeOwed = wipeOwed,
            cutOwed = cutOwed,
            fetchRegistrationCredential = { fcmFetches++; PushRegistrationCredential(token = "fcm-token") },
            eventScope = events,
        )

    /** Holds dispatched work until [runNewestFirst], which runs it in reverse: the worst order a
     *  thread pool could pick. */
    private class ManualDispatcher : CoroutineDispatcher() {
        private val tasks = ArrayDeque<Runnable>()
        override fun dispatch(context: CoroutineContext, block: Runnable) { tasks.addLast(block) }
        fun runNewestFirst() { while (tasks.isNotEmpty()) tasks.removeLast().run() }
    }

    private fun lastBody(): JsonObject = Json.parseToJsonElement(calls.bodies.last()) as JsonObject

    private fun assertRegisteredUnifiedPush() {
        val body = lastBody()
        assertEquals(endpoint, body["deviceToken"]?.jsonPrimitive?.content)
        assertEquals(PushTransport.UNIFIED_PUSH.wire, body["transport"]?.jsonPrimitive?.content)
        assertEquals("p256dh-1", body["p256dh"]?.jsonPrimitive?.content)
        assertEquals("auth-1", body["auth"]?.jsonPrimitive?.content)
        assertEquals("no FCM token may be fetched", 0, fcmFetches)
    }

    @Test
    fun anEndpointDeliveredBeforePairingIsWhatPairingRegisters() = runBlocking {
        val store = FakePushStore()
        val coordinator = coordinator(store)

        coordinator.acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())
        assertTrue("nothing is registered while unpaired", calls.bodies.isEmpty())

        val result = coordinator.attemptPairing(pairing)

        assertTrue("pairing failed: $result", result is NativeRegistrationResult.Success)
        assertRegisteredUnifiedPush()

        // And every later resync stays on it.
        coordinator.resyncActiveTransport()
        assertEquals(2, calls.bodies.size)
        assertRegisteredUnifiedPush()
    }

    /** A wipe for wrong PINs can begin while the server answers. */
    @Test
    fun aPairingWhoseAnswerComesDuringAWipeIsNotSaved() = runBlocking {
        for (existing in listOf(null, pairing.copy(subscriberId = "sub-old", deviceSecret = "old"), pairing.copy(deviceId = "dev-1", deviceSecret = "s-0"))) {
            val store = FakePushStore(pairing = existing)
            val before = calls.bodies.size
            val coordinator = coordinator(store, wipeOwed = { calls.bodies.size > before })

            val result = coordinator.attemptPairing(pairing)

            assertEquals("$existing", PushSyncCoordinator.PHONE_WAS_RESET, (result as NativeRegistrationResult.Error).message)
            assertEquals(existing, store.currentPairing())
            assertTrue("${store.events}", store.events.none { it.startsWith("persist") || it.startsWith("savePin") })
        }
    }

    /** The same for a phone that is paired already and only renews its registration. */
    @Test
    fun aRenewalWhoseAnswerComesDuringAWipeSavesNothing() = runBlocking {
        for (wiped in listOf(false, true)) {
            val store = FakePushStore(pairing = pairing.copy(deviceId = "dev-1", deviceSecret = "s-0"))
            val before = calls.bodies.size
            val state = store.state.first()
            val coordinator = coordinator(store, wipeOwed = { wiped && calls.bodies.size > before })

            coordinator.registerPairedAccount()

            assertTrue("the server was not asked", calls.bodies.size > before)
            assertEquals(wiped, state == store.state.first())
        }
    }

    /** What Firebase or a distributor hands over while the app is being erased would create the stores again. */
    @Test
    fun aNewAddressDuringAWipeSavesNothing() = runBlocking {
        val store = FakePushStore(pairing = pairing.copy(deviceId = "dev-1", deviceSecret = "s-0"))
        val state = store.state.first()
        val coordinator = coordinator(store, wipeOwed = { true })

        coordinator.syncProvidedToken("new-token")
        coordinator.syncCurrentPairingToken()

        assertEquals(state, store.state.first())
        assertTrue("${store.events}", store.events.isEmpty())
        assertTrue("the server was asked", calls.bodies.isEmpty())
    }

    /** The replacement branch purges the old account after registering; the endpoint it just
     *  registered must survive that purge, or the next resync falls back to FCM. */
    @Test
    fun aReplacementPairingKeepsTheEndpointItRegistered() = runBlocking {
        val store = FakePushStore(pairing = pairing.copy(subscriberId = "sub-old", deviceSecret = "old"))
        val coordinator = coordinator(store)
        coordinator.acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())

        coordinator.attemptPairing(pairing)

        assertRegisteredUnifiedPush()
        assertEquals(endpoint, store.state.first().unifiedPushEndpoint)
    }

    /** An old account's Firebase token is deleted at a later start. The account paired now stays on UnifiedPush. */
    @Test
    fun cuttingAnOldRouteLeavesTheAccountOnItsTransport() = runBlocking {
        val store = FakePushStore()
        val coordinator = coordinator(store)
        coordinator.registerPairedAccount()
        assertTrue("registered without an account", calls.bodies.isEmpty() && store.state.first().syncError == null)

        coordinator.acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())
        coordinator.attemptPairing(pairing)
        coordinator.registerPairedAccount()
        assertEquals(2, calls.bodies.size)
        assertRegisteredUnifiedPush()
    }

    /** While an erase is unfinished no address is registered. Otherwise the token is fetched after the old one is
     *  deleted, not before; when that failed, too. */
    @Test
    fun aPairedAccountIsRegisteredOnlyWhenItMayBe() = runBlocking {
        val store = FakePushStore(pairing = pairing.copy(deviceId = "dev-1", deviceSecret = "s-0"))
        var wipe = true
        val fetchedBefore = mutableListOf<Int>()
        val coordinator = coordinator(store, wipeOwed = { wipe }, cutOwed = { fetchedBefore += fcmFetches })

        assertEquals(false, coordinator.mayRegister())
        coordinator.registerPairedAccount()
        assertTrue("registered", calls.bodies.isEmpty() && fcmFetches == 0)

        wipe = false
        assertEquals(true, coordinator.mayRegister())
        coordinator.registerPairedAccount()
        assertEquals("fcm-token", lastBody()["deviceToken"]?.jsonPrimitive?.content)
        assertEquals("fetched before the old one was deleted", 0, fetchedBefore.last())
    }

    /** onUnregistered: the distributor revoked the endpoint, so it must never be registered. */
    @Test
    fun aForgottenEndpointIsNeverRegistered() = runBlocking {
        val store = FakePushStore()
        val coordinator = coordinator(store)
        coordinator.acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())

        coordinator.forgetUnifiedPushEndpoint(ProcessState.generation())
        coordinator.attemptPairing(pairing)

        assertEquals("fcm-token", lastBody()["deviceToken"]?.jsonPrimitive?.content)
        assertEquals(null, store.state.first().unifiedPushEndpoint)
    }

    /** An unpair or wipe ends the session the callback was captured in; its endpoint must not land. */
    @Test
    fun anEndpointFromAnEndedSessionIsNeitherStoredNorRegistered() = runBlocking {
        val store = FakePushStore(pairing = pairing.copy(deviceId = "dev-1", deviceSecret = "s-0"))
        val coordinator = coordinator(store)
        val captured = ProcessState.generation()

        ProcessState.advanceGeneration()
        coordinator.acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", captured)

        assertEquals(null, store.state.first().unifiedPushEndpoint)
        assertTrue("nothing may be registered", calls.bodies.isEmpty())
    }

    /** onNewEndpoint then onUnregistered: however the work is scheduled, the revocation wins. */
    @Test
    fun aRevocationIsNeverOvertakenByTheEndpointItRevokes() = runBlocking {
        val store = FakePushStore()
        val dispatcher = ManualDispatcher()
        val coordinator = coordinator(store, CoroutineScope(dispatcher))

        coordinator.enqueueUnifiedPush {
            acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())
        }
        coordinator.enqueueUnifiedPush { forgetUnifiedPushEndpoint(ProcessState.generation()) }
        dispatcher.runNewestFirst()

        assertEquals(null, store.state.first().unifiedPushEndpoint)
        coordinator.attemptPairing(pairing)
        assertEquals("fcm-token", lastBody()["deviceToken"]?.jsonPrimitive?.content)
    }

    /** A revocation queued before a relaunch must not clear the endpoint the new session stored. */
    @Test
    fun aRevocationFromAnEndedSessionLeavesTheNewEndpoint() = runBlocking {
        val store = FakePushStore()
        val oldEvents = ManualDispatcher()
        val old = coordinator(store, CoroutineScope(oldEvents))
        val captured = ProcessState.generation()
        old.enqueueUnifiedPush { forgetUnifiedPushEndpoint(captured) }

        ProcessState.advanceGeneration()
        coordinator(store).acceptUnifiedPushEndpoint(endpoint, "p256dh-1", "auth-1", ProcessState.generation())
        oldEvents.runNewestFirst()

        val state = store.state.first()
        assertEquals(endpoint, state.unifiedPushEndpoint)
        assertEquals("p256dh-1", state.unifiedPushP256dh)
        assertEquals("auth-1", state.unifiedPushAuth)
    }
}
