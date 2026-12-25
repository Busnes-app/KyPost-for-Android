package org.kysecurity.mail.push

import org.kysecurity.mail.HEADER_DEVICE_SECRET
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response
import org.kysecurity.mail.testing.testTlsHandshake
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import okhttp3.Request
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.BrokenBarrierException
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * The rules that make registration survive being triggered from five places at once.
 *
 * Every successful registration mints a `deviceSecret` and invalidates the previous one, and an
 * account replacement destroys the previous account's data. Both are one-way, so both depend
 * entirely on ORDER — which is what these pin down.
 */
class PushSyncCoordinatorOrderingTest {

    private val existing = PairingData(
        subscriberId = "sub-old",
        serverUrl = "https://old.example.com",
        registrationUrl = "https://old.example.com/api/notifications/native/register",
        pairingToken = "tok-old",
        deviceId = "dev-old",
        deviceSecret = "secret-old",
        pairedAtEpochMs = 0L,
    )

    private val replacement = existing.copy(
        subscriberId = "sub-new",
        serverUrl = "https://new.example.com",
        registrationUrl = "https://new.example.com/api/notifications/native/register",
        pairingToken = "tok-new",
        deviceId = null,
        deviceSecret = null,
    )

    private fun body(secret: String) =
        """{"ok":true,"synced":true,"deviceId":"dev-1","deviceSecret":"$secret"}"""

    private fun coordinator(
        store: FakePushStore,
        responder: (Request) -> okhttp3.Response,
        token: suspend () -> String? = { "fcm-token" },
        // These tests are about registration ordering, not about which transport a build uses;
        // the credential wrapper keeps them expressed in the token they actually care about.
        onWipe: suspend (List<String>) -> Unit = {},
        wipeOwed: () -> Boolean = { false },
        deregistered: MutableList<PairingData>? = null,
        cutReplaced: suspend () -> Boolean = { true },
        cutOwed: suspend () -> Unit = {},
    ) = PushSyncCoordinator(
        repository = store,
        // An older server without native/refresh: these tests are about register's secret rotation.
        registrationClient = NativeRegistrationClient(
            callFactory = FakeCallFactory { req ->
                if (req.url.encodedPath.endsWith("/native/refresh")) {
                    org.kysecurity.mail.testing.response(req, "404 page not found", 404)
                } else {
                    responder(req)
                }
            },
        ),
        wipeOnIncompletePurge = onWipe,
        wipeOwed = wipeOwed,
        fetchRegistrationCredential = { token()?.let { PushRegistrationCredential(token = it) } },
        deregisterReplaced = { previous ->
            // Before the purge, while the replaced credentials still exist.
            assertTrue("deregistered after the purge", "clearPairing" !in store.events)
            deregistered?.add(previous)
        },
        cutReplacedTransport = {
            assertTrue("cut after the purge", "clearPairing" !in store.events)
            cutReplaced()
        },
        renewUnifiedPush = { store.events += "newEndpoint" },
        cutOwed = cutOwed,
    )

    /** Two registrations in flight at once used to interleave as register-A, register-B,
     *  persist-B, persist-A, leaving the install holding a secret the relay had already
     *  invalidated. The gate makes each register/persist pair atomic. */
    @Test
    fun registrationsNeverInterleave() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val nth = AtomicInteger(0)
        // Two parties: the barrier trips ONLY if both registrations are in flight together. It is
        // never awaited more than the timeout, so the serialized case simply breaks it and moves on.
        val overlapProbe = CyclicBarrier(2)
        val overlapped = AtomicBoolean(false)

        val coordinator = coordinator(store, { req ->
            val n = nth.incrementAndGet()
            store.events += "register:secret-$n"
            runCatching { overlapProbe.await(500, TimeUnit.MILLISECONDS) }
                .onSuccess { overlapped.set(true) }
                .onFailure { if (it !is BrokenBarrierException && it !is java.util.concurrent.TimeoutException) throw it }
            response(req, body("secret-$n"), 200)
        })

        listOf(
            async(Dispatchers.IO) { coordinator.syncProvidedToken("token-a") },
            async(Dispatchers.IO) { coordinator.syncProvidedToken("token-b") },
        ).awaitAll()

        assertTrue("two registrations were in flight at once", !overlapped.get())
        val events = store.events.toList()
        assertEquals(listOf("register:secret-1", "persist:secret-1", "register:secret-2", "persist:secret-2"), events)
    }

    /** An unpair tapped while a resync is in flight used to clear first, after which the resync's
     *  late reply persisted its fresh secret and re-paired the device. Held, the unpair runs after
     *  the persist and clears what it wrote. */
    @Test
    fun anUnpairWaitsForTheRegistrationInFlight() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val registering = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val coordinator = coordinator(store, { req ->
            store.events += "register:secret-1"
            registering.countDown()
            release.await(5, TimeUnit.SECONDS)
            response(req, body("secret-1"), 200)
        })

        val resync = async(Dispatchers.IO) { coordinator.syncProvidedToken("token-a") }
        assertTrue(registering.await(5, TimeUnit.SECONDS))
        val unpair = async(Dispatchers.IO) { coordinator.withRegistrationsHeld { store.clearPairing() } }
        Thread.sleep(200)
        release.countDown()
        listOf(resync, unpair).awaitAll()

        assertEquals(listOf("register:secret-1", "persist:secret-1", "clearPairing"), store.events.take(3))
        assertNull(store.currentPairing())
    }

    /** With the credential PIN gate on, the published pairing has no secret; a resync must send the
     *  unwrapped one, or the relay refuses it as a rebind of someone else's device. */
    @Test
    fun aGatedResyncSendsTheUnwrappedSecret() = runBlocking {
        val store = FakePushStore(pairing = existing.copy(deviceSecret = null)).apply { unwrappedSecret = "secret-old" }
        var sent: String? = null
        val coordinator = coordinator(store, { req ->
            sent = req.header(HEADER_DEVICE_SECRET)
            response(req, body("secret-1"), 200)
        })

        coordinator.syncProvidedToken("token-a")

        assertEquals("secret-old", sent)
    }


    /** The link's pin re-pins only the SAME account; a replacement keeps the stored pin in charge. */
    @Test
    fun aLinkPinIsHonouredForTheSameAccountOnly() = runBlocking {
        val linkPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        fun tagOf(link: PairingData): org.kysecurity.mail.LinkPin? {
            val store = FakePushStore(pairing = existing).apply { storedPin = TlsPin("old.example.com", setOf("sha256/x")) }
            var tag: org.kysecurity.mail.LinkPin? = null
            coordinator(store, { req ->
                tag = req.tag(org.kysecurity.mail.LinkPin::class.java)
                response(req, body("secret-1"), 200)
            }).let { runBlocking { it.attemptPairing(link) } }
            return tag
        }

        val sameAccount = existing.copy(pairingToken = "tok-fresh", deviceId = null, deviceSecret = null, spkiPin = linkPin)
        assertEquals(linkPin, tagOf(sameAccount)?.spkiSha256)
        val otherAccountSameHost = sameAccount.copy(subscriberId = "sub-other")
        assertNull(tagOf(otherAccountSameHost))
    }

    /** The reviewer's exact scenario: a valid replacement QR confirmed while offline. The old
     *  account used to be deleted before the token fetch that then failed. */
    @Test
    fun aReplacementThatCannotEvenFetchATokenDestroysNothing() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(store, { req -> response(req, body("secret-new"), 200) }, token = { null })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Error)
        assertEquals(emptyList<String>(), store.events)
        assertEquals(existing, store.currentPairing())
    }

    /** Owner decision Q2: a replacement erases the old account's mail but keeps its contacts until
     *  the user answers "Bring your N contacts into …?". */
    @Test
    fun aReplacementKeepsContactsForTheQuestion() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(store, { req -> response(req, body("secret-new"), 200) })

        val result = coordinator.attemptPairing(replacement)

        assertTrue("pairing failed: $result", result is NativeRegistrationResult.Success)
        assertEquals(true, store.keptContacts)
    }

    /** The replaced account's server still held this installation's push token, so its mail
     *  kept arriving under the new account. It is deregistered with its own credentials, after
     *  the new registration is proven and before the purge drops those credentials. */
    @Test
    fun aReplacementDeregistersTheReplacedDeviceBeforeThePurge() = runBlocking {
        // Credential gate on: the state flow's copy carries no secret, only the unwrapped read does.
        val store = FakePushStore(pairing = existing.copy(deviceSecret = null)).apply { unwrappedSecret = "secret-old" }
        val deregistered = mutableListOf<PairingData>()
        // The app locks while the register call is in flight: the key is gone by the time it answers.
        val coordinator = coordinator(
            store,
            { req -> store.unwrappedSecret = null; response(req, body("secret-new"), 200) },
            deregistered = deregistered,
        )

        val result = coordinator.attemptPairing(replacement)

        assertTrue("pairing failed: $result", result is NativeRegistrationResult.Success)
        assertEquals(listOf("secret-old"), deregistered.map { it.deviceSecret })
    }

    /** Same rule one step later: the network call itself is what fails. */
    @Test
    fun aReplacementThatFailsToRegisterDestroysNothing() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(store, { req -> response(req, """{"error":"nope"}""", 401) })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Error)
        assertEquals(emptyList<String>(), store.events)
        assertEquals(existing, store.currentPairing())
    }

    /** A purge that cannot prove the previous account is gone must not activate the next one:
     *  no table carries a subscriber column, so survivors are readable by whoever pairs next. */
    @Test
    fun anIncompletePurgeRefusesTheNewAccountAndWipes() = runBlocking {
        val store = FakePushStore(pairing = existing, purgeResidue = listOf("database"))
        var wipedWith: List<String>? = null
        val coordinator = coordinator(
            store,
            { req -> response(req, body("secret-new"), 200) },
            onWipe = { wipedWith = it },
        )

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Error)
        assertEquals(listOf("database"), wipedWith)
        // clearPairing was attempted; nothing of the new account was persisted after it.
        assertEquals(listOf("clearPairing"), store.events)
        assertNull(store.currentPairing()?.deviceSecret?.takeIf { it == "secret-new" })
    }

    /** The successful replacement, in the only safe order. */
    @Test
    fun aProvenReplacementPurgesThenActivates() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val asked = store.phoneTime
        val coordinator = coordinator(store, { req ->
            store.phoneTime() // Time goes by before the answer.
            response(req, body("secret-new"), 200)
        })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Success)
        // No savePin: a fake Call.Factory has no handshake, so there is no chain to pin. The
        // order is the assertion — the purge lands only after the registration succeeded.
        // Twice: this older server answers the new push token with a new secret.
        assertEquals(listOf("clearPairing", "persist:secret-new", "persist:secret-new"), store.events)
        assertEquals(
            "each saved credential ends a pause, as of its own request",
            listOf(asked to 2, asked.copy(elapsedMs = asked.elapsedMs + 2) to 3),
            store.confirmed,
        )
    }

    @Test
    fun aPairingThatCouldNotBeSavedEndsNoPause() {
        val store = FakePushStore(pairing = existing).apply { refusesPairings = true }
        val coordinator = coordinator(store, { req -> response(req, body("secret-again"), 200) })

        val results = runBlocking { listOf(coordinator.attemptPairing(existing), coordinator.syncCurrentPairingToken()) }

        for (result in results) {
            assertEquals(
                "This phone could not save the pairing. Free some space and pair again.",
                (result as NativeRegistrationResult.Error).message,
            )
        }
        assertEquals(emptyList<Any>(), store.confirmed)
        assertEquals("nothing was removed", emptyList<String>(), store.events)
    }

    /** Not a replacement: same account, so the mailbox is never touched. */
    @Test
    fun rePairingTheSameAccountDoesNotPurge() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(store, { req -> response(req, body("secret-again"), 200) })

        coordinator.attemptPairing(existing)

        assertTrue("clearPairing" !in store.events)
        assertEquals("secret-again", store.currentPairing()?.deviceSecret)
    }

    /** `reconnectToServer` clears the pairing and deliberately KEEPS the mailbox, so "no pairing"
     *  must not read as "no account here". It used to: the replacement branch was skipped, and a
     *  QR for a different account activated over the previous one's mail, synced address book,
     *  device-contact rows, pending contact changes and sealed PGP vault. */
    @Test
    fun pairingADifferentAccountAfterAReconnectStillPurges() = runBlocking {
        val store = FakePushStore(
            pairing = null,
            reconnectMarker = ReconnectExpectation(existing.subscriberId, existing.serverUrl),
        )
        val coordinator = coordinator(store, { req -> response(req, body("secret-new"), 200) })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Success)
        // Twice: the reconnect dropped what could have told the old server, so the token is replaced.
        assertEquals(listOf("clearPairing", "persist:secret-new", "persist:secret-new"), store.events)
    }

    /** Either half of the marker is enough: the same subscriber id on a DIFFERENT relay is still a
     *  different account, and the surviving mailbox belongs to neither one by default. */
    @Test
    fun pairingTheSameSubscriberOnAnotherServerAfterAReconnectPurges() = runBlocking {
        val store = FakePushStore(
            pairing = null,
            reconnectMarker = ReconnectExpectation(existing.subscriberId, existing.serverUrl),
        )
        val elsewhere = replacement.copy(subscriberId = existing.subscriberId)
        val coordinator = coordinator(store, { req -> response(req, body("secret-new"), 200) })

        coordinator.attemptPairing(elsewhere)

        // Twice: the reconnect dropped what could have told the old server, so the token is replaced.
        assertEquals(listOf("clearPairing", "persist:secret-new", "persist:secret-new"), store.events)
    }

    /** And the escalation reaches that path too, rather than only the still-paired one. */
    @Test
    fun anIncompletePurgeAfterAReconnectAlsoRefusesAndWipes() = runBlocking {
        val store = FakePushStore(
            pairing = null,
            purgeResidue = listOf("database"),
            reconnectMarker = ReconnectExpectation(existing.subscriberId, existing.serverUrl),
        )
        var wipedWith: List<String>? = null
        val coordinator = coordinator(
            store,
            { req -> response(req, body("secret-new"), 200) },
            onWipe = { wipedWith = it },
        )

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Error)
        assertEquals(listOf("database"), wipedWith)
        assertEquals(listOf("clearPairing"), store.events)
    }

    /** The reconnect's own happy path: the same account comes back, keeps its mail, and spends the
     *  marker, which the restored pairing has made redundant. */
    @Test
    fun reconnectingTheSameAccountKeepsTheMailboxAndSpendsTheMarker() = runBlocking {
        val store = FakePushStore(
            pairing = null,
            reconnectMarker = ReconnectExpectation(existing.subscriberId, existing.serverUrl),
        )
        val coordinator = coordinator(store, { req -> response(req, body("secret-again"), 200) })

        coordinator.attemptPairing(existing)

        assertTrue("clearPairing" !in store.events)
        assertEquals("secret-again", store.currentPairing()?.deviceSecret)
        assertNull(store.reconnectMarker)
    }

    /** An interrupted wipe is owed a resume that erases whatever is paired at the next cold start.
     *  A pairing attempted while one is owed must be refused before anything is registered or
     *  persisted, leaving the existing account untouched (issue #250). */
    @Test
    fun aPairingIsRefusedWhileAWipeIsOwed() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(
            store,
            { _ -> throw AssertionError("registration must not be attempted while a wipe is owed") },
            wipeOwed = { true },
        )

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Error)
        assertTrue((result as NativeRegistrationResult.Error).wipeOwed)
        assertEquals(emptyList<String>(), store.events)
        assertEquals(existing, store.currentPairing())
    }

    /** The marker must not be able to strand a fresh install: nothing stored, nothing purged. */
    @Test
    fun aFirstEverPairingPurgesNothing() = runBlocking {
        val store = FakePushStore(pairing = null)
        val coordinator = coordinator(store, { req -> response(req, body("secret-first"), 200) })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Success)
        assertEquals(listOf("persist:secret-first"), store.events)
    }

    /** The pin lands BEFORE the pairing it protects. Reversed, a process death between the two
     *  writes leaves a pairing with no pin and no tripwire — which `tlsPinState()` reads as
     *  NeverPaired, the legitimate TOFU window — so every credentialed call goes out on plain
     *  system trust, carrying the device secret, until some later resync happens to repair it. */
    @Test
    fun theTlsPinIsPersistedBeforeThePairingItProtects() = runBlocking {
        val store = FakePushStore(pairing = null)
        val coordinator = coordinator(store, { req ->
            response(req, body("secret-new"), 200, tlsHandshake = testTlsHandshake)
        })

        val result = coordinator.attemptPairing(replacement)

        assertTrue(result is NativeRegistrationResult.Success)
        assertEquals(listOf("savePin:new.example.com", "persist:secret-new"), store.events)
    }

    /** An account that was unpaired or erased can still be delivered here: that is cut before the token of the
     *  new pairing is fetched. When it can't be, nobody is kept out for it. */
    @Test
    fun theOldAccountIsCutOffBeforeANewTokenIsFetched() = runBlocking {
        val store = FakePushStore(pairing = null)
        val steps = mutableListOf<String>()
        val coordinator = coordinator(
            store,
            { req -> steps += "register"; response(req, body("secret-new"), 200) },
            token = { steps += "token"; "fcm-token" },
            cutOwed = { steps += "cut" },
        )

        assertTrue(coordinator.attemptPairing(replacement) is NativeRegistrationResult.Success)
        assertEquals(listOf("cut", "token", "register"), steps)
    }

    /** The start of the app takes its turn: a pairing in flight keeps the token it has just fetched. */
    @Test
    fun cuttingAtTheStartWaitsForARegistrationInFlight() = runBlocking {
        val store = FakePushStore(pairing = null)
        val steps = java.util.Collections.synchronizedList(mutableListOf<String>())
        val registering = java.util.concurrent.CountDownLatch(1)
        val coordinator = coordinator(
            store,
            { req ->
                registering.countDown()
                Thread.sleep(200)
                steps += "registered"
                response(req, body("secret-new"), 200)
            },
            cutOwed = { steps += "cut" },
        )
        val pairing = async(Dispatchers.IO) { coordinator.attemptPairing(replacement) }
        registering.await()
        coordinator.mayRegister()
        pairing.await()
        assertEquals(listOf("cut", "registered", "cut"), steps)
    }

    /** The new account never goes on with the old one's token: a server that couldn't be told still has it,
     *  and one that was may have a push queued, which names no account. */
    @Test
    fun aReplacementGetsANewToken() = runBlocking {
        val store = FakePushStore(pairing = existing)
        var token = "shared-token"
        val registered = mutableListOf<String>()
        val coordinator = coordinator(
            store,
            { req ->
                registered += Regex("(shared|fresh)-token").find(okio.Buffer().also { req.body!!.writeTo(it) }.readUtf8())!!.value
                response(req, body("secret-${registered.size}"), 200)
            },
            token = { token },
            cutReplaced = { token = "fresh-token"; true },
        )

        assertTrue(coordinator.attemptPairing(replacement) is NativeRegistrationResult.Success)

        assertEquals(listOf("shared-token", "fresh-token"), registered)
        assertEquals("sub-new", store.currentPairing()?.subscriberId)
        assertEquals("secret-${registered.size}", store.currentPairing()?.deviceSecret)
    }

    /** From before the new account is registered until its pairing is stored, and not a moment longer. */
    @Test
    fun noPushIsTakenWhileAnAccountIsReplaced() = runBlocking {
        for ((incoming, answer) in listOf(replacement to 200, replacement to 500, existing to 200)) {
            val store = FakePushStore(pairing = existing)
            val seen = mutableListOf<Boolean>()
            lateinit var coordinator: PushSyncCoordinator
            store.onClearPairing = { seen += coordinator.replacing }
            coordinator = coordinator(store, { req -> seen += coordinator.replacing; response(req, body("secret-new"), answer) })
            assertEquals(false, coordinator.replacing)

            coordinator.attemptPairing(incoming)

            assertTrue("no request, so this proves nothing", seen.isNotEmpty())
            assertEquals(setOf(incoming == replacement), seen.toSet())
            assertEquals("a push never gets through again", false, coordinator.replacing)
        }
    }

    /** The purge ends the session, so an endpoint asked for before it would be dropped when it arrives. */
    @Test
    fun aReplacementOnUnifiedPushAsksForItsEndpointLast() = runBlocking {
        val store = FakePushStore(pairing = existing)
        store.updateUnifiedPushRegistration("https://push.example/old", "key", "auth")
        val coordinator = coordinator(store, { req -> response(req, body("secret-new"), 200) })

        assertTrue(coordinator.attemptPairing(replacement) is NativeRegistrationResult.Success)
        assertEquals(listOf("clearPairing", "persist:secret-new", "newEndpoint"), store.events)

        store.events.clear()
        coordinator.attemptPairing(replacement)
        assertEquals("not a replacement", listOf("persist:secret-new"), store.events)
    }

    /** Neither the server nor the phone could be dealt with, and that can't be saved: the old account stays. */
    @Test
    fun aReplacementThatCannotCutTheOldAccountDestroysNothing() = runBlocking {
        val store = FakePushStore(pairing = existing)
        val coordinator = coordinator(
            store,
            { req -> response(req, body("secret-new"), 200) },
            cutReplaced = { false },
        )

        val result = coordinator.attemptPairing(replacement)

        assertEquals(PushSyncCoordinator.CANNOT_SAVE, (result as NativeRegistrationResult.Error).message)
        assertEquals(emptyList<String>(), store.events)
        assertEquals(existing, store.currentPairing())
    }

    /** No push address could be had, but by then the answer was about another device. */
    @Test
    fun aFailedFetchSaysNothingAboutADevicePairedMeanwhile() = runBlocking {
        val store = FakePushStore(pairing = existing)
        store.markRegistered("dev-old")
        val late = coordinator(store, { error("nothing to send") }, token = {
            store.savePairing(existing.copy(deviceId = "dev-new", deviceSecret = "secret-new"), PushRepository.PairingCredentialState.NotGated)
            store.markRegistered("dev-new")
            store.updateSyncState(5L, null)
            null
        })
        assertTrue(late.syncCurrentPairingToken() is NativeRegistrationResult.Error)
        assertEquals("dev-new", store.state.first().registeredDeviceId)
        assertNull(store.state.first().syncError)

        val ended = coordinator(store, { error("nothing to send") }, token = { org.kysecurity.mail.ProcessState.advanceGeneration(); null })
        ended.syncCurrentPairingToken()
        assertEquals("nor after the session has ended", "dev-new", store.state.first().registeredDeviceId)

        coordinator(store, { error("nothing to send") }, token = { null }).syncCurrentPairingToken()
        assertNull(store.state.first().registeredDeviceId)
        assertTrue(store.state.first().syncError != null)
    }
}
