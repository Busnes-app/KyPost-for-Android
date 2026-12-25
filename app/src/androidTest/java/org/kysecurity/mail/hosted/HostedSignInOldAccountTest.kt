package org.kysecurity.mail.hosted

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import java.security.cert.Certificate
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.CipherSuite
import okhttp3.Handshake
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.TlsVersion
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.contacts.ContactsRuntime
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.HostedBook
import org.kysecurity.mail.pgp.xwingKeyPair
import org.kysecurity.mail.push.ApprovalWait
import org.kysecurity.mail.push.CHANNEL_TRANSPORT
import org.kysecurity.mail.push.ChannelTeardown
import org.kysecurity.mail.push.NativeRegistrationResult
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PendingApprovalUi
import org.kysecurity.mail.push.PushReceiver
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.ReconnectExpectation
import org.kysecurity.mail.push.SecurePairingStore
import org.kysecurity.mail.push.TlsPin
import org.kysecurity.mail.security.AppLockSnapshot
import org.kysecurity.mail.security.SecurityRuntime
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.SpkiPinner
import org.kysecurity.mail.security.UnlockAttemptResult
import org.kysecurity.mail.security.unlockForTest

/** Browser sign-in on a phone that can't reach Firebase, after another account was removed. The whole way from the
 *  callback to the stored account, with a stand-in for the server and without the unlock prompt. */
@RunWith(AndroidJUnit4::class)
class HostedSignInOldAccountTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repo get() = PushRuntime.graph(context).repository
    private val origin = "https://mail.staging.krotri.app"
    private val issuer = "https://id.staging.krotri.app"
    private val previousDevice = PairingData(
        subscriberId = "new", serverUrl = origin, registrationUrl = "$origin/register", pairingToken = "native-oidc",
        deviceId = "device-1", deviceSecret = "secret-1", pairedAtEpochMs = 1L,
    )
    private val asked = java.util.concurrent.CopyOnWriteArrayList<String>()

    @Before
    fun start(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        // Before the graph is built: it answers for the server from then on, and nothing leaves the phone.
        PushRuntime.callFactoryForTest = server(emptyMap())
        PushRuntime.invalidate()
        clean()
        ChannelTeardown.forTest = { false } // Firebase is away
        repo.savePairing(PairingData(
            subscriberId = "old", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
            pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
        ))
    }

    @After
    fun clean(): Unit = runBlocking {
        ChannelTeardown.forTest = null
        repo.clearPairing(routesDealtWith = true)
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE).edit().clear().commit()
        val db = DataRuntime.graph(context).database
        db.hostedBookDao().forget()
        db.contactDao().clearAll()
        repo.setContactsOwner(null)
    }

    @After
    fun realServer() {
        PushRuntime.callFactoryForTest = null
        PushRuntime.invalidate()
        ContactsRuntime.invalidate()
    }

    @Test
    fun goesThroughWhenTheServerWasTold() = goesThrough(serverTold = true)

    /** That server may be gone for good, and Google never reached again: nobody is locked out for it. */
    @Test
    fun goesThroughWhenTheServerWasNotTold() = goesThrough(serverTold = false)

    private fun goesThrough(serverTold: Boolean): Unit = runBlocking {
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = serverTold)
        assertEquals("nothing is left over, so this proves nothing", setOf(CHANNEL_TRANSPORT), SecurityWipe.transportsOwed(context))
        aPushAddress()
        signIn()
        assertEquals("new", repo.pairingForAuthenticatedCall()?.subscriberId)

        PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) {
            mapOf("messageId" to "m1", "senderName" to "Old Sender", "emailSubject" to "Old subject")
        }
        Thread.sleep(500)
        val state = repo.state.first()
        assertTrue("a push of the old account is kept", state.history.isEmpty())
        assertNull(state.lastPushReceivedAtEpochMs)
    }

    /** What the old account left on the phone would be the next one's. */
    @Test
    fun isRefusedBeforeTheCodeIsSpentWhileAnEraseIsUnfinished(): Unit = runBlocking {
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = true)
        assertTrue(SecurityWipe.markOwed(context))
        assertTrue(runCatching { signIn() }.isFailure)
        assertEquals(emptyList<String>(), asked.toList())
        assertNull(repo.pairingForAuthenticatedCall())
    }

    /** As if a distributor had answered, so nothing here needs Google. */
    private suspend fun aPushAddress() =
        repo.storeUnifiedPushEndpoint("https://push.example/1", "p", "a", ProcessState.generation())

    private suspend fun waitFor(what: String, met: suspend () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (!met()) {
            assertTrue("never: $what", System.currentTimeMillis() < end)
            Thread.sleep(50)
        }
    }

    @Test
    fun endsWithARegisteredPhoneThatKnowsTheKeyOfTheNextCertificate(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        aPushAddress()
        signIn()
        waitFor("registered") { !repo.state.first().registrationOwed }
        waitFor("key learned") { repo.currentTlsPin()?.relayIdentityKey == KEY }
        assertTrue("without a signed statement the next certificate would not be believed", repo.currentTlsPin()!!.statementIssuedAt > 0)
        assertEquals(1, asked.count { it.endsWith("/native/refresh") })
        assertFalse(asked.any { it.endsWith("/native/register") })
    }

    /** The registration did not get through before the app was stopped; a pull did. */
    @Test
    fun isRegisteredAtTheNextStartWhenTheFirstTryFailed(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        aPushAddress()
        refreshCode = 503
        signIn()
        waitFor("tried") { asked.any { it.endsWith("/native/refresh") } }
        repo.updateSyncState(System.currentTimeMillis(), null)

        refreshCode = 200
        PushRuntime.invalidate()
        assertTrue(repo.state.first().registrationOwed)
        PushRuntime.graph(context).syncCoordinator.registerIfOwed()
        assertFalse(repo.state.first().registrationOwed)
        assertEquals(KEY, repo.currentTlsPin()?.relayIdentityKey)
    }

    @Test
    fun takesTheNewDeviceBackWhenTheUnlockIsCancelled(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        assertTrue(runCatching { signIn(cancelled = true) }.isFailure)
        assertEquals(listOf("device-2"), takenBack)
        assertEquals("over the certificate the sign-in saw", TlsPin("mail.staging.krotri.app", setOf(leaf)), takenBackOver)
        assertNull(repo.pairingForAuthenticatedCall())
    }

    /** Half a sign-in is none: once the pairing is stored, a lock changes nothing. */
    @Test
    fun isStoredWholeWhenTheAppLocksMeanwhile(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        signIn(isLocked = { SecurePairingStore(context).hasStoredPairing() })
        assertEquals("device-2", repo.pairingForAuthenticatedCall()?.deviceId)
        assertEquals("device-2", DataRuntime.graph(context).database.hostedBookDao().read()?.device)
    }

    /** The stored one was renewed while the sign-in was under way, and knows more than its first answer. */
    @Test
    fun keepsThePinThatIsStoredForTheServer(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        val renewed = TlsPin("mail.staging.krotri.app", setOf("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), KEY, 5L)
        repo.saveTlsPin(renewed)
        refreshCode = 503
        signIn()
        assertEquals("device-2", repo.pairingForAuthenticatedCall()?.deviceId)
        assertEquals(renewed, repo.currentTlsPin())
    }

    @Test
    fun endsAPairingThatStillWaitsForApproval(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        val wait = CompletableDeferred<NativeRegistrationResult>()
        val scope = CoroutineScope(Dispatchers.IO)
        lateinit var waiting: Job
        ApprovalWait.start(PendingApprovalUi(approvalCode = "1234", serverHost = "relay.example"), scope) {
            waiting = currentCoroutineContext()[Job]!!
            wait.await()
        }
        assertTrue(runCatching { signIn(cancelled = true) }.isFailure)
        assertTrue("a sign-in that fails ends nothing", ApprovalWait.card.value != null)
        signIn()
        assertNull(ApprovalWait.card.value)
        assertTrue(waiting.isCancelled)
    }

    /** The server gives out a new device for every sign-in. */
    @Test
    fun removesThePreviousDeviceOfTheSameAccountOnceTheNewOneIsStored(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        repo.savePairing(previousDevice)
        assertTrue(runCatching { signIn(cancelled = true) }.isFailure)
        assertEquals("the previous device stays while the new one is not stored", listOf("device-2"), takenBack.toList())
        assertEquals("device-1", repo.pairingForAuthenticatedCall()?.deviceId)

        takenBack.clear()
        signIn()
        waitFor("previous device removed") { takenBack.isNotEmpty() }
        assertEquals(listOf("device-1"), takenBack.toList())
        assertEquals("secret-1", takenBackSecret)
        assertEquals("device-2", repo.pairingForAuthenticatedCall()?.deviceId)
    }

    /** Closed between the write to disk and the answer to it: the device on disk stays this phone's. */
    @Test
    fun keepsTheNewDeviceWhenTheScreenIsClosedWhileItIsStored(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        val thread = java.util.concurrent.Executors.newSingleThreadExecutor()
        lateinit var screen: Job
        val closing = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) = thread.execute {
                if (SecurePairingStore(this@HostedSignInOldAccountTest.context).hasStoredPairing()) screen.cancel()
                block.run()
            }
        }
        try {
            screen = CoroutineScope(closing).launch(start = CoroutineStart.LAZY) { signIn() }
            screen.join()
        } finally {
            thread.shutdown()
        }
        assertTrue("never closed, so this proves nothing", screen.isCancelled)
        assertEquals(emptyList<String?>(), takenBack)
        assertEquals("device-2", repo.state.first().pairing?.deviceId)
        assertEquals("device-2", SecurePairingStore(context).pairing.value?.deviceId)
        assertEquals("device-2", DataRuntime.graph(context).database.hostedBookDao().read()?.device)
    }

    @Test
    fun saysThatAnotherAccountIsConnectedAndTakesTheNewDeviceBack(): Unit = runBlocking {
        assertTrue(runCatching { signIn() }.exceptionOrNull() is OtherAccountException)
        assertEquals(listOf("device-2"), takenBack)
        assertEquals("old", repo.pairingForAuthenticatedCall()?.subscriberId)
    }

    @Test
    fun saysThatContactsAreInTheWayAndGoesThroughWithoutThem(): Unit = runBlocking {
        val db = DataRuntime.graph(context).database
        db.contactDao().upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
        repo.setContactsOwner(ReconnectExpectation("old", "https://127.0.0.1:1"))
        repo.clearPairing(keepContacts = true, routesDealtWith = true)

        val held = runCatching { signIn() }.exceptionOrNull() as HeldContactsException
        assertEquals(1, held.count)
        assertEquals("nothing goes before the answer", listOf("u"), db.contactDao().allUids())

        val contacts = ContactsRuntime.graph(context).repository
        assertFalse("not in a session that has ended", contacts.removeHeldForAnother(held.account, ProcessState.generation() - 1))

        // Somebody was paired while the question was open. These may be theirs by now.
        val other = PairingData(
            subscriberId = "third", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
            pairingToken = "token", deviceId = "device-3", deviceSecret = "secret-3", pairedAtEpochMs = 1L,
        )
        repo.savePairing(other)
        assertFalse("not another account's", contacts.removeHeldForAnother(held.account, ProcessState.generation()))
        assertEquals(listOf("u"), db.contactDao().allUids())
        repo.clearPairing(keepContacts = true, routesDealtWith = true)

        assertTrue(contacts.removeHeldForAnother(held.account, ProcessState.generation()))
        assertEquals(emptyList<String>(), db.contactDao().allUids())
        signIn()
        assertEquals("new", repo.pairingForAuthenticatedCall()?.subscriberId)
    }

    /** Its mail, contacts and keys stay here until it is back. */
    @Test
    fun keepsTheContactsOfAnAccountThatIsReconnecting(): Unit = runBlocking {
        val db = DataRuntime.graph(context).database
        repo.clearPairing(routesDealtWith = true)
        repo.savePairing(previousDevice.copy(subscriberId = "third"))
        db.contactDao().upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
        repo.setContactsOwner(ReconnectExpectation("third", origin))
        repo.resetPairingCredential()
        assertNull("still paired, so this proves nothing", repo.pairingForAuthenticatedCall())

        val session = ProcessState.generation()
        assertFalse(HostedCompletion.removeHeld(context, ReconnectExpectation("new", origin), session))
        assertEquals(listOf("u"), db.contactDao().allUids())
        assertEquals(ReconnectExpectation("third", origin), repo.contactsOwner())
        repo.clearPairing(keepContacts = true, routesDealtWith = true)
        assertTrue(HostedCompletion.removeHeld(context, ReconnectExpectation("new", origin), ProcessState.generation()))
    }

    /** "Remove" waits for a sign-in that is storing its account, and looks at whose the contacts are only then. */
    @Test
    fun waitsWithTheRemovalWhileAnAccountIsBeingStored(): Unit = runBlocking {
        val db = DataRuntime.graph(context).database
        repo.clearPairing(routesDealtWith = true)
        db.contactDao().upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
        val storing = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        val other = CoroutineScope(Dispatchers.IO)
        other.launch {
            PushRuntime.graph(context).syncCoordinator.withRegistrationsHeld { storing.complete(Unit); gate.await() }
        }
        storing.await()
        val removal = other.launch { HostedCompletion.removeHeld(context, ReconnectExpectation("new", origin), ProcessState.generation()) }
        Thread.sleep(300)
        assertEquals(listOf("u"), db.contactDao().allUids())
        assertTrue(removal.isActive)
        gate.complete(Unit)
        removal.join()
        assertEquals(emptyList<String>(), db.contactDao().allUids())
    }

    /** The keys are taken before the last look at the lock, and go for the previous device too. */
    @Test
    fun removesThePreviousDeviceWhenTheAppLocksMeanwhile(): Unit = runBlocking {
        val lock = SecurityRuntime.graph(context)
        val before = AppLockSnapshot.capture(context)
        try {
            repo.clearPairing(routesDealtWith = true)
            lock.appLockStore.setPin("739154".toCharArray())
            lock.appLockStore.resetFailedAttempts()
            lock.appLockStore.enableLock()
            lock.appLockStore.setCredentialPinGateEnabled(true)
            assertEquals(UnlockAttemptResult.Success, lock.appLockManager.unlockForTest("739154"))
            repo.savePairing(previousDevice)
            var looks = 0
            signIn(isLocked = {
                if (++looks == 2) lock.appLockManager.lockNow()
                false
            })
            assertTrue("never locked, so this proves nothing", lock.appLockManager.isLockedNow())
            waitFor("previous device removed") { takenBack.isNotEmpty() }
            assertEquals(listOf("device-1"), takenBack.toList())
            assertEquals("secret-1", takenBackSecret)
        } finally {
            repo.clearPairing(routesDealtWith = true)
            before.restore()
            SecurityRuntime.invalidate()
            PushRuntime.invalidate()
        }
    }

    /** The new pairing is this phone's by then, so what it replaced goes as after a sign-in that went through. */
    @Test
    fun endsWhatItReplacedWhenAStepAfterThePairingFails(): Unit = runBlocking {
        repo.clearPairing(routesDealtWith = true)
        repo.savePairing(previousDevice)
        ApprovalWait.start(PendingApprovalUi(approvalCode = "1234", serverHost = "relay.example"), CoroutineScope(Dispatchers.IO)) {
            CompletableDeferred<NativeRegistrationResult>().await()
        }
        val db = DataRuntime.graph(context).database.openHelper.writableDatabase
        db.execSQL("CREATE TRIGGER refuse_book BEFORE INSERT ON hosted_book BEGIN SELECT RAISE(ABORT, 'refused'); END")
        try {
            assertTrue(runCatching { signIn() }.isFailure)
        } finally {
            db.execSQL("DROP TRIGGER refuse_book")
        }
        assertEquals("device-2", repo.pairingForAuthenticatedCall()?.deviceId)
        waitFor("previous device removed") { takenBack.isNotEmpty() }
        assertEquals(listOf("device-1"), takenBack.toList())
        assertNull(ApprovalWait.card.value)
    }

    /** Whose they were doesn't matter once none is left. */
    @Test
    fun goesThroughWhenNothingOfTheOtherAccountIsLeft(): Unit = runBlocking {
        repo.setContactsOwner(ReconnectExpectation("old", "https://127.0.0.1:1"))
        repo.clearPairing(keepContacts = true, routesDealtWith = true)
        signIn()
        assertEquals("new", repo.pairingForAuthenticatedCall()?.subscriberId)
    }

    private val takenBack = java.util.concurrent.CopyOnWriteArrayList<String?>()
    @Volatile private var takenBackSecret: String? = null
    @Volatile private var takenBackOver: TlsPin? = null
    private var refreshCode = 200

    private suspend fun signIn(cancelled: Boolean = false, isLocked: () -> Boolean = { false }) {
        val flow = MailHandoff(origin, issuer, "mail", ProcessState.generation())
        val start = flow.start()
        val redirect = "$origin/auth/android/callback"
        flow.authorize(buildJsonObject {
            put("state", "s1")
            put("authorize_url", "$issuer/authorize?state=s1&client_id=mail&redirect_uri=$redirect&keyring_pk=${flow.pk}" +
                "&code_challenge=${start.string("code_challenge")}&code_challenge_method=S256&nonce=n1")
        })
        val generation = "00000000-0000-4000-8000-000000000001"
        val binding = buildJsonObject {
            put("handoff_expected", true); put("keyring_pk", flow.pk); put("issuer", issuer); put("org_id", "org")
            put("user_id", "user"); put("client_id", "mail"); put("code", "c1"); put("redirect_uri", redirect); put("nonce", "n1")
        }
        val exchanged = buildJsonObject {
            put("handoffExpected", true); put("orgId", "org"); put("setupToken", "setup")
            put("subscriberId", "new"); put("deviceId", "device-2"); put("deviceSecret", "secret-2")
        }
        val raw = "$redirect?state=s1&code=c1#kh_pk=xwing:1&kh_rv=$generation&kh_kv=1&kh=${b64url(seal(flow.seed, binding, generation))}"
        val replies = mapOf("/api/auth/native/oidc/exchange" to exchanged, "/api/auth/sso/keyring-binding" to binding)
        HostedCompletion.complete(context, flow, raw, server(replies), isLocked, { pin, device ->
            takenBackOver = pin
            takenBackSecret = device.deviceSecret
            takenBack += device.deviceId
        }) { pair, scope, _ ->
            if (cancelled) null else HostedBook(subscriber = pair.subscriberId, device = pair.deviceId!!, scope = scope.encode(), iv = ByteArray(12), wrapped = ByteArray(48))
        }
    }

    /** The other half of [openHandoff], as the identity server does it. */
    private fun seal(seed: ByteArray, binding: JsonObject, generation: String): ByteArray {
        val aad = canonicalTranscript(buildJsonArray {
            add("ky-keyring/1"); add("handoff-xwing/2")
            for (name in listOf("issuer", "org_id", "user_id")) add(binding.string(name))
            add(generation); add(binding.string("client_id")); add(1)
            for (name in listOf("code", "redirect_uri", "keyring_pk", "nonce")) add(binding.string(name))
        })
        val info = "kyidentity/keyring-handoff/2\u0000".toByteArray() + aad
        val sender = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
            .setupBaseS(xwingKeyPair(seed).public, info)
        return byteArrayOf(1) + sender.encapsulation + sender.seal(aad, ByteArray(32) { 7 })
    }

    private val certificate: Certificate by lazy {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        store.getCertificate(store.aliases().nextElement())
    }
    private val leaf get() = SpkiPinner.pinFor(certificate)

    /** What the server says about its certificate, signed with [KEY]'s other half. */
    private fun statement(): String {
        val issuedAt = System.currentTimeMillis() / 1000
        val message = "kypost-tls-pin/1\nmail.staging.krotri.app\n$leaf\n$issuedAt".toByteArray()
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(ByteArray(32) { 1 }, 0))
        signer.update(message, 0, message.size)
        val signature = java.util.Base64.getEncoder().encodeToString(signer.generateSignature())
        return """{"host":"mail.staging.krotri.app","pin":"$leaf","issuedAt":$issuedAt,"signature":"$signature"}"""
    }

    private fun server(replies: Map<String, JsonObject>): OkHttpClient {
        return OkHttpClient.Builder().addInterceptor { chain ->
            val path = chain.request().url.encodedPath
            asked += path
            val refresh = path.endsWith("/native/refresh")
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(if (refresh) refreshCode else 200).message("OK")
                .handshake(Handshake.get(TlsVersion.TLS_1_3, CipherSuite.TLS_AES_128_GCM_SHA256, listOf(certificate), emptyList()))
                .body((replies[path]?.toString() ?: when {
                    refresh -> REFRESHED
                    path.endsWith("/native/tls-pin") -> statement()
                    else -> "{}"
                }).toResponseBody()).build()
        }.build()
    }

    private companion object {
        const val KEY = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
        const val REFRESHED = """{"ok":true,"deviceId":"device-2","transport":"unifiedpush","relayIdentityKey":"$KEY"}"""
    }
}
