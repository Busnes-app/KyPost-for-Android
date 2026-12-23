package org.kysecurity.mail.push

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.WipeResult
import org.unifiedpush.android.connector.data.PushMessage
import java.io.File
import kotlin.coroutines.CoroutineContext

/** An account that was unpaired, erased or replaced while neither its server nor Firebase could be reached can
 *  still be delivered to this phone. Its senders and subjects must not show, and not reach the next account. */
@RunWith(AndroidJUnit4::class)
class OldAccountPushTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repo get() = PushRuntime.graph(context).repository
    private var firebaseReachable = false

    // Nothing listens there: no server is ever told.
    private fun pairing(sub: String) = PairingData(
        subscriberId = sub, serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
        pairingToken = "token", deviceId = "device-$sub", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    @Before
    fun start() = runBlocking {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        SecurityWipe.startupVerdict.await()
        PushRuntime.invalidate()
        clean()
        ChannelTeardown.forTest = { firebaseReachable }
        repo.savePairing(pairing("old"))
    }

    @After
    fun clean(): Unit = runBlocking {
        ChannelTeardown.forTest = null
        context.getSharedPreferences(WIPE_STATE, Context.MODE_PRIVATE).edit().clear().commit()
        repo.clearPairing(routesDealtWith = true)
        context.getSystemService(NotificationManager::class.java).cancelAll()
    }

    private suspend fun unpair(serverRemovedIt: Boolean = false) =
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = serverRemovedIt)

    /** On disk: this process would also remember what never got there. */
    private fun owedOnDisk(): Boolean = "\"transports_owed\"" in
        File(context.dataDir, "shared_prefs/$WIPE_STATE.xml").takeIf { it.exists() }?.readText().orEmpty()

    private val oldPush = mapOf("messageId" to "m1", "senderName" to "Old Sender", "emailSubject" to "Old subject")

    /** As Firebase's service hands it on. That service isn't in the Google-free builds these tests run on. */
    private fun anOldPushArrivesByFirebase(push: Map<String, String> = oldPush) {
        PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) { push }
        Thread.sleep(500)
    }

    private fun anOldPushArrives() {
        val service = KyPostUnifiedPushService()
        ContextWrapper::class.java.getDeclaredMethod("attachBaseContext", Context::class.java)
            .apply { isAccessible = true }.invoke(service, context)
        val json = """{"messageId":"m1","senderName":"Old Sender","emailSubject":"Old subject"}"""
        service.onMessage(PushMessage(json.toByteArray(), true), "default")
        Thread.sleep(500) // the notification service and the history are both asynchronous
    }

    private fun shown(): Boolean = runBlocking { repo.state.first().history.isNotEmpty() } ||
        context.getSystemService(NotificationManager::class.java).activeNotifications.isNotEmpty()

    private suspend fun pairAnother(): NativeRegistrationResult {
        repo.updateUnifiedPushRegistration("https://push.example/new", "key", "auth")
        return PushRuntime.graph(context).syncCoordinator.attemptPairing(pairing("new"))
    }

    private fun assertRefused(result: NativeRegistrationResult) =
        assertEquals(PushSyncCoordinator.OLD_ACCOUNT_STILL_DELIVERS, (result as NativeRegistrationResult.Error).message)

    /** Got past the check: what fails now is the server that isn't there. */
    private fun assertNotRefused(result: NativeRegistrationResult) =
        assertFalse(PushSyncCoordinator.OLD_ACCOUNT_STILL_DELIVERS == (result as NativeRegistrationResult.Error).message)

    /** The next account is refused and sees nothing; once Firebase is reached it can pair, with its own endpoint. */
    private suspend fun assertCutBeforeTheNextAccount() {
        assertTrue("forgotten after a restart", owedOnDisk())
        assertRefused(pairAnother())
        anOldPushArrives()
        assertFalse("an old notification is shown", shown())

        context.openOrCreateDatabase("unifiedpush-connector", Context.MODE_PRIVATE, null).close()
        firebaseReachable = true
        assertNotRefused(pairAnother())
        assertFalse(owedOnDisk())
        assertTrue("the new account's own endpoint went too", context.getDatabasePath("unifiedpush-connector").exists())
        assertEquals("https://push.example/new", repo.state.first().unifiedPushEndpoint)
    }

    @Test
    fun aPushForThePairedAccountIsShown() {
        anOldPushArrives()
        assertTrue("the push doesn't get here, so the other tests prove nothing", shown())
    }

    @Test
    fun anUnpairThatReachedNobodyKeepsTheNextAccountOut(): Unit = runBlocking {
        unpair()
        assertFalse("the old account's data stays", SecurePairingStore(context).hasStoredPairing())
        assertCutBeforeTheNextAccount()
    }

    @Test
    fun anUnpairFinishedAtTheNextStartKeepsTheNextAccountOut(): Unit = runBlocking {
        SecurePairingStore(context).markLeaving(keepContacts = true)
        repo.finishLeaving()
        assertFalse(SecurePairingStore(context).hasStoredPairing())
        assertCutBeforeTheNextAccount()
    }

    @Test
    fun aWipeThatReachedNobodyKeepsTheNextAccountOut(): Unit = runBlocking {
        val result = SecurityWipe.wipeAndResetApp(context, webViewMayBeLoaded = false)
        assertTrue("$result", result is WipeResult.Complete)
        assertCutBeforeTheNextAccount()
    }

    /** The server was told, so nobody waits. What Firebase had queued before that is dropped until its token
     *  is gone, and only what comes by Firebase. */
    @Test
    fun aQueuedPushOfAnAccountThatIsGoneIsDropped(): Unit = runBlocking {
        for (replaced in listOf(false, true)) {
            firebaseReachable = false
            if (replaced) {
                repo.savePairing(pairing("old"))
                assertTrue(repo.cutReplacedTransport(serverTold = true))
                assertEquals(emptyList<String>(), repo.clearPairing(routesDealtWith = true))
            } else {
                unpair(serverRemovedIt = true)
            }
            assertTrue("forgotten after a restart", owedOnDisk())
            assertNotRefused(pairAnother())
            repo.savePairing(pairing("new"))
            anOldPushArrivesByFirebase()
            assertFalse("an old notification is shown", shown())

            firebaseReachable = true
            assertTrue(repo.cutOwedTransports())
            assertFalse(owedOnDisk())
            anOldPushArrivesByFirebase()
            assertTrue("the new account gets nothing", shown())
            repo.clearPairing(routesDealtWith = true)
        }

        firebaseReachable = false
        unpair(serverRemovedIt = true)
        repo.savePairing(pairing("new"))
        anOldPushArrives()
        assertTrue("UnifiedPush owes nothing", shown())
    }

    /** A caller that knows of no route leaves none open behind its back. */
    @Test
    fun aPairingThatIsRemovedDirectlyOwesItsRoute(): Unit = runBlocking {
        assertEquals(emptyList<String>(), repo.clearPairing())
        assertTrue("forgotten after a restart", owedOnDisk())
        assertRefused(pairAnother())
        repo.savePairing(pairing("new"))
        anOldPushArrivesByFirebase()
        assertFalse("an old notification is shown", shown())
    }

    /** Between the new account's registration and the end of the old pairing. */
    @Test
    fun nothingIsAcceptedDuringAReplacement(): Unit = runBlocking {
        val coordinator = PushRuntime.graph(context).syncCoordinator
        for (route in listOf(CHANNEL_TRANSPORT, UNIFIED_PUSH_TRANSPORT)) {
            coordinator.whileReplacing(true) {
                PushReceiver.receive(context, route, CoroutineScope(Dispatchers.IO)) { oldPush }
                Thread.sleep(500)
            }
            assertFalse(route, shown())
            assertNull(repo.state.first().lastPushReceivedAtEpochMs)
        }
        anOldPushArrivesByFirebase()
        assertTrue("the next push doesn't show either", shown())
    }

    /** The old account is gone without a trace, and Google still holds a push of it. */
    @Test
    fun aPushThatNamesAnotherPairingLeavesNothing(): Unit = runBlocking {
        firebaseReachable = true
        unpair(serverRemovedIt = true)
        repo.savePairing(pairing("new"))
        assertTrue(repo.acceptsPushes(CHANNEL_TRANSPORT))
        val challenge = mapOf("type" to "mfa_challenge", "challengeId" to "challenge-of-the-old-account")
        for (push in listOf(oldPush, challenge)) {
            anOldPushArrivesByFirebase(push + ("deviceId" to "device-old"))
            assertFalse("$push", shown())
            assertNull("a push of the old account counts", repo.state.first().lastPushReceivedAtEpochMs)
            assertFalse(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-of-the-old-account"))
        }
        // Also while the same account is registered again.
        PushRuntime.graph(context).syncCoordinator.whileReplacing(false) {
            anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-new"))
        }
        assertTrue("the paired account's own push", shown())
    }

    /** An older server names no device, and a pairing made with a very old one doesn't know its own ID. */
    @Test
    fun aPushThatCannotBeToldApartIsShown(): Unit = runBlocking {
        anOldPushArrivesByFirebase(oldPush + ("deviceId" to ""))
        assertTrue(shown())
        clean()
        ChannelTeardown.forTest = { true }
        repo.savePairing(pairing("old").copy(deviceId = null))
        anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-new"))
        assertTrue(shown())
    }

    /** An unpair that begins while a push is being handled: nothing of it is kept or shown, whatever it has
     *  not done yet, also when the next account is paired by then. */
    @Test
    fun aPushThatIsBeingHandledDuringAnUnpairLeavesNothing(): Unit = runBlocking {
        firebaseReachable = true
        val challenge = mapOf("type" to "mfa_challenge", "challengeId" to "challenge-of-the-old-account")
        for (route in listOf(CHANNEL_TRANSPORT, UNIFIED_PUSH_TRANSPORT)) for (push in listOf(oldPush, challenge)) {
            repo.savePairing(pairing("old"))
            val later = Later()
            PushReceiver.receive(context, route, CoroutineScope(later)) {
                runBlocking { unpair(serverRemovedIt = true) }
                push
            }
            repo.savePairing(pairing("new"))
            assertEquals("the writes didn't wait", if (push == oldPush) 2 else 1, later.held.size)
            later.release()
            Thread.sleep(500)
            assertFalse("$route $push", shown())
            assertNull("a push of the old account counts", repo.state.first().lastPushReceivedAtEpochMs)
            assertFalse(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-of-the-old-account"))
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** The account changes just as the push is being accepted: it belongs to the session it arrived in. */
    @Test
    fun aPushThatIsAcceptedDuringAReplacementLeavesNothing(): Unit = runBlocking {
        firebaseReachable = true
        var replace: (() -> Unit)? = null
        val watched = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getSharedPreferences(name: String, mode: Int) = super.getSharedPreferences(name, mode).also {
                if (name == WIPE_STATE) replace?.also { replace = null }?.invoke() // the check's last read
            }
        }
        PushRuntime.invalidate()
        PushRuntime.graph(watched)
        replace = {
            runBlocking {
                unpair(serverRemovedIt = true)
                repo.cutOwedTransports()
                repo.savePairing(pairing("new"))
            }
        }
        anOldPushArrivesByFirebase()
        assertNull("nothing was replaced, so this proves nothing", replace)
        assertTrue(repo.acceptsPushes(CHANNEL_TRANSPORT))
        assertFalse(shown())
        assertNull("a push of the old account counts", repo.state.first().lastPushReceivedAtEpochMs)
        PushRuntime.invalidate()
    }

    /** Starts nothing before [release]. */
    private class Later : CoroutineDispatcher() {
        val held = mutableListOf<Runnable>()
        @Volatile private var released = false

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            if (released) Dispatchers.IO.dispatch(context, block) else held += block
        }

        fun release() {
            released = true
            held.forEach { Dispatchers.IO.dispatch(this, it) }
        }
    }

    /** The first screen waits for this, so it doesn't wait for Firebase. */
    @Test
    fun finishingAnUnpairAtTheStartLeavesFirebaseForLater(): Unit = runBlocking {
        SecurePairingStore(context).markLeaving(keepContacts = true)
        var asked = 0
        ChannelTeardown.forTest = { asked++; false }
        repo.finishLeaving()
        assertEquals(0, asked)
        assertEquals(setOf(CHANNEL_TRANSPORT, UNIFIED_PUSH_TRANSPORT), SecurityWipe.transportsOwed(context))
    }

    /** A push store that can't be opened must not stop the erase before its first step. */
    @Test
    fun aWipeRunsWithoutThePushStore(): Unit = runBlocking {
        val broken = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getSharedPreferences(name: String, mode: Int) =
                if (name == PAIRING_HISTORY_PREFS) error("can't be opened") else super.getSharedPreferences(name, mode)
        }
        val signature = org.kysecurity.mail.MailSignature.PREFS_NAME
        context.getSharedPreferences(signature, Context.MODE_PRIVATE).edit().putString("x", "y").commit()
        PushRuntime.invalidate()
        assertTrue("the graph opens, so this proves nothing", runCatching { PushRuntime.graph(broken) }.isFailure)
        SecurityWipe.wipeAndResetApp(broken, webViewMayBeLoaded = false)
        assertFalse(File(context.dataDir, "shared_prefs/$signature.xml").exists())
    }

    /** A transport the server didn't use doesn't count, nor one that is cut. */
    @Test
    fun nothingIsOwedWhenTheOldAccountCannotDeliver(): Unit = runBlocking {
        repo.updateTransport(PushTransport.UNIFIED_PUSH)
        unpair()
        assertFalse("only UnifiedPush was used", owedOnDisk())

        repo.savePairing(pairing("old"))
        firebaseReachable = true
        unpair()
        assertFalse("Firebase was told", owedOnDisk())
    }

    @Test
    fun nothingIsShownWithoutAnAccount(): Unit = runBlocking {
        firebaseReachable = true
        unpair()
        anOldPushArrives()
        assertFalse(shown())
    }

    /** The replaced account's transport: written down when it can't be cut, before anything is destroyed. */
    @Test
    fun aReplacedAccountThatReachedNobodyIsOwed(): Unit = runBlocking {
        assertTrue(repo.cutReplacedTransport(serverTold = false))
        assertTrue(owedOnDisk())
        anOldPushArrivesByFirebase()
        assertFalse(shown())
        firebaseReachable = true
        assertTrue(repo.cutReplacedTransport(serverTold = false))
        assertFalse(owedOnDisk())
        anOldPushArrivesByFirebase()
        assertTrue(shown())
    }

    /** The process goes on after a wipe. A pairing made then must still be there after a restart. */
    @Test
    fun anAccountPairedRightAfterAWipeStays(): Unit = runBlocking {
        firebaseReachable = true
        val result = SecurityWipe.wipeAndResetApp(context, webViewMayBeLoaded = false)
        assertTrue("$result", result is WipeResult.Complete)

        repo.savePairing(pairing("new"))

        assertEquals("new", SecurePairingStore(context).pairing.value?.subscriberId)
    }

    /** The pairing screen's own graph is from before the wipe, so the screen has to go. */
    @Test
    fun theScreenIsToldWhenAnUnpairEndsInAWipe(): Unit = runBlocking {
        firebaseReachable = true
        val stuck = File(context.filesDir, EnrollmentVault.RECORD_FILE).apply { deleteRecursively(); mkdirs() }
        File(stuck, "held").writeText("x")
        try {
            val screen = PushHomeViewModel(context as android.app.Application)
            screen.unpairDevice()
            assertTrue(withTimeout(60_000) { screen.wiped.first() }.contains("erasing"))
            assertNull(repo.pairingForAuthenticatedCall())
        } finally {
            stuck.deleteRecursively()
        }
    }

    private companion object {
        const val WIPE_STATE = "org.kysecurity.mail.wipe_state"
    }
}
