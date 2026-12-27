package org.kysecurity.mail.push

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkManager
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.workDataOf
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.security.PhoneReset
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.closeEveryScreen
import org.kysecurity.mail.security.WipeResult
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.unifiedpush.android.connector.data.PushMessage
import java.io.File
import kotlin.concurrent.thread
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
        closeEveryScreen()
        PushRuntime.invalidate()
        clean()
        ChannelTeardown.forTest = { firebaseReachable }
        repo.savePairing(pairing("old"))
    }

    @After
    fun clean(): Unit = runBlocking {
        ChannelTeardown.forTest = null
        PushNotificationDispatcher.postingForTest = null
        repo.clearPairing(routesDealtWith = true)
        // After it: from here on this phone has never had an account.
        context.getSharedPreferences(WIPE_STATE, Context.MODE_PRIVATE).edit().clear().commit()
        forgetPulls()
        context.getSystemService(NotificationManager::class.java).cancelAll()
    }

    private suspend fun unpair(serverRemovedIt: Boolean = false) =
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = serverRemovedIt)

    /** On disk: this process would also remember what never got there. */
    private fun owedOnDisk(): Boolean = "\"transports_owed\"" in
        File(context.dataDir, "shared_prefs/$WIPE_STATE.xml").takeIf { it.exists() }?.readText().orEmpty()

    private val challenge = mapOf("type" to "mfa_challenge", "challengeId" to "challenge-of-the-old-account")

    private val oldPush = mapOf("messageId" to "m1", "senderName" to "Old Sender", "emailSubject" to "Old subject")

    private val test = mapOf("url" to "/config?tab=notifications")

    /** As Firebase's service hands it on. That service isn't in the Google-free builds these tests run on. */
    private fun anOldPushArrivesByFirebase(push: Map<String, String> = oldPush) {
        PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) { push }
        Thread.sleep(500)
    }

    private fun anOldPushArrives(json: String = """{"messageId":"m1","senderName":"Old Sender","emailSubject":"Old subject"}""") {
        val service = KyPostUnifiedPushService()
        ContextWrapper::class.java.getDeclaredMethod("attachBaseContext", Context::class.java)
            .apply { isAccessible = true }.invoke(service, context)
        service.onMessage(PushMessage(json.toByteArray(), true), "default")
        Thread.sleep(500) // the notification service and the history are both asynchronous
    }

    private fun forgetPulls() {
        work.cancelUniqueWork(PullScheduler.NOW_WORK_NAME).result.get()
        work.pruneWork().result.get()
    }

    private var lastSeen: Long? = null

    private val work get() = WorkManager.getInstance(context)

    /** What became of the push that arrived last; forgets it. */
    private suspend fun outcome(): PushVerdict {
        val taken = shown()
        val last = repo.state.first().lastPushReceivedAtEpochMs
        assertEquals("only a push that is used counts", taken, last != null && last != lastSeen)
        lastSeen = last
        val pulls = work.getWorkInfosForUniqueWork(PullScheduler.NOW_WORK_NAME).get().isNotEmpty()
        assertFalse("used, and the server asked too", taken && pulls)
        context.getSystemService(NotificationManager::class.java).cancelAll()
        repo.clearStoredHistory()
        forgetPulls()
        return if (taken) PushVerdict.TAKE else if (pulls) PushVerdict.PULL else PushVerdict.DROP
    }

    private fun shown(): Boolean = runBlocking { repo.state.first().history.isNotEmpty() } ||
        context.getSystemService(NotificationManager::class.java).activeNotifications.isNotEmpty()

    private suspend fun pairAnother(): NativeRegistrationResult {
        repo.updateUnifiedPushRegistration("https://push.example/new", "key", "auth")
        return PushRuntime.graph(context).syncCoordinator.attemptPairing(pairing("new"))
    }

    /** Got past the checks: what fails is the server that isn't there. */
    private fun assertLetIn(result: NativeRegistrationResult) {
        val error = result as NativeRegistrationResult.Error
        assertFalse(error.message, error.wipeOwed || error.message == PushSyncCoordinator.CANNOT_SAVE)
    }

    /** The next account is let in, also when Firebase is never reached, and sees nothing of the old one. Once it
     *  is reached the old route is cut, and the new account's own endpoint stays. */
    private suspend fun assertKeptFromTheNextAccount() {
        assertTrue("forgotten after a restart", owedOnDisk())
        assertLetIn(pairAnother())
        assertTrue(owedOnDisk())
        anOldPushArrivesByFirebase()
        assertEquals("without an account", PushVerdict.DROP, outcome())
        repo.savePairing(pairing("new"))
        anOldPushArrivesByFirebase()
        assertEquals("an old notification is used", PushVerdict.PULL, outcome())
        repo.clearPairing(routesDealtWith = true)

        context.openOrCreateDatabase("unifiedpush-connector", Context.MODE_PRIVATE, null).close()
        firebaseReachable = true
        assertLetIn(pairAnother())
        assertFalse(owedOnDisk())
        assertTrue("the new account's own endpoint went too", context.getDatabasePath("unifiedpush-connector").exists())
        assertEquals("https://push.example/new", repo.state.first().unifiedPushEndpoint)
    }

    @Test
    fun aPushForThePairedAccountIsShown() {
        anOldPushArrives()
        assertTrue("the push doesn't get here, so the other tests prove nothing", shown())
    }

    /** By UnifiedPush, as KyPost-Server wraps them. What can't be used doesn't count as an arrival: that would
     *  hold back the pull, which could bring it. */
    @Test
    fun aMessageFromTheServerIsShownAndCounts(): Unit = runBlocking {
        for (useless in listOf("no JSON", """{"body":"b","data":{"url":"/config"},"title":"t"}""")) {
            anOldPushArrives(useless)
            assertFalse(useless, shown())
            assertNull(useless, repo.state.first().lastPushReceivedAtEpochMs)
        }
        anOldPushArrives("""{"body":"b","data":{"challengeId":"c-1","issuedAt":"${System.currentTimeMillis()}","matchDigits":"42","type":"mfa_challenge"},"title":"Approve sign-in"}""")
        assertTrue(PushRuntime.graph(context).mfaChallengeTracker.isPending("c-1"))
        assertTrue("the sign-in request", shown())
        PushRuntime.graph(context).mfaChallengeTracker.clear("c-1")
        context.getSystemService(NotificationManager::class.java).cancelAll()

        anOldPushArrives("""{"body":"Hello","data":{"messageId":"m1","senderName":"Bob","emailSubject":"Hello","url":"/read"},"title":"Bob"}""")
        assertEquals("Hello", repo.state.first().history.single().emailSubject)
        assertTrue(repo.state.first().lastPushReceivedAtEpochMs != null)
    }

    @Test
    fun anUnpairThatReachedNobodyIsKeptFromTheNextAccount(): Unit = runBlocking {
        unpair()
        assertFalse("the old account's data stays", SecurePairingStore(context).hasStoredPairing())
        assertKeptFromTheNextAccount()
    }

    @Test
    fun anUnpairFinishedAtTheNextStartIsKeptFromTheNextAccount(): Unit = runBlocking {
        SecurePairingStore(context).markLeaving(keepContacts = true)
        repo.finishLeaving()
        assertFalse(SecurePairingStore(context).hasStoredPairing())
        assertKeptFromTheNextAccount()
    }

    @Test
    fun aWipeThatReachedNobodyIsKeptFromTheNextAccount(): Unit = runBlocking {
        val result = SecurityWipe.wipeAndResetApp(context, screensMayBeOpen = false)
        assertTrue("$result", result is WipeResult.Complete)
        assertKeptFromTheNextAccount()
    }

    /** What Firebase had queued before the server was told isn't used until its token is gone, and only what
     *  comes by Firebase. */
    @Test
    fun aQueuedPushOfAnAccountThatIsGoneIsNotUsed(): Unit = runBlocking {
        for (replaced in listOf(false, true)) {
            firebaseReachable = false
            if (replaced) {
                repo.savePairing(pairing("old"))
                assertTrue(repo.cutReplacedTransport())
                assertEquals(emptyList<String>(), repo.clearPairing(routesDealtWith = true))
            } else {
                unpair(serverRemovedIt = true)
            }
            assertTrue("forgotten after a restart", owedOnDisk())
            assertLetIn(pairAnother())
            repo.savePairing(pairing("new"))
            anOldPushArrivesByFirebase()
            assertFalse("an old notification is shown", shown())

            firebaseReachable = true
            repo.cutOwedTransports()
            assertFalse(owedOnDisk())
            anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-new"))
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
        assertLetIn(pairAnother())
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
        assertFalse(owedOnDisk())
        for (push in listOf(oldPush, challenge, test)) {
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

    /** The test button in the server's settings: shown in the app's own words, and proof that push works. */
    @Test
    fun theServersTestIsShownAndCounts(): Unit = runBlocking {
        val posted = mutableListOf<Notification>()
        PushNotificationDispatcher.postingForTest = { posted += it }
        anOldPushArrives("""{"title":"From the message","body":"From the message","data":{"url":"/config?tab=notifications"}}""")

        val row = posted.single()
        assertEquals(context.getString(R.string.test_notification_title), row.extras.getString(Notification.EXTRA_TITLE))
        assertEquals(context.getString(R.string.test_notification_text), row.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        assertNotNull(repo.state.first().lastPushReceivedAtEpochMs)
        assertEquals("it isn't mail", emptyList<Any>(), repo.state.first().history)
        PushNotificationDispatcher.cancelMail(context)
        Thread.sleep(500)
        assertFalse(shown())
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
        // What was posted for a moment only, other apps and Android's history may keep.
        val posted = mutableListOf<String?>()
        PushNotificationDispatcher.postingForTest = { posted += it.extras.getString(Notification.EXTRA_TITLE) }
        for (route in listOf(CHANNEL_TRANSPORT, UNIFIED_PUSH_TRANSPORT)) for (push in listOf(oldPush, challenge, test)) {
            repo.savePairing(pairing("old"))
            // It is found to be the paired account's; the unpair comes before its first write.
            val later = Later { runBlocking { unpair(serverRemovedIt = true) } }
            PushReceiver.receive(context, route, CoroutineScope(later)) { push + ("deviceId" to "device-old") }
            repo.savePairing(pairing("new"))
            assertEquals("the writes didn't wait", if (push == oldPush) 2 else 1, later.held.size)
            later.release()
            Thread.sleep(500)
            assertEquals("$route $push", emptyList<String?>(), posted)
            assertFalse("$route $push", shown())
            assertNull("a push of the old account counts", repo.state.first().lastPushReceivedAtEpochMs)
            assertFalse(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-of-the-old-account"))
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** A sign-in request that waits for an answer goes with its account. */
    @Test
    fun anUnpairForgetsTheRequestsThatWait(): Unit = runBlocking {
        firebaseReachable = true
        val tracker = PushRuntime.graph(context).mfaChallengeTracker
        anOldPushArrivesByFirebase(challenge + ("deviceId" to "device-old"))
        assertTrue("it never waited, so this proves nothing", tracker.isPending("challenge-of-the-old-account"))

        unpair(serverRemovedIt = true)

        assertFalse(tracker.isPending("challenge-of-the-old-account"))
        assertEquals(0, tracker.liveCount())
    }

    /** The unpair begins at the last moment: when it has been decided to show the push, and before it is. */
    @Test
    fun anUnpairThatBeginsAsAPushIsShownEndsTheSessionAfterwards(): Unit = runBlocking {
        firebaseReachable = true
        for (push in listOf(oldPush, challenge, test)) {
            repo.savePairing(pairing("old"))
            val session = ProcessState.generation()
            var unpairing: Thread? = null
            var endedFirst = false
            PushNotificationDispatcher.postingForTest = {
                unpairing = thread { runBlocking { unpair(serverRemovedIt = true) } }
                val giveUp = System.currentTimeMillis() + 4_000 // an unpair gets there in well under a second
                while (ProcessState.isCurrent(session) && System.currentTimeMillis() < giveUp) Thread.sleep(10)
                endedFirst = !ProcessState.isCurrent(session)
            }
            anOldPushArrivesByFirebase(push + ("deviceId" to "device-old"))

            checkNotNull(unpairing) { "nothing was posted, so this proves nothing" }.join()
            assertFalse("posted for an account that is gone: $push", endedFirst)
            assertFalse("the unpair didn't end the session", ProcessState.isCurrent(session))
            Thread.sleep(500)
            assertFalse("$push", shown())
            assertFalse(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-of-the-old-account"))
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
        anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-old"))
        assertNull("nothing was replaced, so this proves nothing", replace)
        assertEquals("new", repo.pairingForAuthenticatedCall()?.subscriberId)
        assertFalse(owedOnDisk())
        assertFalse(shown())
        assertNull("a push of the old account counts", repo.state.first().lastPushReceivedAtEpochMs)
        PushRuntime.invalidate()
    }

    /** Starts nothing before [release]. */
    private class Later(private val beforeTheFirst: () -> Unit) : CoroutineDispatcher() {
        val held = mutableListOf<Runnable>()
        @Volatile private var released = false

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            if (released) return Dispatchers.IO.dispatch(context, block)
            if (held.isEmpty()) beforeTheFirst()
            held += block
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
        SecurityWipe.wipeAndResetApp(broken, screensMayBeOpen = false)
        assertFalse(File(context.dataDir, "shared_prefs/$signature.xml").exists())
        assertTrue("forgets that an account was here", SecurityWipe.accountLeft(context))
    }

    /** The account came by UnifiedPush, and by Firebase before that. Its server sends nothing by Firebase any
     *  more, but what Google still holds must not be used. */
    @Test
    fun aRouteThatWasUsedEarlierIsOwedToo(): Unit = runBlocking {
        for (left in listOf("unpaired", "replaced", "wiped", "finished at the next start")) {
            clean()
            ChannelTeardown.forTest = { firebaseReachable }
            firebaseReachable = false
            repo.savePairing(pairing("old"))
            repo.updateUnifiedPushRegistration("https://push.example/old", "key", "auth")
            repo.updateTransport(PushTransport.UNIFIED_PUSH)
            when (left) {
                "unpaired" -> unpair()
                "replaced" -> {
                    assertTrue(repo.cutReplacedTransport())
                    assertEquals(emptyList<String>(), repo.clearPairing(routesDealtWith = true))
                }
                "wiped" -> assertTrue(SecurityWipe.wipeAndResetApp(context, screensMayBeOpen = false) is WipeResult.Complete)
                else -> {
                    SecurePairingStore(context).markLeaving(keepContacts = true)
                    repo.finishLeaving()
                    repo.cutOwedTransports()
                }
            }
            assertEquals(left, setOf(CHANNEL_TRANSPORT), SecurityWipe.transportsOwed(context))
            assertTrue("forgotten after a restart", owedOnDisk())
            assertLetIn(pairAnother())
            repo.savePairing(pairing("new"))
            anOldPushArrivesByFirebase()
            assertEquals(left, PushVerdict.PULL, outcome())
            anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-old"))
            assertEquals(left, PushVerdict.DROP, outcome())
        }
    }

    /** The answer that said so never arrived, but the server may send by UnifiedPush. */
    @Test
    fun aReplacedAccountsUnifiedPushEndpointGoesInAnyCase(): Unit = runBlocking {
        for (confirmed in listOf(null, PushTransport.FCM, PushTransport.UNIFIED_PUSH)) {
            SecurityWipe.oweTransports(context, setOf(UNIFIED_PUSH_TRANSPORT)) // taken off the list when it is cut
            repo.updateUnifiedPushRegistration("https://push.example/old", "key", "auth")
            repo.updateTransport(confirmed)
            repo.cutReplacedTransport()
            assertFalse("$confirmed", UNIFIED_PUSH_TRANSPORT in SecurityWipe.transportsOwed(context))
        }
    }

    /** Every way a push arrives, against everything this phone can have behind it. `PushVerdictTest` has the
     *  same table for the rule alone; here the states are real ones. */
    @Test
    fun everyPushInEveryState(): Unit = runBlocking {
        suspend fun leaveOld(firebase: Boolean, serverTold: Boolean) {
            firebaseReachable = firebase
            unpair(serverRemovedIt = serverTold)
        }
        val states: Map<String, suspend () -> Unit> = mapOf(
            "the first account" to {},
            "being removed" to { assertTrue(PushRuntime.graph(context).securePairingStore.markLeaving(keepContacts = false)) },
            "no account" to { leaveOld(firebase = true, serverTold = true) },
            "no account, and the route owed" to { leaveOld(firebase = false, serverTold = false) },
            "another account" to { leaveOld(firebase = true, serverTold = true); repo.savePairing(pairing("new")) },
            "another account after a wipe" to {
                firebaseReachable = true
                assertTrue(SecurityWipe.wipeAndResetApp(context, screensMayBeOpen = false) is WipeResult.Complete)
                repo.savePairing(pairing("new"))
            },
            "another account, and the route owed" to { leaveOld(firebase = false, serverTold = true); repo.savePairing(pairing("new")) },
            "another account, and UnifiedPush owed" to {
                leaveOld(firebase = true, serverTold = true)
                repo.savePairing(pairing("new"))
                assertTrue(SecurityWipe.oweTransports(context, setOf(UNIFIED_PUSH_TRANSPORT)))
            },
            "another account, and the old server not told" to { leaveOld(firebase = false, serverTold = false); repo.savePairing(pairing("new")) },
        )
        val take = PushVerdict.TAKE
        val pull = PushVerdict.PULL
        val drop = PushVerdict.DROP
        // Firebase without a device ID, with the paired account's, with one that isn't; UnifiedPush.
        val expected = mapOf(
            "the first account" to listOf(take, take, drop, take),
            "being removed" to listOf(drop, drop, drop, drop),
            "no account" to listOf(drop, drop, drop, drop),
            "no account, and the route owed" to listOf(drop, drop, drop, drop),
            "another account" to listOf(pull, take, drop, take),
            "another account after a wipe" to listOf(pull, take, drop, take),
            "another account, and the route owed" to listOf(pull, pull, drop, take),
            "another account, and UnifiedPush owed" to listOf(pull, take, drop, pull),
            "another account, and the old server not told" to listOf(pull, pull, drop, take),
        )
        for ((state, reach) in states) {
            clean()
            ChannelTeardown.forTest = { firebaseReachable }
            repo.savePairing(pairing("old"))
            reach()
            val ours = repo.pairingForAuthenticatedCall()?.deviceId ?: "device-old"
            val arrivals = listOf<() -> Unit>(
                { anOldPushArrivesByFirebase() },
                { anOldPushArrivesByFirebase(oldPush + ("deviceId" to ours)) },
                { anOldPushArrivesByFirebase(oldPush + ("deviceId" to "device-other")) },
                { anOldPushArrives() },
            )
            assertEquals(state, expected.getValue(state), arrivals.map { it(); outcome() })
        }
    }

    /** The server is asked at once, although a push arrived a moment ago. */
    @Test
    fun aPullForAPushThatWasNotUsedDoesNotWait(): Unit = runBlocking {
        repo.updateDelivery(DeliveryMode.PUSH, null)
        repo.markPushReceived(System.currentTimeMillis())
        for (now in listOf(false, true)) {
            val worker = TestListenableWorkerBuilder<PullWorker>(context, workDataOf(PullScheduler.NOW to now)).build()
            worker.doWork()
            // Nothing listens there, so having asked leaves an error.
            assertEquals("now=$now", now, repo.state.first().syncError != null)
        }
    }

    /** The paired account's server, answering what the app asks after a push it couldn't use. */
    private class Asked(repo: PushRepository, context: Context, private val answer: () -> String) {
        val requests = java.util.concurrent.atomic.AtomicInteger()
        val coordinator = PullSyncCoordinator(
            repository = repo,
            pullClient = PullNotificationClient(callFactory = okhttp3.OkHttpClient.Builder().addInterceptor { chain ->
                requests.incrementAndGet()
                okhttp3.Response.Builder().request(chain.request()).protocol(okhttp3.Protocol.HTTP_1_1).code(200).message("OK")
                    .body(answer().toResponseBody("application/json".toMediaType())).build()
            }.build()),
            notifier = { incoming, session -> PushReceiver.show(context, incoming, session) },
            ensurePeriodic = {},
        )
    }

    private fun anAnswer(vararg data: String) = """{"deliveryMode":"push","cursor":${data.size},"notifications":[""" +
        data.mapIndexed { i, it -> """{"seq":${i + 1},"title":"New Sender","body":"New subject","data":$it}""" }.joinToString() + "]}"

    private fun shell(command: String): String = InstrumentationRegistry.getInstrumentation().uiAutomation
        .executeShellCommand(command).let { android.os.ParcelFileDescriptor.AutoCloseInputStream(it).bufferedReader().readText() }

    private fun until(what: String, seconds: Int = 60, met: () -> Boolean) {
        repeat(seconds * 4) { if (met()) return else Thread.sleep(250) }
        assertTrue(what, met())
    }

    private val posted get() = context.getSystemService(NotificationManager::class.java).activeNotifications.size

    /** On a phone that sleeps, and on one without a network at that moment: a sign-in request that may be another
     *  account's says nothing by itself. It is shown as soon as the paired account's server has confirmed it. */
    @Test
    fun aSignInRequestThatHasToBeAskedForIsShown(): Unit = runBlocking {
        firebaseReachable = true
        unpair(serverRemovedIt = true)
        repo.savePairing(pairing("new"))
        val challenge = """{"type":"mfa_challenge","challengeId":"challenge-new","matchDigits":"42"}"""
        val asked = Asked(repo, context) { anAnswer(challenge) }
        PullScheduler.pullerForTest = asked.coordinator
        val unconfirmed = mapOf("type" to "mfa_challenge", "challengeId" to "challenge-unconfirmed")
        // Off on images without Google's services.
        val sleeps = shell("dumpsys deviceidle enabled light").trim() == "1"
        try {
            if (!sleeps) shell("dumpsys deviceidle enable light")
            shell("dumpsys battery unplug")
            // Light: the way to deep idle asks for a location first, and stopping the emulator's GPS again can hang
            // until the watchdog restarts Android.
            val asleep = shell("dumpsys deviceidle force-idle light")
            assertTrue(asleep, asleep.contains("forced in to light idle mode"))
            anOldPushArrivesByFirebase(unconfirmed)
            until("not shown while the phone sleeps") { posted == 1 }
            shell("dumpsys deviceidle unforce")

            repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = true)
            repo.savePairing(pairing("third"))
            until("still there") { posted == 0 }
            val before = asked.requests.get()
            shell("cmd connectivity airplane-mode enable")
            val connectivity = context.getSystemService(android.net.ConnectivityManager::class.java)
            until("the network stays") { connectivity.activeNetwork == null }
            anOldPushArrivesByFirebase(unconfirmed)
            Thread.sleep(3_000)
            assertEquals("said something without an answer", 0, posted)
            assertEquals(before, asked.requests.get())
            shell("cmd connectivity airplane-mode disable")
            until("not shown once there is a network", seconds = 120) { posted == 1 }
        } finally {
            PullScheduler.pullerForTest = null
            shell("cmd connectivity airplane-mode disable")
            shell("dumpsys deviceidle unforce")
            if (!sleeps) shell("dumpsys deviceidle disable light")
            shell("dumpsys battery reset")
        }
        assertTrue(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-new"))
        assertFalse(PushRuntime.graph(context).mfaChallengeTracker.isPending("challenge-unconfirmed"))
    }

    /** Fifty old pushes at once: one pull, and one more for those that came while it was asking. */
    @Test
    fun aBurstOfOldPushesAsksOnceAndOnceMore(): Unit = runBlocking {
        firebaseReachable = true
        unpair(serverRemovedIt = true)
        repo.savePairing(pairing("new"))
        val asked = Asked(repo, context) { Thread.sleep(1_000); anAnswer("""{"messageId":"new-1","senderName":"New Sender"}""") }
        PullScheduler.pullerForTest = asked.coordinator
        try {
            for (push in 1..25) PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) { oldPush + ("messageId" to "m$push") }
            assertEquals("said something without an answer", 0, posted)
            until("the server isn't asked") { asked.requests.get() == 1 }
            for (push in 26..50) PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) { oldPush + ("messageId" to "m$push") }
            until("those that came meanwhile are lost") { asked.requests.get() == 2 }
            Thread.sleep(PullSyncCoordinator.ASK_PAUSE_MS + 3_000)
            assertEquals(2, asked.requests.get())
            assertEquals(listOf("new-1"), repo.state.first().history.map { it.messageId })
            assertEquals(1, posted)
        } finally {
            PullScheduler.pullerForTest = null
        }
    }

    /** A transport that is cut isn't owed. */
    @Test
    fun nothingIsOwedWhenTheOldAccountCannotDeliver(): Unit = runBlocking {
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
        assertTrue(repo.cutReplacedTransport())
        assertTrue(owedOnDisk())
        anOldPushArrivesByFirebase()
        assertFalse(shown())
        firebaseReachable = true
        assertTrue(repo.cutReplacedTransport())
        assertFalse(owedOnDisk())
        anOldPushArrivesByFirebase()
        assertTrue(shown())
    }

    /** The process goes on after a wipe. A pairing made then must still be there after a restart. */
    @Test
    fun anAccountPairedRightAfterAWipeStays(): Unit = runBlocking {
        firebaseReachable = true
        val result = SecurityWipe.wipeAndResetApp(context, screensMayBeOpen = false)
        assertTrue("$result", result is WipeResult.Complete)

        repo.savePairing(pairing("new"))

        assertEquals("new", SecurePairingStore(context).pairing.value?.subscriberId)
    }

    @Test
    fun anUnpairThatLeavesSomethingEndsInAWipe(): Unit = runBlocking {
        firebaseReachable = true
        val stuck = File(context.filesDir, EnrollmentVault.RECORD_FILE).apply { deleteRecursively(); mkdirs() }
        File(stuck, "held").writeText("x")
        val end = PhoneReset.endProcess
        try {
            // Its end, not its start: the rest would run into the next test.
            val wiped = kotlinx.coroutines.CompletableDeferred<Unit>()
            PhoneReset.endProcess = {
                end(it)
                wiped.complete(Unit)
            }
            PushHomeViewModel(context as android.app.Application).unpairDevice()
            withTimeout(60_000) { wiped.await() }
            assertNull(repo.pairingForAuthenticatedCall())
        } finally {
            PhoneReset.endProcess = end
            stuck.deleteRecursively()
        }
    }

    private companion object {
        const val WIPE_STATE = "org.kysecurity.mail.wipe_state"
    }
}
