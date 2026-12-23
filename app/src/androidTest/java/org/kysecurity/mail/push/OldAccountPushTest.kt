package org.kysecurity.mail.push

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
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
        pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    @Before
    fun start() = runBlocking {
        InstrumentationRegistry.getInstrumentation().uiAutomation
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
        repo.clearPairing()
        context.getSystemService(NotificationManager::class.java).cancelAll()
    }

    private suspend fun unpair(serverRemovedIt: Boolean = false) =
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = serverRemovedIt)

    /** On disk: this process would also remember what never got there. */
    private fun owedOnDisk(): Boolean = "\"transports_owed\"" in
        File(context.dataDir, "shared_prefs/$WIPE_STATE.xml").takeIf { it.exists() }?.readText().orEmpty()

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

    /** One of the two is enough, and a transport the server didn't use doesn't count. */
    @Test
    fun nothingIsOwedWhenTheOldAccountCannotDeliver(): Unit = runBlocking {
        unpair(serverRemovedIt = true)
        assertFalse("the server removed it", owedOnDisk())

        repo.savePairing(pairing("old"))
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
        assertTrue(repo.cutReplacedTransport())
        assertTrue(owedOnDisk())
        anOldPushArrives()
        assertFalse(shown())
        firebaseReachable = true
        assertTrue(repo.cutReplacedTransport())
        assertFalse(owedOnDisk())
        anOldPushArrives()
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
