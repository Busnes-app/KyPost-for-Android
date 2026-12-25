package org.kysecurity.mail.push

import android.app.Activity
import android.app.Application
import android.net.Uri
import android.os.Bundle
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.awaitDestroyed
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.security.EphemeralAttachmentBytes
import org.kysecurity.mail.security.PausedActivity
import org.kysecurity.mail.security.RemovedAccountCover
import org.kysecurity.mail.security.SecurityWipe

/** What a confirmed revocation removes, and that it is tied to the credential that was revoked. */
@RunWith(AndroidJUnit4::class)
class RevokedAccountTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val graph get() = PushRuntime.graph(context)
    private val contacts get() = DataRuntime.graph(context).database.contactDao()

    private val pairing = PairingData(
        subscriberId = "sub-1",
        serverUrl = "https://relay.example.invalid",
        registrationUrl = "https://relay.example.invalid/register",
        pairingToken = "token",
        deviceId = "device-1",
        deviceSecret = "secret-1",
        pairedAtEpochMs = 1L,
    )

    @Before
    fun pair() = runBlocking {
        withTimeout(30_000) { SecurityWipe.startupVerdict.await() }
        PushRuntime.invalidate() // An earlier test may have deleted the file the old one writes to.
        graph.securePairingStore.savePairing(pairing, gateEnabled = false)
        graph.securePairingStore.saveAccess(AccessState(pause = PauseReason.REVOKED))
        contacts.upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
    }

    @After
    fun clear() = runBlocking {
        // No screen opens while a wipe is owed, in later classes either.
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", android.content.Context.MODE_PRIVATE).edit().clear().commit()
        RemovedAccountCover.lift() // A stop the test only plays leaves the process running.
        graph.securePairingStore.clearPairing()
        PushRuntime.invalidate()
        contacts.clearAll()
    }

    @Test
    fun aRevokedCredentialTakesItsAccountsDataWithIt() = runBlocking {
        graph.endRevokedAccount(pairing)

        assertNull(graph.securePairingStore.pairing.value)
        assertEquals(emptyList<String>(), contacts.allUids())
        assertEquals("nothing is left to pause", AccessState(), graph.access.state.value)
    }

    /** The sign-in screen says it until an account is here again. */
    @Test
    fun theSignInScreenSaysThatTheAccountsDataIsGone() = runBlocking {
        fun shown(): Int {
            var seen = -1
            ActivityScenario.launch(PushPairingActivity::class.java).use { scenario ->
                scenario.onActivity { seen = it.findViewById<View>(org.kysecurity.mail.R.id.pushPairingAccountRemoved).visibility }
            }
            return seen
        }
        // For 700 ms after an earlier test's screen the app counts as in use and would open its start screen on top.
        val app = androidx.lifecycle.ProcessLifecycleOwner.get().lifecycle
        withTimeout(10_000) { while (app.currentState.isAtLeast(Lifecycle.State.STARTED)) kotlinx.coroutines.delay(50) }
        graph.endRevokedAccount(pairing)
        assertEquals(View.VISIBLE, shown())

        graph.repository.savePairing(pairing.copy(subscriberId = "sub-2", deviceId = "device-2"))
        assertFalse(SecurityWipe.accountRemoved(context))
        assertEquals(View.GONE, shown())
    }

    /** The phone may be lost, so what an ordinary unpair leaves goes too. */
    @Test
    fun aRevokedAccountLeavesNoFilesKeyOrQueuedWork() = runBlocking {
        val name = "kypost-removed-account-${System.nanoTime()}.txt"
        fun saved() = context.contentResolver.query(
            android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf("_id"),
            "${android.provider.MediaStore.Downloads.DISPLAY_NAME} = ?", arrayOf(name), null,
        )!!.use { it.count }
        assertTrue(org.kysecurity.mail.security.saveAttachmentToDownloads(context, name, "text/plain", "x".toByteArray(), org.kysecurity.mail.ProcessState.generation()))
        assertEquals(1, saved())
        contacts.allUids() // opens the database, as a running app has
        val database = context.getDatabasePath(org.kysecurity.mail.data.DATABASE_NAME)
        val key = java.io.File(context.dataDir, "shared_prefs/db_key_secure.xml")
        assertTrue(database.exists() && key.exists())
        PullScheduler.pullNow(context)

        graph.endRevokedAccount(pairing)

        assertEquals("the saved attachment", 0, saved())
        assertFalse("the database", database.exists())
        assertFalse("its key", key.exists())
        assertFalse(SecurityWipe.wipeInterrupted(context))
        val pulls = androidx.work.WorkManager.getInstance(context).getWorkInfosForUniqueWork(PullScheduler.NOW_WORK_NAME).get()
        assertTrue("$pulls", pulls.all { it.state.isFinished })
    }

    /** An attachment that can't be deleted is named, and keeps nobody from pairing. */
    @Test
    fun theNoticeNamesAttachmentsThatAreLeft() = runBlocking {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation
                .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        org.kysecurity.mail.security.DownloadedAttachmentLedger.record(context, Uri.parse("content://org.kysecurity.mail.no.such.provider/1"))
        val expected = context.resources.getQuantityString(org.kysecurity.mail.R.plurals.account_removed_text_files_left, 1, 1)
        val notices = context.getSystemService(android.app.NotificationManager::class.java)
        try {
            graph.endRevokedAccount(pairing)

            fun shown() = notices.activeNotifications.firstOrNull { it.id == PushNotificationDispatcher.ACCOUNT_REMOVED_ID }
                ?.notification?.extras?.getCharSequence("android.text")?.toString()
            val by = System.currentTimeMillis() + 10_000
            while (shown() == null && System.currentTimeMillis() < by) Thread.sleep(50)
            assertEquals(expected, shown())
            assertANewPairingIsOpen(graph)
        } finally {
            SecurityWipe.acknowledgeStrandedDownloads(context)
            context.deleteSharedPreferences("org.kysecurity.mail.downloaded_attachments")
            PushNotificationDispatcher.dismissAccountRemoved(context)
        }
    }

    /** The server removed this phone itself and sends it nothing: the next account can come at once. */
    @Test
    fun aRevokedAccountKeepsNoOtherAccountOut() = runBlocking {
        ChannelTeardown.forTest = { false }
        try {
            graph.endRevokedAccount(pairing)
        } finally {
            ChannelTeardown.forTest = null
        }

        // Written down, so what still comes by it is not used, but nobody has to wait for it.
        assertEquals(setOf(CHANNEL_TRANSPORT), SecurityWipe.transportsOwed(context))
        assertANewPairingIsOpen(graph)
        SecurityWipe.transportCut(context, CHANNEL_TRANSPORT)
    }

    @Test
    fun aCredentialReplacedMeanwhileKeepsEverything() = runBlocking {
        graph.endRevokedAccount(pairing.copy(deviceSecret = "secret-0"))

        assertEquals(pairing, graph.securePairingStore.pairing.value)
        assertEquals(listOf("u"), contacts.allUids())
    }

    private inline fun whileNothingCanBeSaved(name: String = "push_pairing_secure", body: () -> Unit) {
        val file = java.io.File(context.dataDir, "shared_prefs/$name.xml")
        val backup = java.io.File(file.path + ".bak")
        // No commit can replace a directory with something in it.
        val held = file.readBytes()
        backup.writeText("")
        file.delete()
        file.mkdirs()
        java.io.File(file, "held").writeText("x")
        try {
            body()
        } finally {
            file.deleteRecursively()
            backup.delete()
            file.writeBytes(held)
        }
    }

    /** Pairing and hosted sign-in both save through here. */
    @Test
    fun aPairingThatIsNotOnDiskLeavesTheAccountPausedAsItWas() = runBlocking {
        val fresh = pairing.copy(deviceSecret = "secret-2", pairingToken = "token-2")
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation
                .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        val notices = context.getSystemService(android.app.NotificationManager::class.java)
        fun noticeIsThere() = notices.activeNotifications.any { it.id == PushNotificationDispatcher.ACCOUNT_REMOVED_ID }
        PushNotificationDispatcher.showAccountRemoved(context, allDeleted = true)
        val shownBy = System.currentTimeMillis() + 10_000
        while (!noticeIsThere() && System.currentTimeMillis() < shownBy) Thread.sleep(50)
        assertTrue("never shown, so this proves nothing", noticeIsThere())
        for (credentials in listOf(
            PushRepository.PairingCredentialState.NotGated,
            PushRepository.PairingCredentialState.Unavailable,
        )) {
            whileNothingCanBeSaved {
                try {
                    graph.repository.saveConfirmedPairing(fresh, credentials, PhoneTime.now(context))
                    fail("a pairing that is not on disk was reported as saved")
                } catch (e: PairingNotSavedException) {
                    assertEquals(e.message, org.kysecurity.mail.hosted.signInFailure(context, e))
                }
            }
            assertEquals(pairing, graph.securePairingStore.pairing.value)
            assertTrue(graph.access.isPaused)
            Thread.sleep(500) // a notice is withdrawn a moment after it is asked for
            assertTrue("no other account came, so the notice stays: $credentials", noticeIsThere())

            // A later write must not bring the refused one along.
            graph.securePairingStore.saveAccess(AccessState(pause = PauseReason.SIGN_IN))
            val next = restarted()
            assertEquals(pairing, next.securePairingStore.pairing.value)
            assertEquals(PauseReason.SIGN_IN, next.access.state.value.pause)
            assertEquals(listOf("u"), contacts.allUids())
        }
        PushNotificationDispatcher.dismissAccountRemoved(context)
    }

    /** The phone is full when the server pauses the account, and the app is stopped before it can write that down. */
    @Test
    fun aPauseThatCouldNotBeSavedHoldsAfterARestart() = runBlocking {
        val open = java.io.File(context.noBackupFilesDir, ACCESS_OPEN_FILE)
        val confirmed = AccessState(PhoneTime.now(context))
        graph.securePairingStore.saveAccess(confirmed)
        assertNull(restarted().securePairingStore.access.value.pause)
        assertTrue(open.exists())

        whileNothingCanBeSaved { graph.securePairingStore.saveAccess(confirmed.copy(pause = PauseReason.SIGN_IN)) }
        assertFalse(open.exists())

        // What is on the disk then: the state from before, without its file.
        graph.securePairingStore.saveAccess(confirmed)
        assertTrue("open again once it could be saved", open.exists() && restarted().securePairingStore.access.value.pause == null)
        open.delete()
        assertEquals(PauseReason.OUTAGE, restarted().securePairingStore.access.value.pause)
    }

    private val openFile get() = java.io.File(context.noBackupFilesDir, ACCESS_OPEN_FILE)

    /** What an older version left behind: a pairing and none of the marks. */
    private fun asLeftByAnOlderVersion() {
        val store = graph.securePairingStore
        store.saveAccess(AccessState(PhoneTime.now(context)))
        val saved = SecurePairingStore::class.java.getDeclaredField("prefs").apply { isAccessible = true }
            .get(store) as android.content.SharedPreferences
        assertTrue("another key, so this proves nothing", saved.contains("access_has_file"))
        saved.edit().remove("access_has_file").commit()
        openFile.delete()
    }

    /** Another start: only what is on the disk counts, not the copy of the preferences this process holds. */
    private fun restartedFromDisk(): PushGraph {
        val file = java.io.File(context.dataDir, "shared_prefs/push_pairing_secure.xml")
        val onDisk = file.readBytes()
        assertTrue(context.deleteSharedPreferences("push_pairing_secure"))
        file.writeBytes(onDisk)
        PushRuntime.invalidate()
        return graph
    }

    /** An update from a version that kept no such file, on a phone without a connection. */
    @Test
    fun anAccountFromAVersionWithoutTheFileIsNotPaused() = runBlocking {
        asLeftByAnOlderVersion()
        val updated = restartedFromDisk()
        assertNull(updated.securePairingStore.access.value.pause)
        assertFalse(updated.access.isPaused)

        // Both marks are on the disk now: without the file the next start is paused.
        assertTrue(openFile.delete())
        assertEquals(PauseReason.OUTAGE, restartedFromDisk().securePairingStore.access.value.pause)
    }

    @Test
    fun theFirstPauseAfterAnUpdateHoldsAlsoIfItCouldNotBeSaved() = runBlocking {
        asLeftByAnOlderVersion()
        val updated = restartedFromDisk()
        whileNothingCanBeSaved { updated.securePairingStore.saveAccess(AccessState(pause = PauseReason.SIGN_IN)) }

        val next = restartedFromDisk()
        assertEquals(PauseReason.OUTAGE, next.securePairingStore.access.value.pause)
        assertTrue(next.access.isPaused)
        assertEquals(pairing, next.securePairingStore.pairing.value)
    }

    @Test
    fun anUpdateOnAFullPhoneIsPausedUntilTheServerAnswers() = runBlocking {
        asLeftByAnOlderVersion()
        var updated: PushGraph? = null
        whileNothingCanBeSaved { updated = restarted() }
        val store = updated!!.securePairingStore
        assertEquals(PauseReason.OUTAGE, store.access.value.pause)

        store.saveAccessOfAccount(AccessState(PhoneTime.now(context))) // what a good answer saves
        assertNull(store.access.value.pause)
        assertFalse(updated!!.access.isPaused)
        Thread.sleep(500) // that write is not waited for
        assertNull(restartedFromDisk().securePairingStore.access.value.pause)
    }

    /** A screen finds the day over at the moment the account is removed, and saves that a little later. */
    @Test
    fun aPauseThatComesAfterItsAccountIsDropped() = runBlocking {
        val late = AccessState(pause = PauseReason.OUTAGE)
        val store = graph.securePairingStore
        store.saveAccess(AccessState())
        store.clearPairing()
        store.saveAccessOfAccount(late)
        assertEquals(AccessState(), store.access.value)
        assertNull(restarted().securePairingStore.access.value.pause)

        // Reconnect keeps the mail, so that can still be paused.
        store.savePairing(pairing, gateEnabled = false)
        store.clearPairing(rememberForReconnect = true)
        store.saveAccessOfAccount(late)
        assertEquals(PauseReason.OUTAGE, store.access.value.pause)
        assertEquals(PauseReason.OUTAGE, restarted().securePairingStore.access.value.pause)
    }

    private fun onMain(body: () -> Unit) = InstrumentationRegistry.getInstrumentation().runOnMainSync(body)

    private fun settled() = InstrumentationRegistry.getInstrumentation().waitForIdleSync()

    /** An open screen is covered before anything goes, still covered when the pairing and its pause
     *  are gone, also after the graph was replaced as a wipe does, and then closed. */
    @Test
    fun aScreenStaysCoveredUntilItIsClosed() = runBlocking {
        graph.securePairingStore.saveAccess(AccessState())
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var screen: ComposeActivity
            scenario.onActivity { screen = it }
            graph.securePairingStore.saveAccess(AccessState(pause = PauseReason.REVOKED))
            settled()
            val seen = mutableListOf<String>()
            graph.repository.purgeStepObserverForTest = { step ->
                if (step == "pairingGone") PushRuntime.invalidate()
                if (step == "leaving" || step == "pairingGone") {
                    // Long enough for a screen that wrongly comes back.
                    Thread.sleep(1_000)
                    settled()
                    onMain {
                        seen += "$step covered=${screen.window.decorView.visibility != View.VISIBLE} " +
                            "closed=${screen.isFinishing} paused=${RemovedAccountCover.state.value.covering}"
                    }
                }
            }
            val ending = graph
            try {
                ending.endRevokedAccount(pairing)
            } finally {
                ending.repository.purgeStepObserverForTest = null
            }
            settled()

            // The purge records that it is leaving a second time.
            assertEquals(
                listOf("leaving", "pairingGone").map { "$it covered=true closed=false paused=true" },
                seen.distinct(),
            )
            assertNull(ending.securePairingStore.pairing.value)
            onMain {
                assertTrue("still open", screen.isFinishing || screen.isDestroyed)
                assertTrue("shown again", screen.window.decorView.visibility != View.VISIBLE)
            }
            assertFalse("a new account would be covered", RemovedAccountCover.state.value.covering)
        }
    }

    /** Stopped after the account was removed: Android rebuilds the draft, and it must not be shown. */
    @Test
    fun aScreenRestoredAfterTheRemovalIsClosed() = runBlocking {
        graph.securePairingStore.saveAccess(AccessState())
        val app = context.applicationContext as Application
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var old: ComposeActivity
            scenario.onActivity { old = it }
            runBlocking { graph.securePairingStore.clearPairing() }
            assertTrue(graph.repository.keepsNoAccount())
            val rebuilt = java.util.concurrent.LinkedBlockingQueue<Boolean>()
            val callbacks = object : LifecycleCallbacks() {
                override fun onActivityDestroyed(activity: Activity) {
                    if (activity !== old) return
                    RemovedAccountCover.startProcessAgain()
                    RemovedAccountCover.closeRestored()
                }

                override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) {
                    if (activity is ComposeActivity) rebuilt += activity.isFinishing
                }
            }
            app.registerActivityLifecycleCallbacks(callbacks)
            try {
                onMain { old.recreate() }
                assertEquals("shown", true, rebuilt.poll(20, java.util.concurrent.TimeUnit.SECONDS))
                // close() can't work with a screen that is still on its way out.
                scenario.awaitDestroyed()
            } finally {
                app.unregisterActivityLifecycleCallbacks(callbacks)
            }
        }
    }

    private open class LifecycleCallbacks : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    /** The phone can't write down that the account is ending: it stays, hidden, until it can. */
    @Test
    fun anAccountThatCannotBeRemovedYetStaysPausedAndGoesLater() = runBlocking {
        ActivityScenario.launch(PausedActivity::class.java).use { screen ->
            SecurityWipe.markAccountLeft(context) // The file exists.
            whileNothingCanBeSaved("org.kysecurity.mail.wipe_state") {
                graph.endRevokedAccount(pairing)
                assertFalse("a wipe is owed for an account that stays", SecurityWipe.wipeOwed(context))
                assertFalse(SecurityWipe.accountRemoved(context))
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()

                assertEquals("sub-1", graph.securePairingStore.pairing.value?.subscriberId)
                assertEquals(listOf("u"), contacts.allUids())
                assertTrue("the account is open again", graph.access.isPaused)
                assertEquals(PauseReason.REVOKED, graph.access.state.value.pause)
                assertEquals("the screen was closed as if removed", Lifecycle.State.RESUMED, screen.state)
                assertFalse(RemovedAccountCover.state.value.covering)
            }
        }

        graph.endRevokedAccount(pairing)

        assertNull(graph.securePairingStore.pairing.value)
        assertEquals(emptyList<String>(), contacts.allUids())
        assertEquals(AccessState(), graph.access.state.value)
    }

    private class Stopped : Error()

    /** What the next start of the process does, before any screen opens. */
    private fun restarted() = PushGraph(context)

    private fun mailWaitsForAViewer(): Uri =
        requireNotNull(EphemeralAttachmentBytes.register("mail".toByteArray(), "text/plain", "a.txt"))

    private suspend fun assertANewPairingIsOpen(graph: PushGraph) {
        assertEquals(emptyList<String>(), contacts.allUids())
        assertFalse(graph.repository.eraseUnfinished())
        graph.securePairingStore.savePairing(pairing.copy(subscriberId = "sub-2", deviceId = "device-2"), gateEnabled = false)
        val again = restarted()
        assertEquals("sub-2", again.securePairingStore.pairing.value?.subscriberId)
        assertEquals("the new pairing has the old pause", AccessState(), again.access.state.value)
        assertFalse(again.access.isPaused)
    }

    /** Stopped after the pause was saved, before the unpair was: hidden at the start, then removed. */
    @Test
    fun aStopBeforeTheRemovalBeganHidesFirstAndRemovesLater() = runBlocking {
        val waiting = mailWaitsForAViewer()

        val next = restarted()
        assertNull("not hidden", context.contentResolver.getType(waiting))
        next.repository.finishLeaving()
        assertTrue(next.access.isPaused)
        assertEquals("removed without asking the server again", listOf("u"), contacts.allUids())

        next.endRevokedAccount(pairing)
        assertANewPairingIsOpen(graph) // The wipe took the files the old ones write to.
    }

    /** Stopped once the unpair was written down: hidden at the start, then wiped without the server. */
    @Test
    fun aStopDuringTheRemovalHidesFirstAndFinishesIt() = runBlocking {
        for (step in listOf("deregister", "pairing")) {
            pair()
            graph.repository.purgeStepObserverForTest = { if (it == step) throw Stopped() }
            try {
                graph.endRevokedAccount(pairing)
                fail("the removal was not stopped")
            } catch (_: Stopped) {
            } finally {
                graph.repository.purgeStepObserverForTest = null
            }
            val waiting = mailWaitsForAViewer()

            val next = restarted()
            assertNull("$step: not hidden", context.contentResolver.getType(waiting))
            assertTrue(step, next.access.isPaused)
            assertNull("$step: the old pairing is usable", next.securePairingStore.pairing.value)
            assertTrue("$step: a new account could be paired", next.repository.eraseUnfinished())

            // The next start sees this first and wipes before any screen.
            assertTrue(step, SecurityWipe.wipeInterrupted(context))
            SecurityWipe.wipeAndResetApp(context)
            assertANewPairingIsOpen(graph)
        }
    }
}
