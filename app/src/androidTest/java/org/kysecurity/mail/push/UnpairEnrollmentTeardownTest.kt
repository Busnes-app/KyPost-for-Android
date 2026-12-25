package org.kysecurity.mail.push

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.kysecurity.mail.pgp.AndroidEnrollmentTransport
import org.kysecurity.mail.pgp.EnrollmentCallResult
import org.kysecurity.mail.pgp.EnrollmentKeyStore
import org.kysecurity.mail.pgp.EnrollmentReport
import org.kysecurity.mail.pgp.EnrollmentTeardown
import org.kysecurity.mail.pgp.EnrollmentTurn
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.security.SecurityWipe
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore

/** Unpairing must destroy the envelope, or one account's key persists into the next session. */
@RunWith(AndroidJUnit4::class)
class UnpairEnrollmentTeardownTest {

    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()

    private val pairing = PairingData(
        subscriberId = "sub", serverUrl = "https://127.0.0.1:1",
        registrationUrl = "https://127.0.0.1:1/register", pairingToken = "token",
        deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    /** An earlier class may have deleted the store's file (SecurePairingStoreTest, the wipes). The graph
     *  then keeps the old file's copy, and what these tests read back is not what the repository wrote.
     *  After the app's own start, which finishes an unfinished unpair too. */
    @Before
    fun theGraphReadsTheFileOnDisk() {
        runBlocking { SecurityWipe.startupVerdict.await() }
        PushRuntime.invalidate()
    }

    @Test
    fun clearingThePairingDestroysTheEnrollment(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = EnrollmentVault(context)
        EnrollmentKeyStore.newKeyPair()
        vault.ensureKey()
        vault.store(ByteArray(12), ByteArray(48))

        repo.clearPairing(routesDealtWith = true)

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse("agreement key survived the unpair", ks.containsAlias(EnrollmentKeyStore.ALIAS))
        assertFalse("vault key survived the unpair", ks.containsAlias(EnrollmentVault.ALIAS))
        assertFalse("sealed envelope survived the unpair", EnrollmentVault(context).hasBlob())
    }

    /** Queued for the account that is left: it must not run with the next one's pairing. */
    @Test
    fun anUnpairCancelsAQueuedKeyReport(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val work = androidx.work.WorkManager.getInstance(context)
        val name = org.kysecurity.mail.pgp.EnrollmentStateWorker.UNIQUE_NAME
        fun queue() = work.enqueueUniqueWork(
            name,
            androidx.work.ExistingWorkPolicy.REPLACE,
            androidx.work.OneTimeWorkRequestBuilder<org.kysecurity.mail.pgp.EnrollmentStateWorker>()
                .setInitialDelay(1, java.util.concurrent.TimeUnit.HOURS).build(),
        ).result.get()
        // As the purge itself can queue one, right before the pairing goes.
        repo.purgeStepObserverForTest = { if (it == "pairing") queue() }
        try {
            repo.unpairDevice(PushRuntime.graph(context).deregisterClient, pairing = null)
        } finally {
            repo.purgeStepObserverForTest = null
        }
        val reports = work.getWorkInfosForUniqueWork(name).get()
        assertTrue("$reports", reports.isNotEmpty() && reports.all { it.state == androidx.work.WorkInfo.State.CANCELLED })
    }

    /** The outgoing pairing is readable until the purge is over; an enrollment begun behind it writes nothing. */
    @Test
    fun anEnrollmentBegunBehindThePurgeLeavesNothing(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        var late: EnrollmentTurn? = null
        repo.purgeStepObserverForTest = { name ->
            if (name == "pairing") {
                val vault = EnrollmentVault(context)
                late = EnrollmentTurn()
                assertNull(late!!.take { vault.ensureKey() && vault.store(ByteArray(12), ByteArray(48)) })
            }
        }
        try {
            assertEquals(emptyList<String>(), repo.clearPairing(routesDealtWith = true))
        } finally {
            repo.purgeStepObserverForTest = null
        }

        assertFalse("the late envelope stayed for the next account", EnrollmentVault(context).hasBlob())
        assertNull("the late enrollment can still store", late!!.take { true })
        assertFalse(EnrollmentVault(context).teardownReportPending())
        assertEquals("the next account can enroll", true, EnrollmentTurn().take { true })
    }

    private class Stopped : Error()

    private companion object {
        const val PAIRING_FILE = "push_pairing_secure"
    }

    /** Runs an unpair that ends the moment the pairing is gone, with an enrollment storing behind the purge. */
    private suspend fun unpairStoppedOnceThePairingIsGone() {
        val repo = PushRuntime.graph(context).repository
        repo.purgeStepObserverForTest = { name ->
            if (name == "pairing" || name == "pairingGone") {
                val vault = EnrollmentVault(context)
                EnrollmentTurn().take { vault.ensureKey() && vault.store(ByteArray(12), ByteArray(48)) }
            }
            if (name == "pairingGone") throw Stopped()
        }
        try {
            repo.clearPairing(keepContacts = true, routesDealtWith = true)
            org.junit.Assert.fail("the unpair was not stopped")
        } catch (_: Stopped) {
        } finally {
            repo.purgeStepObserverForTest = null
        }
        assertNull("the pairing is not gone, so this proves nothing", SecurePairingStore(context).pairing.value)
    }

    /** The process may die right after the pairing went: the next start then finds no key, and owes nothing. */
    @Test
    fun aStopOnceThePairingIsGoneLeavesNoKeyForTheNextStart(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = EnrollmentVault(context)
        EnrollmentKeyStore.newKeyPair()
        assertTrue(vault.ensureKey() && vault.store(ByteArray(12), ByteArray(48)))

        unpairStoppedOnceThePairingIsGone()

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse("a sealed envelope waits for the next account", EnrollmentVault(context).hasBlob())
        assertFalse("a vault key waits for the next account", ks.containsAlias(EnrollmentVault.ALIAS))
        assertFalse("an agreement key waits for the next account", ks.containsAlias(EnrollmentKeyStore.ALIAS))
        // A wipe would delete the contacts the person chose to keep.
        assertFalse("a clean unpair owes a wipe", SecurityWipe.wipeInterrupted(context))
    }

    /** The same stop when something was left: the mark is on disk before the pairing goes. */
    @Test
    fun aStopOnceThePairingIsGoneStillOwesWhatWasLeft(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val stuck = java.io.File(context.filesDir, EnrollmentVault.RECORD_FILE).apply { deleteRecursively(); mkdirs() }
        java.io.File(stuck, "held").writeText("x")
        try {
            unpairStoppedOnceThePairingIsGone()

            // From the file: this process would also remember a mark that never reached the disk.
            val file = java.io.File(context.dataDir, "shared_prefs/org.kysecurity.mail.wipe_state.xml")
            assertTrue("no wipe is owed after a restart", Regex("wipe_in_progress\"\\s+value=\"true\"").containsMatchIn(file.readText()))
        } finally {
            stuck.deleteRecursively()
            context.getSharedPreferences("org.kysecurity.mail.wipe_state", android.content.Context.MODE_PRIVATE)
                .edit().clear().commit()
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** Runs [body] while [name] can't be saved: its file is a directory with something in it, which no commit
     *  can replace. What the file held is back afterwards, also in memory, as after a restart. */
    private suspend fun whileUnsaveable(name: String, body: suspend () -> Unit) {
        val file = java.io.File(context.dataDir, "shared_prefs/$name.xml")
        val backup = java.io.File(file.path + ".bak")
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
            restart(name)
        }
    }

    /** Memory forgets what never reached the disk. */
    @Suppress("DEPRECATION")
    private fun restart(name: String) {
        java.io.File(context.dataDir, "shared_prefs/$name.xml").setLastModified(System.currentTimeMillis() - 60_000)
        context.getSharedPreferences(name, android.content.Context.MODE_MULTI_PROCESS).all
    }

    private fun enroll(): EnrollmentVault = EnrollmentVault(context).also {
        EnrollmentKeyStore.newKeyPair()
        assertTrue(it.ensureKey() && it.store(ByteArray(12), ByteArray(48)))
    }

    /** The unpair can't even be written down: then nothing of the account may go. */
    @Test
    fun anUnpairThatCannotBeSavedDestroysNothing(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = enroll()
        try {
            whileUnsaveable(PAIRING_FILE) {
                assertEquals(listOf("pairing"), repo.clearPairing(routesDealtWith = true))
                assertTrue("the unpair went on", repo.unpairDevice(PushRuntime.graph(context).deregisterClient) === UnpairOutcome.NotStarted)
                assertTrue("the key is gone", vault.hasBlob())
                assertEquals("the pairing can't be used any more", "sub", repo.pairingForAuthenticatedCall()?.subscriberId)
            }
            assertEquals("sub", SecurePairingStore(context).pairing.value?.subscriberId)
        } finally {
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** The key is gone and the pairing can't be removed: it must not come back without the key. */
    @Test
    fun aPairingThatStaysOnDiskIsNotUsedAgainAndGoesAtTheNextStart(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = enroll()
        val file = java.io.File(context.dataDir, "shared_prefs/$PAIRING_FILE.xml")
        val backup = java.io.File(file.path + ".bak")
        var held = ByteArray(0)
        repo.purgeStepObserverForTest = { name ->
            if (name == "pairing") {
                held = file.readBytes()
                backup.writeText("")
                file.delete(); file.mkdirs()
                java.io.File(file, "held").writeText("x")
            }
        }
        try {
            assertEquals(listOf("pairing"), repo.clearPairing(keepContacts = true, routesDealtWith = true))
        } finally {
            repo.purgeStepObserverForTest = null
            file.deleteRecursively()
            backup.delete()
            file.writeBytes(held)
            restart(PAIRING_FILE)
        }

        try {
            val store = SecurePairingStore(context)
            assertTrue("the pairing is not on disk, so this proves nothing", store.hasStoredPairing())
            assertNull("the old pairing came back without its key", store.pairing.value)
            assertNull(store.pairingSnapshot(null))
            assertEquals("the contacts' answer is lost", true, store.unfinishedLeaving())
            val refused = PushRuntime.graph(context).syncCoordinator.attemptPairing(pairing.copy(subscriberId = "other"))
            assertTrue((refused as NativeRegistrationResult.Error).wipeOwed)

            repo.finishLeaving()
            restart(PAIRING_FILE)
            assertFalse("the next start did not remove it", store.hasStoredPairing())
            assertNull(store.unfinishedLeaving())
            assertFalse(vault.hasBlob())
            assertFalse("a full wipe is owed", SecurityWipe.wipeInterrupted(context))
        } finally {
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** The same start after a stop between the key and the pairing. */
    @Test
    fun aStopBeforeThePairingIsGoneIsFinishedAtTheNextStart(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        enroll()
        repo.purgeStepObserverForTest = { name -> if (name == "pairing") throw Stopped() }
        try {
            repo.clearPairing(keepContacts = true, routesDealtWith = true)
            org.junit.Assert.fail("the unpair was not stopped")
        } catch (_: Stopped) {
        } finally {
            repo.purgeStepObserverForTest = null
        }
        restart(PAIRING_FILE)
        assertTrue(SecurePairingStore(context).hasStoredPairing())
        assertNull("the old pairing came back without its key", SecurePairingStore(context).pairing.value)

        repo.finishLeaving()
        assertFalse(SecurePairingStore(context).hasStoredPairing())
        // The next pairing is an ordinary one.
        repo.savePairing(pairing)
        assertEquals("sub", SecurePairingStore(context).pairing.value?.subscriberId)
        repo.clearPairing(routesDealtWith = true)
    }

    /** Not saved, nobody would send it after a restart: it is sent at once, to the account it belongs to. */
    @Test
    fun aRemovalThatCannotBeMarkedIsReportedAtOnce(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val sent = mutableListOf<Pair<String, EnrollmentReport>>()
        val transport = AndroidEnrollmentTransport(context) { to, report ->
            sent += to.subscriberId to report
            EnrollmentCallResult.Ok
        }
        try {
            val turn = EnrollmentTurn()
            transport.reportRemoval(turn)
            assertEquals("marked, so the worker sends it", 0, sent.size)
            // As the worker leaves it: a mark that is on disk already needs no write, so none could fail.
            assertTrue(EnrollmentVault(context).clearTeardownReport())

            whileUnsaveable(EnrollmentVault.ACK_PREFS_FILE) {
                assertFalse("the mark can be saved, so this proves nothing", EnrollmentVault(context).markTeardownReport())
                transport.reportRemoval(turn)
                assertEquals(listOf("sub" to EnrollmentReport.NotEnrolled), sent)
            }

            repo.clearPairing(routesDealtWith = true)
            whileUnsaveable(EnrollmentVault.ACK_PREFS_FILE) { transport.reportRemoval(turn) }
            assertEquals("sent for an account that was left", 1, sent.size)
        } finally {
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** "Not enrolled" once more after a removal, but never when the account itself was left. */
    @Test
    fun aRemovalIsMarkedAgainOnlyWhileTheAccountStays(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        val transport = AndroidEnrollmentTransport(context)
        val vault = EnrollmentVault(context)
        repo.savePairing(pairing)
        try {
            val turn = EnrollmentTurn()
            EnrollmentTeardown.destroy(context)
            vault.clearTeardownReport()
            transport.reportRemoval(turn)
            assertTrue(vault.teardownReportPending())

            repo.clearPairing(routesDealtWith = true)
            transport.reportRemoval(turn)
            assertFalse(vault.teardownReportPending())
        } finally {
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** From then on a push has to prove whose it is. If that can't be written down, nothing goes yet. */
    @Test
    fun anUnpairThatCannotNoteThatAnAccountWasHereRemovesNothing(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = enroll()
        val name = "org.kysecurity.mail.wipe_state"
        context.getSharedPreferences(name, android.content.Context.MODE_PRIVATE).edit().clear().putBoolean("there", true).commit()
        try {
            whileUnsaveable(name) {
                assertEquals(listOf("pushTransport"), repo.clearPairing(routesDealtWith = true))
                assertTrue("the key is gone", vault.hasBlob())
                assertEquals("sub", repo.state.first().pairing?.subscriberId)
            }
        } finally {
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** What is left can't be written down, so the pairing must keep naming whose it is. */
    @Test
    fun anUnpairThatCannotRecordWhatItLeftKeepsThePairing(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val stuck = java.io.File(context.filesDir, EnrollmentVault.RECORD_FILE).apply { deleteRecursively(); mkdirs() }
        java.io.File(stuck, "held").writeText("x")
        // Loaded first; then its file is a directory with something in it, which no commit can replace.
        val prefs = context.getSharedPreferences("org.kysecurity.mail.wipe_state", android.content.Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val file = java.io.File(context.dataDir, "shared_prefs/org.kysecurity.mail.wipe_state.xml")
        val backup = java.io.File(file.path + ".bak")
        // Once the unpair is under way: it notes in the same file that an account was here, before anything goes.
        repo.purgeStepObserverForTest = { step ->
            if (step != "leaving" && !file.isDirectory) {
                backup.writeText("")
                file.delete(); file.mkdirs()
                java.io.File(file, "held").writeText("x")
            }
        }
        try {
            assertEquals(listOf("enrollment", "wipeMarker"), repo.clearPairing(routesDealtWith = true))
            assertFalse("the marker can be written, so this proves nothing", SecurityWipe.markOwed(context))
            assertFalse("a mark that is only in memory counts as written", SecurityWipe.markOwed(context))
            assertEquals("sub", repo.state.first().pairing?.subscriberId)
        } finally {
            repo.purgeStepObserverForTest = null
            stuck.deleteRecursively()
            file.deleteRecursively()
            backup.delete()
            prefs.edit().clear().commit()
            repo.clearPairing(routesDealtWith = true)
        }
    }

    /** The pairing goes even when the envelope did not, so what is left must be remembered: a wipe is
     *  owed, and no account is paired before it ran. */
    @Test
    fun anEnvelopeThatSurvivesTheUnpairOwesAWipe(): Unit = runBlocking {
        val graph = PushRuntime.graph(context)
        graph.repository.savePairing(pairing)
        // A directory with something in it cannot be deleted as the record file.
        val stuck = java.io.File(context.filesDir, EnrollmentVault.RECORD_FILE).apply { deleteRecursively(); mkdirs() }
        java.io.File(stuck, "held").writeText("x")
        try {
            val residue = graph.repository.clearPairing(routesDealtWith = true)

            assertEquals(listOf("enrollment"), residue)
            assertNull(graph.repository.state.first().pairing)
            assertTrue(SecurityWipe.wipeInterrupted(context))
            val refused = graph.syncCoordinator.attemptPairing(pairing.copy(subscriberId = "other"))
            assertTrue((refused as NativeRegistrationResult.Error).wipeOwed)
        } finally {
            stuck.deleteRecursively()
            context.getSharedPreferences("org.kysecurity.mail.wipe_state", android.content.Context.MODE_PRIVATE)
                .edit().clear().commit()
        }
    }

    /** The teardown marker asks the worker to tell the server "not enrolled". With the pairing
     *  gone there is no device row to correct, and a marker that survived would be sent for the
     *  next pairing's device row, making the server forget a delivery it holds for that device. */
    @Test
    fun clearingThePairingDropsTheTeardownMarker(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = EnrollmentVault(context)
        vault.ensureKey()
        vault.store(ByteArray(12), ByteArray(48))

        repo.clearPairing(routesDealtWith = true)

        assertFalse("teardown marker survived the unpair", vault.teardownReportPending())
    }
}
