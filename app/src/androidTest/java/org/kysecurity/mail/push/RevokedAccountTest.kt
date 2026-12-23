package org.kysecurity.mail.push

import android.net.Uri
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
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.security.EphemeralAttachmentBytes
import org.kysecurity.mail.security.PausedActivity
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

    @Test
    fun aCredentialReplacedMeanwhileKeepsEverything() = runBlocking {
        graph.endRevokedAccount(pairing.copy(deviceSecret = "secret-0"))

        assertEquals(pairing, graph.securePairingStore.pairing.value)
        assertEquals(listOf("u"), contacts.allUids())
    }

    /** The phone can't write down that the account is ending: it stays, hidden, until it can. */
    @Test
    fun anAccountThatCannotBeRemovedYetStaysPausedAndGoesLater() = runBlocking {
        val file = java.io.File(context.dataDir, "shared_prefs/push_pairing_secure.xml")
        val backup = java.io.File(file.path + ".bak")
        ActivityScenario.launch(PausedActivity::class.java).use { screen ->
            // No commit can replace a directory with something in it.
            val held = file.readBytes()
            backup.writeText("")
            file.delete()
            file.mkdirs()
            java.io.File(file, "held").writeText("x")
            try {
                graph.endRevokedAccount(pairing)
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()

                assertEquals("sub-1", graph.securePairingStore.pairing.value?.subscriberId)
                assertEquals(listOf("u"), contacts.allUids())
                assertTrue("the account is open again", graph.access.isPaused)
                assertEquals(PauseReason.REVOKED, graph.access.state.value.pause)
                assertEquals("the screen was closed as if removed", Lifecycle.State.RESUMED, screen.state)
            } finally {
                file.deleteRecursively()
                backup.delete()
                file.writeBytes(held)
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
        assertANewPairingIsOpen(next)
    }

    /** Stopped once the unpair was written down: hidden at the start, then finished without the server. */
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

            next.repository.finishLeaving()
            assertANewPairingIsOpen(next)
        }
    }
}
