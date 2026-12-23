package org.kysecurity.mail.push

import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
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
        graph.securePairingStore.savePairing(pairing, gateEnabled = false)
        graph.securePairingStore.saveAccess(AccessState(pause = PauseReason.REVOKED))
        contacts.upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
    }

    @After
    fun clear() = runBlocking {
        graph.securePairingStore.clearPairing()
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
}
