package org.kysecurity.mail.push

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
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
}
