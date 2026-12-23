package org.kysecurity.mail.pgp

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.security.SecurityWipe

/** What the server's answer to a state report leaves on the device: a note that its keys are newer. */
@RunWith(AndroidJUnit4::class)
class NewerKeysReportTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val vault = EnrollmentVault(context)
    private val held = EnrollmentReport.Keyring(materialGeneration = 2L, fingerprint = "A".repeat(40), envelopeVersion = 5)
    private val newer = EnrollmentCallResult.Conflict(materialGeneration = 3L)

    @Before
    fun enrolled() {
        runBlocking { withTimeout(30_000) { SecurityWipe.startupVerdict.await() } }
        PushRuntime.invalidate()
        val pairing = PairingData(
            subscriberId = "sub", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
            pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
        )
        runBlocking { PushRuntime.graph(context).securePairingStore.savePairing(pairing, gateEnabled = false) }
        store()
    }

    @After
    fun clean() {
        vault.destroy()
        vault.clearTeardownReport()
        runBlocking { PushRuntime.graph(context).securePairingStore.clearPairing() }
        PushRuntime.invalidate()
    }

    private fun store(ack: EnrollmentReport.Keyring = held) {
        assertTrue("the emulator needs a secure lock screen", vault.ensureKey())
        assertTrue(vault.store(ByteArray(12) { 7 }, ByteArray(48) { 9 }, VaultRecordKind.KEYRING))
        assertTrue(vault.storeKeyringAck(ack))
    }

    private fun report(answer: () -> EnrollmentCallResult): EnrollmentReport? = runBlocking {
        var sent: EnrollmentReport? = null
        reportEnrollmentState(context) { sent = it; answer() }
        sent
    }

    @Test
    fun aNewerGenerationIsNotedUntilTheServerConfirmsWhatIsHere() {
        assertEquals(held, report { newer })
        assertTrue(EnrollmentVault(context).keysChanged())
        assertTrue("known already: the server is not asked again", runBlocking { accountKeysChanged(context) })

        report { EnrollmentCallResult.Failed("timeout") }
        assertTrue("no answer changes nothing", vault.keysChanged())

        report { EnrollmentCallResult.Ok }
        assertFalse(vault.keysChanged())
    }

    @Test
    fun anAnswerThatComesAfterTheAccountWasLeftIsNotKept() {
        report { runBlocking { EnrollmentTurn.whileLeaving { } }; newer }
        assertFalse(vault.keysChanged())
    }

    @Test
    fun anAnswerAboutARecordReplacedMeanwhileIsNotKept() {
        report { store(held.copy(materialGeneration = 3L, fingerprint = "B".repeat(40))); EnrollmentCallResult.Conflict(4L) }
        assertFalse(vault.keysChanged())
    }
}
