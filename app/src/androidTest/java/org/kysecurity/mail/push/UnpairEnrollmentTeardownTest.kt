package org.kysecurity.mail.push

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.kysecurity.mail.pgp.EnrollmentKeyStore
import org.kysecurity.mail.pgp.EnrollmentTurn
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.security.SecurityWipe
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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

    @Test
    fun clearingThePairingDestroysTheEnrollment(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val vault = EnrollmentVault(context)
        EnrollmentKeyStore.newKeyPair()
        vault.ensureKey()
        vault.store(ByteArray(12), ByteArray(48))

        repo.clearPairing()

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse("agreement key survived the unpair", ks.containsAlias(EnrollmentKeyStore.ALIAS))
        assertFalse("vault key survived the unpair", ks.containsAlias(EnrollmentVault.ALIAS))
        assertFalse("sealed envelope survived the unpair", EnrollmentVault(context).hasBlob())
    }

    /** The outgoing pairing is readable until the purge is over, so an enrollment can begin behind it. */
    @Test
    fun anEnrollmentBegunBehindThePurgeLeavesNothing(): Unit = runBlocking {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        var late: EnrollmentTurn? = null
        repo.purgeStepObserverForTest = { name ->
            if (name == "pairing") {
                val vault = EnrollmentVault(context)
                late = EnrollmentTurn()
                assertTrue(late!!.take { vault.ensureKey() && vault.store(ByteArray(12), ByteArray(48)) } == true)
            }
        }
        try {
            assertEquals(emptyList<String>(), repo.clearPairing())
        } finally {
            repo.purgeStepObserverForTest = null
        }

        assertFalse("the late envelope stayed for the next account", EnrollmentVault(context).hasBlob())
        assertNull("the late enrollment can still store", late!!.take { true })
        assertFalse(EnrollmentVault(context).teardownReportPending())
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
            val residue = graph.repository.clearPairing()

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

        repo.clearPairing()

        assertFalse("teardown marker survived the unpair", vault.teardownReportPending())
    }
}
