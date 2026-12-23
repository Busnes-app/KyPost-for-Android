package org.kysecurity.mail.pgp

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.work.Configuration
import androidx.work.WorkManager
import androidx.work.testing.WorkManagerTestInitHelper
import androidx.work.ListenableWorker
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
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
import java.util.concurrent.CountDownLatch

@RunWith(AndroidJUnit4::class)
class EnrollmentStateWorkerTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    fun initWorkManager() {
        // An executor that never runs anything. The point of this test is what was *enqueued*;
        // letting the real worker run would make a live, credentialed network call from a test.
        WorkManagerTestInitHelper.initializeTestWorkManager(
            context,
            Configuration.Builder().setExecutor { }.build(),
        )
        EnrollmentVault(context).destroy()
    }

    @After
    fun noEnrollmentStays() {
        EnrollmentVault(context).destroy()
    }

    /** WorkManager stores input data in plaintext on disk, so the request must carry nothing. */
    @Test
    fun theRequestCarriesNoInputData() {
        assertEquals(0, EnrollmentStateWorker.buildRequest().workSpec.input.size())
    }

    /** Unique work, so a burst of teardowns cannot pile up a queue of reports that each spend
     *  device-auth budget to say the same thing. */
    @Test
    fun enqueueLeavesExactlyOneRequestUnderTheUniqueName() {
        EnrollmentStateWorker.enqueue(context)

        val infos = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork(EnrollmentStateWorker.UNIQUE_NAME).get()

        assertEquals(1, infos.size)
    }

    /** As KyPost-Server does it: "not enrolled" forgets the delivery, and only a delivery can be confirmed.
     *  It takes encrypted mail from this device while [enrolled], and refuses it otherwise. */
    private class Server(var hold: CompletableDeferred<Unit>? = null) {
        var delivered = true
        var enrolled = true
        val heard = mutableListOf<EnrollmentReport>()
        var answer: EnrollmentCallResult = EnrollmentCallResult.Ok

        suspend fun take(report: EnrollmentReport): EnrollmentCallResult {
            hold?.await()
            heard += report
            if (answer != EnrollmentCallResult.Ok) return answer
            if (report == EnrollmentReport.NotEnrolled) delivered = false
            enrolled = delivered && report != EnrollmentReport.NotEnrolled
            return if (enrolled || report == EnrollmentReport.NotEnrolled) EnrollmentCallResult.Ok else EnrollmentCallResult.Conflict
        }

        /** The browser, once the person has typed the code. */
        fun deliver() {
            delivered = true
            enrolled = false
        }
    }

    private suspend fun workerRun(server: Server) =
        EnrollmentStateWorker.reportNow(context, 0, account = { pairing }) { _, report -> server.take(report) }

    /** "Remove from this device" deletes the record and the key that sealed it. */
    @Test
    fun aRemovalIsReported() = paired { server, _ ->
        enroll(ack)
        assertTrue(EnrollmentTeardown.destroy(context).isEmpty())
        assertEquals(ListenableWorker.Result.success(), workerRun(server))
        assertEquals(listOf<EnrollmentReport>(EnrollmentReport.NotEnrolled), server.heard)
        assertFalse(EnrollmentVault(context).teardownReportPending())
    }

    /** The removal's report is still on its way when encrypted mail is set up again. */
    @Test
    fun aSetupWaitsForTheRemovalReportAndEndsEnrolled() = paired { server, transport ->
        val vault = EnrollmentVault(context)
        assertTrue(vault.markTeardownReport())
        val onItsWay = CompletableDeferred<Unit>()
        server.hold = onItsWay
        val run = launch(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { workerRun(server) }
        val begun = async(Dispatchers.IO) { transport.beginSetup() }
        delay(300)
        assertFalse("set up while the older report can still arrive", begun.isCompleted)
        onItsWay.complete(Unit)
        run.join()
        assertEquals(EnrollmentCallResult.Ok, begun.await())
        assertFalse("told, so nothing is owed", vault.teardownReportPending())

        server.deliver()
        // The app comes back from the browser and is unlocked, which runs the worker.
        assertTrue(vault.markTeardownReport())
        assertEquals(ListenableWorker.Result.retry(), workerRun(server))
        enroll(ack)
        assertEquals(EnrollmentCallResult.Ok, transport.report(ack))
        transport.endSetup()
        assertEquals(ListenableWorker.Result.success(), workerRun(server))
        assertTrue("encrypted mail is refused", server.enrolled)
    }

    /** A run that was replaced still has its request out. */
    @Test
    fun aSetupWaitsForARunThatWasReplaced() = paired { server, transport ->
        assertTrue(EnrollmentVault(context).markTeardownReport())
        val sending = CountDownLatch(1)
        val answered = CountDownLatch(1)
        val run = launch(Dispatchers.IO) {
            EnrollmentStateWorker.reportNow(context, 0, account = { pairing }) { _, report ->
                withContext(Dispatchers.IO) { sending.countDown(); answered.await() } // as OkHttp's execute()
                server.take(report)
            }
        }
        val begun = try {
            withContext(Dispatchers.IO) { sending.await() }
            run.cancel()
            async(Dispatchers.IO) { transport.beginSetup() }.also {
                delay(300)
                assertFalse(it.isCompleted)
            }
        } finally {
            answered.countDown() // or a failure above would hang here
        }
        assertEquals(EnrollmentCallResult.Ok, begun.await())
        transport.endSetup()
    }

    @Test
    fun aSetupDoesNotBeginUntilTheServerHasAnswered() = paired { server, transport ->
        val vault = EnrollmentVault(context)
        assertTrue(vault.markTeardownReport())
        server.answer = EnrollmentCallResult.Failed("no network")
        assertTrue(transport.beginSetup() is EnrollmentCallResult.Failed)
        assertTrue("forgotten", vault.teardownReportPending())

        server.answer = EnrollmentCallResult.Ok
        assertEquals("the worker must not wait for a setup that never began", ListenableWorker.Result.success(), workerRun(server))
        assertFalse(vault.teardownReportPending())
    }

    /** Setting it up again over a key that works must not take that key's enrollment away. */
    @Test
    fun aSetupOverAWorkingKeyReportsNothing() = paired { server, transport ->
        enroll(ack)
        assertEquals(EnrollmentCallResult.Ok, transport.beginSetup())
        transport.endSetup()
        assertTrue(server.heard.isEmpty() && server.enrolled)
    }

    /** The screen closes while the setup is about to begin. */
    @Test
    fun aSetupThatWasGivenUpHoldsNothingBack() = paired { server, transport ->
        assertTrue(EnrollmentVault(context).markTeardownReport())
        val answer = CompletableDeferred<Unit>()
        server.hold = answer
        val begun = launch(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { transport.beginSetup() }
        begun.cancel()
        transport.endSetup()
        answer.complete(Unit)
        begun.join()
        assertFalse(RemovalReports.setupRunning())
    }

    private val ack = EnrollmentReport.Keyring(3, "A".repeat(40), ENVELOPE_VERSION_HPKE_KEYRING)

    private val pairing = PairingData(
        subscriberId = "sub", serverUrl = "https://127.0.0.1:1",
        registrationUrl = "https://127.0.0.1:1/register", pairingToken = "token",
        deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    private fun paired(test: suspend CoroutineScope.(Server, AndroidEnrollmentTransport) -> Unit): Unit = runBlocking {
        org.kysecurity.mail.security.SecurityWipe.startupVerdict.await()
        PushRuntime.invalidate()
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        val server = Server()
        val transport = AndroidEnrollmentTransport(context) { _, report -> server.take(report) }
        try {
            withTimeout(20_000) { test(server, transport) }
        } finally {
            transport.endSetup()
            repo.clearPairing()
        }
    }

    private fun enroll(ack: EnrollmentReport.Keyring) = EnrollmentVault(context).let {
        assertTrue(it.ensureKey() && it.store(ByteArray(12), ByteArray(48), VaultRecordKind.KEYRING) && it.storeKeyringAck(ack))
    }
}
