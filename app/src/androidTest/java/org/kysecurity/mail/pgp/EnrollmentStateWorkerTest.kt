package org.kysecurity.mail.pgp

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.work.Configuration
import androidx.work.WorkManager
import androidx.work.testing.WorkManagerTestInitHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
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

    /** An older "not enrolled" may reach the server after the new setup's own report. */
    @Test
    fun aKeyStoredDuringARemovalReportIsReportedAfterIt() {
        runBlocking {
            assertEquals(EnrollmentCallResult.Ok, EnrollmentStateWorker.sendReport(context, EnrollmentReport.NotEnrolled) {
                enroll()
                assertEquals("before the older request has ended", 0, reportsWaiting())
                EnrollmentCallResult.Ok
            })
        }
        assertEquals(1, reportsWaiting())
    }

    /** The new setup's report replaces the older run, but its request goes on. */
    @Test
    fun aReplacedRunStillReportsAfterItsOwnRequest() {
        val sending = CountDownLatch(1)
        val answered = CountDownLatch(1)
        runBlocking {
            val run = launch(Dispatchers.IO) {
                EnrollmentStateWorker.sendReport(context, EnrollmentReport.NotEnrolled) {
                    sending.countDown()
                    answered.await()
                    kotlinx.coroutines.yield()
                    EnrollmentCallResult.Ok
                }
            }
            sending.await()
            enroll()
            run.cancel()
            assertEquals("before the older request has ended", 0, reportsWaiting())
            answered.countDown()
            run.join()
        }
        assertEquals(1, reportsWaiting())
    }

    @Test
    fun aRemovalThatIsStillTrueIsNotRepeated() {
        runBlocking { EnrollmentStateWorker.sendReport(context, EnrollmentReport.NotEnrolled) { EnrollmentCallResult.Ok } }
        assertEquals(0, reportsWaiting())
    }

    @Test
    fun anEnrolledReportIsNotRepeated() {
        enroll()
        runBlocking { EnrollmentStateWorker.sendReport(context, EnrollmentReport.Legacy) { EnrollmentCallResult.Ok } }
        assertEquals(0, reportsWaiting())
    }

    /** Reports that don't come from the worker go the same way. */
    @Test
    fun theTransportReportsAfterALateRemovalToo() {
        runBlocking {
            org.kysecurity.mail.security.SecurityWipe.startupVerdict.await()
            PushRuntime.invalidate()
            val repo = PushRuntime.graph(context).repository
            repo.savePairing(
                PairingData(
                    subscriberId = "sub", serverUrl = "https://127.0.0.1:1",
                    registrationUrl = "https://127.0.0.1:1/register", pairingToken = "token",
                    deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
                ),
            )
            try {
                AndroidEnrollmentTransport(context) { _, _ -> enroll(); EnrollmentCallResult.Ok }.report(EnrollmentReport.NotEnrolled)
                assertEquals(1, reportsWaiting())
            } finally {
                repo.clearPairing()
            }
        }
    }

    private fun enroll() = EnrollmentVault(context).let { assertTrue(it.ensureKey() && it.store(ByteArray(12), ByteArray(48))) }

    private fun reportsWaiting() = WorkManager.getInstance(context)
        .getWorkInfosForUniqueWork(EnrollmentStateWorker.UNIQUE_NAME).get().size
}
