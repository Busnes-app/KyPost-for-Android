package org.kysecurity.mail.security

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.TestListenableWorkerBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The abandoned-wipe guard on the paths with no screen; LockedActivity only covers Activities. */
@RunWith(AndroidJUnit4::class)
class AbandonedWipeBlocksBackgroundWorkTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun wipeStatePrefs() =
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE)

    /** Keys mirror SecurityWipe's private constants; each test's precondition catches a rename. */
    private fun markAbandoned() {
        wipeStatePrefs().edit()
            .putBoolean("wipe_in_progress", true)
            .putBoolean("wipe_abandoned", true)
            .putStringSet("wipe_failed_steps", setOf("sharedPrefs"))
            .commit()
    }

    @get:Rule
    val workManager = org.kysecurity.mail.FakeWorkManager()

    @Before
    fun setUp() {
        wipeStatePrefs().edit().clear().commit()
    }

    @After
    fun tearDown() {
        wipeStatePrefs().edit().clear().commit()
    }

    @Test
    fun theGuardIsOffUntilAWipeIsOwed() {
        assertFalse(
            "a clean install must not be treated as blocked",
            SecurityWipe.wipeOwed(context),
        )

        // An interrupted-but-still-resumable wipe is NOT the terminal state. Conflating them would
        // brick the app on the ordinary case the resume exists to handle. Background work waits for both.
        wipeStatePrefs().edit().putBoolean("wipe_in_progress", true).commit()
        assertTrue("work must not run beside an unfinished wipe", SecurityWipe.wipeOwed(context))
        assertEquals("a resumable wipe must not trip the terminal block", null, SecurityWipe.abandonedWipe(context))

        markAbandoned()
        assertTrue(
            "an abandoned wipe must trip the terminal block",
            SecurityWipe.wipeOwed(context),
        )
    }

    /** Cancels rather than skips: the periodic work is already enqueued and must not fire again. */
    @Test
    fun pullWorker_cancelsItselfInsteadOfPolling(): Unit = runBlocking {
        org.kysecurity.mail.push.PullScheduler.ensurePeriodic(context)
        assertTrue(
            "precondition: the periodic pull is enqueued",
            uniqueWorkIsLive("kypost_pull_periodic"),
        )
        markAbandoned()
        assertTrue("precondition: the guard is armed", SecurityWipe.wipeOwed(context))

        val result = TestListenableWorkerBuilder<org.kysecurity.mail.push.PullWorker>(context)
            .build()
            .doWork()

        assertEquals(androidx.work.ListenableWorker.Result.success(), result)
        assertFalse(
            "the periodic pull must be cancelled, not left to fire again in 15 minutes",
            uniqueWorkIsLive("kypost_pull_periodic"),
        )
    }

    /** The contacts provider is outside the sandbox, where no sandbox deletion reaches. */
    @Test
    fun deviceContactSyncWorker_cancelsItselfInsteadOfWritingContacts(): Unit = runBlocking {
        markAbandoned()
        assertTrue("precondition: the guard is armed", SecurityWipe.wipeOwed(context))

        val result =
            TestListenableWorkerBuilder<org.kysecurity.mail.contacts.device.DeviceContactSyncWorker>(context)
                .build()
                .doWork()

        assertEquals(androidx.work.ListenableWorker.Result.success(), result)
        assertFalse(
            "the periodic contact sync must be cancelled",
            uniqueWorkIsLive("kypost_device_contact_sync_periodic"),
        )
    }

    /** Reporting this device's key material to the server is a claim the app has no business
     *  making on a device it failed to erase. */
    @Test
    fun enrollmentStateWorker_reportsNothing(): Unit = runBlocking {
        markAbandoned()
        assertTrue("precondition: the guard is armed", SecurityWipe.wipeOwed(context))

        val result =
            TestListenableWorkerBuilder<org.kysecurity.mail.pgp.EnrollmentStateWorker>(context)
                .build()
                .doWork()

        assertEquals(androidx.work.ListenableWorker.Result.success(), result)
    }

    /** At a cold start the erase may still be running. No worker may open the database, or make its key, beside it. */
    @Test
    fun workWaitsForTheStartAndThenLeavesAnUnfinishedEraseAlone(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        SecurityWipe.reopenStartupVerdictForTest()
        try {
            AppRestart.invalidateGraphs()
            context.deleteDatabase(org.kysecurity.mail.data.DATABASE_NAME)
            val workers = listOf(
                TestListenableWorkerBuilder<org.kysecurity.mail.push.PullWorker>(context).build(),
                TestListenableWorkerBuilder<org.kysecurity.mail.contacts.device.DeviceContactSyncWorker>(context).build(),
                TestListenableWorkerBuilder<org.kysecurity.mail.pgp.EnrollmentStateWorker>(context).build(),
            ).map { worker -> async(Dispatchers.IO) { worker.doWork() } }
            delay(500)
            assertTrue("did not wait", workers.none { it.isCompleted })

            assertTrue(SecurityWipe.markOwed(context))
            SecurityWipe.startupVerdict.complete(null)

            assertEquals(List(3) { androidx.work.ListenableWorker.Result.success() }, workers.awaitAll())
            assertFalse(context.getDatabasePath(org.kysecurity.mail.data.DATABASE_NAME).exists())
        } finally {
            SecurityWipe.startupVerdict.complete(null)
        }
    }

    private fun uniqueWorkIsLive(name: String): Boolean =
        WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork(name).get()
            .any { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING }
}
