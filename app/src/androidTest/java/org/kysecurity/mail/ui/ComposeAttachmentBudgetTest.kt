package org.kysecurity.mail.ui

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.MemoryBudget

/** Two picks in flight at once each saw the whole budget, so together they could exceed it. */
@RunWith(AndroidJUnit4::class)
class ComposeAttachmentBudgetTest {

    @Test
    fun concurrentPicksCannotTogetherExceedTheBudget() {
        val testContext = InstrumentationRegistry.getInstrumentation().context
        // Each fits alone; the two together do not.
        val size = (MemoryBudget.OUTBOUND_ATTACHMENT_BYTES / 2 + 1024 * 1024).toInt()
        val first = TestForeignAttachmentProvider.zeroesUri(testContext, "kypost-budget-a.bin", size)
        val second = TestForeignAttachmentProvider.zeroesUri(testContext, "kypost-budget-b.bin", size)
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            val jobs = mutableListOf<Job>()
            // Both started in one main-thread turn, as two picker results arriving together.
            scenario.onActivity {
                jobs += it.addAttachmentsForTest(listOf(first))
                jobs += it.addAttachmentsForTest(listOf(second))
            }
            runBlocking { jobs.joinAll() }

            scenario.onActivity {
                val held = it.attachmentBytesForTest()
                assertTrue("held $held bytes", held <= MemoryBudget.OUTBOUND_ATTACHMENT_BYTES)
                assertEquals(size.toLong(), held)
            }
        }
    }
}
