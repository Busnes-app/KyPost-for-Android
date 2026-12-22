package org.kysecurity.mail.pgp

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.ProcessState
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class EnrollmentTurnTest {

    @After fun clearHeldKey() = EnrollmentSession.clear()

    @Test fun anEndedTurnWritesNothing() {
        for (leave in listOf<() -> Unit>({ EnrollmentTurn.erase { } }, { ProcessState.advanceGeneration() })) {
            val turn = EnrollmentTurn()
            assertEquals("written", turn.take { "written" })
            leave()
            assertFalse(turn.isCurrent())
            assertNull(turn.take { "written" })
            assertFalse(turn.hold { error("must not hold") })
            assertTrue("the next enrollment is not affected", EnrollmentTurn().isCurrent())
        }
    }

    /** Only the last step minds a lock: before it, a held key may come and go. */
    @Test fun aLockEndsTheLastStepOnly() {
        val turn = EnrollmentTurn()
        val last = turn.lastStep()
        EnrollmentSession.clear()
        assertNull(last.take { "written" })
        assertEquals("written", turn.take { "written" })
        assertTrue(turn.lastStep().hold { EnrollmentSession.put("KEY".toCharArray()) })
        assertTrue(EnrollmentSession.isHeld())
    }

    /** An erase that starts during a write waits for it, so it erases what was written. */
    @Test fun eraseWaitsForAWriteInProgress() {
        val order = java.util.Collections.synchronizedList(mutableListOf<String>())
        val writing = CountDownLatch(1)
        val erased = CountDownLatch(1)
        val writer = thread {
            EnrollmentTurn().take {
                writing.countDown()
                erased.await(300, TimeUnit.MILLISECONDS)
                order += "written"
            }
        }
        writing.await()
        EnrollmentTurn.erase { order += "erased"; erased.countDown() }
        writer.join()
        assertEquals(listOf("written", "erased"), order)
    }
}
