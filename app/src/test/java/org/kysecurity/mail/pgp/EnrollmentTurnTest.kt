package org.kysecurity.mail.pgp

import kotlinx.coroutines.runBlocking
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

    /** The account's pairing is readable until it is gone, so a turn taken meanwhile must not count,
     *  neither then nor afterwards. Leaving can fail: the next enrollment must work all the same. */
    @Test fun noTurnBeginsOrGoesOnWhileAnAccountIsLeft() = runBlocking {
        for (fails in listOf(false, true)) {
            val before = EnrollmentTurn()
            lateinit var during: EnrollmentTurn
            val left = runCatching {
                EnrollmentTurn.whileLeaving {
                    assertNull("begun before", before.take { "written" })
                    during = EnrollmentTurn()
                    assertFalse(during.isCurrent())
                    assertNull("begun meanwhile", during.take { "written" })
                    assertNull("the account is being left", during.ifAccountStays { "said" })
                    if (fails) error("the purge failed")
                }
            }
            assertEquals(fails, left.isFailure)
            assertNull(before.take { "written" })
            assertNull(during.take { "written" })
            assertEquals("open again", "written", EnrollmentTurn().take { "written" })
        }
    }

    @Test fun onlyTheRemovalOfAKeyLeavesTheAccount() {
        val turn = EnrollmentTurn()
        EnrollmentTurn.erase { }
        assertEquals("said", turn.ifAccountStays { "said" })
        ProcessState.advanceGeneration()
        assertNull(turn.ifAccountStays { "said" })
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
