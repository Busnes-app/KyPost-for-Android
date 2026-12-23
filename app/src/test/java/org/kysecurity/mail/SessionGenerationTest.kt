package org.kysecurity.mail

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import kotlin.concurrent.thread

/** A token captured before a session boundary must read as expired from the moment the reset begins. */
class SessionGenerationTest {

    /** resetAll seals the process-wide draft cache; only take() unseals it. Left sealed, a later
     *  test class's save() silently does nothing. */
    @After
    fun unsealTheDraftCache() {
        ComposeDraftCache.take()
    }

    @Test
    fun aTokenIsCurrentUntilTheNextReset() {
        val token = ProcessState.generation()
        assertTrue(ProcessState.isCurrent(token))

        ProcessState.resetAll()

        assertFalse(ProcessState.isCurrent(token))
        assertTrue(ProcessState.isCurrent(ProcessState.generation()))
    }

    /** A teardown advances first and resets holders later; a token must be stale from the first. */
    @Test
    fun advancingExpiresATokenBeforeAnyReset() {
        val token = ProcessState.generation()

        ProcessState.advanceGeneration()

        assertFalse(ProcessState.isCurrent(token))
    }

    /** A teardown can't end the session between the check and what the check allowed. */
    @Test
    fun aSessionEndsOnlyAfterAStepThatItAllowed() {
        val token = ProcessState.generation()
        var ending: Thread? = null

        val still = ProcessState.whileCurrent(token) {
            ending = thread { ProcessState.advanceGeneration() }
            while (ending!!.state != Thread.State.BLOCKED && ending!!.isAlive) Thread.sleep(1)
            ProcessState.isCurrent(token)
        }

        assertEquals("the session ended during the step", true, still)
        ending!!.join()
        assertFalse(ProcessState.isCurrent(token))
        assertNull(ProcessState.whileCurrent(token) { fail("the session is over") })
    }

    /** Holders run after the bump, so a callback racing the reset already sees its token expired. */
    @Test
    fun theGenerationAdvancesBeforeAnyHolderIsReset() {
        val before = ProcessState.generation()
        var seenDuringReset = before
        ProcessState.register(
            object : ProcessScopedState {
                override fun resetForNewSession() {
                    seenDuringReset = ProcessState.generation()
                }
            },
        )

        ProcessState.resetAll()

        assertEquals(before + 1, seenDuringReset)
    }
}
