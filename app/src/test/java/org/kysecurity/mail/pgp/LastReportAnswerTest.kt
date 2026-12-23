package org.kysecurity.mail.pgp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** How long one answer to a state report stands before the server is asked again. */
class LastReportAnswerTest {
    private var now = 1_000_000L
    private val last = LastReportAnswer { now }
    private val held = EnrollmentReport.Keyring(materialGeneration = 2L, fingerprint = "A".repeat(40), envelopeVersion = 5)

    @Test
    fun anAnswerStandsForAWhileAndAFailureOnlyBriefly() {
        assertFalse("never asked", last.isRecent("phone", held))
        for ((result, stands) in listOf(
            EnrollmentCallResult.Ok to LastReportAnswer.ANSWER_RECENT_MS,
            EnrollmentCallResult.Conflict(3L) to LastReportAnswer.ANSWER_RECENT_MS,
            EnrollmentCallResult.Failed("timeout") to LastReportAnswer.FAILURE_RECENT_MS,
        )) {
            last.remember("phone", held, result)
            now += stands - 1
            assertTrue("$result", last.isRecent("phone", held))
            now += 1
            assertFalse("$result", last.isRecent("phone", held))
        }
    }

    @Test
    fun itIsOnlyAboutThatDeviceAndThatReport() {
        last.remember("phone", held, EnrollmentCallResult.RateLimited(60L))
        assertFalse(last.isRecent("another pairing", held))
        assertNull(last.notBefore("another pairing"))
        assertFalse(last.isRecent("phone", held.copy(materialGeneration = 3L)))
    }

    @Test
    fun theServersWaitIsKept() {
        last.remember("phone", held, EnrollmentCallResult.RateLimited(1_800L))
        now += 1_799_001L
        assertEquals(1L, last.notBefore("phone"))
        now += 999L
        assertNull(last.notBefore("phone"))

        for (without in listOf(EnrollmentCallResult.RateLimited(null), EnrollmentCallResult.RateLimited(-5L), EnrollmentCallResult.Ok)) {
            last.remember("phone", held, without)
            assertNull("$without", last.notBefore("phone"))
        }
        last.remember("phone", held, EnrollmentCallResult.RateLimited(Long.MAX_VALUE))
        assertEquals("a day at most", LastReportAnswer.MAX_RETRY_AFTER_S, last.notBefore("phone"))
    }
}
