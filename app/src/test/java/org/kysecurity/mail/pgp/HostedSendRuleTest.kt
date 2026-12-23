package org.kysecurity.mail.pgp

import org.junit.Assert.assertEquals
import org.junit.Test

class HostedSendRuleTest {
    private val key = listOf("key@here.example")
    private val none = listOf("none@here.example")
    private val out = listOf("Out@far.example")

    private fun step(
        check: HostedCheck,
        encrypting: Boolean = false,
        canEncrypt: Boolean = true,
        named: Set<String> = emptySet(),
    ) = hostedSendStep(check, encrypting, canEncrypt, named)

    private fun known(must: List<String> = emptyList(), refused: List<String> = emptyList(), readable: List<String> = emptyList()) =
        HostedCheck.Known(must, refused, readable)

    @Test
    fun aSelfHostedServerChangesNothing() = assertEquals(HostedSendStep.GO, step(HostedCheck.NotHosted))

    @Test
    fun whatCannotBeToldStopsTheSend() {
        for (encrypting in listOf(true, false)) {
            assertEquals(HostedSendStep.STOP_UNKNOWN, step(HostedCheck.Unknown, encrypting))
        }
    }

    @Test
    fun someoneWithAKeyNeverGetsAReadableCopy() {
        for (check in listOf(known(must = key), known(must = key, readable = out))) {
            assertEquals(HostedSendStep.ENCRYPT, step(check, named = setOf("key@here.example", "out@far.example")))
            assertEquals(HostedSendStep.WEBMAIL, step(check, canEncrypt = false))
            // Mixed: encrypting, the sender itself stops at whoever has no key.
            assertEquals(HostedSendStep.GO, step(check, encrypting = true))
        }
    }

    @Test
    fun nothingGoesToAnAddressHereWithoutAKey() {
        for (encrypting in listOf(true, false)) {
            val check = known(must = key, refused = none, readable = out)
            assertEquals(HostedSendStep.NO_KEY, step(check, encrypting, named = setOf("none@here.example", "out@far.example")))
        }
    }

    @Test
    fun aReadableCopyIsNamedFirst() {
        assertEquals(HostedSendStep.NAME_READABLE, step(known(readable = out)))
        assertEquals(HostedSendStep.GO, step(known(readable = out), named = setOf("out@far.example")))
        assertEquals(HostedSendStep.NAME_READABLE, step(known(readable = out + "more@far.example"), named = setOf("out@far.example")))
    }
}
