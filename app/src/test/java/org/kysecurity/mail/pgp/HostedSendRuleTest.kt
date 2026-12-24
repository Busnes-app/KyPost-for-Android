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
    fun anEntryThatIsNoAddressStopsTheSend() {
        for (encrypting in listOf(true, false)) {
            assertEquals(HostedSendStep.BAD_ADDRESS, step(HostedCheck.NotAddresses(out), encrypting, named = setOf("out@far.example")))
        }
    }

    @Test
    fun someoneWithAKeyNeverGetsAReadableCopy() {
        for (check in listOf(known(must = key), known(must = key, readable = out))) {
            assertEquals(HostedSendStep.ENCRYPT, step(check, named = setOf("key@here.example", "out@far.example")))
            assertEquals(HostedSendStep.WEBMAIL, step(check, canEncrypt = false))
            // Encrypt is on, but the server would do it.
            assertEquals(HostedSendStep.WEBMAIL, step(check, encrypting = true, canEncrypt = false))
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

    /** Outside, but with a key: readable only because Encrypt is off, and that is said too. */
    @Test
    fun aReadableCopyIsNamedAlsoForSomeoneWithAKey() {
        val check = HostedCheck.Known(emptyList(), emptyList(), emptyList(), withKey = out)
        assertEquals(HostedSendStep.NAME_READABLE, step(check))
        assertEquals(HostedSendStep.GO, step(check, named = setOf("out@far.example")))
        assertEquals(HostedSendStep.GO, step(check, encrypting = true))
    }

    /** The server's word is not needed for whoever is on our own mail domain or the account's. */
    @Test
    fun nobodyOnAKnownDomainGetsAReadableCopyWhateverTheServerSays() {
        val answer = RecipientKeyResult.Success(
            keyless = listOf("a@Own.example", "Bob <b@own.example>", "c@sub.own.example", "d@own.example.far.example", "e@notown.example"),
            outsideWithKey = listOf("k@own.example", "k@far.example"),
        )
        assertEquals(
            HostedCheck.Known(
                mustEncrypt = listOf("k@own.example"),
                refused = listOf("a@Own.example", "Bob <b@own.example>"),
                readable = listOf("c@sub.own.example", "d@own.example.far.example", "e@notown.example"),
                withKey = listOf("k@far.example"),
            ),
            hostedCheckOf(answer, setOf("own.example")),
        )
    }

    @Test
    fun aKnownReasonStopsTheSendLikeAnUnknownOne() {
        for (check in listOf(HostedCheck.LookupLimit, HostedCheck.TooMany)) for (encrypting in listOf(true, false)) {
            assertEquals(HostedSendStep.STOP_UNKNOWN, step(check, encrypting, named = setOf("out@far.example")))
        }
    }

    /** A calendar answer by mail is readable, so nobody on this server may get it, with a key or without. */
    @Test
    fun aReadableReplyGoesToNobodyOnThisServer() {
        assertEquals(ReadableReply.ALLOWED, readableReply(HostedCheck.NotHosted))
        assertEquals(ReadableReply.ALLOWED, readableReply(known(readable = out)))
        assertEquals(ReadableReply.ALLOWED, readableReply(HostedCheck.Known(emptyList(), emptyList(), emptyList(), withKey = out)))
        assertEquals(ReadableReply.ON_THIS_SERVER, readableReply(known(must = key)))
        assertEquals(ReadableReply.ON_THIS_SERVER, readableReply(known(refused = none)))
        assertEquals(ReadableReply.NO_ADDRESS, readableReply(HostedCheck.NotAddresses(out)))
        for (check in listOf(HostedCheck.Unknown, HostedCheck.LookupLimit, HostedCheck.TooMany)) {
            assertEquals(ReadableReply.UNKNOWN, readableReply(check))
        }
    }
}
