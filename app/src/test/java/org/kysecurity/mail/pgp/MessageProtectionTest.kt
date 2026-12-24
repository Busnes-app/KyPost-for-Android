package org.kysecurity.mail.pgp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.kysecurity.mail.R

/** Protection classification on locally decrypted root MIME headers. */
class MessageProtectionTest {

    @Test
    fun arrivalMarkerOnStoredWrapperClassifiesAsArrival() {
        val raw = (
            "Content-Type: multipart/mixed; protected-headers=\"v1\"; x-kypost-seal=\"arrival-v1\"; boundary=\"pgpmail-abc123\"\r\n" +
                "Subject: Arrival sealed\r\n" +
                "\r\n" +
                "--pgpmail-abc123\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "\r\n" +
                "Hello\r\n" +
                "--pgpmail-abc123--\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        assertEquals(MessageProtection.ARRIVAL, classifyMessageProtection(parsed.rootContentType))
    }

    @Test
    fun ordinaryMimeStaysUnknownRatherThanClaimingSenderOrigin() {
        val raw = (
            "Content-Type: text/plain; charset=utf-8\r\n" +
                "Subject: Secret\r\n" +
                "\r\n" +
                "Body\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        assertNull(classifyMessageProtection(parsed.rootContentType))
    }

    @Test
    fun legacyStoredWrapperWithoutMarkerStaysUnknown() {
        val raw = (
            "Content-Type: multipart/mixed; protected-headers=\"v1\"; boundary=\"pgpmail-legacy1\"\r\n" +
                "Subject: Older seal\r\n" +
                "\r\n" +
                "--pgpmail-legacy1\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "\r\n" +
                "Hello\r\n" +
                "--pgpmail-legacy1--\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        assertNull(classifyMessageProtection(parsed.rootContentType))
    }

    @Test
    fun intactRfc5322WithFromHeaderStaysUnknown() {
        val raw = (
            "From: Alice <alice@example.test>\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "Subject: Forwarded\r\n" +
                "\r\n" +
                "Body\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        assertNull(classifyMessageProtection(parsed.rootContentType))
    }

    @Test
    fun nestedArrivalMarkerDoesNotClassifyRootAsArrival() {
        val raw = (
            "Content-Type: multipart/mixed; boundary=\"outer-bound\"\r\n" +
                "\r\n" +
                "--outer-bound\r\n" +
                "Content-Type: multipart/mixed; protected-headers=\"v1\"; x-kypost-seal=\"arrival-v1\"; boundary=\"pgpmail-nested\"\r\n" +
                "\r\n" +
                "--pgpmail-nested\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "\r\n" +
                "Nested body\r\n" +
                "--pgpmail-nested--\r\n" +
                "--outer-bound--\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        assertNull(classifyMessageProtection(parsed.rootContentType))
    }

    @Test
    fun badgeResourceMatchesProtectionState() {
        assertEquals(
            R.string.email_pgp_badge_encrypted_on_arrival,
            pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, MessageProtection.ARRIVAL),
        )
        assertEquals(
            R.string.email_pgp_badge_encrypted,
            pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, null),
        )
        assertEquals(
            R.string.email_pgp_badge_decrypt_failed,
            pgpEncryptionBadgeOf(PgpMessageState.DECRYPT_FAILED, MessageProtection.ARRIVAL),
        )
        assertNull(pgpEncryptionBadgeOf(PgpMessageState.NONE, MessageProtection.ARRIVAL))
    }

    private fun copies(encrypted: String?, readable: String?): SentCopies? {
        val headers = listOfNotNull(encrypted?.let { "X-KyPost-Encrypted-Recipients: $it\r\n" }, readable?.let { "X-KyPost-Readable-Recipients: $it\r\n" })
        val raw = headers.joinToString("") + "Content-Type: text/plain; charset=utf-8\r\n\r\nBody\r\n"
        return requireNotNull(PgpMimeReader.read(raw.toByteArray(Charsets.UTF_8))).sentCopies
    }

    private fun badge(copies: SentCopies?, protection: MessageProtection? = null) =
        pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, protection, copies)

    @Test
    fun aRecordedReadableCopyDecidesTheLabelInWhateverFormItIsWritten() {
        for ((list, shown) in mapOf(
            "b@y.test" to listOf("b@y.test"),
            "<b@y.test>" to listOf("b@y.test"),
            "Bob <b@y.test>, c@y.test" to listOf("b@y.test", "c@y.test"),
            "\"Smith, Bob\" <b@y.test>, <c@y.test>" to listOf("b@y.test", "c@y.test"),
        )) {
            val alone = requireNotNull(copies(null, list))
            assertEquals(CopyRecipients(any = true, shown = shown, hidden = false), alone.readable)
            assertEquals(R.string.email_pgp_badge_not_end_to_end, badge(alone))
            assertEquals(R.string.email_pgp_badge_partly_encrypted, badge(copies("a@x.test", list), MessageProtection.ARRIVAL))
            assertEquals(R.string.email_pgp_badge_partly_encrypted, badge(copies(list, "a@x.test")))
        }
    }

    @Test
    fun whatIsNoAddressIsNeverShownAndStillCounts() {
        for (list in listOf("Call this number now, https://evil.test", "<>", ",", "a b@y.test", "x\u202e@y.test")) {
            val both = requireNotNull(copies(list, list))
            assertEquals(emptyList<String>(), both.readable.shown + both.encrypted.shown)
            assertEquals(R.string.email_pgp_badge_partly_encrypted, badge(both))
            assertEquals(R.string.email_pgp_badge_not_end_to_end, badge(copies(null, list)))
        }
        val some = requireNotNull(copies(null, "Smith, Bob <b@y.test>")).readable
        assertEquals(CopyRecipients(any = true, shown = listOf("b@y.test"), hidden = true), some)
    }

    @Test
    fun aSentCopyWithoutAReadableOneKeepsItsLabel() {
        assertNull(copies("a@x.test, b@y.test", null))
        assertNull(copies("a@x.test", " "))
        assertEquals(R.string.email_pgp_badge_encrypted, badge(null))
    }
}
