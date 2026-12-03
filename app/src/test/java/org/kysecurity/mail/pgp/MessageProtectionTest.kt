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
        assertEquals(
            MessageProtection.ARRIVAL,
            classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = false),
        )
        // Arrival marker takes precedence even if verified were true.
        assertEquals(
            MessageProtection.ARRIVAL,
            classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = true),
        )
    }

    @Test
    fun unsignedOrdinaryMimeStaysUnknownAndVerifiedClassifiesAsSender() {
        val raw = (
            "Content-Type: text/plain; charset=utf-8\r\n" +
                "Subject: Secret\r\n" +
                "\r\n" +
                "End-to-end body\r\n"
            ).toByteArray(Charsets.UTF_8)
        val parsed = requireNotNull(PgpMimeReader.read(raw))
        // Unsigned ciphertext proves only encryption to this device, never sender-side origin.
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = false))
        assertEquals(
            MessageProtection.SENDER,
            classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = true),
        )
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
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = false))
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = true))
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
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = false))
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = true))
    }

    @Test
    fun nestedArrivalMarkerDoesNotOverrideVerifiedRoot() {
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
        assertNull(classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = false))
        assertEquals(
            MessageProtection.SENDER,
            classifyMessageProtection(parsed.rootContentType, parsed.hasRootFromHeader, verified = true),
        )
    }

    @Test
    fun badgeResourceMatchesProtectionState() {
        assertEquals(
            R.string.email_pgp_badge_encrypted_on_arrival,
            pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, MessageProtection.ARRIVAL),
        )
        assertEquals(
            R.string.email_pgp_badge_encrypted_by_sender,
            pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, MessageProtection.SENDER),
        )
        assertEquals(
            R.string.email_pgp_badge_encrypted,
            pgpEncryptionBadgeOf(PgpMessageState.CLIENT_PROTECTED, null),
        )
        assertEquals(
            R.string.email_pgp_badge_decrypt_failed,
            pgpEncryptionBadgeOf(PgpMessageState.DECRYPT_FAILED, MessageProtection.SENDER),
        )
        assertNull(pgpEncryptionBadgeOf(PgpMessageState.NONE, MessageProtection.SENDER))
    }
}
