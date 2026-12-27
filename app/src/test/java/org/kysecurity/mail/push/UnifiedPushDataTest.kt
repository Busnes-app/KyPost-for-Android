package org.kysecurity.mail.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The messages are what KyPost-Server's UnifiedPushSender sends, decrypted. */
class UnifiedPushDataTest {
    private fun route(text: String) = IncomingPushRouter.route(unifiedPushData(text))

    @Test
    fun mailFromTheServerIsRead() {
        val mail = (route(MAIL) as IncomingPush.Mail).payload
        assertEquals("INBOX:42", mail.messageId)
        assertEquals("\"Bob & Co\" <bob@example.com>", mail.senderName)
        assertEquals("Hello", mail.emailSubject)
        assertEquals(listOf("Work", "Bills"), mail.keywords)
    }

    @Test
    fun mailWithoutAPreviewIsRead() {
        val mail = route("""{"body":"You have a new email.","data":{"messageId":"INBOX:42","url":"/read"},"title":"KyPost"}""")
        assertEquals("INBOX:42", (mail as IncomingPush.Mail).payload.messageId)
    }

    @Test
    fun aSignInRequestFromTheServerIsRead() {
        val request = (route(SIGN_IN) as IncomingPush.Mfa).payload
        assertEquals("c-1", request.challengeId)
        assertEquals("42", request.matchDigits)
    }

    @Test
    fun theTestButtonIsRecognised() {
        assertEquals(IncomingPush.Test, route("""{"body":"Test","data":{"url":"/config?tab=notifications"},"title":"KyPost"}"""))
    }

    @Test
    fun theFieldsAloneAreRead() {
        assertEquals("m1", (route("""{"messageId":"m1","senderName":"Bob"}""") as IncomingPush.Mail).payload.messageId)
    }

    @Test
    fun nothingLongerThanAWebPushMessageIsRead() {
        val mail = """{"messageId":"m1"}"""
        assertEquals("m1", (route(mail.padEnd(4096)) as IncomingPush.Mail).payload.messageId)
        assertNull(route(mail.padEnd(4097)))
        assertNull(route("[".repeat(4096)))
    }

    @Test
    fun nothingElseIsRead() {
        for (text in listOf("", "no JSON", "[]", "null", "{}", """{"title":"KyPost","body":"Test"}""", """{"data":"m1"}""",
            """{"messageId":{"a":"b"}}""", """{"body":"Test","data":{"url":"/read"},"title":"KyPost"}""")) {
            assertNull(text, route(text))
        }
    }

    private companion object {
        const val MAIL = """{"body":"Hello","data":{"Keywords":"Work,Bills","body":"Hello","emailSubject":"Hello","messageId":"INBOX:42","sender":"\"Bob \u0026 Co\" \u003cbob@example.com\u003e","senderName":"\"Bob \u0026 Co\" \u003cbob@example.com\u003e","subject":"Hello","title":"\"Bob \u0026 Co\" \u003cbob@example.com\u003e","url":"/read"},"title":"\"Bob \u0026 Co\" \u003cbob@example.com\u003e"}"""
        const val SIGN_IN = """{"body":"Tap to approve or deny a sign-in to your account.","data":{"challengeId":"c-1","decoyDigits":"17,83","ipAddress":"203.0.113.7","issuedAt":"1750000000000","matchDigits":"42","type":"mfa_challenge","userAgent":"Firefox on Linux"},"title":"Approve sign-in"}"""
    }
}
