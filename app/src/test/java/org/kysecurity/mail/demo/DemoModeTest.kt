package org.kysecurity.mail.demo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.mail.MailAction
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import java.net.URI

class DemoModeTest {
    @Test
    fun demoRefusesToActivateWhenPairedAndUsesUnresolvableOrigin() {
        assertTrue(DemoMode.canActivate(hasRealPairing = false))
        assertFalse(DemoMode.canActivate(hasRealPairing = true))
        assertTrue(URI(DemoMode.DEMO_ORIGIN).host.endsWith(".invalid"))
    }

    @Test
    fun demoMailSourceServesAllScreensOffline() {
        val source = DemoMailSource()

        val inbox = source.fetchInbox("INBOX", 50) as MailOutcome.Success
        assertTrue(inbox.value.messages.size >= 3)
        assertTrue(inbox.value.messages.any { it.pgpEncrypted })

        val folders = source.listFolders(null) as MailOutcome.Success
        assertTrue(folders.value.folders.any { it.path == "INBOX" })
        assertTrue(folders.value.folders.any { it.path == "Sent" })
        assertTrue(folders.value.folders.any { it.path == "Drafts" })

        val body = source.fetchMessageBody("demo-1", "INBOX") as MailOutcome.Success
        assertTrue(body.value.html.isNotBlank())

        val attachments = source.listAttachments("demo-1", "INBOX") as MailOutcome.Success
        assertEquals(1, attachments.value.size)

        val scheduled = source.listScheduled() as MailOutcome.Success
        assertTrue(scheduled.value.isNotEmpty())

        val search = source.searchMail("design", "INBOX", 20) as MailOutcome.Success
        assertTrue(search.value.isNotEmpty())

        val sent = source.sendMail(MailDraft(to = "alex.rivera@example.invalid", subject = "Hi", body = "Test")) as MailOutcome.Success
        assertTrue(sent.value.sentSaved)

        val action = source.performAction(MailAction.READ, listOf("demo-1"), "INBOX") as MailOutcome.Success
        assertEquals(1, action.value.processed)
    }
}
