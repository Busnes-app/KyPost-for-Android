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

    @Test
    fun renamingDemoFolderMovesItsMessagesAndPreservesParentPath() {
        val source = DemoMailSource()

        val before = source.fetchInbox("Receipts", 50) as MailOutcome.Success
        assertTrue(before.value.messages.isNotEmpty())
        val receiptId = before.value.messages.first().id

        source.renameFolder("Receipts", "Invoices")
        val renamed = source.fetchInbox("Invoices", 50) as MailOutcome.Success
        assertEquals(listOf(receiptId), renamed.value.messages.map { it.id })
        val oldFolder = source.fetchInbox("Receipts", 50) as MailOutcome.Success
        assertTrue(oldFolder.value.messages.isEmpty())

        source.createFolder("Invoices", "2026")
        val childrenBeforeRename = (source.listFolders("Invoices") as MailOutcome.Success).value.folders.map { it.path }
        assertEquals(listOf("Invoices/2026"), childrenBeforeRename)
        val rootFolders = (source.listFolders(null) as MailOutcome.Success).value.folders.map { it.path }
        assertTrue("Invoices" in rootFolders)
        assertFalse("Invoices/2026" in rootFolders)

        source.performAction(MailAction.MOVE, listOf(receiptId), "Invoices", targetMailbox = "Invoices/2026")
        source.renameFolder("Invoices/2026", "FY26")
        val nested = source.fetchInbox("Invoices/FY26", 50) as MailOutcome.Success
        assertEquals(listOf(receiptId), nested.value.messages.map { it.id })
        val childrenAfterRename = (source.listFolders("Invoices") as MailOutcome.Success).value.folders.map { it.path }
        assertEquals(listOf("Invoices/FY26"), childrenAfterRename)
        assertFalse("Invoices/2026" in childrenAfterRename)

        source.createFolder("Invoices/FY26", "Q1")
        assertEquals(
            listOf("Invoices/FY26/Q1"),
            (source.listFolders("Invoices/FY26") as MailOutcome.Success).value.folders.map { it.path },
        )
        assertEquals(
            listOf("Invoices/FY26"),
            (source.listFolders("Invoices") as MailOutcome.Success).value.folders.map { it.path },
        )
    }
}
