package org.kysecurity.mail.demo

import okhttp3.Call
import org.kysecurity.mail.Email
import org.kysecurity.mail.data.EmailEntity
import org.kysecurity.mail.demo.DemoMode.toDemoEntity
import org.kysecurity.mail.mail.AttachmentInfo
import org.kysecurity.mail.mail.CalendarAnswer
import org.kysecurity.mail.mail.ClientEncryptedDraft
import org.kysecurity.mail.mail.ClientEncryptedMessage
import org.kysecurity.mail.mail.Conversation
import org.kysecurity.mail.mail.DownloadedAttachment
import org.kysecurity.mail.mail.FolderInfo
import org.kysecurity.mail.mail.FolderListResult
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.MailAction
import org.kysecurity.mail.mail.MailActionOutcome
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailFetchResult
import org.kysecurity.mail.mail.MailMessageBody
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailPage
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.mail.MailSource
import org.kysecurity.mail.mail.Rsvp
import org.kysecurity.mail.mail.splitRecipients
import org.kysecurity.mail.mail.ScheduledSend
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/**
 * In-memory [MailSource] for offline demo mode. Never touches the network or disk.
 */
class DemoMailSource : MailSource {
    private val lock = Any()
    private val emails = DemoMode.sampleEmails().toMutableList()
    private val folders = DemoMode.sampleFolders().toMutableList()
    private val scheduled = DemoMode.sampleScheduled().toMutableList()
    private var conversations = true
    private val nextId = AtomicInteger(100)

    internal fun allFolders(): List<String> = synchronized(lock) {
        folders.map { it.path }
    }

    internal fun entitiesForFolder(folder: String): List<EmailEntity> = synchronized(lock) {
        emails.filter { it.folder.equals(folder, ignoreCase = true) }.map { it.toDemoEntity() }
    }

    override fun fetchInbox(mailbox: String, limit: Int, forceFullResync: Boolean): MailOutcome<MailFetchResult> {
        val list = synchronized(lock) {
            emails.filter { it.folder.equals(mailbox, ignoreCase = true) }.take(limit)
        }
        return MailOutcome.Success(
            MailFetchResult(
                tabs = listOf("Primary", "Work", "Updates"),
                messages = list,
                isDelta = false,
                isFullWindow = true,
                checkpoint = null,
            ),
        )
    }

    override fun fetchOlder(mailbox: String, limit: Int, before: String): MailOutcome<MailPage> =
        MailOutcome.Success(MailPage(messages = emptyList(), hasMore = false, nextBefore = null))

    override fun listFolders(parent: String?): MailOutcome<FolderListResult> {
        val cleanParent = parent?.trim()?.trimEnd('/').orEmpty()
        val list = synchronized(lock) {
            if (cleanParent.isEmpty()) {
                folders.filter { '/' !in it.path }
            } else {
                val prefix = "$cleanParent/"
                folders.filter { info ->
                    info.path.startsWith(prefix) && '/' !in info.path.substring(prefix.length)
                }
            }
        }
        return MailOutcome.Success(FolderListResult(parent = cleanParent, folders = list))
    }

    override fun searchMail(query: String, mailbox: String, limit: Int): MailOutcome<List<Email>> {
        val needle = query.trim().lowercase()
        val matches = synchronized(lock) {
            emails.filter { email ->
                (mailbox.isBlank() || email.folder.equals(mailbox, ignoreCase = true)) &&
                    (needle.isEmpty() ||
                        email.subject.lowercase().contains(needle) ||
                        email.sender.lowercase().contains(needle) ||
                        email.preview.lowercase().contains(needle))
            }.take(limit)
        }
        return MailOutcome.Success(matches)
    }

    override fun createFolder(parent: String, name: String): MailOutcome<Unit> {
        val path = if (parent.isBlank()) name.trim() else "$parent/${name.trim()}"
        if (path.isBlank()) return MailOutcome.BadRequest("Folder name is required")
        synchronized(lock) {
            if (folders.none { it.path.equals(path, ignoreCase = true) }) {
                folders.add(FolderInfo(path = path, deletable = true, special = null))
            }
        }
        return MailOutcome.Success(Unit)
    }

    override fun renameFolder(folder: String, name: String): MailOutcome<Unit> {
        val clean = name.trim()
        if (clean.isBlank()) return MailOutcome.BadRequest("Folder name is required")
        synchronized(lock) {
            val idx = folders.indexOfFirst { it.path == folder && it.deletable }
            if (idx < 0) return MailOutcome.Success(Unit)
            val oldPath = folders[idx].path
            val slash = oldPath.lastIndexOf('/')
            val newPath = if (slash >= 0) "${oldPath.substring(0, slash + 1)}$clean" else clean
            val prefix = "$oldPath/"
            for (i in folders.indices) {
                val existing = folders[i].path
                when {
                    existing == oldPath -> folders[i] = folders[i].copy(path = newPath)
                    existing.startsWith(prefix) ->
                        folders[i] = folders[i].copy(path = "$newPath/${existing.substring(prefix.length)}")
                }
            }
            for (i in emails.indices) {
                val existing = emails[i].folder
                when {
                    existing.equals(oldPath, ignoreCase = true) -> emails[i] = emails[i].copy(folder = newPath)
                    existing.startsWith(prefix, ignoreCase = true) ->
                        emails[i] = emails[i].copy(folder = "$newPath/${existing.substring(prefix.length)}")
                }
            }
        }
        return MailOutcome.Success(Unit)
    }

    override fun deleteFolder(folder: String): MailOutcome<Unit> {
        synchronized(lock) {
            val target = folders.firstOrNull { it.path == folder && it.deletable } ?: return MailOutcome.Success(Unit)
            val oldPath = target.path
            val parent = oldPath.substringBeforeLast('/', "INBOX")
            folders.removeAll { it.path == oldPath && it.deletable }
            for (i in emails.indices) {
                if (emails[i].folder.equals(oldPath, ignoreCase = true)) {
                    emails[i] = emails[i].copy(folder = parent)
                }
            }
        }
        return MailOutcome.Success(Unit)
    }

    override fun performAction(
        action: MailAction,
        messageIds: List<String>,
        mailbox: String,
        targetMailbox: String?,
        account: MailAccount?,
        wakeAt: Instant?,
    ): MailOutcome<MailActionOutcome> {
        val idSet = messageIds.toSet()
        synchronized(lock) {
            when (action) {
                MailAction.READ -> updateMatching(idSet, mailbox) { it.copy(status = "read") }
                MailAction.UNREAD -> updateMatching(idSet, mailbox) { it.copy(status = "unread") }
                MailAction.ARCHIVE -> updateMatching(idSet, mailbox) { it.copy(folder = "Archive") }
                MailAction.DELETE -> {
                    if (mailbox.equals("Trash", ignoreCase = true)) {
                        emails.removeAll { it.id in idSet && it.folder.equals(mailbox, ignoreCase = true) }
                    } else {
                        updateMatching(idSet, mailbox) { it.copy(folder = "Trash") }
                    }
                }
                MailAction.MOVE -> {
                    val dest = targetMailbox ?: "Archive"
                    updateMatching(idSet, mailbox) { it.copy(folder = dest) }
                }
                MailAction.SPAM -> updateMatching(idSet, mailbox) { it.copy(folder = "Trash") }
                MailAction.SNOOZE -> updateMatching(idSet, mailbox) { it.copy(wokenAt = wakeAt?.toString()) }
            }
        }
        return MailOutcome.Success(MailActionOutcome(processed = messageIds.size, failed = emptyList()))
    }

    override fun saveDraft(draft: MailDraft, onCall: (Call) -> Unit): MailOutcome<Unit> {
        synchronized(lock) {
            emails.add(
                0,
                Email(
                    id = "demo-${nextId.incrementAndGet()}",
                    subject = draft.subject.ifBlank { "(No subject)" },
                    sender = DemoMode.DEMO_ADDRESS,
                    preview = draft.body.replace(Regex("<[^>]+>"), " ").trim().take(120),
                    folder = "Drafts",
                    sentTo = draft.to,
                    cc = draft.cc,
                    bcc = draft.bcc,
                    body = draft.body,
                    bodyMode = draft.mode,
                    status = "read",
                    atUtc = Instant.now().toString(),
                ),
            )
        }
        return MailOutcome.Success(Unit)
    }

    override fun saveClientEncryptedDraft(draft: ClientEncryptedDraft, onCall: (Call) -> Unit): MailOutcome<Unit> =
        MailOutcome.Success(Unit)

    override fun currentAccount(): MailAccount = DemoMode.demoAccount()

    override fun sendMail(draft: MailDraft, account: MailAccount?, onCall: (Call) -> Unit): MailOutcome<MailSendOutcome> {
        synchronized(lock) {
            if (draft.sendAt != null) {
                scheduled.add(
                    0,
                    ScheduledSend(
                        id = "demo-sched-${nextId.incrementAndGet()}",
                        status = "scheduled",
                        reason = "",
                        sendAt = draft.sendAt,
                        subject = draft.subject.ifBlank { "(No subject)" },
                        to = splitRecipients(draft.to),
                    ),
                )
                return MailOutcome.Success(MailSendOutcome(sentSaved = false, warning = "", scheduledAt = draft.sendAt))
            }
            emails.add(
                0,
                Email(
                    id = "demo-${nextId.incrementAndGet()}",
                    subject = draft.subject.ifBlank { "(No subject)" },
                    sender = DemoMode.DEMO_ADDRESS,
                    preview = draft.body.replace(Regex("<[^>]+>"), " ").trim().take(120),
                    folder = "Sent",
                    sentTo = draft.to,
                    cc = draft.cc,
                    bcc = draft.bcc,
                    body = draft.body,
                    bodyMode = draft.mode,
                    status = "read",
                    atUtc = Instant.now().toString(),
                ),
            )
        }
        return MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
    }

    override fun listScheduled(): MailOutcome<List<ScheduledSend>> = synchronized(lock) {
        MailOutcome.Success(scheduled.toList())
    }

    override fun fetchConversations(mailbox: String, limit: Int): MailOutcome<List<Conversation>> =
        MailOutcome.Success(emptyList())

    override fun conversationsEnabled(): MailOutcome<Boolean> = MailOutcome.Success(conversations)

    override fun setConversationsEnabled(enabled: Boolean): MailOutcome<Boolean> {
        conversations = enabled
        return MailOutcome.Success(enabled)
    }

    override fun ownAddresses(): MailOutcome<org.kysecurity.mail.mail.OwnAddresses> =
        MailOutcome.Success(org.kysecurity.mail.mail.OwnAddresses(listOf(DemoMode.DEMO_ADDRESS)))

    override fun cancelScheduled(id: String): MailOutcome<String> {
        synchronized(lock) {
            scheduled.removeAll { it.id == id }
        }
        return MailOutcome.Success("")
    }

    override fun sendClientEncrypted(message: ClientEncryptedMessage, onCall: (Call) -> Unit): MailOutcome<MailSendOutcome> =
        MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))

    override fun fetchMessageBody(messageId: String, folder: String): MailOutcome<MailMessageBody> {
        val email = synchronized(lock) {
            emails.firstOrNull { it.id == messageId && it.folder.equals(folder, ignoreCase = true) }
                ?: emails.firstOrNull { it.id == messageId }
        } ?: return MailOutcome.BadRequest("Message not found")
        return MailOutcome.Success(
            MailMessageBody(
                html = email.body ?: email.preview,
                bodyMode = email.bodyMode.ifBlank { "html" },
                toAddresses = splitRecipients(email.sentTo),
                ccAddresses = splitRecipients(email.cc),
                deliveredTo = listOf(DemoMode.DEMO_ADDRESS),
            ),
        )
    }

    override fun listAttachments(messageId: String, folder: String): MailOutcome<List<AttachmentInfo>> {
        val has = synchronized(lock) {
            emails.firstOrNull { it.id == messageId }?.hasAttachments == true
        }
        val list = if (has) {
            listOf(AttachmentInfo(index = 0, name = "welcome-notes.txt", mimeType = "text/plain", size = 128))
        } else {
            emptyList()
        }
        return MailOutcome.Success(list)
    }

    override fun downloadAttachment(messageId: String, folder: String, index: Int): MailOutcome<DownloadedAttachment> =
        MailOutcome.Success(
            DownloadedAttachment(
                name = "welcome-notes.txt",
                mimeType = "text/plain",
                bytes = "Sample offline demo attachment.\n".toByteArray(Charsets.UTF_8),
            ),
        )

    override fun answerInvite(
        messageId: String,
        folder: String,
        index: Int,
        answer: Rsvp,
        account: MailAccount?,
    ): CalendarAnswer = CalendarAnswer.Answered

    private fun updateMatching(ids: Set<String>, mailbox: String, transform: (Email) -> Email) {
        for (i in emails.indices) {
            val item = emails[i]
            if (item.id in ids && item.folder.equals(mailbox, ignoreCase = true)) {
                emails[i] = transform(item)
            }
        }
    }
}
