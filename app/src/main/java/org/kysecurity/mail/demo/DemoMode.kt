package org.kysecurity.mail.demo

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.Email
import org.kysecurity.mail.ProcessScopedState
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.contacts.ContactsRuntime
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.EmailEntity
import org.kysecurity.mail.mail.FolderInfo
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.ScheduledSend
import org.kysecurity.mail.push.PushRuntime
import java.time.Instant

/**
 * Offline store-review demo mode for an unpaired install.
 *
 * Uses an in-memory Room database and an in-memory [DemoMailSource] so every screen works without
 * a server, disk writes, Keystore keys, or a pairing. Registered with [ProcessState] so any wipe,
 * purge, or real pairing clears it immediately.
 */
object DemoMode : ProcessScopedState {
    const val DEMO_ORIGIN = "https://mail.demo.invalid"
    const val DEMO_ADDRESS = "demo@example.invalid"

    @Volatile
    private var active: Boolean = false

    @Volatile
    private var mailSource: DemoMailSource? = null

    init {
        ProcessState.register(this)
    }

    fun isActive(): Boolean = active

    fun currentSource(): DemoMailSource = mailSource ?: DemoMailSource().also { mailSource = it }

    fun demoAccount(): MailAccount = MailAccount(subscriberId = "demo", serverUrl = DEMO_ORIGIN)

    /** Pure guard: demo mode is never active while a real pairing exists. */
    internal fun canActivate(hasRealPairing: Boolean): Boolean = !hasRealPairing

    /**
     * Enters offline demo mode on an unpaired install, switching the runtime graphs to an in-memory
     * database seeded with sample messages and contacts. Returns false if a real pairing exists.
     */
    fun enter(context: Context): Boolean {
        val appContext = context.applicationContext
        val paired = PushRuntime.graph(appContext).repository.pairingForAuthenticatedCall() != null
        if (!canActivate(paired)) return false

        // Close any existing graph before flipping into the in-memory database.
        MailRuntime.invalidate()
        ContactsRuntime.invalidate()
        DataRuntime.invalidate()

        val source = DemoMailSource()
        mailSource = source
        active = true

        val db = DataRuntime.graph(appContext).database
        runBlocking {
            source.allFolders().forEach { folder ->
                val rows = source.entitiesForFolder(folder)
                if (rows.isNotEmpty()) db.emailDao().replaceFolderSnapshot(folder, rows)
            }
            db.contactDao().upsertAll(sampleContacts())
        }
        return true
    }

    /** Exits demo mode and tears down the in-memory database and graphs cleanly. */
    fun exit(context: Context) {
        active = false
        mailSource = null
        MailRuntime.invalidate()
        ContactsRuntime.invalidate()
        DataRuntime.invalidate()
    }

    override fun resetForNewSession() {
        active = false
        mailSource = null
    }

    internal fun sampleFolders(): List<FolderInfo> = listOf(
        FolderInfo(path = "INBOX", deletable = false, special = "\\Inbox"),
        FolderInfo(path = "Sent", deletable = false, special = "\\Sent"),
        FolderInfo(path = "Drafts", deletable = false, special = "\\Drafts"),
        FolderInfo(path = "Archive", deletable = false, special = "\\Archive"),
        FolderInfo(path = "Trash", deletable = false, special = "\\Trash"),
        FolderInfo(path = "Receipts", deletable = true, special = null),
    )

    internal fun sampleScheduled(): List<ScheduledSend> = listOf(
        ScheduledSend(
            id = "demo-sched-1",
            status = "scheduled",
            reason = "",
            sendAt = Instant.now().plusSeconds(3600 * 6),
            subject = "Quarterly design review notes",
            to = listOf("alex.rivera@example.invalid"),
        ),
    )

    internal fun sampleEmails(): List<Email> = listOf(
        Email(
            id = "demo-1",
            subject = "Welcome to ${BuildConfig.BRAND_NAME}",
            sender = "Alex Rivera <alex.rivera@example.invalid>",
            preview = "Your offline demo inbox is ready with sample mail, folders, search, and contacts.",
            keywords = setOf("Primary"),
            folder = "INBOX",
            sentTo = DEMO_ADDRESS,
            body = "<p>Welcome to <strong>${BuildConfig.BRAND_NAME}</strong>.</p>" +
                "<p>This offline demo lets you explore every screen — inbox tabs, encrypted message reading, " +
                "compose with contact autocomplete, folders, scheduled mail, contacts, themes, and settings — " +
                "without connecting to a server.</p>" +
                "<p>When you are ready to sign in with your own account, open <strong>Settings → Exit demo</strong>.</p>",
            bodyMode = "html",
            label = "Primary",
            status = "unread",
            atUtc = "2026-12-04T15:30:00Z",
            hasAttachments = true,
            pgpEncrypted = true,
            pgpSigned = true,
            pgpVerified = true,
            pgpSignerFingerprint = "A1B2C3D4E5F60718293A4B5C6D7E8F9011223344",
        ),
        Email(
            id = "demo-2",
            subject = "Design checklist for Friday release",
            sender = "Sam Chen <sam.chen@example.invalid>",
            preview = "Attached the updated typography notes and tablet spacing review for the launch.",
            keywords = setOf("Work"),
            folder = "INBOX",
            sentTo = DEMO_ADDRESS,
            cc = "jordan.patel@example.invalid",
            body = "<p>Hi there,</p>" +
                "<p>Here are the final checks before Friday:</p>" +
                "<ul><li>Verify light and dark palettes on phone and tablet</li>" +
                "<li>Confirm keyboard spacing in Compose</li>" +
                "<li>Check contact autocomplete for team aliases</li></ul>" +
                "<p>— Sam</p>",
            bodyMode = "html",
            label = "Work",
            status = "unread",
            atUtc = "2026-12-04T13:15:00Z",
        ),
        Email(
            id = "demo-3",
            subject = "Monthly cloud storage summary",
            sender = "Billing Updates <updates@example.invalid>",
            preview = "Your November storage usage was 1.8 GB of 50 GB. No action needed.",
            keywords = setOf("Updates"),
            folder = "INBOX",
            sentTo = DEMO_ADDRESS,
            body = "<p>Your monthly usage summary is ready.</p><p>Current storage used: 1.8 GB of 50 GB.</p>",
            bodyMode = "html",
            label = "Updates",
            status = "read",
            atUtc = "2026-12-03T18:45:00Z",
        ),
        Email(
            id = "demo-4",
            subject = "Coffee catch-up next week?",
            sender = "Jordan Patel <jordan.patel@example.invalid>",
            preview = "Are you free Tuesday afternoon near the station? Would love to catch up.",
            keywords = setOf("Primary"),
            folder = "INBOX",
            sentTo = DEMO_ADDRESS,
            body = "<p>Hey! Are you free Tuesday afternoon around 3 PM? Would love to catch up over coffee.</p>",
            bodyMode = "html",
            label = "Primary",
            status = "read",
            atUtc = "2026-12-02T10:05:00Z",
        ),
        Email(
            id = "demo-5",
            subject = "Re: Design checklist for Friday release",
            sender = DEMO_ADDRESS,
            preview = "Looks good — I verified tablet layout and dark theme contrast this morning.",
            keywords = setOf("Work"),
            folder = "Sent",
            sentTo = "sam.chen@example.invalid",
            body = "<p>Looks good — I verified tablet layout and dark theme contrast this morning.</p>",
            bodyMode = "html",
            label = "Work",
            status = "read",
            atUtc = "2026-12-04T14:00:00Z",
        ),
        Email(
            id = "demo-6",
            subject = "Draft: Team offsite agenda",
            sender = DEMO_ADDRESS,
            preview = "1. Q1 roadmap review 2. Mobile polish sprint 3. Open Q&A",
            keywords = setOf("Work"),
            folder = "Drafts",
            sentTo = "alex.rivera@example.invalid",
            body = "<p>1. Q1 roadmap review<br>2. Mobile polish sprint<br>3. Open Q&amp;A</p>",
            bodyMode = "html",
            label = "Work",
            status = "read",
            atUtc = "2026-12-04T11:20:00Z",
        ),
        Email(
            id = "demo-7",
            subject = "Receipt #4092 — Books & stationery",
            sender = "Corner Bookshop <receipts@example.invalid>",
            preview = "Thank you for your order of $28.50.",
            keywords = setOf("Updates"),
            folder = "Receipts",
            sentTo = DEMO_ADDRESS,
            body = "<p>Order #4092 confirmed. Total: $28.50.</p>",
            bodyMode = "html",
            label = "Updates",
            status = "read",
            atUtc = "2026-12-01T09:10:00Z",
        ),
    )

    internal fun sampleContacts(): List<ContactEntity> = listOf(
        ContactEntity(
            uid = "demo-contact-1",
            rev = 1L,
            fn = "Alex Rivera",
            givenName = "Alex",
            familyName = "Rivera",
            org = "Example Studio",
            title = "Product Lead",
            emailsJson = """[{"type":"work","value":"alex.rivera@example.invalid"}]""",
            phonesJson = """[{"type":"cell","value":"+1 555-0101"}]""",
            notes = "Sample demo contact",
        ),
        ContactEntity(
            uid = "demo-contact-2",
            rev = 1L,
            fn = "Sam Chen",
            givenName = "Sam",
            familyName = "Chen",
            org = "Example Studio",
            title = "Design Systems",
            emailsJson = """[{"type":"work","value":"sam.chen@example.invalid"}]""",
            phonesJson = """[{"type":"work","value":"+1 555-0102"}]""",
        ),
        ContactEntity(
            uid = "demo-contact-3",
            rev = 1L,
            fn = "Jordan Patel",
            givenName = "Jordan",
            familyName = "Patel",
            org = "Northwind Labs",
            title = "Engineer",
            emailsJson = """[{"type":"home","value":"jordan.patel@example.invalid"}]""",
            phonesJson = """[{"type":"cell","value":"+1 555-0103"}]""",
        ),
    )

    internal fun Email.toDemoEntity(): EmailEntity {
        val kw = keywords.joinToString(prefix = "[", postfix = "]") { "\"$it\"" }
        return EmailEntity(
            messageId = id,
            folder = folder,
            sender = sender,
            sentTo = sentTo,
            cc = cc,
            bcc = bcc,
            subject = subject,
            preview = preview,
            body = body,
            bodyMode = bodyMode,
            label = label,
            keywordsJson = kw,
            status = status,
            atUtc = atUtc,
            wokenAt = wokenAt,
            hasAttachments = hasAttachments,
            sourceMode = "demo",
            pgpEncrypted = pgpEncrypted,
            pgpSigned = pgpSigned,
            pgpVerified = pgpVerified,
            pgpSignerFingerprint = pgpSignerFingerprint,
            pgpDecryptError = pgpDecryptError,
            inWindow = true,
        )
    }
}
