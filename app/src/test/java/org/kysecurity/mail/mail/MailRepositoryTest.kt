package org.kysecurity.mail.mail

import org.kysecurity.mail.Email
import org.kysecurity.mail.data.EmailDao
import org.kysecurity.mail.data.EmailEntity
import org.kysecurity.mail.data.EmailListRow
import org.kysecurity.mail.data.toListRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory fake implementing the (Room-generated-at-build-time) [EmailDao] interface directly,
 *  matching this repo's hand-rolled-fake test style rather than a mocking framework or Robolectric.
 *
 *  Keyed by (folder, messageId), exactly like the real table: a fake keyed on the id alone quietly
 *  reproduces the folder-collision bug it is supposed to catch. `EmailDaoFolderScopeTest` is the
 *  authority on the SQL itself. */
private class FakeEmailDao : EmailDao {
    val rows = linkedMapOf<Pair<String, String>, EmailEntity>()

    /** Throws on the next write, to stand in for "Room failed / storage filled / process died". */
    var failNextWrite = false

    /** Fails [deleteOlder] only, so the refresh's own write still lands. */
    var failDeleteOlder = false

    /** Throws on the next folder read, once. */
    var failNextFolderRead = false

    /** Throws when an upsert carries this id, to fail one write among several. */
    var failUpsertOf: String? = null

    /** Mirrors Room: a throw inside rolls every write back. */
    override fun inTransaction(block: () -> Unit) {
        val before = LinkedHashMap(rows)
        try {
            block()
        } catch (e: Exception) {
            rows.clear()
            rows.putAll(before)
            throw e
        }
    }

    /** Runs at the start of [upsertAll], so a test can hold a refresh mid-write. */
    var beforeUpsert: (() -> Unit)? = null

    private fun key(id: String, folder: String) = folder to id

    override fun getByFolder(folder: String): List<EmailListRow> {
        if (failNextFolderRead) {
            failNextFolderRead = false
            throw IllegalStateException("simulated Room read failure")
        }
        return rows.values.filter { it.folder == folder }.map { it.toListRow() }
    }
    override fun upsertAll(emails: List<EmailEntity>) {
        beforeUpsert?.invoke()
        if (failNextWrite) throw IllegalStateException("simulated Room failure")
        if (emails.any { it.messageId == failUpsertOf }) throw IllegalStateException("simulated Room failure")
        emails.forEach { rows[key(it.messageId, it.folder)] = it }
    }
    override fun updateStatus(id: String, folder: String, status: String) {
        rows[key(id, folder)]?.let { rows[key(id, folder)] = it.copy(status = status) }
    }
    override fun deleteById(id: String, folder: String) { rows.remove(key(id, folder)) }
    override fun clearAll() { rows.clear() }
    override fun getById(id: String, folder: String): EmailEntity? = rows[key(id, folder)]
    override fun getIds(folder: String): List<String> = getByFolder(folder).map { it.messageId }
    override fun unreadCounts(): List<org.kysecurity.mail.data.FolderUnread> =
        rows.values.filter { it.status == "unread" }.groupBy { it.folder }
            .map { (folder, unread) -> org.kysecurity.mail.data.FolderUnread(folder, unread.size) }
    override fun pruneStaleInFolder(folder: String, keepIds: List<String>) {
        val keep = keepIds.toSet()
        rows.values.filter { it.folder == folder && it.inWindow && it.messageId !in keep }
            .forEach { rows.remove(key(it.messageId, it.folder)) }
    }
    override fun markAgedOutBefore(folder: String, oldest: String, keepIds: List<String>) {
        rows.values.filter { it.folder == folder && (it.atUtc ?: return@filter false) < oldest && it.messageId !in keepIds }
            .forEach { rows[key(it.messageId, it.folder)] = it.copy(inWindow = false) }
    }
    override fun getOlderIds(folder: String): List<String> =
        rows.values.filter { it.folder == folder && !it.inWindow }.map { it.messageId }
    override fun deleteOlder(folder: String, ids: List<String>) {
        if (failNextWrite || failDeleteOlder) throw IllegalStateException("simulated Room failure")
        rows.values.filter { it.folder == folder && !it.inWindow && it.messageId in ids }
            .forEach { rows.remove(key(it.messageId, it.folder)) }
    }
    override fun markAgedOut(folder: String, ids: List<String>) {
        ids.forEach { id -> rows[key(id, folder)]?.let { rows[key(id, folder)] = it.copy(inWindow = false) } }
    }

    /** Mirrors the real query. The authority on the SQL itself is `EmailDaoLazyBodyTest`. */
    override fun updateBody(id: String, folder: String, body: String, bodyMode: String) {
        if (failNextWrite) throw IllegalStateException("simulated Room failure")
        rows[key(id, folder)]?.let { rows[key(id, folder)] = it.copy(body = body, bodyMode = bodyMode) }
    }

    /** Mirrors the real query's predicate. The authority on the SQL itself is
     *  `EmailDaoClearDecryptedTest`, which runs it against a real Room database. */
    override fun clearServerDecryptedBodies(): Int {
        val hits = rows.values.filter { it.pgpEncrypted && (!it.body.isNullOrEmpty() || it.preview.isNotEmpty()) }
        hits.forEach { rows[key(it.messageId, it.folder)] = it.copy(body = "", preview = "") }
        return hits.size
    }
}

private fun email(id: String, body: String? = "body-$id", status: String = "unread") = Email(
    id = id,
    subject = "Subject $id",
    sender = "sender@example.com",
    preview = body.orEmpty(),
    body = body,
    status = status,
    sourceMode = "relay",
)

private fun row(
    id: String,
    folder: String,
    body: String? = null,
    status: String = "unread",
    sentTo: String = "",
    cc: String = "",
    pgpEncrypted: Boolean = false,
) = EmailEntity(
    messageId = id,
    folder = folder,
    sender = "x",
    sentTo = sentTo,
    cc = cc,
    subject = "subject-$folder-$id",
    body = body,
    status = status,
    sourceMode = "relay",
    pgpEncrypted = pgpEncrypted,
)

private fun FakeEmailDao.put(entity: EmailEntity) {
    rows[entity.folder to entity.messageId] = entity
}

/** Records what was asked for and answers with whatever the test set up. Unused endpoints throw
 *  rather than returning a plausible-looking success. */
private class FakeMailSource(
    var fetchOutcome: MailOutcome<MailFetchResult> = MailOutcome.UpstreamFailure("not stubbed"),
    var actionOutcome: MailOutcome<MailActionOutcome> = MailOutcome.Success(MailActionOutcome(1, emptyList())),
) : MailSource {
    val actions = mutableListOf<Triple<MailAction, List<String>, String>>()
    var lastWakeAt: java.time.Instant? = null
    val limits = mutableListOf<Int>()

    /** Answers `before=` requests in order; the befores asked for are recorded. */
    val olderPages = ArrayDeque<MailOutcome<MailPage>>()
    val befores = mutableListOf<String>()

    /** Runs while a read (inbox, older page, body) is "on the wire", e.g. an account purge. */
    var duringRead: (() -> Unit)? = null

    override fun fetchInbox(mailbox: String, limit: Int, forceFullResync: Boolean): MailOutcome<MailFetchResult> {
        limits += limit
        duringRead?.invoke()
        return fetchOutcome
    }

    /** Ids still on the server; null answers "cannot tell" (an older server). */
    var serverHolds: Set<String>? = null
    var presentFailure: MailOutcome<Nothing>? = null
    val presentAsks = mutableListOf<List<String>>()

    override fun presentIn(mailbox: String, ids: List<String>): MailOutcome<Set<String>?> {
        presentAsks += ids
        return presentFailure ?: MailOutcome.Success(serverHolds?.let { held -> ids.filter { it in held }.toSet() })
    }

    override fun fetchOlder(mailbox: String, limit: Int, before: String): MailOutcome<MailPage> {
        limits += limit
        befores += before
        duringRead?.invoke()
        return olderPages.removeFirstOrNull() ?: unsupported()
    }

    /** Runs while the action is "on the wire", so a test can look at the cache mid-flight. */
    var duringAction: (() -> Unit)? = null

    override fun performAction(
        action: MailAction,
        messageIds: List<String>,
        mailbox: String,
        targetMailbox: String?,
        account: MailAccount?,
        wakeAt: java.time.Instant?,
    ): MailOutcome<MailActionOutcome> {
        actions += Triple(action, messageIds, mailbox)
        lastWakeAt = wakeAt
        duringAction?.invoke()
        return actionOutcome
    }

    var account: MailAccount? = null
    override fun currentAccount(): MailAccount? = account
    override fun listFolders(parent: String?) = unsupported()
    override fun listScheduled() = unsupported()
    override fun cancelScheduled(id: String) = unsupported()
    override fun searchMail(query: String, mailbox: String, limit: Int) = unsupported()
    override fun createFolder(parent: String, name: String) = unsupported()
    override fun renameFolder(folder: String, name: String) = unsupported()
    override fun deleteFolder(folder: String) = unsupported()
    override fun saveDraft(draft: MailDraft, onCall: (okhttp3.Call) -> Unit) = unsupported()
    override fun saveClientEncryptedDraft(draft: ClientEncryptedDraft, onCall: (okhttp3.Call) -> Unit) = unsupported()
    override fun sendMail(draft: MailDraft, account: MailAccount?, onCall: (okhttp3.Call) -> Unit) = unsupported()
    override fun sendClientEncrypted(message: ClientEncryptedMessage, onCall: (okhttp3.Call) -> Unit) = unsupported()
    /** Null keeps the old throwing behaviour, so tests asserting "must never reach the relay"
     *  still fail loudly rather than against a plausible-looking success. */
    var bodyOutcome: MailOutcome<MailMessageBody>? = null
    var ownOutcome: MailOutcome<OwnAddresses> = MailOutcome.Success(OwnAddresses())
    override fun ownAddresses(): MailOutcome<OwnAddresses> = ownOutcome
    val bodyFetches = mutableListOf<Pair<String, String>>()

    override fun fetchMessageBody(messageId: String, folder: String): MailOutcome<MailMessageBody> {
        val stubbed = bodyOutcome ?: unsupported()
        bodyFetches += messageId to folder
        duringRead?.invoke()
        return stubbed
    }
    override fun listAttachments(messageId: String, folder: String) = unsupported()
    override fun downloadAttachment(messageId: String, folder: String, index: Int) = unsupported()
    override fun answerInvite(messageId: String, folder: String, index: Int, answer: Rsvp, account: MailAccount?) = unsupported()

    private fun unsupported(): Nothing = throw UnsupportedOperationException("not used by these tests")
}

private class FakeCursorProvider : MailCursorProvider {
    val saved = mutableListOf<Triple<String, String, String>>()
    val fullResyncs = mutableListOf<Pair<String, String>>()

    override fun cursor(subscriberId: String, folder: String): String? =
        saved.lastOrNull { it.first == subscriberId && it.second == folder }?.third

    override fun saveCursor(subscriberId: String, folder: String, cursor: String) {
        saved += Triple(subscriberId, folder, cursor)
    }

    var due = false
    override fun shouldForceFullResync(subscriberId: String, folder: String) = due

    override fun recordFullResync(subscriberId: String, folder: String) {
        fullResyncs += subscriberId to folder
    }
}

private fun repository(
    dao: EmailDao,
    source: MailSource,
    cursors: MailCursorProvider = FakeCursorProvider(),
) = MailRepository(emailDao = dao, relaySource = source, cursorProvider = cursors)

class MailRepositoryTest {

    /** Some tests here run resetAll, which seals the process-wide draft cache; only take()
     *  unseals it. Left sealed, a later test class's save() silently does nothing. */
    @org.junit.After
    fun unsealTheDraftCache() {
        org.kysecurity.mail.ComposeDraftCache.take()
    }

    private fun replyFromWith(body: MailOutcome<MailMessageBody>, own: MailOutcome<OwnAddresses>): ReplyFrom {
        val source = FakeMailSource().apply { bodyOutcome = body; ownOutcome = own }
        return repository(FakeEmailDao(), source).replyFrom("1", "INBOX", "shop@other.invalid", "Shop <me+shop@example.invalid>", "", inSent = false, account = emptyList())
    }

    private fun bodyDeliveredTo(delivered: List<String>?) =
        MailOutcome.Success(MailMessageBody("", toAddresses = emptyList(), ccAddresses = emptyList(), deliveredTo = delivered))

    /** Never the primary by default: anything the server cannot tell leaves the From to the user. */
    @Test
    fun replyFrom_isWhereItWasDelivered_orNullWhenThatCannotBeTold() {
        val own = MailOutcome.Success(OwnAddresses(listOf("me@example.invalid", "x7k2@mask.example.invalid"), listOf("x7k2@mask.example.invalid")))

        assertEquals("me+shop@example.invalid", replyFromWith(bodyDeliveredTo(listOf("me@example.invalid")), own).address)
        assertNull("body fetch failed", replyFromWith(MailOutcome.UpstreamFailure("offline"), own).address)
        assertNull("addresses unknown", replyFromWith(bodyDeliveredTo(listOf("x7k2@mask.example.invalid")), MailOutcome.UpstreamFailure("offline")).address)
        assertNull("no receipt, addresses unknown", replyFromWith(bodyDeliveredTo(null), MailOutcome.UpstreamFailure("offline")).address)
        // No native mailboxes: nothing is masked, so the account default stands.
        assertEquals("", replyFromWith(bodyDeliveredTo(null), MailOutcome.Success(OwnAddresses())).address)

        val masked = replyFromWith(bodyDeliveredTo(listOf("x7k2@mask.example.invalid")), own)
        assertEquals("x7k2@mask.example.invalid", masked.address)
        assertTrue(masked.masked)
        assertEquals(listOf("gone@mask.example.invalid"), replyFromWith(bodyDeliveredTo(listOf("gone@mask.example.invalid")), own).delivered)
        assertFalse(replyFromWith(bodyDeliveredTo(listOf("me@example.invalid")), own).masked)
    }

    /** A masked address since deleted is in no list: only the folder says the message was the user's own. */
    @Test
    fun replyFrom_ofSentMailFromAnAddressNoLongerListed_mustBeChosen() {
        val gone = "gone@mask.example.invalid"
        fun replyFrom(sender: String, inSent: Boolean = true, own: List<String> = listOf("me@example.invalid"), delivered: List<String>? = null): ReplyFrom {
            val source = FakeMailSource().apply { bodyOutcome = bodyDeliveredTo(delivered); ownOutcome = MailOutcome.Success(OwnAddresses(own)) }
            return repository(FakeEmailDao(), source).replyFrom("1", "Sent", sender, "shop@other.invalid", "me@example.invalid", inSent, listOf("login@example.invalid"))
        }
        assertNull(replyFrom("Me <$gone>").address)
        assertTrue(replyFrom("Me <$gone>").unlistedSender)
        assertEquals("me@example.invalid", replyFrom(gone, inSent = false).address)
        assertFalse(replyFrom("me+a@example.invalid").unlistedSender)
        assertEquals("me+a@example.invalid", replyFrom("me+a@example.invalid").address)
        assertNull("not in Sent anybody can write it", replyFrom("me+a@example.invalid", inSent = false).address)
        assertFalse("the account's own", replyFrom("Login@example.invalid").unlistedSender)
        assertFalse("no list to compare with", replyFrom(gone, own = emptyList()).unlistedSender)
        assertFalse("the receipt says it", replyFrom(gone, delivered = listOf("me@example.invalid")).unlistedSender)
    }

    /** Withheld mail is not gone mail: the cache and the sync cursor stay exactly as they were. */
    @Test
    fun encryptionSetupRequired_leavesCachedMailAndCursorUntouched() {
        val dao = FakeEmailDao()
        dao.put(row("kept", "INBOX"))
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.EncryptionSetupRequired(null))

        val outcome = repository(dao, source, cursors).refreshFolder("INBOX")

        assertEquals(MailOutcome.EncryptionSetupRequired(null), outcome)
        assertEquals(setOf("INBOX" to "kept"), dao.rows.keys)
        assertTrue(cursors.saved.isEmpty())
        assertTrue(cursors.fullResyncs.isEmpty())
    }

    /** The owner's report (1 Dec): mail deleted or archived on the web stayed on the phone through
     *  pull-to-refresh and the daily self-heal. It was mail below the 50-row window — paged in, or
     *  pushed out by newer mail — which no delta or snapshot speaks for. */
    private fun heldBelowTheWindow(): FakeEmailDao = FakeEmailDao().apply {
        put(row("w1", "INBOX"))
        put(row("o1", "INBOX").copy(inWindow = false))
        put(row("o2", "INBOX").copy(inWindow = false))
        put(row("o1", "Archive").copy(inWindow = false))
    }

    private val snapshotOfW1 = MailOutcome.Success(
        MailFetchResult(tabs = emptyList(), messages = listOf(email("w1")), isDelta = false, isFullWindow = true),
    )

    @Test
    fun snapshot_alone_keepsMailBelowTheWindow() {
        val dao = heldBelowTheWindow()

        reconcileFetchResult(dao, "INBOX", "relay", snapshotOfW1.value)

        assertTrue("a snapshot cannot speak for o1", ("INBOX" to "o1") in dao.rows.keys)
    }

    @Test
    fun pullToRefresh_dropsMailBelowTheWindowTheServerNoLongerHolds() {
        val dao = heldBelowTheWindow()
        val source = FakeMailSource(fetchOutcome = snapshotOfW1).apply { serverHolds = setOf("o2") }

        repository(dao, source).refreshFolder("INBOX", forceFullResync = true)

        assertEquals(listOf(listOf("o1", "o2")), source.presentAsks)
        assertEquals(setOf("INBOX" to "w1", "INBOX" to "o2", "Archive" to "o1"), dao.rows.keys)
        assertEquals(2, repository(dao, source).unreadCounts()["INBOX"])
        assertEquals(listOf("w1", "o2"), repository(dao, source).cachedEmails("INBOX").map { it.id })
    }

    @Test
    fun dailySelfHeal_checksMailBelowTheWindowToo() {
        val dao = heldBelowTheWindow()
        val source = FakeMailSource(fetchOutcome = snapshotOfW1).apply {
            serverHolds = setOf("o2")
            account = MailAccount("sub-1", "https://relay.example.com")
        }
        val cursors = FakeCursorProvider().apply { due = true }

        repository(dao, source, cursors).refreshFolder("INBOX")

        assertTrue(("INBOX" to "o1") !in dao.rows.keys)
    }

    @Test
    fun ordinaryPoll_neverAsks() {
        val dao = heldBelowTheWindow()
        val source = FakeMailSource(fetchOutcome = snapshotOfW1).apply {
            serverHolds = emptySet()
            account = MailAccount("sub-1", "https://relay.example.com")
        }

        repository(dao, source).refreshFolder("INBOX")

        assertTrue(source.presentAsks.isEmpty())
        assertEquals(4, dao.rows.size)
    }

    /** An older server, a failed request or a failed write: the rows stay for the next heal. */
    @Test
    fun heal_keepsMailWhenTheServerCannotTell() {
        for (setup in listOf<FakeMailSource.(FakeEmailDao) -> Unit>(
            { serverHolds = null },
            { presentFailure = MailOutcome.UpstreamFailure("offline") },
            { dao -> serverHolds = emptySet(); dao.failDeleteOlder = true },
        )) {
            val dao = heldBelowTheWindow()
            val source = FakeMailSource(fetchOutcome = snapshotOfW1).apply { setup(dao) }

            val outcome = repository(dao, source).refreshFolder("INBOX", forceFullResync = true)

            assertTrue(outcome is MailOutcome.Success)
            assertEquals(setOf("INBOX" to "w1", "INBOX" to "o1", "INBOX" to "o2", "Archive" to "o1"), dao.rows.keys)
        }
    }

    @Test
    fun heal_asksInBatchesTheServerAccepts() {
        val dao = FakeEmailDao()
        repeat(250) { dao.put(row("o$it", "INBOX").copy(inWindow = false)) }
        val source = FakeMailSource(fetchOutcome = snapshotOfW1).apply { serverHolds = emptySet() }

        repository(dao, source).refreshFolder("INBOX", forceFullResync = true)

        assertEquals(listOf(100, 100, 50), source.presentAsks.map { it.size })
        assertEquals(setOf("INBOX" to "w1"), dao.rows.keys)
    }

    @Test
    fun nonDeltaResult_replacesFolderSnapshotWholesale() {
        val dao = FakeEmailDao()
        dao.put(row("stale", "INBOX"))

        val result = MailFetchResult(tabs = listOf("Work"), messages = listOf(email("m1")), isDelta = false)
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "m1"), dao.rows.keys)
    }

    @Test
    fun fullWindowDeltaResult_prunesIdsAbsentFromTheResponse() {
        val dao = FakeEmailDao()
        dao.put(row("deleted-on-web", "INBOX"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1")),
            isDelta = true,
            isFullWindow = true,
            removedMessageIds = emptyList(),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "m1"), dao.rows.keys)
    }

    @Test
    fun fullWindowDeltaResult_prunesButPreservesCachedBodyOfUpdatedEntries() {
        val dao = FakeEmailDao()
        dao.put(row("m1", "INBOX", body = "cached-body").copy(preview = "cached-preview"))
        dao.put(row("gone", "INBOX"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1", body = null)),
            isDelta = true,
            isFullWindow = true,
            updatedMessageIds = setOf("m1"),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "m1"), dao.rows.keys)
        assertEquals("cached-body", dao.getById("m1", "INBOX")?.body)
        assertEquals("cached-preview", dao.getById("m1", "INBOX")?.preview)
    }

    @Test
    fun partialDeltaResult_doesNotPruneUnmentionedRows() {
        val dao = FakeEmailDao()
        dao.put(row("untouched", "INBOX"))

        val result = MailFetchResult(tabs = emptyList(), messages = listOf(email("m1")), isDelta = true)
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "untouched", "INBOX" to "m1"), dao.rows.keys)
    }

    @Test
    fun deltaResult_insertsNewEntries() {
        val dao = FakeEmailDao()

        val result = MailFetchResult(
            tabs = listOf("Work"),
            messages = listOf(email("m1", body = "hello")),
            isDelta = true,
            updatedMessageIds = emptySet(),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals("hello", dao.getById("m1", "INBOX")?.body)
    }

    @Test
    fun deltaResult_mergesUpdatedEntry_preservingCachedBodyAndPreview() {
        val dao = FakeEmailDao()
        dao.put(row("m2", "INBOX", body = "cached full body").copy(preview = "cached preview"))

        // An "updated" entry never carries a body (docs/Mobile_Mail_Relay.md Part 5) — only status changed.
        val result = MailFetchResult(
            tabs = listOf("Work"),
            messages = listOf(email("m2", body = null, status = "read")),
            isDelta = true,
            updatedMessageIds = setOf("m2"),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        val merged = dao.getById("m2", "INBOX")!!
        assertEquals("cached full body", merged.body)
        assertEquals("cached preview", merged.preview)
        assertEquals("read", merged.status)
    }

    /** The pin follows the server: an "updated" row sets it, and one without it clears it. */
    @Test
    fun deltaResult_updatedEntry_setsAndClearsWokenAt() {
        val dao = FakeEmailDao()
        dao.put(row("m2", "INBOX"))
        fun update(wokenAt: String?) = reconcileFetchResult(
            dao, "INBOX", "relay",
            MailFetchResult(
                tabs = emptyList(),
                messages = listOf(email("m2", body = null).copy(wokenAt = wokenAt)),
                isDelta = true,
                updatedMessageIds = setOf("m2"),
            ),
        )

        update("2026-10-12T09:00:00Z")
        assertEquals("2026-10-12T09:00:00Z", dao.getById("m2", "INBOX")?.wokenAt)

        update(null)
        assertNull(dao.getById("m2", "INBOX")?.wokenAt)
    }

    @Test
    fun deltaResult_updatedEntryWithNoLocalCache_isSkippedRatherThanStoredBodyless() {
        val dao = FakeEmailDao()

        val result = MailFetchResult(
            tabs = listOf("Work"),
            messages = listOf(email("m2", body = null, status = "read")),
            isDelta = true,
            updatedMessageIds = setOf("m2"),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertNull(dao.getById("m2", "INBOX"))
    }

    @Test
    fun deltaResult_deletesRemovedIds() {
        val dao = FakeEmailDao()
        dao.put(row("m3", "INBOX"))

        val result = MailFetchResult(tabs = emptyList(), messages = emptyList(), isDelta = true, removedMessageIds = listOf("m3"))
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertTrue(dao.rows.isEmpty())
    }

    @Test
    fun deltaResult_mixOfNewUpdatedAndRemoved_allApplyTogether() {
        val dao = FakeEmailDao()
        dao.put(row("m2", "INBOX", body = "cached body").copy(preview = "cached preview"))
        dao.put(row("m3", "INBOX"))

        val result = MailFetchResult(
            tabs = listOf("Work"),
            messages = listOf(email("m1", body = "new body"), email("m2", body = null, status = "read")),
            isDelta = true,
            updatedMessageIds = setOf("m2"),
            removedMessageIds = listOf("m3"),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "m1", "INBOX" to "m2"), dao.rows.keys)
        assertEquals("new body", dao.getById("m1", "INBOX")?.body)
        assertEquals("cached body", dao.getById("m2", "INBOX")?.body)
    }

    // --- Folder-scoped identity: IMAP UIDs repeat across mailboxes -------------------------------

    @Test
    fun sameMessageIdInTwoFolders_areIndependentRows() {
        val dao = FakeEmailDao()
        dao.put(row("42", "Archive", body = "the archived one"))

        val result = MailFetchResult(tabs = emptyList(), messages = listOf(email("42", body = "the inbox one")), isDelta = false)
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals("the archived one", dao.getById("42", "Archive")?.body)
        assertEquals("the inbox one", dao.getById("42", "INBOX")?.body)
    }

    @Test
    fun removalInOneFolder_doesNotDeleteTheSameIdInAnother() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        dao.put(row("42", "Archive"))

        val result = MailFetchResult(tabs = emptyList(), messages = emptyList(), isDelta = true, removedMessageIds = listOf("42"))
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertNull(dao.getById("42", "INBOX"))
        assertEquals(setOf("Archive" to "42"), dao.rows.keys)
    }

    @Test
    fun deleteInOneFolder_doesNotTouchTheSameIdInAnother() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        dao.put(row("42", "Archive"))
        val repo = repository(dao, FakeMailSource())

        assertTrue(repo.delete("42", "INBOX") is MailOutcome.Success)

        assertEquals(setOf("Archive" to "42"), dao.rows.keys)
    }

    @Test
    fun markReadInOneFolder_doesNotMarkTheSameIdReadInAnother() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        dao.put(row("42", "Archive"))
        val repo = repository(dao, FakeMailSource())

        repo.markRead("42", "INBOX")

        assertEquals("read", dao.getById("42", "INBOX")?.status)
        assertEquals("unread", dao.getById("42", "Archive")?.status)
    }

    @Test
    fun cachedBodyIsReadFromTheRequestedFolder_notWhicheverRowSharesTheId() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = "inbox body"))
        dao.put(row("42", "Archive", body = "archive body"))
        val repo = repository(dao, FakeMailSource())

        val outcome = repo.fetchBody("42", "Archive")

        assertEquals("archive body", (outcome as MailOutcome.Success).value.html)
    }

    /** Reply All's only source of recipients: nothing in a relay response ever populates them, so
     *  dropping them here made Reply All indistinguishable from Reply. */
    @Test
    fun cachedRecipientsAreParsedForReplyAll() {
        val dao = FakeEmailDao()
        dao.put(
            row(
                "42",
                "INBOX",
                body = "hello",
                sentTo = "me@example.com, Team <team@example.com>",
                cc = " watcher@example.com ,, WATCHER@example.com ",
            ),
        )
        val repo = repository(dao, FakeMailSource())

        val body = (repo.fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals(listOf("me@example.com", "Team <team@example.com>"), body.toAddresses)
        assertEquals(listOf("watcher@example.com"), body.ccAddresses)
    }

    @Test
    fun noRecipientHeadersYieldEmptyListsRatherThanBlankAddresses() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = "hello"))
        val repo = repository(dao, FakeMailSource())

        val body = (repo.fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals(emptyList<String>(), body.toAddresses)
        assertEquals(emptyList<String>(), body.ccAddresses)
    }

    /** A blank cached body must NOT be re-routed to the relay. `fetchMessageBody` is a hard-fail
     *  stub (the inbox listing carries bodies inline), so routing there turns the client-protected
     *  shape — pgpEncrypted with no body — into BODY_UNAVAILABLE and drops the webmail handoff.
     *  `FakeMailSource.fetchMessageBody` throws, so a regression fails loudly rather than quietly. */
    @Test
    fun clientProtectedRowIsServedFromCacheAndNeverRefetched() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null, pgpEncrypted = true))
        val repo = repository(dao, FakeMailSource())

        val body = (repo.fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals("", body.html)
    }

    /** The other half of the same rule: no row at all IS a cache miss, and must reach the source. */
    @Test
    fun missingRowFallsThroughToTheRelay() {
        val repo = repository(FakeEmailDao(), FakeMailSource())

        try {
            repo.fetchBody("42", "INBOX")
            throw AssertionError("expected the relay source to be consulted")
        } catch (expected: UnsupportedOperationException) {
            // FakeMailSource.fetchMessageBody: reaching it is the assertion.
        }
    }

    /** With bodies=0 the row arrives with metadata and no body, so a blank body is a cache miss to
     *  be filled — the opposite of the rule that held while /api/inbox carried bodies inline. */
    @Test
    fun blankCachedBodyIsFetchedFromTheRelay() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null))
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.Success(
                MailMessageBody(html = "<p>hi</p>", bodyMode = "html", toAddresses = emptyList(), ccAddresses = emptyList()),
            )
        }

        val body = (repository(dao, source).fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals("<p>hi</p>", body.html)
        assertEquals(listOf("42" to "INBOX"), source.bodyFetches)
    }

    /** Room becomes a cache of what was opened rather than a mirror of the window. Re-opening a
     *  message must not re-pay the round trip, and must still work with no network at all. */
    @Test
    fun aFetchedBodyIsCachedSoTheNextOpenNeedsNoNetwork() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null))
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.Success(
                MailMessageBody(html = "<p>hi</p>", bodyMode = "html", toAddresses = emptyList(), ccAddresses = emptyList()),
            )
        }
        val repo = repository(dao, source)

        repo.fetchBody("42", "INBOX")
        val second = (repo.fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals("<p>hi</p>", second.html)
        assertEquals("html", second.bodyMode)
        assertEquals(1, source.bodyFetches.size)
    }

    /** /api/mail/body carries body and bodyMode only. Taking the recipients from it would overwrite
     *  the cached ones with empties, which is exactly what makes Reply All reply to the sender alone. */
    @Test
    fun aFetchedBodyKeepsTheCachedRecipientsForReplyAll() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null, sentTo = "me@example.com", cc = "watcher@example.com"))
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.Success(
                MailMessageBody(html = "hi", bodyMode = "plain", toAddresses = emptyList(), ccAddresses = emptyList()),
            )
        }

        val body = (repository(dao, source).fetchBody("42", "INBOX") as MailOutcome.Success).value

        // The body came off the wire; the recipients did not, and must not have been overwritten
        // by the empties that came with it.
        assertEquals("hi", body.html)
        assertEquals(listOf("me@example.com"), body.toAddresses)
        assertEquals(listOf("watcher@example.com"), body.ccAddresses)
    }

    /** A failed fetch must stay a failure, not become "the server sent no body": the reader tells
     *  those apart to decide between an error and "No message body available." */
    @Test
    fun aFailedBodyFetchIsReportedRatherThanCachedAsEmpty() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null))
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.UpstreamFailure("imap down")
        }

        val outcome = repository(dao, source).fetchBody("42", "INBOX")

        assertTrue(outcome is MailOutcome.UpstreamFailure)
        assertNull(dao.getById("42", "INBOX")?.body)
    }

    /** The path the daily self-heal actually takes. The relay answers `"delta": since > 0`
     *  (server_inbox.go), so a since=0 window arrives with isDelta=false and goes through
     *  `replaceFolderSnapshot`, whose @Upsert rewrites whole rows. With bodies=0 that would drop
     *  every body the user had opened, once a day, on every folder. */
    @Test
    fun fullSnapshotWithoutBodies_keepsBodiesAlreadyFetchedOnOpen() {
        val dao = FakeEmailDao()
        dao.put(row("m1", "INBOX", body = "opened-earlier").copy(bodyMode = "html"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1", body = null)),
            isDelta = false,
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals("opened-earlier", dao.getById("m1", "INBOX")?.body)
        assertEquals("html", dao.getById("m1", "INBOX")?.bodyMode)
    }

    /** A snapshot still prunes: keeping a body must not keep a message the server no longer lists. */
    @Test
    fun fullSnapshotWithoutBodies_stillPrunesMessagesTheServerDropped() {
        val dao = FakeEmailDao()
        dao.put(row("m1", "INBOX", body = "opened-earlier"))
        dao.put(row("deleted-on-web", "INBOX", body = "also-opened"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1", body = null)),
            isDelta = false,
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals(setOf("INBOX" to "m1"), dao.rows.keys)
    }

    /** The daily self-heal sends since=0, and the server labels EVERY message in that window
     *  `changeType: "new"` — not "updated" — so they take the new-entity path. With bodies=0 those
     *  entities carry no body, and Room's @Upsert replaces the whole row, which would drop every
     *  body the user had opened, once a day. An incoming entity with no body is missing one, never
     *  asserting the message has none: an IMAP UID is immutable, so a body never legitimately
     *  changes out from under a cached copy. */
    @Test
    fun fullResyncWithoutBodies_keepsBodiesAlreadyFetchedOnOpen() {
        val dao = FakeEmailDao()
        dao.put(row("m1", "INBOX", body = "opened-earlier").copy(bodyMode = "html"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1", body = null)),
            isDelta = true,
            isFullWindow = true,
            updatedMessageIds = emptySet(),
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals("opened-earlier", dao.getById("m1", "INBOX")?.body)
        assertEquals("html", dao.getById("m1", "INBOX")?.bodyMode)
    }

    /** The other half: a genuinely new message has no cached body to keep, and must not inherit
     *  one from a row that never existed. */
    @Test
    fun fullResyncWithoutBodies_storesNewMessagesBodyless() {
        val dao = FakeEmailDao()

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("m1", body = null)),
            isDelta = true,
            isFullWindow = true,
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertNull(dao.getById("m1", "INBOX")?.body)
    }

    /** The documented mitigation for a UIDVALIDITY reset (see `EmailEntity`): the daily since=0
     *  window rewrites every id it returns, so reused ids stop pointing at the old message. */
    @Test
    fun fullResyncOverwritesRowsWhoseIdsTheServerReused() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX", body = "pre-reset message"))

        val result = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("1", body = "post-reset message")),
            isDelta = true,
            isFullWindow = true,
        )
        reconcileFetchResult(dao, "INBOX", "relay", result)

        assertEquals("post-reset message", dao.getById("1", "INBOX")?.body)
    }

    // --- Checkpoint durability -------------------------------------------------------------------

    @Test
    fun successfulRefresh_advancesTheCursorAndStampsTheFullResync() {
        val dao = FakeEmailDao()
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(
                MailFetchResult(
                    tabs = emptyList(),
                    messages = listOf(email("m1")),
                    isDelta = true,
                    isFullWindow = true,
                    checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "c-2", wasFullResync = true),
                ),
            ),
        )

        repository(dao, source, cursors).refreshFolder("INBOX")

        assertEquals(listOf(Triple("sub-1", "INBOX", "c-2")), cursors.saved)
        assertEquals(listOf("sub-1" to "INBOX"), cursors.fullResyncs)
        assertEquals("body-m1", dao.getById("m1", "INBOX")?.body)
    }

    /** The account was purged (generation advanced, Room cleared) while each read was in flight:
     *  nothing from the old account may be written back, nor its checkpoint committed. */
    @Test
    fun readsInFlightAcrossAnAccountPurgeWriteNothing() {
        val dao = FakeEmailDao()
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(
                MailFetchResult(
                    tabs = emptyList(),
                    messages = listOf(email("m1")),
                    isDelta = true,
                    isFullWindow = true,
                    checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "c-2", wasFullResync = true),
                ),
            ),
        ).apply {
            olderPages += page("p1")
            bodyOutcome = MailOutcome.Success(
                MailMessageBody(html = "<p>old</p>", bodyMode = "html", toAddresses = emptyList(), ccAddresses = emptyList()),
            )
        }
        val repo = repository(dao, source, cursors)
        val purge = { org.kysecurity.mail.ProcessState.advanceGeneration(); dao.clearAll() }
        source.duringRead = purge

        assertTrue(repo.refreshFolder("INBOX") !is MailOutcome.Success)
        assertTrue(repo.loadOlder("INBOX", "w1") !is MailOutcome.Success)
        assertTrue(dao.rows.isEmpty())
        assertTrue(cursors.saved.isEmpty())
        assertTrue(cursors.fullResyncs.isEmpty())

        // The next account's row with the same id must not get the old account's body.
        source.duringRead = null
        dao.put(row("42", "INBOX", body = null))
        source.duringRead = { org.kysecurity.mail.ProcessState.advanceGeneration() }
        assertTrue(repo.fetchBody("42", "INBOX") is MailOutcome.Unauthorized)
        assertNull(dao.getById("42", "INBOX")?.body)
    }

    /** The whole point of the ordering: an acknowledged cursor the relay would honour, for mail
     *  that never reached Room, means the server never sends those messages again. */
    @Test
    fun failedReconciliation_leavesTheCursorWhereItWas() {
        val dao = FakeEmailDao()
        dao.failNextWrite = true
        val cursors = FakeCursorProvider()
        cursors.saveCursor("sub-1", "INBOX", "c-1")
        cursors.saved.clear()
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(
                MailFetchResult(
                    tabs = emptyList(),
                    messages = listOf(email("m1")),
                    isDelta = true,
                    isFullWindow = true,
                    checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "c-2", wasFullResync = true),
                ),
            ),
        )

        runCatching { repository(dao, source, cursors).refreshFolder("INBOX") }

        assertTrue("cursor must not advance past mail that never landed", cursors.saved.isEmpty())
        assertTrue("the resync stamp must not postpone the self-heal either", cursors.fullResyncs.isEmpty())
    }

    @Test
    fun failedFetch_doesNotTouchTheCursor() {
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.UpstreamFailure("IMAP is down"))

        repository(FakeEmailDao(), source, cursors).refreshFolder("INBOX")

        assertTrue(cursors.saved.isEmpty())
        assertTrue(cursors.fullResyncs.isEmpty())
    }

    @Test
    fun blankCursor_isNotPersistedOverAGoodOne() {
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(
                MailFetchResult(
                    tabs = emptyList(),
                    messages = emptyList(),
                    isDelta = true,
                    checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "", wasFullResync = false),
                ),
            ),
        )

        repository(FakeEmailDao(), source, cursors).refreshFolder("INBOX")

        assertTrue(cursors.saved.isEmpty())
    }

    // --- processed/failed is the operation's result, HTTP 200 is not -----------------------------

    @Test
    fun actionRejectedPerMessage_reportsFailureAndKeepsTheLocalRow() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(
                MailActionOutcome(processed = 0, failed = listOf("42" to "mailbox is read-only")),
            ),
        )

        val outcome = repository(dao, source).archive("42", "INBOX")

        assertEquals("mailbox is read-only", (outcome as MailOutcome.ActionRejected).message)
        assertEquals("42", outcome.messageId)
        // Worded as the server's refusal, never as "couldn't reach the mail server" — the request
        // got there, and telling the user otherwise sends them to check their connection.
        assertEquals("mailbox is read-only", outcome.userFacingMessage())
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    @Test
    fun actionAcknowledgedButNothingProcessed_isAFailure() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 0, failed = emptyList())))

        val outcome = repository(dao, source).delete("42", "INBOX")

        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    @Test
    fun actionProcessed_deletesTheLocalRow() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 1, failed = emptyList())))

        val outcome = repository(dao, source).delete("42", "INBOX")

        assertTrue(outcome is MailOutcome.Success)
        assertTrue(dao.rows.isEmpty())
    }

    @Test
    fun transportFailure_keepsTheLocalRowAndPropagatesTheOutcome() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Unauthorized("re-pair"))

        val outcome = repository(dao, source).spam("42", "INBOX")

        assertTrue(outcome is MailOutcome.Unauthorized)
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    @Test
    fun moveForwardsTheTargetMailboxAndOnlyDropsTheRowWhenProcessed() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 0, failed = listOf("42" to "no such mailbox"))),
        )

        val outcome = repository(dao, source).move("42", "INBOX", "Archive")

        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals(MailAction.MOVE, source.actions.single().first)
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    @Test
    fun snoozeForwardsTheWakeTimeAndDropsTheRowOnceConfirmed() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        val repo = repository(dao, source)
        val wake = java.time.Instant.parse("2026-10-14T12:00:00Z")

        val outcome = repo.snooze(repo.beginRemoval("42", "INBOX"), wake)

        assertTrue(outcome is MailOutcome.Success)
        assertEquals(MailAction.SNOOZE, source.actions.single().first)
        assertEquals(wake, source.lastWakeAt)
        assertEquals(emptySet<Pair<String, String>>(), dao.rows.keys)
    }

    @Test
    fun aRefusedSnoozeKeepsTheRow() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 0, failed = listOf("42" to "message not found"))),
        )
        val repo = repository(dao, source)

        val outcome = repo.snooze(repo.beginRemoval("42", "INBOX"), java.time.Instant.parse("2026-10-14T12:00:00Z"))

        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    @Test
    fun aBulkSnoozeForwardsTheWakeTime() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX"))
        dao.put(row("2", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(2, emptyList())))
        val repo = repository(dao, source)
        val wake = java.time.Instant.parse("2026-10-14T12:00:00Z")

        repo.mutateAll(MailAction.SNOOZE, repo.beginRemovals(listOf("1", "2"), "INBOX"), wakeAt = wake)

        assertEquals(wake, source.lastWakeAt)
        assertEquals(emptySet<Pair<String, String>>(), dao.rows.keys)
    }

    /** A search result never reaches Room; the caller's copy of its recipients must survive. */
    @Test
    fun fetchBodyWithoutARow_keepsTheCallersRecipients() {
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.Success(MailMessageBody("<p>hi</p>", "html", emptyList(), emptyList()))
        }

        val outcome = repository(FakeEmailDao(), source)
            .fetchBody("42", "INBOX", knownTo = listOf("me@example.com"), knownCc = listOf("carol@example.com"))

        val body = (outcome as MailOutcome.Success).value
        assertEquals(listOf("me@example.com"), body.toAddresses)
        assertEquals(listOf("carol@example.com"), body.ccAddresses)
    }

    @Test
    fun bulkAction_dropsOnlyTheRowsTheRelayConfirmed() {
        val dao = FakeEmailDao()
        listOf("1", "2", "3").forEach { dao.put(row(it, "INBOX")) }
        dao.put(row("2", "Archive"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 2, failed = listOf("2" to "gone"))),
        )

        val outcome = repository(dao, source).mutateAll(MailAction.ARCHIVE, listOf("1", "2", "3"), "INBOX")

        assertEquals(listOf(Triple(MailAction.ARCHIVE, listOf("1", "2", "3"), "INBOX")), source.actions)
        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals("1 of 3 not changed: gone", outcome.userFacingMessage())
        assertEquals(setOf("INBOX" to "2", "Archive" to "2"), dao.rows.keys)
    }

    @Test
    fun bulkAction_anUnexplainedShortfallConfirmsNothing() {
        val dao = FakeEmailDao()
        listOf("1", "2").forEach { dao.put(row(it, "INBOX")) }
        // The relay stops early on a cancelled request: those ids are in neither list.
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 1, failed = emptyList())))

        val outcome = repository(dao, source).mutateAll(MailAction.DELETE, listOf("1", "2"), "INBOX")

        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals(setOf("INBOX" to "1", "INBOX" to "2"), dao.rows.keys)
    }

    @Test
    fun bulkAction_allProcessedDropsEveryRow() {
        val dao = FakeEmailDao()
        listOf("1", "2").forEach { dao.put(row(it, "INBOX")) }
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 2, failed = emptyList())))

        val outcome = repository(dao, source).mutateAll(MailAction.MOVE, listOf("1", "2"), "INBOX", "Work")

        assertTrue(outcome is MailOutcome.Success)
        assertTrue(dao.rows.isEmpty())
    }

    @Test
    fun bulkAction_transportFailureKeepsEveryRow() {
        val dao = FakeEmailDao()
        listOf("1", "2").forEach { dao.put(row(it, "INBOX")) }
        val source = FakeMailSource(actionOutcome = MailOutcome.UpstreamFailure("offline"))

        val outcome = repository(dao, source).mutateAll(MailAction.SPAM, listOf("1", "2"), "INBOX")

        assertTrue(outcome is MailOutcome.UpstreamFailure)
        assertEquals(2, dao.rows.size)
    }

    @Test
    fun markReadFailure_leavesTheRowUnread() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 0, failed = listOf("42" to "no such message"))),
        )

        val outcome = repository(dao, source).markRead("42", "INBOX")

        assertTrue(outcome is MailOutcome.ActionRejected)
        assertEquals("unread", dao.getById("42", "INBOX")?.status)
    }

    @Test
    fun markReadNetworkFailure_leavesTheRowUnread() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("relay is down"))

        val outcome = repository(dao, source).markRead("42", "INBOX")

        assertTrue(outcome is MailOutcome.ServiceUnavailable)
        assertEquals("unread", dao.getById("42", "INBOX")?.status)
    }

    @Test
    fun markReadSuccess_marksTheRowRead() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 1, failed = emptyList())))

        assertTrue(repository(dao, source).markRead("42", "INBOX") is MailOutcome.Success)
        assertEquals("read", dao.getById("42", "INBOX")?.status)
    }

    // --- Older mail and reliable deltas (KyPost-Server #348, #349) -------------------------------

    private fun snapshotOf(vararg ids: String) =
        MailFetchResult(tabs = emptyList(), messages = ids.map { email(it, body = null) }, isDelta = false)

    private fun page(vararg ids: String, hasMore: Boolean? = true, next: String? = "next-${ids.lastOrNull()}") =
        MailOutcome.Success(MailPage(ids.map { email(it, body = null) }, hasMore, next))

    /** agedOut is mail that still exists below the window. Deleting it lost real mail on every
     *  arrival; keeping it as a window row let the next snapshot prune it instead. */
    @Test
    fun agedOutRowIsKeptAndSurvivesTheNextSnapshot() {
        val dao = FakeEmailDao()
        dao.put(row("old", "INBOX"))

        reconcileFetchResult(
            dao, "INBOX", "relay",
            MailFetchResult(tabs = emptyList(), messages = listOf(email("new")), isDelta = true, agedOutMessageIds = listOf("old")),
        )
        reconcileFetchResult(dao, "INBOX", "relay", snapshotOf("new"))

        assertEquals(setOf("INBOX" to "old", "INBOX" to "new"), dao.rows.keys)
    }

    @Test
    fun removedStillDeletesARowOutsideTheWindow() {
        val dao = FakeEmailDao()
        dao.put(row("old", "INBOX").copy(inWindow = false))

        reconcileFetchResult(
            dao, "INBOX", "relay",
            MailFetchResult(tabs = emptyList(), messages = emptyList(), isDelta = true, removedMessageIds = listOf("old")),
        )

        assertTrue(dao.rows.isEmpty())
    }

    /** The daily since=0 snapshot lists only the window; mail the user paged in is older than it. */
    @Test
    fun pagedInMailSurvivesTheDailySnapshot() {
        val dao = FakeEmailDao()
        dao.put(row("w1", "INBOX"))
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(snapshotOf("w1")))
        source.olderPages += page("p1", "p2")
        val repo = repository(dao, source)

        assertTrue(repo.loadOlder("INBOX", "w1") is MailOutcome.Success)
        repo.refreshFolder("INBOX", forceFullResync = true)

        assertEquals(setOf("INBOX" to "w1", "INBOX" to "p1", "INBOX" to "p2"), dao.rows.keys)
    }

    /** A page row is metadata only. Taking it whole would clear the PGP flags that keep a
     *  client-protected message from being fetched, and a cached body. */
    @Test
    fun anOlderPageRefreshesReadStateButKeepsWhatOnlyTheWindowCarries() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = "cached", pgpEncrypted = true).copy(hasAttachments = true))
        val source = FakeMailSource()
        source.olderPages += MailOutcome.Success(MailPage(listOf(email("42", body = null, status = "read")), true, "41"))

        repository(dao, source).loadOlder("INBOX", "43")

        val kept = dao.getById("42", "INBOX")!!
        assertEquals("read", kept.status)
        assertEquals("cached", kept.body)
        assertTrue(kept.pgpEncrypted)
        assertTrue(kept.hasAttachments)
        assertTrue("a held window row stays a window row", kept.inWindow)
    }

    /** A server without before= answers with its newest window. That is not older mail. */
    @Test
    fun olderPageFromAServerWithoutPagingIsRefusedAndStoresNothing() {
        val dao = FakeEmailDao()
        val source = FakeMailSource()
        source.olderPages += page("w1", hasMore = null, next = null)

        val outcome = repository(dao, source).loadOlder("INBOX", "w9")

        assertEquals(OLDER_MAIL_UNSUPPORTED, (outcome as MailOutcome.BadRequest).message)
        assertTrue(dao.rows.isEmpty())
    }

    private fun overflowDelta() = MailFetchResult(
        tabs = emptyList(),
        messages = listOf(email("n1", body = null)),
        isDelta = true,
        hasMore = true,
        nextBefore = "n1",
        checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "c-2", wasFullResync = false),
    )

    /** More new mail than the window holds: page down to mail already held, then commit. */
    @Test
    fun deltaOverflowPagesDownToHeldMailBeforeCommittingTheCursor() {
        val dao = FakeEmailDao()
        dao.put(row("held", "INBOX"))
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(overflowDelta()))
        source.olderPages += page("o1", next = "o1")
        source.olderPages += page("o2", "held", next = "held")

        val outcome = repository(dao, source, cursors).refreshFolder("INBOX")

        assertTrue(outcome is MailOutcome.Success)
        assertEquals(listOf("n1", "o1"), source.befores)
        assertEquals(setOf("held", "n1", "o1", "o2"), dao.rows.keys.map { it.second }.toSet())
        assertEquals(listOf(Triple("sub-1", "INBOX", "c-2")), cursors.saved)
    }

    /** The skipped mail is only reachable from the old cursor, so a failed page must not advance
     *  it — and the pages that did arrive must not be stored, or the retry would stop at them as
     *  "held" and commit past the page that failed. */
    @Test
    fun deltaOverflowWithAFailedPageKeepsTheCursorAndTheRetryWalksEveryPage() {
        val dao = FakeEmailDao()
        dao.put(row("held", "INBOX"))
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(overflowDelta()))
        source.olderPages += page("o1", next = "o1")
        source.olderPages += MailOutcome.UpstreamFailure("imap down")
        val repo = repository(dao, source, cursors)

        assertTrue(repo.refreshFolder("INBOX") is MailOutcome.UpstreamFailure)
        assertTrue(cursors.saved.isEmpty())
        assertEquals(setOf("held"), dao.rows.keys.map { it.second }.toSet())

        source.befores.clear()
        source.olderPages += page("o1", next = "o1")
        source.olderPages += page("o2", "held", next = "held")
        assertTrue(repo.refreshFolder("INBOX") is MailOutcome.Success)

        assertEquals(listOf("n1", "o1"), source.befores)
        assertEquals(setOf("held", "n1", "o1", "o2"), dao.rows.keys.map { it.second }.toSet())
        assertEquals(listOf(Triple("sub-1", "INBOX", "c-2")), cursors.saved)
    }

    /** A failed walk must leave nothing that a retry could mistake for held mail. If the window
     *  were stored, newer mail arriving before the retry pushes it below the next window, the
     *  retry's first page holds it, and the walk stops and commits above the mail it skipped. */
    @Test
    fun aFailedOverflowStoresNothingSoARetryAfterNewMailStillReachesHeldMail() {
        val dao = FakeEmailDao()
        dao.put(row("held", "INBOX"))
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(overflowDelta().copy(messages = listOf(email("w2", body = null)), nextBefore = "w2")),
        )
        source.olderPages += page("o1", next = "o1")
        source.olderPages += MailOutcome.UpstreamFailure("imap down")
        val repo = repository(dao, source, cursors)

        assertTrue(repo.refreshFolder("INBOX") is MailOutcome.UpstreamFailure)
        assertEquals("nothing from a failed walk is stored", setOf("held"), dao.rows.keys.map { it.second }.toSet())

        // Newer mail arrived: w2 is now below the window, the first thing the retry pages into.
        source.fetchOutcome = MailOutcome.Success(overflowDelta().copy(messages = listOf(email("w3", body = null)), nextBefore = "w3"))
        source.befores.clear()
        source.olderPages += page("w2", next = "w2")
        source.olderPages += page("o1", next = "o1")
        source.olderPages += page("o2", "held", next = "held")
        assertTrue(repo.refreshFolder("INBOX") is MailOutcome.Success)

        assertEquals(listOf("w3", "w2", "o1"), source.befores)
        assertEquals(setOf("held", "w3", "w2", "o1", "o2"), dao.rows.keys.map { it.second }.toSet())
        assertEquals(listOf(Triple("sub-1", "INBOX", "c-2")), cursors.saved)
    }

    /** A crash while storing the walk must not leave the window behind as held mail. */
    @Test
    fun windowAndOverflowAreStoredTogetherOrNotAtAll() {
        val dao = FakeEmailDao()
        dao.put(row("held", "INBOX"))
        dao.failUpsertOf = "o1"
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(overflowDelta()))
        source.olderPages += page("o1", "held", next = "held")

        runCatching { repository(dao, source, cursors).refreshFolder("INBOX") }

        assertEquals(setOf("held"), dao.rows.keys.map { it.second }.toSet())
        assertTrue(cursors.saved.isEmpty())
    }

    /** Overflow with nowhere to page from cannot be reached, so the cursor must not pass it. */
    @Test
    fun deltaOverflowWithoutAUsableNextBeforeKeepsTheCursor() {
        val cursors = FakeCursorProvider()
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(overflowDelta().copy(nextBefore = null)))

        assertTrue(repository(FakeEmailDao(), source, cursors).refreshFolder("INBOX") is MailOutcome.UpstreamFailure)
        assertTrue(cursors.saved.isEmpty())
    }

    /** `delta: false` answering a cursor (the window forgot it) is a snapshot: it replaces the
     *  window, and a window row older than all of it aged out unreported, so it is kept. */
    @Test
    fun snapshotForAForgottenCursorKeepsOlderRowsAndPrunesOnlyAbsentNewerOnes() {
        val dao = FakeEmailDao()
        dao.put(row("gone", "INBOX").copy(atUtc = "2026-05-02T00:00:00Z"))
        dao.put(row("aged", "INBOX").copy(atUtc = "2026-01-01T00:00:00Z"))
        dao.put(row("paged", "INBOX").copy(atUtc = "2025-01-01T00:00:00Z", inWindow = false))
        val snapshot = MailFetchResult(
            tabs = emptyList(),
            messages = listOf(email("w1", body = null).copy(atUtc = "2026-05-01T00:00:00Z")),
            isDelta = false,
            checkpoint = MailCheckpoint(subscriberId = "sub-1", cursor = "c-new", wasFullResync = false),
        )

        repository(dao, FakeMailSource(fetchOutcome = MailOutcome.Success(snapshot))).refreshFolder("INBOX")

        assertEquals(setOf("w1", "aged", "paged"), dao.rows.keys.map { it.second }.toSet())
        assertEquals(false, dao.getById("aged", "INBOX")?.inWindow)
    }

    /** The relay keeps a window and cursor per limit; a cursor sent with another limit is unknown. */
    @Test
    fun windowAndPagesAlwaysAskForTheSameLimit() {
        val source = FakeMailSource(fetchOutcome = MailOutcome.Success(overflowDelta()))
        source.olderPages += page("o1", hasMore = false, next = null)
        source.olderPages += page("o0", hasMore = false, next = null)
        val repo = repository(FakeEmailDao(), source)

        repo.refreshFolder("INBOX")
        repo.loadOlder("INBOX", "o1")

        assertEquals(listOf(WINDOW_LIMIT, WINDOW_LIMIT, WINDOW_LIMIT), source.limits)
    }

    /** Enrollment drops server-decrypted plaintext by the pgpEncrypted flag, which an older page
     *  never carries. A body cached on such a row would outlive that purge. */
    @Test
    fun aBodyOpenedOnAnOutOfWindowRowIsNotCached() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", body = null).copy(inWindow = false))
        val source = FakeMailSource().apply {
            bodyOutcome = MailOutcome.Success(
                MailMessageBody(html = "decrypted by the server", toAddresses = emptyList(), ccAddresses = emptyList()),
            )
        }

        val body = (repository(dao, source).fetchBody("42", "INBOX") as MailOutcome.Success).value

        assertEquals("decrypted by the server", body.html)
        assertNull(dao.getById("42", "INBOX")?.body)
    }

    /** A full disk while storing a page must come back as a failure the screen can show, not an
     *  exception that kills the Inbox's worker thread and the app with it. */
    @Test
    fun aStorageFailureWhileLoadingOlderMailIsReportedNotThrown() {
        val dao = FakeEmailDao()
        dao.failUpsertOf = "p1"
        val source = FakeMailSource()
        source.olderPages += page("p1", next = "p1")

        val outcome = repository(dao, source).loadOlder("INBOX", "w1")

        assertEquals(OLDER_MAIL_NOT_SAVED, (outcome as MailOutcome.BadRequest).message)
        assertTrue(dao.rows.isEmpty())
    }

    /** A failed read of the row to page from is a storage failure the user can retry, never "no
     *  older mail": the screen hides the footer for good on a null. */
    @Test
    fun aFailedAnchorReadIsAStorageFailureAndTheRetryPages() {
        val dao = FakeEmailDao()
        dao.put(row("w1", "INBOX"))
        dao.failNextFolderRead = true
        val source = FakeMailSource()
        source.olderPages += page("p1", next = "p1")
        val repo = repository(dao, source)

        assertEquals(OLDER_MAIL_NOT_SAVED, (repo.loadOlderFrom("INBOX", null) as MailOutcome.BadRequest).message)

        assertTrue(repo.loadOlderFrom("INBOX", null) is MailOutcome.Success)
        assertEquals(listOf("w1"), source.befores)
    }

    @Test
    fun anEmptyFolderHasNothingToPageFrom() {
        assertNull(repository(FakeEmailDao(), FakeMailSource()).loadOlderFrom("INBOX", null))
    }

    // --- Mark unread (KyPost-Server #350) --------------------------------------------------------

    @Test
    fun markUnreadSuccess_marksTheRowUnreadInItsFolderOnly() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", status = "read"))
        dao.put(row("42", "Archive", status = "read"))
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 1, failed = emptyList())))

        assertTrue(repository(dao, source).markUnread("42", "INBOX") is MailOutcome.Success)

        assertEquals(MailAction.UNREAD, source.actions.single().first)
        assertEquals("unread", dao.getById("42", "INBOX")?.status)
        assertEquals("read", dao.getById("42", "Archive")?.status)
    }

    /** A server without the action answers 400; the row stays read and the reason reaches the user. */
    @Test
    fun markUnreadOnAServerWithoutTheAction_keepsTheRowAndReportsWhy() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", status = "read"))
        val source = FakeMailSource(actionOutcome = MailOutcome.BadRequest("unsupported action"))

        val outcome = repository(dao, source).markUnread("42", "INBOX")

        assertEquals("unsupported action", outcome.userFacingMessage())
        assertEquals("read", dao.getById("42", "INBOX")?.status)
    }

    @Test
    fun markUnreadRejected_keepsTheRowRead() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", status = "read"))
        val source = FakeMailSource(
            actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 0, failed = listOf("42" to "no such message"))),
        )

        assertTrue(repository(dao, source).markUnread("42", "INBOX") is MailOutcome.ActionRejected)
        assertEquals("read", dao.getById("42", "INBOX")?.status)
    }

    // --- optimistic display: in memory only, Room keeps confirmed state ---------------------------

    private fun snapshot(vararg ids: String) =
        MailOutcome.Success(MailFetchResult(tabs = emptyList(), messages = ids.map { email(it, body = null) }))

    @Test
    fun aRowWithAnActionInFlightIsHiddenEvenFromARefresh() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        dao.put(row("7", "INBOX"))
        val source = FakeMailSource(fetchOutcome = snapshot("42", "7"))
        val repository = repository(dao, source)
        var seen: List<String>? = null
        source.duringAction = {
            repository.refreshFolder("INBOX")
            seen = repository.cachedEmails("INBOX").map { it.id }
        }

        repository.archive("42", "INBOX")

        assertEquals(listOf("7"), seen)
    }

    @Test
    fun aFailedActionShowsTheRowAgain() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("relay is down"))
        val repository = repository(dao, source)

        repository.delete("42", "INBOX")

        assertEquals(listOf("42"), repository.cachedEmails("INBOX").map { it.id })
    }

    /** The refresh read the window before the delete landed and writes after it, so that row is
     *  stale and must not come back. */
    @Test
    fun aRefreshThatReadTheWindowBeforeADeleteDoesNotResurrectIt() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(fetchOutcome = snapshot("42", "7"))
        val repository = repository(dao, source)
        source.duringRead = { source.duringRead = null; repository.delete("42", "INBOX") }

        repository.refreshFolder("INBOX")

        assertEquals(setOf("INBOX" to "7"), dao.rows.keys)
        assertEquals(listOf("7"), repository.cachedEmails("INBOX").map { it.id })
    }

    /** A native mailbox keeps a message's id across a move, so a snooze wakes it into INBOX under
     *  the id it was removed with. A refresh started after the removal is the server's word. */
    @Test
    fun aMessageBackUnderTheSameIdShowsOnTheNextRefresh() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(fetchOutcome = snapshot("7"))
        val repository = repository(dao, source)

        repository.delete("42", "INBOX")
        repository.refreshFolder("INBOX")
        source.fetchOutcome = snapshot("42", "7")
        repository.refreshFolder("INBOX")

        assertEquals(setOf("INBOX" to "42", "INBOX" to "7"), dao.rows.keys)
        assertEquals(setOf("42", "7"), repository.cachedEmails("INBOX").map { it.id }.toSet())
    }

    @Test
    fun aDeltaThatReadTheWindowBeforeADeleteDoesNotResurrectIt() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource(
            fetchOutcome = MailOutcome.Success(
                MailFetchResult(tabs = emptyList(), messages = listOf(email("42", body = null)), isDelta = true),
            ),
        )
        val repository = repository(dao, source)
        source.duringRead = { source.duringRead = null; repository.delete("42", "INBOX") }

        repository.refreshFolder("INBOX")

        assertTrue(dao.rows.isEmpty())
    }

    @Test
    fun aRemovalIsScopedToItsFolder() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        dao.put(row("42", "Archive"))
        val repository = repository(dao, FakeMailSource())

        repository.delete("42", "INBOX")

        assertEquals(listOf("42"), repository.cachedEmails("Archive").map { it.id })
    }

    /** 3.9: the opened message must not stay bold while the read flag is on the wire. */
    @Test
    fun markReadInFlight_showsTheRowReadButLeavesRoomUnconfirmed() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        val repository = repository(dao, source)
        var shown: String? = null
        var stored: String? = null
        source.duringAction = {
            shown = repository.cachedEmails("INBOX").single().status
            stored = dao.getById("42", "INBOX")?.status
        }

        repository.markRead(repository.beginRead("42", "INBOX"))

        assertEquals("read", shown)
        assertEquals("unread", stored)
    }

    /** UIDs are small integers in every account: the next account's INBOX 42 must not stay hidden. */
    @Test
    fun aSessionResetForgetsTheProcessWideRemovals() {
        PendingMailActions.process.markRemoved("INBOX" to "42")

        org.kysecurity.mail.ProcessState.resetAll()

        assertTrue(PendingMailActions.process.removed.isEmpty())
    }

    /** The session ends while the delete is on the wire, and the next one caches a message with the
     *  same folder and UID. The late success belongs to the old session and must touch nothing. */
    @Test
    fun aDeleteCompletingAfterASessionResetLeavesTheNextSessionsMessage() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource()
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        source.duringAction = {
            org.kysecurity.mail.ProcessState.resetAll()
            pending.resetForNewSession()
            dao.rows.clear()
            dao.put(row("42", "INBOX", status = "unread").copy(subject = "next session"))
        }

        repository.delete("42", "INBOX")

        assertEquals("next session", dao.getById("42", "INBOX")?.subject)
        assertEquals(listOf("42"), repository.cachedEmails("INBOX").map { it.id })
        assertTrue(pending.removed.isEmpty())
    }

    @Test
    fun aMarkReadCompletingAfterASessionResetLeavesTheNextSessionsMessageUnread() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource()
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        source.duringAction = {
            org.kysecurity.mail.ProcessState.resetAll()
            pending.resetForNewSession()
            dao.rows.clear()
            dao.put(row("42", "INBOX"))
        }

        repository.markRead(repository.beginRead("42", "INBOX"))

        assertEquals("unread", dao.getById("42", "INBOX")?.status)
    }

    /** An old-session action finishing must not clear the same key for a newer action in flight. */
    @Test
    fun aStaleCompletionDoesNotClearANewerPendingRemoval() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("down"))
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        source.duringAction = {
            org.kysecurity.mail.ProcessState.resetAll()
            pending.resetForNewSession()
            pending.removing["INBOX" to "42"] = PendingMail("42", "INBOX", org.kysecurity.mail.ProcessState.generation(), read = false)
        }

        repository.delete("42", "INBOX")

        assertTrue(pending.removing.containsKey("INBOX" to "42"))
    }

    // --- actions begun on the caller's thread, run later on a worker ------------------------------

    /** Queued under the old account; by the time a worker runs it, the purge has reset the session
     *  and a replacement row with the same folder and UID is cached, while the old pairing is not
     *  yet cleared and would still authenticate a request. */
    @Test
    fun aDeleteQueuedBeforeAnAccountReplacementSendsNothingAndKeepsTheReplacementRow() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource()
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        val queued = repository.beginRemoval("42", "INBOX")

        org.kysecurity.mail.ProcessState.advanceGeneration()
        org.kysecurity.mail.ProcessState.resetAll()
        pending.resetForNewSession()
        dao.rows.clear()
        dao.put(row("42", "INBOX").copy(subject = "replacement"))
        repository.delete(queued)

        assertTrue("the old session's request was sent", source.actions.isEmpty())
        assertEquals("replacement", dao.getById("42", "INBOX")?.subject)
        assertEquals(listOf("42"), repository.cachedEmails("INBOX").map { it.id })
        assertTrue(pending.removed.isEmpty())
    }

    /** The row is hidden from the moment the action is begun, not from when a worker picks it up. */
    @Test
    fun aRemovalBegunButNotYetRunIsHiddenFromARefresh() {
        val dao = FakeEmailDao()
        val repository = repository(dao, FakeMailSource(fetchOutcome = snapshot("42", "7")))

        repository.beginRemoval("42", "INBOX")
        repository.refreshFolder("INBOX")

        assertEquals(listOf("7"), repository.cachedEmails("INBOX").map { it.id })
    }

    @Test
    fun aReadBegunButNotYetRunShowsTheRowRead() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource())

        repository.beginRead("42", "INBOX")

        assertEquals("read", repository.cachedEmails("INBOX").single().status)
    }

    @Test
    fun anAbandonedRemovalShowsTheRowAgain() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource())

        repository.abandon(repository.beginRemoval("42", "INBOX"))

        assertEquals(listOf("42"), repository.cachedEmails("INBOX").map { it.id })
    }

    /** A failed read clears its overlay, and the list showing it has to repaint to say so. */
    @Test
    fun aFailedReadTellsTheListToRepaint() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("down")))
        var repaints = 0
        repository.setOverlayListener { repaints++ }

        repository.markRead(repository.beginRead("42", "INBOX"))

        assertEquals(1, repaints)
        assertEquals("unread", repository.cachedEmails("INBOX").single().status)
    }

    /** An explicit Mark read or Mark unread is server first: no overlay while it is on the wire. */
    @Test
    fun anExplicitMarkReadTakesNoOverlay() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        val repository = repository(dao, source)
        var shown: String? = null
        source.duringAction = { shown = repository.cachedEmails("INBOX").single().status }

        repository.markRead("42", "INBOX")

        assertEquals("unread", shown)
        assertEquals("read", dao.getById("42", "INBOX")?.status)
    }

    /** Open, Mark unread, reopen: ReadStateLane runs read, unread, read. The first read finishing
     *  must not drop the reopen's overlay while its read is still queued. */
    @Test
    fun anEarlierReadFinishingKeepsALaterReadsOverlay() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        val repository = repository(dao, source)
        val first = repository.beginRead("42", "INBOX")
        val second = repository.beginRead("42", "INBOX")

        repository.markRead(first)
        repository.markUnread("42", "INBOX")

        assertEquals("unread", dao.getById("42", "INBOX")?.status)
        assertEquals("read", repository.cachedEmails("INBOX").single().status)
        repository.abandon(second)
        assertEquals("unread", repository.cachedEmails("INBOX").single().status)
    }

    /** Captured when the user acted, then the session ended before the lane ran it. */
    @Test
    fun aMarkUnreadFromAnEndedSessionSendsNothing() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX", status = "read"))
        val source = FakeMailSource()
        val repository = repository(dao, source)
        val session = org.kysecurity.mail.ProcessState.generation()

        org.kysecurity.mail.ProcessState.advanceGeneration()
        val outcome = repository.markUnread("42", "INBOX", session)

        assertTrue(outcome is MailOutcome.Unauthorized)
        assertTrue(source.actions.isEmpty())
        assertEquals("read", dao.getById("42", "INBOX")?.status)
    }

    /** The bulk path: claimed under the old account, run after the replacement cached rows with the
     *  same folder and UIDs. Nothing is sent and the replacement rows stay. */
    @Test
    fun aBulkDeleteQueuedBeforeAnAccountReplacementSendsNothingAndKeepsTheReplacementRows() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX"))
        dao.put(row("2", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 2, failed = emptyList())))
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        val claims = repository.beginRemovals(listOf("1", "2"), "INBOX")

        org.kysecurity.mail.ProcessState.advanceGeneration()
        org.kysecurity.mail.ProcessState.resetAll()
        pending.resetForNewSession()
        dao.rows.clear()
        dao.put(row("1", "INBOX").copy(subject = "replacement 1"))
        dao.put(row("2", "INBOX").copy(subject = "replacement 2"))
        repository.mutateAll(MailAction.DELETE, claims)

        assertTrue("the old session's request was sent", source.actions.isEmpty())
        assertEquals(setOf("INBOX" to "1", "INBOX" to "2"), dao.rows.keys)
        assertEquals(setOf("1", "2"), repository.cachedEmails("INBOX").map { it.id }.toSet())
        assertTrue(pending.removed.isEmpty())
    }

    /** Undo holds an action before it is claimed. The claim carries the session of the tap, so a
     *  reset during the Undo window still stops it. */
    @Test
    fun aClaimTakenAfterUndoWithTheTapsSessionSendsNothingOnceItEnded() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        val repository = repository(dao, source)
        val tapped = org.kysecurity.mail.ProcessState.generation()
        org.kysecurity.mail.ProcessState.advanceGeneration()

        repository.delete(repository.beginRemoval("42", "INBOX", tapped))

        assertTrue(source.actions.isEmpty())
        assertEquals(setOf("INBOX" to "42"), dao.rows.keys)
    }

    /** The same race at the last step: the reset lands while the relay call is in flight. */
    @Test
    fun aBulkDeleteCompletingAfterAResetTouchesNothing() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX"))
        val pending = PendingMailActions()
        val source = FakeMailSource(actionOutcome = MailOutcome.Success(MailActionOutcome(processed = 1, failed = emptyList())))
        val repository = MailRepository(dao, source, FakeCursorProvider(), pending)
        source.duringAction = {
            org.kysecurity.mail.ProcessState.resetAll()
            pending.resetForNewSession()
            dao.rows.clear()
            dao.put(row("1", "INBOX").copy(subject = "replacement"))
        }

        repository.mutateAll(MailAction.DELETE, repository.beginRemovals(listOf("1"), "INBOX"))

        assertEquals("replacement", dao.getById("1", "INBOX")?.subject)
        assertTrue(pending.removed.isEmpty())
    }

    /** A failed removal is the inbox's to restore (or to drop, if the account moved on); a cache
     *  repaint behind its back would override that decision. */
    @Test
    fun aFailedRemovalDoesNotAskTheListToRepaint() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("down")))
        var repaints = 0
        repository.setOverlayListener { repaints++ }

        repository.delete(repository.beginRemoval("42", "INBOX"))

        assertEquals(0, repaints)
    }

    /** A refresh that filtered before the delete landed, and writes after it, must not write the
     *  row back: the removal waits for a refresh write already under way. */
    @Test
    fun aConfirmedDeleteIsNotUndoneByARefreshWriteAlreadyUnderWay() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource(fetchOutcome = snapshot("42", "7")))
        val writing = java.util.concurrent.CountDownLatch(1)
        val resume = java.util.concurrent.CountDownLatch(1)
        dao.beforeUpsert = {
            dao.beforeUpsert = null
            writing.countDown()
            resume.await(5, java.util.concurrent.TimeUnit.SECONDS)
        }
        val refresh = Thread { repository.refreshFolder("INBOX") }.apply { start() }
        assertTrue(writing.await(5, java.util.concurrent.TimeUnit.SECONDS))

        val delete = Thread { repository.delete(repository.beginRemoval("42", "INBOX")) }.apply { start() }
        delete.join(500) // Without the shared lock the delete finishes here, ahead of the write.
        resume.countDown()
        refresh.join(5_000)
        delete.join(5_000)

        assertTrue("the deleted row was written back", !dao.rows.containsKey("INBOX" to "42"))
    }

    /** An older page read before the delete landed carries the row too. */
    @Test
    fun aConfirmedDeleteIsNotWrittenBackByAnOlderPage() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val source = FakeMailSource()
        source.olderPages += page("42", "41")
        val repository = repository(dao, source)
        source.duringRead = { source.duringRead = null; repository.delete(repository.beginRemoval("42", "INBOX")) }

        repository.loadOlder("INBOX", "43")

        assertEquals(setOf("INBOX" to "41"), dao.rows.keys)
    }

    @Test
    fun markReadFailure_showsTheRowUnreadAgain() {
        val dao = FakeEmailDao()
        dao.put(row("42", "INBOX"))
        val repository = repository(dao, FakeMailSource(actionOutcome = MailOutcome.ServiceUnavailable("down")))

        repository.markRead(repository.beginRead("42", "INBOX"))

        assertEquals("unread", repository.cachedEmails("INBOX").single().status)
    }

    // --- Preview snippet (KyPost-Server #351) ----------------------------------------------------

    /** "updated" rows carry no preview; the stored one stays, except on encrypted mail. */
    @Test
    fun anUpdatedRowKeepsItsPreviewUnlessEncrypted() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX").copy(preview = "stored snippet"))
        dao.put(row("2", "INBOX").copy(preview = "stored snippet"))

        reconcileFetchResult(
            dao, "INBOX", "relay",
            MailFetchResult(
                tabs = emptyList(),
                messages = listOf(
                    email("1", body = null, status = "read").copy(preview = ""),
                    email("2", body = null, status = "read").copy(preview = "", pgpEncrypted = true),
                ),
                isDelta = true,
                updatedMessageIds = setOf("1", "2"),
            ),
        )

        assertEquals("stored snippet", dao.getById("1", "INBOX")?.preview)
        assertEquals("", dao.getById("2", "INBOX")?.preview)
    }

    @Test
    fun aNewPreviewReplacesTheStoredOne() {
        val dao = FakeEmailDao()
        dao.put(row("1", "INBOX").copy(preview = "old"))

        reconcileFetchResult(
            dao, "INBOX", "relay",
            MailFetchResult(tabs = emptyList(), messages = listOf(email("1", body = null).copy(preview = "new")), isDelta = false),
        )

        assertEquals("new", dao.getById("1", "INBOX")?.preview)
    }
}
