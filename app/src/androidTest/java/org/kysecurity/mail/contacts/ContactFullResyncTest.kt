package org.kysecurity.mail.contacts

import androidx.room.Room
import kotlinx.serialization.json.*
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.data.HostedBook
import org.kysecurity.mail.hosted.MailScope
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.kysecurity.mail.data.AppDatabase
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.GroupEntity
import org.kysecurity.mail.push.ReconnectExpectation
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** After tombstone GC the server can no longer say what it deleted, so the since=0 snapshot is
 *  the only truth: a local contact absent from it is gone, unless it is still waiting to be sent. */
@RunWith(AndroidJUnit4::class)
class ContactFullResyncTest {

    private lateinit var db: AppDatabase
    private lateinit var server: FakeContactServer
    private lateinit var cursorStore: ContactCursorStore
    private lateinit var repository: ContactSyncRepository

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        server = FakeContactServer()
        cursorStore = ContactCursorStore(context, db)
        repository = ContactSyncRepository(
            db = db,
            client = ContactSyncClient(callFactory = server),
            cursorStore = cursorStore,
            pairingProvider = { TEST_PAIRING },
        )
        // A contact synced long ago whose tombstone the server has since collected.
        runBlocking {
            db.contactDao().upsertAll(listOf(ContactEntity(uid = "gone", rev = 3, fn = "Gone")))
            cursorStore.advanceCursor(TEST_PAIRING.subscriberId, 5)
        }
        server.seed(*Array(12) { ContactDto(uid = "remote-$it", fn = "Remote $it") })
        server.gcHighWater = 10
    }

    @After
    fun tearDown() = db.close()

    @Test
    fun encryptedRoundTripProtectsWebFieldsAndNewerEdits() = runBlocking {
        val origin = "https://mail.krotri.app"
        val pair = TEST_PAIRING.copy(serverUrl = origin, deviceId = "device")
        val scope = MailScope(origin, "https://id.krotri.app", "client", "org", "member", "generation", 1)
        val key = ByteArray(32) { it.toByte() }
        val record = HostedBook(subscriber = pair.subscriberId, device = "device", scope = scope.encode(),
            iv = byteArrayOf(), wrapped = byteArrayOf(1))
        val dao = db.hostedBookDao()
        dao.save(record)
        val owner = ReconnectExpectation(pair.subscriberId, origin)
        val store = object : ContactsOwnerStore {
            override fun contactsOwner() = owner
            override fun setContactsOwner(owner: ReconnectExpectation?) = error("Owner must not change")
            override fun storedAccount() = owner
        }
        val repo = ContactSyncRepository(db, ContactSyncClient(callFactory = server), cursorStore, store, { origin }) { pair }
        val initial = """{"rows":[{"uid":"one","fn":"Web","rev":1,"future":{"flag":true},"groupIDs":["g"],"emails":[{"value":"a@example.invalid","extra":42}]}],"groups":[{"id":"g","name":"Group","rev":1}]}"""
        fun publish(body: JsonObject) = JsonObject(body + ("revision" to JsonPrimitive(body.getValue("revision").jsonPrimitive.long + 1)))
        var web = publish(HostedSnapshot(0, initial.toByteArray()).payload(scope, key))
        var newer = true
        val session = ProcessState.generation()
        val sync = HostedBookSync(db, repo, { pair }, { owner }, origin, { _, write ->
            if (write == null) web else {
                assertEquals(web["revision"], write["revision"])
                web = publish(write)
                if (newer) {
                    newer = false
                    repo.queueCreate(ContactDto(fn = "Later"), session = session)
                }
                buildJsonObject { put("ok", true) }
            }
        }, { true })
        suspend fun run() = sync.run(requireNotNull(dao.read()), key) { error("unexpected conflict") }
        assertTrue(run())
        assertEquals("Group", db.groupDao().getById("g")?.name)
        val original = requireNotNull(db.contactDao().getByUid("one")).toDto()
        repo.queueUpdate(original.copy(fn = "Phone"), false, session = session)
        assertTrue(run())
        val row = HostedSnapshot.open(scope, key, web).rows.single()
        assertEquals(JsonPrimitive("Phone"), row["fn"])
        assertEquals(JsonPrimitive(true), row.getValue("future").jsonObject["flag"])
        assertEquals(JsonPrimitive(42), row.getValue("emails").jsonArray.single().jsonObject["extra"])
        assertEquals(1, repo.unsyncedChangeCount())
        assertTrue(run())
        assertEquals(2, HostedSnapshot.open(scope, key, web).rows.size)
        assertEquals(0, repo.unsyncedChangeCount())
        repo.queueDelete("one", 2, session)
        val changed = HostedSnapshot.open(scope, key, web)
        web = publish(HostedSnapshot(changed.revision, changed.document.toString().replace("Phone", "Remote").toByteArray()).payload(scope, key))
        assertTrue(!sync.run(requireNotNull(dao.read()), key) { ContactChoice.DECIDE_LATER })
        assertEquals(1, repo.unsyncedChangeCount())
        assertTrue(sync.run(requireNotNull(dao.read()), key) { ContactChoice.KEEP_PHONE })
        assertEquals(1, HostedSnapshot.open(scope, key, web).rows.size)
        assertEquals(0, repo.unsyncedChangeCount())
    }

    private suspend fun localUids() = db.contactDao().observeAll().first().map { it.uid }.toSet()

    @Test
    fun hostedRefusalPreservesRetainedContactsAndPendingChanges() = runBlocking {
        val hosted = TEST_PAIRING.copy(serverUrl = "https://mail.krotri.app")
        val account = ReconnectExpectation(hosted.subscriberId, hosted.serverUrl)
        val owner = object : ContactsOwnerStore {
            override fun contactsOwner() = ReconnectExpectation("previous", TEST_PAIRING.serverUrl)
            override fun setContactsOwner(owner: ReconnectExpectation?) = error("Unexpected adoption")
            override fun storedAccount() = account
        }
        val repo = ContactSyncRepository(db, ContactSyncClient(callFactory = server), cursorStore, owner) { hosted }
        val groups = GroupSyncRepository(db, GroupsSyncClient(callFactory = server)) { hosted }
        val group = GroupEntity("g", "Kept", 2)
        db.groupDao().upsertAll(listOf(group))
        repository.queueCreate(ContactDto(fn = "Pending", groupIDs = listOf("g"), photoRef = "old.png"))
        val before = db.contactDao().getAll()
        val outbox = db.pendingContactChangeDao().getAllPending()
        assertTrue(outbox.isNotEmpty())
        assertTrue(repo.keptContactsQuestion() == null)
        assertTrue(!repo.bringKeptContacts(account))
        assertTrue(!repo.removeKeptContacts(account))
        assertTrue(repo.destination() == null)
        assertTrue(repo.sync() is ContactSyncOutcome.ServiceUnavailable)
        assertTrue(groups.sync() is GroupSyncOutcome.ServiceUnavailable)
        assertTrue(server.requests.isEmpty())
        assertEquals(before, db.contactDao().getAll())
        assertEquals(outbox, db.pendingContactChangeDao().getAllPending())
        assertEquals(5L, cursorStore.cursor(hosted.subscriberId))
        assertEquals(listOf(group), db.groupDao().getAll())
    }

    private suspend fun refused(write: suspend () -> Unit) {
        try {
            write()
            error("Expected refused contact write")
        } catch (_: ContactWriteRefused) {
            // Expected rollback.
        }
    }

    @Test
    fun hostedSwitchDuringImportRollsBackEveryRow() = runBlocking {
        var reads = 0
        val repo = ContactSyncRepository(db, ContactSyncClient(callFactory = server), cursorStore,
            storedServerUrl = { if (++reads == 1) TEST_PAIRING.serverUrl else "https://mail.krotri.app" }) { null }
        val original = db.contactDao().getAll()
        refused { repo.queueImport(listOf(ContactDto(fn = "First"), ContactDto(fn = "Second"))) }
        assertEquals(2, reads)
        assertEquals(original, db.contactDao().getAll())
        assertEquals(0, repo.unsyncedChangeCount())
    }

    @Test
    fun lockedHostedOriginAndChangeBeforeCommitBlockLegacyWrites() = runBlocking {
        var origin: String? = TEST_PAIRING.serverUrl
        val repo = ContactSyncRepository(db, ContactSyncClient(callFactory = server), cursorStore,
            storedServerUrl = { origin }) { null }
        assertTrue(!repo.requiresEncryptedBook())
        val original = db.contactDao().getAll()
        for (host in listOf("https://mail.krotri.app", null, "invalid")) {
            origin = host
            assertTrue(repo.requiresEncryptedBook())
            refused { repo.queueCreate(ContactDto(fn = "Other")) }
            refused { repo.queueUpdate(ContactDto(uid = "gone", fn = "Changed"), identityChanged = false) }
            refused { repo.queueDelete("gone", 3) }
            refused { repo.queueImport(listOf(ContactDto(fn = "Imported"))) }
            assertEquals(original, db.contactDao().getAll())
            assertEquals(0, repo.unsyncedChangeCount())
        }
    }

    @Test
    fun tooOldPull_removesContactsTheSnapshotLacks() = runBlocking {
        assertTrue(repository.sync() is ContactSyncOutcome.Success)

        assertEquals(List(12) { "remote-$it" }.toSet(), localUids())
    }

    @Test
    fun tooOldPush_keepsCreatesStillWaitingToBeSent() = runBlocking {
        val refused = repository.queueCreate(ContactDto(fn = "Huge", notes = "x".repeat(1_100_000)))
        val sent = repository.queueCreate(ContactDto(fn = "Small"))

        repository.sync()

        assertEquals(List(12) { "remote-$it" }.toSet() + sent + refused, localUids())
    }

    /** A replaced or lost server book reports that it never held a contact. That is not the user
     *  deleting them all. */
    @Test
    fun anEmptyServerBook_keepsTheSyncedContacts() = runBlocking {
        cursorStore.resetCursor(TEST_PAIRING.subscriberId)
        val empty = ContactSyncRepository(
            db = db,
            client = ContactSyncClient(callFactory = FakeContactServer()),
            cursorStore = cursorStore,
            pairingProvider = { TEST_PAIRING },
        )

        assertTrue(empty.sync() is ContactSyncOutcome.Retry)

        assertEquals(setOf("gone"), localUids())
    }
}
