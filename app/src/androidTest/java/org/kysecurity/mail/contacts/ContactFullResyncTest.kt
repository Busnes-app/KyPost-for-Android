package org.kysecurity.mail.contacts

import androidx.room.Room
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

    private suspend fun localUids() = db.contactDao().observeAll().first().map { it.uid }.toSet()

    @Test
    fun hostedRefusalPreservesRetainedContactsAndPendingChanges() = runBlocking {
        val hosted = TEST_PAIRING.copy(serverUrl = "https://mail.krotri.app")
        val account = ReconnectExpectation(hosted.subscriberId, hosted.serverUrl)
        val owner = object : ContactsOwnerStore {
            override fun contactsOwner() = ReconnectExpectation("previous", TEST_PAIRING.serverUrl)
            override fun setContactsOwner(owner: ReconnectExpectation?) = error("Unexpected adoption")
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
}
