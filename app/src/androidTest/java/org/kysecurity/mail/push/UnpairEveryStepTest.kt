package org.kysecurity.mail.push

import android.content.Context
import android.system.Os
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.ContactSyncStateEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.EmailEntity
import org.kysecurity.mail.security.SecurityWipe

/** An unpair is stopped, and its writes fail, at every step it announces to
 *  `purgeStepObserverForTest`. The steps are read from a run, so a new one is covered by announcing it. */
@RunWith(AndroidJUnit4::class)
class UnpairEveryStepTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    /** The one the latest [clean] phone uses. */
    private lateinit var store: SecurePairingStore
    private val db get() = DataRuntime.graph(context).database

    private fun pairing(sub: String) = PairingData(
        subscriberId = sub, serverUrl = "https://127.0.0.1:1",
        registrationUrl = "https://127.0.0.1:1/register", pairingToken = "token",
        deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )
    private val old = ReconnectExpectation("sub", "https://127.0.0.1:1")

    private class Stopped : Error()

    /** The app's own start finishes an unfinished unpair too. When this class is the first in the process it
     *  could take the mark a test has just set. */
    @Before
    fun theAppHasStarted() {
        runBlocking { SecurityWipe.startupVerdict.await() }
    }

    private var online = true

    private enum class Trouble { STOP, ONE_FAILED_WRITE, NO_WRITES_FROM_HERE }

    @Test
    fun fromANormalPairing() = everyStep(afterReconnect = false)

    @Test
    fun afterAReconnect() = everyStep(afterReconnect = true)

    /** Neither the server nor Firebase can be reached. */
    @Test
    fun whileOldPushesCannotBeStopped() = everyStep(afterReconnect = false, online = false)

    private fun everyStep(afterReconnect: Boolean, online: Boolean = true) = runBlocking {
        val steps = mutableListOf<String>()
        this@UnpairEveryStepTest.online = online
        ChannelTeardown.forTest = { this@UnpairEveryStepTest.online }
        try {
            unpair(pairedPhone(afterReconnect)) { steps += it }
            theNextStart(mayBeUntouched = false)
            assertTrue("$steps", steps.containsAll(listOf("leaving", "deregister", "transport", "database", "pushState", "pairing", "pairingCommit", "pairingGone")))
            assertEquals("$steps", !online, "pushTransport" in steps)

            val broken = mutableListOf<String>()
            for (trouble in Trouble.entries) for ((at, name) in steps.withIndex()) {
                val repo = pairedPhone(afterReconnect)
                var step = 0
                try {
                    unpair(repo) {
                        when (step++) {
                            at -> if (trouble == Trouble.STOP) throw Stopped() else writes(allowed = false)
                            at + 1 -> if (trouble == Trouble.ONE_FAILED_WRITE) writes(allowed = true)
                        }
                    }
                } catch (_: Stopped) {
                } finally {
                    writes(allowed = true)
                }
                runCatching { theNextStart(mayBeUntouched = at == 0) }
                    .onFailure { broken += "$trouble at $at ($name): ${it.message}" }
            }
            assertEquals(broken.joinToString("\n"), 0, broken.size)
        } finally {
            writes(allowed = true)
            ChannelTeardown.forTest = null
            clean()
            ComposeDraftCache.take() // resetAll seals it; later classes need it open.
        }
    }

    /** An unfinished unpair stays one through a reconnect, and through a second try that can't be saved. */
    @Test
    fun theMarkStays(): Unit = runBlocking {
        try {
            clean()
            assertTrue(store.markLeaving(keepContacts = true))
            writes(allowed = false)
            assertEquals(false, store.markLeaving(keepContacts = false, contactsOwner = old))
            writes(allowed = true)
            assertEquals(true, store.unfinishedLeaving())
            assertEquals(null, store.contactsOwner())

            assertTrue(store.clearPairing(rememberForReconnect = true))
            assertEquals(true, store.unfinishedLeaving())
        } finally {
            writes(allowed = true)
            clean()
            ComposeDraftCache.take()
        }
    }

    private suspend fun unpair(repo: PushRepository, step: (String) -> Unit) {
        repo.purgeStepObserverForTest = step
        store.clearStepObserverForTest = { step("pairingCommit") }
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, keepContacts = true)
    }

    /** Settings and push state can't be written: no file can be made, renamed or deleted there. */
    private fun writes(allowed: Boolean) {
        for (dir in listOf(File(context.dataDir, "shared_prefs"), File(context.filesDir, "datastore"))) {
            dir.mkdirs()
            Os.chmod(dir.path, if (allowed) 0b111_000_000 else 0b101_000_000)
        }
    }

    /** What a new process sees: memory forgets what never reached the disk. */
    @Suppress("DEPRECATION")
    private fun restarted(): PushRepository {
        File(context.dataDir, "shared_prefs").listFiles().orEmpty().filter { it.extension == "xml" }.forEach {
            it.setLastModified(System.currentTimeMillis() - 60_000)
            context.getSharedPreferences(it.nameWithoutExtension, Context.MODE_MULTI_PROCESS).all
        }
        return PushRepository(context)
    }

    private suspend fun clean(): PushRepository {
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE).edit().clear().commit()
        store = SecurePairingStore(context)
        return PushRepository(context, store).also { assertEquals(emptyList<String>(), it.clearPairing(routesDealtWith = true)) }
    }

    /** The account as an install from before the contacts' owner was recorded has it. */
    private suspend fun pairedPhone(afterReconnect: Boolean): PushRepository {
        val repo = clean()
        repo.savePairing(pairing(old.subscriberId))
        repo.saveTlsPin(TlsPin("127.0.0.1", setOf("pin")))
        repo.updateDelivery(DeliveryMode.PULL, "https://127.0.0.1:1/old")
        repo.updateSyncState(1L, "old error")
        repo.markPushReceived(1L)
        assertTrue(repo.appendPayload(PushPayload("m", "Old Sender", "Old subject", emptyList(), 1L)))
        db.contactDao().upsertAll(listOf(ContactEntity(uid = "c", rev = 1L, fn = "Kept")))
        db.contactSyncStateDao().upsert(ContactSyncStateEntity(old.subscriberId, 5L))
        db.emailDao().upsertAll(listOf(EmailEntity(messageId = "1", folder = "INBOX", sender = "Old Sender", subject = "Old subject", sourceMode = "t")))
        if (afterReconnect) repo.resetPairingCredential()
        return repo
    }

    private suspend fun theNextStart(mayBeUntouched: Boolean) {
        val start = restarted()
        if (SecurityWipe.wipeInterrupted(context)) { // this start erases everything; until then nothing is paired
            assertTrue("pairs over an owed wipe", start.eraseUnfinished())
            return
        }
        val unfinished = start.eraseUnfinished()
        if (!unfinished && start.state.first().history.isNotEmpty()) {
            assertTrue("the unpair is forgotten", mayBeUntouched)
            assertTrue(start.isPairedNow() || start.reconnectExpectation() == old)
            assertTrue("something is gone", db.emailDao().getIds("INBOX") == listOf("1") && db.contactDao().allUids() == listOf("c"))
            return
        }
        if (unfinished) assertEquals("the old pairing is used", null, start.state.first().pairing)
        val resumed = mutableListOf<String>()
        start.purgeStepObserverForTest = { resumed += it }
        start.finishLeaving()
        assertEquals("the first screen waits for Firebase", false, "transport" in resumed)

        val next = restarted()
        assertEquals("still unfinished", false, next.eraseUnfinished())
        // The server was never told: only a transport that is cut keeps the old account out.
        assertEquals("the old account can deliver and nobody knows", unfinished || !online, SecurityWipe.transportsOwed(context).isNotEmpty())
        next.cutOwedTransports()
        assertEquals(online, SecurityWipe.transportsOwed(context).isEmpty())
        if (!online) {
            online = true
            next.cutOwedTransports()
            online = false
        }
        assertEquals("still owed", emptySet<String>(), SecurityWipe.transportsOwed(context))
        assertEquals("a pin is missed", TlsPinState.NeverPaired, next.tlsPinState())
        assertEquals(null, next.reconnectExpectation())
        next.savePairing(pairing("other"))
        val seen = next.state.first()
        assertEquals("other", seen.pairing?.subscriberId)
        assertEquals("old mail shows", emptyList<PushPayload>(), seen.history)
        assertEquals("old times show", listOf(null, null, null), listOf(seen.lastPushReceivedAtEpochMs, seen.lastTokenSyncAtEpochMs, seen.syncError))
        assertEquals("the old server's address stays", false, seen.pullEndpoint.orEmpty().endsWith("/old"))
        assertEquals("old mail is cached", emptyList<String>(), db.emailDao().getIds("INBOX"))
        assertEquals("the contacts are gone", listOf("c"), db.contactDao().allUids())
        assertEquals("nobody owns the contacts", old, next.contactsOwner())
    }
}
