package org.kysecurity.mail.pgp

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.mail.Email
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.mail.MailAccount
import java.util.concurrent.atomic.AtomicInteger

class ListHeadersTest {

    private val account = MailAccount("me", "https://relay.example")

    @Before fun unlocked() = hold()
    @After fun locked() = EnrollmentSession.clear()

    private fun hold() = EnrollmentSession.put(TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray())

    private fun key(id: String, account: MailAccount = this.account) = HeaderKey(account, "INBOX", id, "2026-12-28T10:00:00Z", OUTER)
    private fun request(id: String) = HeaderRequest(key(id), emptyList())
    private fun headers(subject: String) = HeaderRead.Headers(ListHeader(subject, null))

    private fun message(headers: String) = (
        PgpEncryptor.encrypt(
            "Content-Type: text/plain; charset=utf-8\r\n$headers\r\nhi".toByteArray(Charsets.UTF_8),
            listOf(TestPgpPrivateKey.ARMORED_PUBLIC), null as CharArray?,
        ) as EncryptResult.Ok
        ).armored

    private fun reader(result: PgpPayloadResult, plaintext: Int = 1_000_000, source: PayloadSource = FakePayloadSource(result)) = HeaderReader {
        PairedMessages(account, source) { from ->
            EncryptedMessageReader(FakeVaultOpener(OpenOutcome.Cancelled), from, maxPlaintextBytes = plaintext)
        }
    }

    private fun read(headers: String, sender: String = OUTER): HeaderRead = runBlocking {
        reader(successPayload(message(headers))).read(HeaderRequest(key("1").copy(sender = sender), emptyList()))
    }

    private fun header(headers: String, sender: String = OUTER) = (read(headers, sender) as HeaderRead.Headers).header

    @Test
    fun anEncryptedMessageGivesItsOwnSubjectAndName() {
        val header = header("Subject: =?UTF-8?Q?Caf=C3=A9?= plans\r\nFrom: \"Bob <b> Real\" <BOB@example.com>\r\n")
        assertEquals("Café plans", header.subject)
        assertEquals("Bob  b  Real", header.fromName)

        val row = Email(id = "1", subject = "[Encrypted]", sender = OUTER, preview = "")
        val shown = row.withHeader(header, "(no subject)")
        assertEquals("Café plans", shown.subject)
        assertEquals("Bob  b  Real <bob@example.com>", shown.sender)
        assertEquals("(no subject)", row.withHeader(ListHeader(" ".trim(), null), "(no subject)").subject)
        assertEquals(row, row.withHeader(ListHeader(null, null), "(no subject)"))
    }

    /** What is encrypted is only what the sender wrote: it must not name somebody else's address. */
    @Test
    fun aNameForAnotherAddressIsNotShown() {
        assertNull(header("Subject: s\r\nFrom: The Bank <bank@example.com>\r\n").fromName)
        assertNull(header("Subject: s\r\nFrom: A <bob@example.com>, B <b@example.com>\r\n").fromName)
        assertNull(header("Subject: s\r\n").fromName)
        assertNull(header("Subject: s\r\nFrom: Nobody <>\r\n", sender = "").fromName)
    }

    @Test
    fun controlCharactersAndLengthAreBounded() {
        val header = header("Subject: =?UTF-8?B?${java.util.Base64.getEncoder().encodeToString("a\u202Eb\nc".toByteArray())}?=\r\n")
        assertEquals("a b c", header.subject)
        assertEquals(LIST_HEADER_MAX, header("Subject: ${"x".repeat(900)}\r\n").subject?.length)
    }

    @Test
    fun aMessageOverTheListsLimitsKeepsItsPlaceholder() = runBlocking {
        val big = successPayload(message("Subject: s\r\nX-Fill: ${"x".repeat(5_000)}\r\n"))
        assertSame(HeaderRead.None, reader(big, plaintext = 1_000).read(request("1")))
        assertTrue(reader(big, plaintext = 100_000).read(request("1")) is HeaderRead.Headers)
        assertSame(HeaderRead.None, reader(PgpPayloadResult.TooLarge).read(request("1")))
    }

    @Test
    fun whatMayChangeIsAskedAgainAndWhatIsFinalIsNot() = runBlocking {
        assertSame(HeaderRead.Later, reader(PgpPayloadResult.Failed("offline")).read(request("1")))
        assertSame(HeaderRead.None, reader(PgpPayloadResult.NoPayload).read(request("1")))
        assertSame(HeaderRead.None, reader(PgpPayloadResult.NotClientProtected).read(request("1")))
        assertSame(HeaderRead.None, reader(detachedSignedPayload()).read(request("1")))
        assertSame(HeaderRead.Later, headerReadOf(ReadOutcome.DecryptFailed("", tryAgain = true), OUTER))
        EnrollmentSession.clear()
        assertSame(HeaderRead.Locked, reader(successPayload()).read(request("1")))
    }

    /** Message ids repeat between accounts: this pairing's server must not be asked for another's. */
    @Test
    fun aRowOfAnotherAccountIsNeverFetched() = runBlocking {
        val source = FakePayloadSource(successPayload())
        val other = HeaderRequest(key("1", MailAccount("other", "https://relay.example")), emptyList())
        assertSame(HeaderRead.Later, reader(source.result, source = source).read(other))
        assertEquals(0, source.fetched)
    }

    @Test
    fun atMostThreeMessagesAreFetchedAtOnce() = runBlocking {
        val now = AtomicInteger()
        val most = AtomicInteger()
        val slow = object : PayloadSource {
            override suspend fun fetch(mailbox: String, messageId: String): PgpPayloadResult {
                most.accumulateAndGet(now.incrementAndGet(), ::maxOf)
                delay(20)
                now.decrementAndGet()
                return PgpPayloadResult.Failed("")
            }
        }
        val reader = reader(PgpPayloadResult.NoPayload, source = slow)
        withLoader(reader::read) { loader, _ -> loader.show((1..9).map { request("$it") }) }
        assertEquals(3, most.get())
    }

    /** Runs [block] on this thread, as the app does on Main, and waits for what it started. */
    private fun withLoader(
        read: suspend (HeaderRequest) -> HeaderRead,
        arrived: MutableList<HeaderKey> = mutableListOf(),
        now: () -> Long = { 0L },
        block: suspend CoroutineScope.(ListHeaderLoader, List<HeaderKey>) -> Unit,
    ) = runBlocking { withTimeout(20_000) { block(ListHeaderLoader(this@runBlocking, read, now) { arrived += it }, arrived) } }

    private suspend fun settle() = delay(150)

    @Test
    fun aSubjectIsReadOnceAndForgottenWithTheKey() {
        val reads = AtomicInteger()
        withLoader({ reads.incrementAndGet(); headers("real") }) { loader, arrived ->
            loader.show(listOf(request("1")))
            loader.show(listOf(request("1")))
            settle()
            loader.show(listOf(request("1")))
            settle()
            assertEquals(1, reads.get())
            assertEquals(listOf(key("1")), arrived)
            assertEquals("real", ListHeaders.get(key("1"))?.subject)
            assertNull(ListHeaders.get(key("1", MailAccount("other", "https://relay.example"))))
            assertNull(ListHeaders.get(key("1").copy(folder = "Archive")))
        }
        EnrollmentSession.clear()
        assertFalse(ListHeaders.knows(key("1")))
    }

    /** Held up on its way here, a clearing already counts: what the old key opened is not shown. */
    @Test
    fun nothingOfTheOldKeyShowsWhileAClearingIsUnderWay() {
        val before = EnrollmentSession.epoch
        assertTrue(ListHeaders.put(key("1"), ListHeader("real", null), before))
        val clearing = Thread { EnrollmentSession.clear() }
        synchronized(ListHeaders) {
            clearing.start()
            val until = System.nanoTime() + 5_000_000_000
            while (EnrollmentSession.epoch == before && System.nanoTime() < until) Thread.sleep(1)
            assertFalse(ListHeaders.knows(key("1")))
            assertNull(ListHeaders.get(key("1")))
        }
        clearing.join(5_000)
    }

    @Test
    fun theProcessWideResetForgetsThem() {
        assertTrue(ListHeaders.put(key("1"), ListHeader("real", null), EnrollmentSession.epoch))
        ProcessState.resetAll()
        assertNull(ListHeaders.get(key("1")))
    }

    /** A decryption that ends after the lock must not bring a subject back, not even once the app is
     *  unlocked again. */
    @Test
    fun aResultFromBeforeALockIsNotKept() {
        val gate = CompletableDeferred<Unit>()
        withLoader({ gate.await(); headers("real") }) { loader, arrived ->
            loader.show(listOf(request("1")))
            settle()
            EnrollmentSession.clear()
            hold()
            gate.complete(Unit)
            settle()
            assertFalse(ListHeaders.knows(key("1")))
            assertTrue(arrived.isEmpty())
        }
    }

    @Test
    fun nothingIsReadWithoutTheKey() {
        EnrollmentSession.clear()
        val reads = AtomicInteger()
        withLoader({ reads.incrementAndGet(); headers("real") }) { loader, _ ->
            loader.show(listOf(request("1")))
            settle()
        }
        assertEquals(0, reads.get())
    }

    @Test
    fun rowsThatLeftTheScreenAreGivenUp() {
        val ended = mutableListOf<String>()
        withLoader({
            try { awaitCancellation() } finally { synchronized(ended) { ended += it.key.id } }
        }) { loader, _ ->
            loader.show(listOf(request("1"), request("2")))
            settle()
            loader.show(listOf(request("2")))
            settle()
            assertEquals(listOf("1"), synchronized(ended) { ended.toList() })
            loader.stop()
            settle()
            assertEquals(listOf("1", "2"), synchronized(ended) { ended.toList() })
        }
    }

    @Test
    fun aFailureWaitsForTheUserAndAFinalAnswerForTheNextUnlock() {
        val reads = mutableListOf<String>()
        withLoader({
            synchronized(reads) { reads += it.key.id }
            when (it.key.id) { "gone" -> HeaderRead.None; "threw" -> throw java.io.IOException(); else -> HeaderRead.Later }
        }) { loader, _ ->
            val rows = listOf(request("offline"), request("gone"), request("threw"))
            loader.show(rows); settle()
            loader.show(rows); settle()
            assertEquals(3, reads.size)
            loader.retryFailed()
            loader.show(rows); settle()
            assertEquals(mapOf("offline" to 2, "gone" to 1, "threw" to 2), reads.groupingBy { it }.eachCount())
        }
    }

    /** The inbox refreshes every 90 seconds: a payload that keeps failing must not be fetched each time. */
    @Test
    fun aRowThatKeepsFailingIsAskedLessAndLess() {
        var time = 0L
        var reads = 0
        var works = false
        withLoader({ reads++; if (works) headers("real") else HeaderRead.Later }, now = { time }) { loader, _ ->
            suspend fun readsAt(at: Long): Int {
                time = at
                loader.show(listOf(request("1")))
                settle()
                return reads
            }
            assertEquals(1, readsAt(0))
            assertEquals(1, readsAt(RETRY_FIRST_MS - 1))
            assertEquals(2, readsAt(RETRY_FIRST_MS))
            assertEquals(2, readsAt(3 * RETRY_FIRST_MS - 1))
            assertEquals(3, readsAt(3 * RETRY_FIRST_MS))
            repeat(8) { readsAt(time + RETRY_LONGEST_MS) }
            assertEquals(11, reads)
            assertEquals(11, readsAt(time + RETRY_LONGEST_MS - 1))
            works = true
            assertEquals(12, readsAt(time + 1))
            assertEquals("real", ListHeaders.get(key("1"))?.subject)
        }
    }

    /** What is kept for the pairing holds its credential, and another pairing's rows need their own. */
    @Test
    fun anotherPairingIsReadWithItsOwnCredential() = runBlocking {
        val other = MailAccount("other", "https://relay.example")
        var paired = account
        var built = 0
        val reader = HeaderReader.keeping {
            built++
            PairedMessages(paired, FakePayloadSource(successPayload(message("Subject: s\r\n")))) { from ->
                EncryptedMessageReader(FakeVaultOpener(OpenOutcome.Cancelled), from)
            }
        }
        assertTrue(reader.read(request("1")) is HeaderRead.Headers)
        assertTrue(reader.read(request("2")) is HeaderRead.Headers)
        assertEquals("kept while the pairing stays", 1, built)

        ProcessState.resetAll()
        hold()
        paired = other
        assertSame(HeaderRead.Later, reader.read(request("1")))
        assertTrue(reader.read(HeaderRequest(key("1", other), emptyList())) is HeaderRead.Headers)
        assertEquals(2, built)
    }

    @Test
    fun theNamesOnOneScreenAreReadWithinOneLimit() {
        val reads = NameReads()
        val rows = (1..12).toList()
        val asked = mutableSetOf<HeaderKey>()
        fun show(names: List<HeaderRequest>, screen: List<Int> = rows) = reads.within(screen, names).map { it.key }.also { asked += it }

        val first = (1..240).map { request("$it") }
        assertEquals(first.take(NAME_READS_MAX).map { it.key }, show(first))
        assertEquals("the same ones while they are read", first.take(NAME_READS_MAX).map { it.key }, show(first))
        // Names that arrive change which messages are needed.
        asked.toList().forEach { ListHeaders.put(it, ListHeader(null, "Bo"), EnrollmentSession.epoch) }
        show((200..300).map { request("$it") })
        assertEquals(NAME_READS_MAX, asked.size)

        assertEquals("other rows", NAME_READS_MAX, show((200..300).map { request("$it") }, rows + 13).size)
        assertTrue("what is known costs nothing", show(first.take(NAME_READS_MAX) + request("x"), listOf(14)).contains(key("x")))
    }

    @Test
    fun aScreenHearsThatTheKeyWentUntilItLeaves() {
        var heard = 0
        val screen: () -> Unit = { heard++; assertFalse(ListHeaders.knows(key("1"))) }
        ListHeaders.onForget(screen)
        ListHeaders.put(key("1"), ListHeader("real", null), EnrollmentSession.epoch)
        EnrollmentSession.clear()
        assertEquals(1, heard)
        ListHeaders.removeOnForget(screen)
        EnrollmentSession.clear()
        assertEquals(1, heard)
    }

    @Test
    fun nothingReadPrintsItself() {
        listOf(ListHeader("real", "Bob"), headers("real"), key("1")).forEach {
            assertTrue(it.toString(), it.toString().endsWith("(redacted)"))
        }
    }

    /** A read that starts while the key is being cleared passes the epoch check afterwards, so it
     *  must no longer find the key that is going. */
    @Test
    fun theKeyIsGoneBeforeTheHeadersAreForgotten() {
        val before = EnrollmentSession.epoch
        val seen = mutableListOf<Pair<Long, Boolean>>()
        val screen = { seen += EnrollmentSession.epoch to EnrollmentSession.isHeld() }
        ListHeaders.onForget(screen)
        try {
            EnrollmentSession.clear()
        } finally {
            ListHeaders.removeOnForget(screen)
        }
        assertEquals(listOf(before + 1 to false), seen)
    }

    private companion object {
        const val OUTER = "Outer <bob@example.com>"
    }
}
