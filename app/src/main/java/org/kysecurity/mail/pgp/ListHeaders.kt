package org.kysecurity.mail.pgp

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.kysecurity.mail.Email
import org.kysecurity.mail.MemoryBudget
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.addressFromHeader
import org.kysecurity.mail.mail.addressKey
import org.kysecurity.mail.mail.displayHeaderText
import java.util.concurrent.CopyOnWriteArraySet

/** Longest subject or name kept for a row. */
internal const val LIST_HEADER_MAX = 300

/** Messages remembered at once; the oldest goes first. */
private const val LIST_HEADERS_KEPT = 2_500

/** Payloads asked for at the same time. */
private const val LIST_FETCHES = 3

/** What an encrypted message says about itself in the message list. Null: it says nothing. */
internal class ListHeader(val subject: String?, val fromName: String?) {
    /** Redacted: it is part of a decrypted message. */
    override fun toString(): String = "ListHeader(redacted)"
}

/** One row's message. The time and the sender are in it because a server may give an id again. */
internal data class HeaderKey(
    val account: MailAccount,
    val folder: String,
    val id: String,
    val atUtc: String?,
    val sender: String,
) {
    override fun toString(): String = "HeaderKey(redacted)"
}

/** [writtenTo]: the message's To and Cc, see [EncryptedMessageReader.read]. */
internal class HeaderRequest(val key: HeaderKey, val writtenTo: List<String>)

internal sealed class HeaderRead {
    class Headers(val header: ListHeader) : HeaderRead() {
        override fun toString(): String = "Headers(redacted)"
    }

    /** The message has none to show here, and asking again gives the same. */
    object None : HeaderRead()

    /** Not now: no connection, or a server that did not answer. */
    object Later : HeaderRead()

    /** The key is not held. */
    object Locked : HeaderRead()
}

/** A name counts only for the address the row shows: the encrypted From is what the sender wrote,
 *  and must not put a name beside somebody else's address. */
internal fun headerReadOf(outcome: ReadOutcome, sender: String): HeaderRead = when (outcome) {
    is ReadOutcome.Decrypted -> if (outcome.wasEncrypted) {
        val from = outcome.body.protectedFrom?.takeIf {
            it.address.isNotBlank() && addressKey(it.address) == addressKey(addressFromHeader(sender))
        }
        HeaderRead.Headers(
            ListHeader(
                subject = outcome.body.protectedSubject?.let(::rowText),
                // Without the marks that separate a name from its address in a row's sender.
                fromName = from?.name?.replace(NAME_MARKS, " ")?.let(::rowText)?.ifBlank { null },
            ),
        )
    } else {
        HeaderRead.None
    }
    is ReadOutcome.NeedsUnlock, is ReadOutcome.Cancelled -> HeaderRead.Locked
    is ReadOutcome.FetchFailed -> HeaderRead.Later
    is ReadOutcome.DecryptFailed -> if (outcome.tryAgain) HeaderRead.Later else HeaderRead.None
    else -> HeaderRead.None
}

private val NAME_MARKS = Regex("[<>\"]")

private fun rowText(raw: String): String = displayHeaderText(raw.take(LIST_HEADER_MAX))

/** The row as its message describes itself. For display only: actions keep the server's row. */
internal fun Email.withHeader(header: ListHeader, noSubject: String): Email = copy(
    subject = header.subject?.ifBlank { noSubject } ?: subject,
    sender = header.fromName?.let { "$it <${addressFromHeader(sender)}>" } ?: sender,
)

/** The subjects and names the list has decrypted. In memory only, never written anywhere, and gone
 *  with the key that opened them: [EnrollmentSession.clear] calls [forget]. */
internal object ListHeaders {
    /** A null value: read, and nothing to show. */
    private val kept = LinkedHashMap<HeaderKey, ListHeader?>()

    /** The [EnrollmentSession.epoch] [kept] was read under. */
    private var keptUnder = 0L

    /** Only what the key held now opened. Call it under this object's lock. */
    private val held: LinkedHashMap<HeaderKey, ListHeader?>
        get() {
            val epoch = EnrollmentSession.epoch
            if (keptUnder != epoch) kept.clear()
            keptUnder = epoch
            return kept
        }

    @Synchronized
    fun get(key: HeaderKey): ListHeader? = held[key]

    @Synchronized
    fun knows(key: HeaderKey): Boolean = key in held

    /** False, keeping nothing, when the key was cleared or replaced since [epoch] was read. */
    @Synchronized
    fun put(key: HeaderKey, header: ListHeader?, epoch: Long): Boolean {
        val held = held
        if (keptUnder != epoch) return false
        held.remove(key)
        held[key] = header
        if (held.size > LIST_HEADERS_KEPT) held.remove(held.keys.first())
        return true
    }

    private val whenForgotten = CopyOnWriteArraySet<() -> Unit>()

    /** [forgotten] runs after each [forget], on its thread and under the session's lock: only post
     *  from it. It is for the screens that painted a header. */
    fun onForget(forgotten: () -> Unit) {
        whenForgotten += forgotten
    }

    fun removeOnForget(forgotten: () -> Unit) {
        whenForgotten -= forgotten
    }

    fun forget() {
        synchronized(this) { kept.clear() }
        whenForgotten.forEach { it() }
    }
}

/** The wait after a row's first failed read; it doubles with each further one, up to the longest. */
internal const val RETRY_FIRST_MS = 60_000L
internal const val RETRY_LONGEST_MS = 3_600_000L

/** Decrypts the headers of the rows on screen, and only those. Main thread only. */
internal class ListHeaderLoader(
    private val scope: CoroutineScope,
    private val read: suspend (HeaderRequest) -> HeaderRead,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val arrived: (HeaderKey) -> Unit,
) {
    private class Failure(val waitMs: Long, val at: Long)

    private val running = mutableMapOf<HeaderKey, Job>()
    private val failed = mutableMapOf<HeaderKey, Failure>()

    /** [wanted]: the rows on screen. What is still being read for others is given up. */
    fun show(wanted: List<HeaderRequest>) {
        if (!EnrollmentSession.isHeld()) return stop()
        val keys = wanted.mapTo(mutableSetOf()) { it.key }
        (running.keys - keys).forEach { running.remove(it)?.cancel() }
        wanted.forEach { request ->
            val key = request.key
            if (key !in running && !waits(key) && !ListHeaders.knows(key)) start(request)
        }
    }

    fun stop() {
        running.values.toList().forEach { it.cancel() }
        running.clear()
    }

    /** The next [show] asks again at once for what failed: the user came back or asked for it. */
    fun retryFailed() = failed.clear()

    private fun waits(key: HeaderKey): Boolean = failed[key]?.let { now() - it.at < it.waitMs } == true

    private fun failedAgain(key: HeaderKey) {
        val wait = failed[key]?.let { (it.waitMs * 2).coerceAtMost(RETRY_LONGEST_MS) } ?: RETRY_FIRST_MS
        failed[key] = Failure(wait, now())
    }

    private fun start(request: HeaderRequest) {
        val key = request.key
        val epoch = EnrollmentSession.epoch
        // Lazy: it is in [running] before it can end.
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val result = try {
                withContext(Dispatchers.IO) { read(request) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                HeaderRead.Later
            }
            running.remove(key)
            if (result is HeaderRead.Later) failedAgain(key) else failed.remove(key)
            when (result) {
                is HeaderRead.Headers -> if (ListHeaders.put(key, result.header, epoch)) arrived(key)
                HeaderRead.None -> ListHeaders.put(key, null, epoch)
                HeaderRead.Later, HeaderRead.Locked -> Unit
            }
        }
        running[key] = job
        job.start()
    }
}

/** Messages read for the names in one screen of conversations, beside the rows' own. */
internal const val NAME_READS_MAX = 24

/** Keeps the reads for names within [NAME_READS_MAX] while the same rows are on screen, however the
 *  names change as they arrive. Main thread only. */
internal class NameReads {
    private var screen: List<Any> = emptyList()
    private val asked = mutableSetOf<HeaderKey>()

    /** [rows] tells one screen of rows from the next. [names]: first come, first served. */
    fun within(rows: List<Any>, names: List<HeaderRequest>): List<HeaderRequest> {
        if (rows != screen) {
            screen = rows
            asked.clear()
        }
        return names.filter { name ->
            name.key in asked || (!ListHeaders.knows(name.key) && asked.size < NAME_READS_MAX && asked.add(name.key))
        }
    }
}

/** Never asks: the list opens nothing the user did not unlock already. */
private object NoPrompt : VaultOpener {
    override suspend fun open(): OpenOutcome = OpenOutcome.Cancelled
    override fun sealedKind(): VaultRecordKind? = null
}

/** Reads one row's headers: a few fetches at a time, one decryption at a time. */
internal class HeaderReader(private val messages: suspend () -> PairedMessages?) {
    private val fetches = Semaphore(LIST_FETCHES)

    suspend fun read(request: HeaderRequest): HeaderRead {
        val key = request.key
        return fetches.withPermit {
            // Another account's row: this pairing's server would answer for a message of its own.
            val paired = messages()?.takeIf { it.account == key.account } ?: return@withPermit HeaderRead.Later
            val payload = paired.payloads.fetch(key.folder, key.id)
            if (payload is PgpPayloadResult.Failed) return@withPermit HeaderRead.Later
            val fetched = object : PayloadSource {
                override suspend fun fetch(mailbox: String, messageId: String) = payload
            }
            DECRYPTING.withLock {
                headerReadOf(
                    paired.reader(fetched).read(key.folder, key.id, key.sender, unlockIfNeeded = false, request.writtenTo),
                    key.sender,
                )
            }
        }
    }

    companion object {
        /** For the process: two list screens must not double the memory. */
        private val DECRYPTING = Mutex()

        fun of(context: Context): HeaderReader {
            val app = context.applicationContext
            return keeping { turn ->
                pairedMessages(app, NoPrompt, turn, MemoryBudget.LIST_PAYLOAD_BYTES, MemoryBudget.LIST_PLAINTEXT_BYTES)
            }
        }

        /** Keeps what [build] gave for as long as its pairing is the current one. */
        internal fun keeping(build: suspend (EnrollmentTurn) -> PairedMessages?): HeaderReader {
            val building = Mutex()
            var held: Pair<EnrollmentTurn, PairedMessages>? = null
            return HeaderReader {
                building.withLock {
                    held?.takeIf { it.first.isCurrent() }?.second ?: run {
                        val turn = EnrollmentTurn()
                        build(turn)?.also { held = turn to it }
                    }
                }
            }
        }
    }
}
