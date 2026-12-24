package org.kysecurity.mail

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import okhttp3.Call
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.SESSION_ENDED
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** The relay call outlives the Compose instance that started it: a send, a client-encrypted send
 *  or an encrypted draft save. A rotation destroys that instance mid-call; the replacement adopts
 *  the call instead of offering it again.
 *
 *  It does not outlive the session: [resetForNewSession] cancels every send still running, the
 *  coroutine and its HTTP call, waits for them to finish and zeroes their attachments. */
internal object ComposeSend : ProcessScopedState {

    /** Which call it is, so the screen that adopts it renders the outcome the right way. */
    enum class Kind { SEND, CLIENT_SEND, DRAFT_SAVE }

    class InFlight<T> internal constructor(
        val draft: MailDraft,
        /** The session it was submitted in; a follow-up send of the same draft reuses it. */
        val session: Long,
        val kind: Kind,
        val outcome: Deferred<MailOutcome<T>>,
        private val call: CallHandle,
    ) {
        internal fun cancel() {
            outcome.cancel()
            call.cancel()
        }
    }

    /** The send's HTTP call. Attach and cancel may race; whichever runs second cancels it. */
    internal class CallHandle {
        private val call = AtomicReference<Call?>()

        @Volatile
        private var cancelled = false

        fun attach(newCall: Call) {
            call.set(newCall)
            if (cancelled) newCall.cancel()
        }

        fun cancel() {
            cancelled = true
            call.get()?.cancel()
        }
    }

    private val lock = Any()

    /** The send a recreated Compose may adopt. */
    private var inFlight: InFlight<*>? = null

    /** Every send until it completes, adopted or not: what a reset has to stop. */
    private val running = mutableSetOf<InFlight<*>>()

    init {
        ProcessState.register(this)
    }

    /** True from a reset's start until its teardown has finished. */
    private var tearingDown = false

    /** [scope] must outlive the Activity: the app scope, not `lifecycleScope`. [send] must hand
     *  its HTTP call to the callback so a reset can cancel it. [session] is the generation the
     *  composer captured before its asynchronous work; a submission from an ended session, or
     *  one arriving during teardown, never reaches [send] and has its attachments zeroed. */
    fun <T> start(
        scope: CoroutineScope,
        draft: MailDraft,
        session: Long,
        kind: Kind = Kind.SEND,
        /** False for [callOnce]. */
        adoptable: Boolean = true,
        send: (MailDraft, onCall: (Call) -> Unit) -> MailOutcome<T>,
    ): InFlight<T> {
        val call = CallHandle()
        // Checked, launched and registered under the lock, so a reset either sees it or refuses it.
        val sending = synchronized(lock) {
            if (tearingDown || !ProcessState.isCurrent(session)) {
                draft.attachments.forEach { it.wipe() }
                return InFlight(draft, session, kind, CompletableDeferred<MailOutcome<T>>().apply { cancel() }, call)
            }
            val outcome = scope.async {
                runCatching { send(draft, call::attach) }
                    .getOrElse { MailOutcome.UpstreamFailure(it.message ?: "Unexpected error") }
            }
            InFlight(draft, session, kind, outcome, call).also {
                running += it
                if (adoptable) inFlight = it
            }
        }
        sending.outcome.invokeOnCompletion { synchronized(lock) { running -= sending } }
        return sending
    }

    /** A call under [start]'s session rules that only its caller waits for: nothing for a recreated
     *  Compose to adopt, and cancelled with the caller. */
    suspend fun <T> callOnce(
        scope: CoroutineScope,
        session: Long,
        send: (onCall: (Call) -> Unit) -> MailOutcome<T>,
    ): MailOutcome<T> {
        val nothing = MailDraft(to = "", subject = "", body = "")
        val sending = start(scope, nothing, session, adoptable = false) { _, onCall -> send(onCall) }
        try {
            sending.outcome.join()
        } catch (cancelled: CancellationException) {
            sending.cancel()
            throw cancelled
        }
        return if (sending.outcome.isCancelled) MailOutcome.Unauthorized(SESSION_ENDED) else sending.outcome.await()
    }

    fun current(): InFlight<*>? = synchronized(lock) { inFlight }

    /** A sent message the relay holds for the Send delay, until [releaseAtElapsedMs]
     *  (`SystemClock.elapsedRealtime`). Kept here, not in the screen, so the Compose a rotation or
     *  the app lock replaced resumes its Cancel instead of offering Send again. */
    data class Held(val id: String, val releaseAtElapsedMs: Long)

    private var held: Held? = null

    fun hold(hold: Held) = synchronized(lock) { held = hold }

    fun held(): Held? = synchronized(lock) { held }

    fun clearHold(hold: Held) = synchronized(lock) {
        if (held == hold) held = null
    }

    enum class Back { DISCARD, LEAVE_HELD, WAIT }

    /** What Back does on Compose. Held, the message goes at release and Compose closes; while a
     *  Cancel is in flight it waits for the answer, which says whether the message went. */
    fun onBack(held: Boolean, canceling: Boolean): Back = when {
        held && canceling -> Back.WAIT
        held -> Back.LEAVE_HELD
        else -> Back.DISCARD
    }

    /** Only [sent] itself: a later send must not be dropped by an older one's late completion. */
    fun clear(sent: InFlight<*>) = synchronized(lock) {
        if (inFlight === sent) inFlight = null
    }

    override fun resetForNewSession() {
        val stopping = synchronized(lock) {
            tearingDown = true
            inFlight = null
            // The server still sends it; only this account's Cancel is gone.
            held = null
            running.toList()
        }
        try {
            val finished = CountDownLatch(stopping.size)
            stopping.forEach {
                it.outcome.invokeOnCompletion { finished.countDown() }
                it.cancel()
            }
            // A cancelled job completes only once its blocking body returns, so this waits for the call.
            // ponytail: bounded like MailBackgroundExecutor.quiesce; a read that ignores cancel outlives it.
            finished.await(STOP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            stopping.forEach { sending -> sending.draft.attachments.forEach { it.wipe() } }
        } finally {
            synchronized(lock) { tearingDown = false }
        }
    }

    private const val STOP_TIMEOUT_MS = 2_000L
}
