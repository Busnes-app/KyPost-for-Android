package org.kysecurity.mail

import org.kysecurity.mail.OfflineCall
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Request
import okhttp3.Response
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.mail.OutgoingAttachment
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** A session reset must stop a send it overlaps; without one, the send carries on to be adopted. */
class ComposeSendTest {

    /** Some tests here run resetAll, which seals the draft cache until take(); unseal it too. */
    @After
    fun reset() {
        ComposeSend.resetForNewSession()
        ComposeDraftCache.take()
    }

    /** Blocks in [execute] until cancelled, like a request waiting on a slow relay. */
    private class BlockingCall : OfflineCall(Request.Builder().url("https://relay.example.test/api/mail/send").build()) {
        private val cancelled = CountDownLatch(1)
        override fun execute(): Response {
            cancelled.await(30, TimeUnit.SECONDS)
            throw IOException("Canceled")
        }
        override fun enqueue(responseCallback: Callback) = throw UnsupportedOperationException()
        override fun cancel() = cancelled.countDown()
        override fun isExecuted(): Boolean = true
        override fun isCanceled(): Boolean = cancelled.count == 0L
        override fun clone(): Call = BlockingCall()
    }

    private fun draft(bytes: ByteArray) = MailDraft(
        to = "recipient@example.test",
        subject = "Subject",
        body = "Body",
        attachments = listOf(OutgoingAttachment("a.bin", "application/octet-stream", bytes)),
    )

    @Test
    fun aSessionResetStopsTheSendInFlightAndZeroesItsAttachments() {
        val call = BlockingCall()
        val entered = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val bytes = byteArrayOf(1, 2, 3)
        val sending = ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(bytes), ProcessState.generation()) { _, onCall ->
            try {
                onCall(call)
                entered.countDown()
                call.execute()
                MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
            } catch (e: IOException) {
                MailOutcome.UpstreamFailure("canceled")
            } finally {
                finished.countDown()
            }
        }
        assertTrue(entered.await(5, TimeUnit.SECONDS))

        ComposeSend.resetForNewSession()

        assertTrue(call.isCanceled())
        assertEquals("reset returned while the send was still running", 0L, finished.count)
        assertTrue(sending.outcome.isCancelled)
        assertArrayEquals(ByteArray(3), bytes)
        assertNull(ComposeSend.current())
    }

    @Test
    fun aSendQueuedBeforeTheResetNeverRuns() {
        val executor = Executors.newSingleThreadExecutor()
        val gate = CountDownLatch(1)
        executor.execute { gate.await(5, TimeUnit.SECONDS) }
        val ran = AtomicInteger()
        try {
            ComposeSend.start(CoroutineScope(executor.asCoroutineDispatcher()), draft(byteArrayOf(1)), ProcessState.generation()) { _, _ ->
                ran.incrementAndGet()
                MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
            }

            ComposeSend.resetForNewSession()
            gate.countDown()
            executor.submit {}.get(5, TimeUnit.SECONDS)

            assertEquals(0, ran.get())
        } finally {
            executor.shutdownNow()
        }
    }

    /** The composer captured its session, then the session ended before its async export landed. */
    @Test
    fun aSubmissionFromAnEndedSessionIsRefusedAndZeroed() {
        val session = ProcessState.generation()
        ProcessState.resetAll()
        val bytes = byteArrayOf(1, 2, 3)
        val transportCalls = AtomicInteger()

        val sending = ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(bytes), session) { _, _ ->
            transportCalls.incrementAndGet()
            MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
        }

        assertTrue(sending.outcome.isCancelled)
        assertEquals(0, transportCalls.get())
        assertArrayEquals(ByteArray(3), bytes)
        assertNull(ComposeSend.current())
    }

    /** A submission arriving while a reset is still tearing down is refused, not slipped past it. */
    @Test
    fun aSubmissionDuringTeardownIsRefusedAndZeroed() {
        // A send that ignores cancellation keeps the reset waiting, which holds teardown open.
        val release = CountDownLatch(1)
        val stopping = CountDownLatch(1)
        val stubborn = object : Call by BlockingCall() {
            override fun cancel() = stopping.countDown()
        }
        val entered = CountDownLatch(1)
        ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(byteArrayOf(9)), ProcessState.generation()) { _, onCall ->
            onCall(stubborn)
            entered.countDown()
            release.await(10, TimeUnit.SECONDS)
            MailOutcome.UpstreamFailure("stopped")
        }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val reset = Thread { ProcessState.resetAll() }.apply { start() }
        assertTrue("teardown never began", stopping.await(5, TimeUnit.SECONDS))

        val bytes = byteArrayOf(4, 5, 6)
        val transportCalls = AtomicInteger()
        val late = ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(bytes), ProcessState.generation()) { _, _ ->
            transportCalls.incrementAndGet()
            MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
        }
        release.countDown()
        reset.join(5_000)

        assertTrue(late.outcome.isCancelled)
        assertEquals(0, transportCalls.get())
        assertArrayEquals(ByteArray(3), bytes)
        assertNull(ComposeSend.current())
    }

    /** What a rotation relies on: with no reset, the replacement screen finds the same send. */
    @Test
    fun withoutAResetTheSendIsAdoptedAndCompletes() = runBlocking {
        val sending = ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(byteArrayOf(7)), ProcessState.generation()) { _, _ ->
            MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = ""))
        }

        assertSame(sending, ComposeSend.current())
        assertTrue(sending.outcome.await() is MailOutcome.Success)
        assertArrayEquals(byteArrayOf(7), sending.draft.attachments.single().bytes)
    }

    /** A client-encrypted send and an encrypted draft save are adopted and stopped like a send. */
    @Test
    fun everyKindIsAdoptableAndStoppedByAReset() {
        ComposeSend.Kind.entries.forEach { kind ->
            val call = BlockingCall()
            val entered = CountDownLatch(1)
            val sending = ComposeSend.start(CoroutineScope(Dispatchers.IO), draft(byteArrayOf(1)), ProcessState.generation(), kind) { _, onCall ->
                onCall(call)
                entered.countDown()
                try {
                    call.execute()
                    MailOutcome.Success(Unit)
                } catch (e: IOException) {
                    MailOutcome.UpstreamFailure("canceled")
                }
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(kind, ComposeSend.current()?.kind)

            ComposeSend.resetForNewSession()

            assertTrue(call.isCanceled())
            assertTrue(sending.outcome.isCancelled)
        }
    }

    /** The Compose a rotation or the app lock made resumes the hold; a stale one cannot drop it. */
    @Test
    fun aHoldOutlivesItsScreen_andOnlyItsOwnClearOrAResetEndsIt() {
        val hold = ComposeSend.Held("h-1", releaseAtElapsedMs = 30_000)
        ComposeSend.hold(hold)

        ComposeSend.clearHold(ComposeSend.Held("h-0", releaseAtElapsedMs = 10_000))
        assertSame(hold, ComposeSend.held())

        ComposeSend.clearHold(hold)
        assertNull(ComposeSend.held())

        ComposeSend.hold(hold)
        ComposeSend.resetForNewSession()
        assertNull("another account's Compose must not offer this Cancel", ComposeSend.held())
    }

    /** Back during a Cancel must not close Compose as sent and drop the Cancel's answer. */
    @Test
    fun back_waitsForAnInFlightCancel() {
        assertEquals(ComposeSend.Back.DISCARD, ComposeSend.onBack(held = false, canceling = false))
        assertEquals(ComposeSend.Back.LEAVE_HELD, ComposeSend.onBack(held = true, canceling = false))
        assertEquals(ComposeSend.Back.WAIT, ComposeSend.onBack(held = true, canceling = true))
    }

    /** The webmail handoff: the draft belongs to the account it was written under. */
    @Test
    fun aCallAfterAChangeOfAccountIsRefused() = runBlocking {
        val session = ProcessState.generation()
        val scope = CoroutineScope(Dispatchers.IO)
        assertEquals(MailOutcome.Success(1), ComposeSend.callOnce(scope, session) { MailOutcome.Success(1) })
        assertNull("nothing to adopt", ComposeSend.current())

        ProcessState.advanceGeneration()
        val refused = ComposeSend.callOnce<Int>(scope, session) { error("must not reach the relay") }
        assertEquals(MailOutcome.Unauthorized(org.kysecurity.mail.mail.SESSION_ENDED), refused)
    }

    @Test
    fun aChangeOfAccountStopsACallInFlight() = runBlocking {
        val call = BlockingCall()
        val outcome = ComposeSend.callOnce<Int>(CoroutineScope(Dispatchers.IO), ProcessState.generation()) { onCall ->
            onCall(call)
            Thread { ComposeSend.resetForNewSession() }.start()
            call.execute()
            error("must not finish")
        }
        assertEquals(MailOutcome.Unauthorized(org.kysecurity.mail.mail.SESSION_ENDED), outcome)
        assertTrue(call.isCanceled())
    }
}
