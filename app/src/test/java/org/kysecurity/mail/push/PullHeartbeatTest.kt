package org.kysecurity.mail.push

import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The push-mode heartbeat.
 *
 * The server queues every notification in both modes and never flips the mode itself, so a device
 * on a dead relay recovers only by polling. In PUSH mode the coordinator polls once the transport
 * has been quiet past [PullSyncCoordinator.PUSH_QUIET_THRESHOLD_MS], and not before.
 */
class PullHeartbeatTest {

    private val pairing = PairingData(
        subscriberId = "sub-1",
        serverUrl = "https://relay.example.com",
        registrationUrl = "https://relay.example.com/api/notifications/native/register",
        pairingToken = "tok",
        deviceId = "dev-1",
        deviceSecret = "secret-1",
        pairedAtEpochMs = 0L,
    )

    private val threshold = PullSyncCoordinator.PUSH_QUIET_THRESHOLD_MS
    private val now = 10 * threshold

    private class Harness(store: FakePushStore, now: Long, body: String, onRefresh: () -> Unit = {}, pauseMs: Long = 0, onRequest: () -> Unit = {}) {
        val requests = AtomicInteger()
        val shown = mutableListOf<IncomingPush>()
        val armed = AtomicInteger()
        val refreshed = AtomicInteger()
        val coordinator = PullSyncCoordinator(
            repository = store,
            pullClient = PullNotificationClient(
                callFactory = FakeCallFactory { req ->
                    requests.incrementAndGet()
                    onRequest()
                    response(req, body, 200)
                },
            ),
            notifier = { incoming, _ -> shown += incoming },
            ensurePeriodic = { armed.incrementAndGet() },
            refreshCapabilities = { refreshed.incrementAndGet(); onRefresh() },
            clock = { now },
            askPauseMs = pauseMs,
        )
    }

    private fun pushModeStore(lastPushAt: Long?): FakePushStore = FakePushStore(pairing = pairing).also {
        runBlocking {
            it.updateDelivery(DeliveryMode.PUSH, null)
            it.updateSyncState(lastSyncAtEpochMs = 0L, syncError = null)
            if (lastPushAt != null) it.markPushReceived(lastPushAt)
        }
    }

    private fun queued(seq: Long, messageId: String, createdAtEpochMs: Long) = """
        {"seq":$seq,"title":"Sender","body":"Subject","data":{"messageId":"$messageId"},
         "createdAt":"${java.time.Instant.ofEpochMilli(createdAtEpochMs)}"}
    """.trimIndent()

    @Test
    fun pushModeWithARecentPush_skipsTheNetworkButKeepsTheWorkerArmed() = runBlocking {
        val store = pushModeStore(lastPushAt = now - threshold + 1)
        val h = Harness(store, now, """{"deliveryMode":"push","cursor":0,"notifications":[]}""")

        assertEquals(PullOutcome.PushHealthy, h.coordinator.pullOnce())
        assertEquals(0, h.requests.get())
        assertEquals(1, h.armed.get())
    }

    /** After a browser sign-in the server has nowhere to push to yet, whenever the last pull was. */
    @Test
    fun aHostedPairingWithoutAPushAddress_pollsEveryTime() = runBlocking {
        val store = FakePushStore(pairing = pairing.copy(serverUrl = "https://mail.staging.krotri.app"))
        store.updateSyncState(lastSyncAtEpochMs = now - 1, syncError = null)
        val h = Harness(store, now, """{"deliveryMode":"push","cursor":0,"notifications":[]}""")

        assertEquals(PullOutcome.Pulled(0), h.coordinator.pullOnce())
        store.markRegistered("dev-1")
        assertEquals(PullOutcome.PushHealthy, h.coordinator.pullOnce())
    }

    @Test
    fun pushModeQuietPastTheThreshold_pollsAndDeliversWhatPushMissed() = runBlocking {
        val store = pushModeStore(lastPushAt = now - threshold)
        val body = """{"deliveryMode":"push","cursor":2,"notifications":[
            ${queued(1, "msg-1", now - threshold)}, ${queued(2, "msg-2", now - 1)}]}"""
        val h = Harness(store, now, body)

        assertEquals(PullOutcome.Pulled(2), h.coordinator.pullOnce())
        assertEquals(1, h.requests.get())
        assertEquals(listOf("msg-1", "msg-2"), h.shown.map { (it as IncomingPush.Mail).payload.messageId })
        assertEquals(2L, store.cursor)
        // A PUSH answer is not "stop polling": the mode stays and the worker stays armed.
        assertEquals(DeliveryMode.PUSH, store.currentDeliveryMode())
        assertEquals(1, h.armed.get())
    }

    /** A push came that could not be used: it says that something is there. As old entries as in a heartbeat. */
    @Test
    fun pushModeWithARecentPush_pollsWhenAskedTo() = runBlocking {
        val store = pushModeStore(lastPushAt = now - 1)
        val body = """{"deliveryMode":"push","cursor":2,"notifications":[
            ${queued(1, "ancient", now - 2 * threshold - 1)}, ${queued(2, "new", now - 1)}]}"""
        val h = Harness(store, now, body)

        assertEquals(PullOutcome.Pulled(1), h.coordinator.pullOnce(evenIfHealthy = true))
        assertEquals(listOf("new"), h.shown.map { (it as IncomingPush.Mail).payload.messageId })
    }

    /** Pushes that couldn't be used ask one after the other, and not faster than the pause. */
    @Test
    fun asksKeepAPauseBetweenThem() = runBlocking {
        val started = java.util.Collections.synchronizedList(mutableListOf<Long>())
        val h = Harness(pushModeStore(lastPushAt = now), now, """{"deliveryMode":"push","cursor":0,"notifications":[]}""",
            pauseMs = 300, onRequest = { started += System.nanoTime() / 1_000_000 })

        (1..3).map { async(Dispatchers.IO) { h.coordinator.pullOnce(evenIfHealthy = true) } }.awaitAll()

        assertEquals(3, started.size)
        for ((earlier, later) in started.zipWithNext()) assertTrue("${later - earlier} ms", later - earlier >= 299)
    }

    /** A later push takes its place. What it has begun it finishes: a mail that is stored is also shown. */
    @Test
    fun anAskThatIsCancelledFinishesItsPull() = runBlocking {
        val body = """{"deliveryMode":"push","cursor":1,"notifications":[${queued(1, "msg-1", now)}]}"""
        val asked = CountDownLatch(1)
        val answer = CountDownLatch(1)
        val h = Harness(pushModeStore(lastPushAt = now), now, body, pauseMs = 60_000, onRequest = { asked.countDown(); answer.await() })

        val first = launch(Dispatchers.IO) { h.coordinator.pullOnce(evenIfHealthy = true) }
        assertTrue(asked.await(5, TimeUnit.SECONDS))
        first.cancel()
        answer.countDown()
        first.join()
        assertEquals(1, h.shown.size)

        // One that still waits for the pause can be stopped at once.
        val second = launch(Dispatchers.IO) { h.coordinator.pullOnce(evenIfHealthy = true) }
        delay(100)
        withTimeout(5_000) { second.cancelAndJoin() }
        assertEquals(1, h.requests.get())
    }

    /** The phone may sleep, or have no network: without these two the ask comes late or fails first. */
    @Test
    fun anAskIsExpeditedAndWaitsForANetwork() {
        val spec = PullScheduler.nowRequest().workSpec
        assertTrue(spec.expedited)
        assertEquals(androidx.work.NetworkType.CONNECTED, spec.constraints.requiredNetworkType)
    }

    /** No push ever seen: the registration time is the clock, so a fresh pairing gets the threshold. */
    @Test
    fun pushModeNeverPushed_countsFromRegistration() = runBlocking {
        val store = FakePushStore(pairing = pairing)
        store.updateDelivery(DeliveryMode.PUSH, null)
        store.updateSyncState(lastSyncAtEpochMs = now - threshold + 1, syncError = null)
        val h = Harness(store, now, """{"deliveryMode":"push","cursor":0,"notifications":[]}""")

        assertEquals(PullOutcome.PushHealthy, h.coordinator.pullOnce())
        assertEquals(0, h.requests.get())
    }

    /** A stale cursor returns months of push-delivered mail; only the recent tail is surfaced. */
    @Test
    fun heartbeat_dropsEntriesOlderThanTwiceTheThreshold_butAdvancesPastThem() = runBlocking {
        val store = pushModeStore(lastPushAt = 0L)
        val body = """{"deliveryMode":"push","cursor":2,"notifications":[
            ${queued(1, "ancient", now - 2 * threshold - 1)}, ${queued(2, "recent", now - 2 * threshold)}]}"""
        val h = Harness(store, now, body)

        h.coordinator.pullOnce()
        assertEquals(listOf("recent"), h.shown.map { (it as IncomingPush.Mail).payload.messageId })
        assertEquals(2L, store.cursor)
    }

    /** The server queues a test that push has brought as well, and it isn't in the history. */
    @Test
    fun aTestIsShownOnceAndOnlyWhileItSaysSomething() = runBlocking {
        fun test(seq: Long, createdAt: Long) = """{"seq":$seq,"title":"T","body":"B","data":{"url":"/config?tab=notifications"},
            "createdAt":"${java.time.Instant.ofEpochMilli(createdAt)}"}"""
        fun answer(mode: String, createdAt: Long) = """{"deliveryMode":"$mode","cursor":1,"notifications":[${test(1, createdAt)}]}"""

        // Push brought it, and has been quiet since.
        val brought = Harness(pushModeStore(lastPushAt = now - threshold), now, answer("push", now - threshold))
        assertEquals(PullOutcome.Pulled(0), brought.coordinator.pullOnce())
        assertEquals(emptyList<IncomingPush>(), brought.shown)

        val missed = Harness(pushModeStore(lastPushAt = now - threshold), now, answer("push", now - threshold + 1))
        missed.coordinator.pullOnce()
        assertEquals(listOf(IncomingPush.Test), missed.shown)

        // Asked for by a push that could not be used: that may have been the test, an earlier one was shown.
        for ((createdAt, expected) in listOf(now - 10 to emptyList<IncomingPush>(), now - 9 to listOf(IncomingPush.Test))) {
            val asked = Harness(pushModeStore(lastPushAt = now - 10), now, answer("push", createdAt))
            asked.coordinator.pullOnce(evenIfHealthy = true)
            assertEquals(expected, asked.shown)
        }

        // Nothing but the pull brings it here, however late.
        val store = FakePushStore(pairing = pairing)
        store.updateDelivery(DeliveryMode.PULL, null)
        val pulled = Harness(store, now, answer("pull", 0L))
        pulled.coordinator.pullOnce()
        assertEquals(listOf(IncomingPush.Test), pulled.shown)
    }

    @Test
    fun pullMode_pollsRegardlessOfPushRecency_andKeepsOldEntries() = runBlocking {
        val store = FakePushStore(pairing = pairing)
        store.updateDelivery(DeliveryMode.PULL, null)
        store.markPushReceived(now)
        val body = """{"deliveryMode":"pull","cursor":1,"notifications":[${queued(1, "old", 0L)}]}"""
        val h = Harness(store, now, body)

        assertEquals(PullOutcome.Pulled(1), h.coordinator.pullOnce())
        assertEquals(1, h.requests.get())
        assertTrue(h.shown.single() is IncomingPush.Mail)
    }

    /** Push already delivered it: history says so, and the user is not alerted twice. */
    @Test
    fun heartbeat_doesNotReAlertMailAlreadyInHistory() = runBlocking {
        val store = pushModeStore(lastPushAt = 0L)
        store.knownMessageIds += "msg-1"
        val body = """{"deliveryMode":"push","cursor":1,"notifications":[${queued(1, "msg-1", now)}]}"""
        val h = Harness(store, now, body)

        assertEquals(PullOutcome.Pulled(1), h.coordinator.pullOnce())
        assertTrue(h.shown.isEmpty())
        assertEquals(1L, store.cursor)
    }

    /** Devices enrolled before the client sent `openpgp` are v4-only on the server until they
     *  restate it. The hook runs on a credentialed pull, push-healthy included, and never unpaired. */
    @Test
    fun credentialedPullRefreshesCapabilitiesEvenWhenPushIsHealthy() = runBlocking {
        val h = Harness(pushModeStore(lastPushAt = now), now, """{"deliveryMode":"push","cursor":0,"notifications":[]}""")
        assertEquals(PullOutcome.PushHealthy, h.coordinator.pullOnce())
        assertEquals(1, h.refreshed.get())

        val unpaired = Harness(FakePushStore(), now, "{}")
        assertEquals(PullOutcome.NotPaired, unpaired.coordinator.pullOnce())
        assertEquals(0, unpaired.refreshed.get())
    }

    /** An old server answers `{"ok":true}` and drops `openpgp`, so that answer cannot count as
     *  reported. Once per process (bounded), and again after a restart, once the server is upgraded. */
    @Test
    fun capabilitiesReachAServerUpgradedAfterTheFirstReport() = runBlocking {
        var upgraded = false
        var stored = listOf("v4")
        val server = org.kysecurity.mail.pgp.EnrollmentClients(
            callFactory = FakeCallFactory { req ->
                val body = okio.Buffer().also { req.body!!.writeTo(it) }.readUtf8()
                val sent = kotlinx.serialization.json.Json.parseToJsonElement(body)
                    .jsonObject["openpgp"]!!.jsonArray.map { it.jsonPrimitive.content }
                if (upgraded) stored = sent
                response(req, """{"ok":true}""", 200)
            },
        )
        val report = {
            val r = runBlocking { server.reportState(pairing.serverUrl, "dev-1", "secret-1", org.kysecurity.mail.pgp.EnrollmentReport.Legacy) }
            assertTrue(r is org.kysecurity.mail.pgp.EnrollmentCallResult.Ok)
        }
        val body = """{"deliveryMode":"push","cursor":0,"notifications":[]}"""

        val before = Harness(pushModeStore(lastPushAt = now), now, body, report)
        before.coordinator.pullOnce()
        before.coordinator.pullOnce()
        assertEquals(1, before.refreshed.get())
        assertEquals(listOf("v4"), stored)

        upgraded = true
        val after = Harness(pushModeStore(lastPushAt = now), now, body, report)
        after.coordinator.pullOnce()
        assertEquals(listOf("v4", "v6", "rfc9980"), stored)
    }
}
