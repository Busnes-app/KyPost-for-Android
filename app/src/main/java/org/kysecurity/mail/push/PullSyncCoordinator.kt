package org.kysecurity.mail.push

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.kysecurity.mail.ProcessState

/** Drives App Pull mode and the push-mode heartbeat; the cursor is durable across both.
 *
 *  The server writes every notification to the pull queue in both delivery modes and never flips
 *  the mode itself, so a device on a dead relay recovers only if it polls. In PUSH mode this polls
 *  once the transport has been quiet for [PUSH_QUIET_THRESHOLD_MS]; in PULL mode it always polls. */
class PullSyncCoordinator(
    private val repository: PushStore,
    // No default. A no-arg PullNotificationClient() built the plain unpinned client, which is the
    // same "the security control's default is off" shape the eight clients below it had.
    private val pullClient: PullNotificationClient,
    // The two Android edges, injected rather than reached through a stored Context. Without this
    // the duplicate-notification rule below could only be exercised from an instrumented test,
    // which is exactly where a concurrency bug hides.
    private val notifier: (IncomingPush, session: Long) -> Unit,
    private val ensurePeriodic: () -> Unit,
    /** Restates this device's OpenPGP capabilities; see [capabilitiesRestated]. */
    private val refreshCapabilities: () -> Unit = {},
    private val clock: () -> Long = System::currentTimeMillis,
    private val askPauseMs: Long = ASK_PAUSE_MS,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** ONE pull at a time, process-wide.
     *
     *  App foreground, the pairing screen and [PullWorker] all enter [pullOnce] independently. The
     *  cursor is read at the start and advanced at the end, so two overlapping runs read the same
     *  cursor and both fetch, persist and NOTIFY the same batch. `appendPayload` dedupes history
     *  by `messageId`; the system notification manager is handed each payload regardless, so the
     *  user simply sees every message twice. */
    private val pullGate = Mutex()

    /** Once per process, never persisted. The server answers `{"ok":true}` whether or not it stored
     *  `openpgp` (old servers ignore it), and no device-credential read returns the stored list, so
     *  nothing confirms the report. A server upgraded since the last start gets it on the next. */
    private val capabilitiesRestated = java.util.concurrent.atomic.AtomicBoolean()

    /** Fire-and-forget pull, used on app foreground and after pairing. */
    fun pullNowAsync() {
        scope.launch { runCatching { pullOnce() } }
    }

    /** When the last pull with `evenIfHealthy` ended, by [System.nanoTime]. Guarded by [pullGate]. */
    private var lastAskEnded: Long? = null

    /** Safe to call when unpaired or while push is healthy; reports without touching the network. [evenIfHealthy]
     *  after a push that could not be used ([PushVerdict.PULL]): it says that something is there. Such pulls keep
     *  [askPauseMs] apart. The wait can be cancelled, a pull that has begun can't: a mail could be in the history
     *  by then and not be shown. */
    suspend fun pullOnce(evenIfHealthy: Boolean = false): PullOutcome = pullGate.withLock {
        if (!evenIfHealthy) return@withLock pullLocked(false)
        lastAskEnded?.let { delay(askPauseMs - (System.nanoTime() - it) / 1_000_000) }
        withContext(NonCancellable) {
            try {
                pullLocked(true)
            } finally {
                lastAskEnded = System.nanoTime()
            }
        }
    }

    private suspend fun pullLocked(evenIfHealthy: Boolean): PullOutcome {
        // Before the pairing read: an unpair while the pull is in flight ends this session, and
        // nothing from its reply may be written back (history, notifications, cursor, sync state).
        val session = ProcessState.generation()
        val state = repository.state.first()
        val pairing = repository.pairingForAuthenticatedCall() ?: return PullOutcome.NotPaired
        val deviceId = pairing.deviceId
        val deviceSecret = pairing.deviceSecret
        if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return PullOutcome.NotPaired

        // Armed in both modes: the worker is the heartbeat, and pullOnce decides whether to poll.
        ensurePeriodic()
        if (capabilitiesRestated.compareAndSet(false, true)) refreshCapabilities()
        val now = clock()
        val heartbeat = state.deliveryMode == DeliveryMode.PUSH
        if (heartbeat && !evenIfHealthy && !state.registrationOwed && now - pushQuietSince(state) < PUSH_QUIET_THRESHOLD_MS) return PullOutcome.PushHealthy

        val endpoint = resolvePullEndpoint(pairing.serverUrl, state.pullEndpoint)
        if (endpoint.isBlank()) return PullOutcome.Failed("Server URL is not valid")
        val cursor = repository.pullCursor(pairing.subscriberId)

        val result = pullClient.pull(
            pullEndpoint = endpoint,
            deviceId = deviceId,
            deviceSecret = deviceSecret,
            afterCursor = cursor,
        )
        // The account was purged while the reply was on its way: drop it whole.
        if (!ProcessState.isCurrent(session)) return PullOutcome.NotPaired
        return when (result) {
            is PullResult.Success -> handleSuccess(
                session = session,
                subscriberId = pairing.subscriberId,
                endpoint = endpoint,
                cursor = cursor,
                response = result.response,
                now = now,
                // A heartbeat's cursor can be months stale; everything push already delivered in
                // that time would otherwise come back as up to 100 notifications at once. History
                // dedupes only the last few, so age is the bound. Twice the threshold: the first
                // heartbeat runs one period after the threshold, and nothing since the last push
                // may be dropped.
                minCreatedAtEpochMs = if (heartbeat) now - 2 * PUSH_QUIET_THRESHOLD_MS else 0L,
                // A test isn't in the history, so only its age tells that push has brought it: then a push
                // was received after it was made. The threshold is for a server whose clock is ahead.
                minTestCreatedAtEpochMs = if (heartbeat) {
                    1 + maxOf(now - PUSH_QUIET_THRESHOLD_MS, state.lastPushReceivedAtEpochMs ?: 0L)
                } else {
                    0L
                },
            )
            is PullResult.Unauthorized -> {
                repository.updateSyncState(lastSyncAtEpochMs = null, syncError = result.message)
                PullOutcome.Unauthorized
            }
            is PullResult.BadRequest -> {
                repository.updateSyncState(lastSyncAtEpochMs = null, syncError = result.message)
                PullOutcome.Failed(result.message)
            }
            is PullResult.Retryable -> {
                repository.updateSyncState(lastSyncAtEpochMs = null, syncError = result.message)
                PullOutcome.Retry(result.retryAfterSeconds)
            }
        }
    }

    /** A device that has never seen a push counts from its registration: that is the last moment
     *  the relay was proven reachable, and it gives a fresh token the threshold to deliver. Not asked while
     *  the server has no address to push to ([PushState.registrationOwed]). */
    private fun pushQuietSince(state: PushState): Long =
        state.lastPushReceivedAtEpochMs ?: state.lastTokenSyncAtEpochMs ?: 0L

    private suspend fun handleSuccess(
        session: Long,
        subscriberId: String,
        endpoint: String,
        cursor: Long,
        response: PullNotificationsResponse,
        now: Long,
        minCreatedAtEpochMs: Long,
        minTestCreatedAtEpochMs: Long,
    ): PullOutcome {
        // The response mode is authoritative: a flip to PULL makes the next tick poll unconditionally.
        repository.updateDelivery(response.mode, endpoint)

        val prepared = PullNotificationProcessor.prepare(
            response,
            currentCursor = cursor,
            nowEpochMs = now,
            minCreatedAtEpochMs = minCreatedAtEpochMs,
            minTestCreatedAtEpochMs = minTestCreatedAtEpochMs,
        )
        for (incoming in prepared.incoming) {
            // Persist to in-app history AND hand off to the system notification manager
            // BEFORE advancing the cursor, so a crash mid-batch re-fetches rather than drops.
            // History is the dedupe against what push already delivered: same messageId, no re-alert.
            if (!ProcessState.isCurrent(session)) return PullOutcome.NotPaired
            if (incoming is IncomingPush.Mail && !repository.appendPayload(incoming.payload, session)) continue
            if (!ProcessState.isCurrent(session)) return PullOutcome.NotPaired
            notifier(incoming, session)
        }
        if (!ProcessState.isCurrent(session)) return PullOutcome.NotPaired
        repository.advancePullCursor(subscriberId, prepared.nextCursor)
        repository.updateSyncState(lastSyncAtEpochMs = now, syncError = null)
        return PullOutcome.Pulled(prepared.incoming.size)
    }

    companion object {
        /** Between two pulls that pushes asked for. Short, since one of them may be a sign-in request. */
        const val ASK_PAUSE_MS = 5_000L

        /** How long the push transport may be silent before the periodic worker polls instead.
         *  A constant, not a setting: the cost of guessing wrong is one 15-minute tick's latency. */
        const val PUSH_QUIET_THRESHOLD_MS = 3 * 60 * 60 * 1000L
    }
}

/** Result of a pull cycle, primarily to let [PullWorker] decide retry vs. success. */
sealed class PullOutcome {
    data class Pulled(val count: Int) : PullOutcome()
    object NotPaired : PullOutcome()
    /** PUSH mode and a push arrived within the threshold; nothing was fetched. */
    object PushHealthy : PullOutcome()
    object Unauthorized : PullOutcome()
    data class Failed(val message: String) : PullOutcome()
    data class Retry(val retryAfterSeconds: Long?) : PullOutcome()
}
