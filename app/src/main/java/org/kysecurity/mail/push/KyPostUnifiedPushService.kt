package org.kysecurity.mail.push

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

/** UnifiedPush events. PushService is the current API; MessagingReceiver is deprecated. */
class KyPostUnifiedPushService : PushService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json = Json { ignoreUnknownKeys = true }

    override fun onCreate() {
        super.onCreate()
        // PushNotificationDispatcher.show() calls ensureChannel itself, which is why mail worked
        // here without this; showMfaChallenge does not, so an MFA challenge would have posted to
        // a channel that does not exist and shown nothing. KyPostFirebaseMessagingService has
        // done both since it was written.
        PushNotificationDispatcher.ensureChannel(this)
        PushNotificationDispatcher.ensureMfaChannel(this)
    }

    companion object {
        private const val TAG = "KyPostUnifiedPushService"

        /** Callbacks in arrival order: [PushSyncCoordinator.enqueueUnifiedPush] keeps the order from there on. */
        private val callbacks = Channel<suspend () -> Unit>(Channel.UNLIMITED).also { queue ->
            CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                for (callback in queue) {
                    runCatching { callback() }.onFailure { android.util.Log.e(TAG, "UnifiedPush callback failed", it) }
                }
            }
        }
    }

    /** Runs [then] once the start has settled, and never while a wipe is unfinished: registering mints a new
     *  device secret, and the graph alone opens the stores that the wipe deletes. */
    private fun whenOpen(then: (PushGraph) -> Unit) {
        val context = applicationContext
        callbacks.trySend {
            if (org.kysecurity.mail.security.SecurityWipe.awaitOpen(context)) then(PushRuntime.graph(context))
            else android.util.Log.e(TAG, "Ignoring a UnifiedPush callback: a wipe is not finished")
        }
    }

    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        // Captured now: an unpair or wipe that starts after this callback ends the session it was for.
        val generation = org.kysecurity.mail.ProcessState.generation()
        whenOpen { graph ->
            graph.syncCoordinator.enqueueUnifiedPush {
                // WebPush (RFC 8291) keys; without them onMessage only ever sees ciphertext.
                acceptUnifiedPushEndpoint(
                    endpoint.url,
                    p256dh = endpoint.pubKeySet?.pubKey,
                    auth = endpoint.pubKeySet?.auth,
                    generation = generation,
                )
            }
        }
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        val generation = org.kysecurity.mail.ProcessState.generation()
        val message = unifiedPushFailureMessage(reason.toString(), ChannelPush.canReplaceUnifiedPush)
        val context = applicationContext

        if (!ChannelPush.canReplaceUnifiedPush) {
            // Keep the distributor selection. It is the only delivery route this build has, so
            // discarding it turns a retryable failure — the distributor being offline, a network
            // blip — into a state the user can only leave by re-pairing. And do not re-register:
            // there is no other transport to register on, so it would fail for a second reason
            // and overwrite the one that explains this.
            whenOpen { graph ->
                graph.syncCoordinator.enqueueUnifiedPush {
                    if (!org.kysecurity.mail.ProcessState.isCurrent(generation)) return@enqueueUnifiedPush
                    graph.repository.updateSyncState(lastSyncAtEpochMs = null, syncError = message)
                }
            }
            return
        }

        whenOpen { graph ->
            // Clear the stale distributor and fall back to FCM so the user isn't left with no delivery.
            if (org.kysecurity.mail.ProcessState.isCurrent(generation)) UnifiedPush.removeDistributor(context)
            graph.syncCoordinator.enqueueUnifiedPush {
                // A revocation from an ended session must not touch the new one's state.
                if (!forgetUnifiedPushEndpoint(generation)) return@enqueueUnifiedPush
                graph.repository.updateSyncState(lastSyncAtEpochMs = null, syncError = message)
                syncCurrentPairingToken()
            }
        }
    }

    override fun onUnregistered(instance: String) {
        val generation = org.kysecurity.mail.ProcessState.generation()
        if (!ChannelPush.canReplaceUnifiedPush) {
            // Nothing to fall back to. Say so instead of silently re-registering on a transport
            // this build does not have: that call fails, and the pairing screen would show the
            // generic "unable to obtain a token" rather than the fact the user unregistered.
            whenOpen { graph ->
                graph.syncCoordinator.enqueueUnifiedPush {
                    if (!forgetUnifiedPushEndpoint(generation)) return@enqueueUnifiedPush
                    graph.repository.updateSyncState(
                        lastSyncAtEpochMs = null,
                        syncError = "No UnifiedPush distributor is selected, so notifications are stopped.",
                    )
                }
            }
            return
        }
        // Explicit unregistration (user switched distributor away, or picked "none"):
        // fall back to FCM so delivery keeps working without user intervention.
        whenOpen { graph ->
            graph.syncCoordinator.enqueueUnifiedPush {
                if (!forgetUnifiedPushEndpoint(generation)) return@enqueueUnifiedPush
                syncCurrentPairingToken()
            }
        }
    }

    override fun onMessage(message: PushMessage, instance: String) {
        if (!message.decrypted) {
            // content is ciphertext, not JSON — usually a p256dh/auth mismatch with what we registered.
            android.util.Log.w(TAG, "Dropping UnifiedPush message: decryption failed")
            return
        }

        // After the decryption check on purpose: a key mismatch means nothing will ever be readable
        // on this channel, and the heartbeat polling for it is the recovery.
        PushReceiver.receive(applicationContext, UNIFIED_PUSH_TRANSPORT, serviceScope) {
            val text = String(message.content, Charsets.UTF_8)
            runCatching { json.decodeFromString<Map<String, String>>(text) }
                .onFailure { android.util.Log.w(TAG, "Dropping UnifiedPush message: not a valid JSON string map") }
                .getOrDefault(emptyMap())
        }
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }
}
