package org.kysecurity.mail.push

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.kysecurity.mail.KyPostApp
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.security.SecurityWipe

/** What both push services do with a message that arrived. One place, because the two copies drifted: only
 *  one of them tied what it stored to the account it came for. */
internal object PushReceiver {
    private const val TAG = "PushReceiver"

    /** [route] is the transport's name in [org.kysecurity.mail.security.SecurityWipe.transportsOwed]. */
    fun receive(context: Context, route: String, scope: CoroutineScope, data: () -> Map<String, String>) {
        // Before the check: an unpair that begins after it ends this session, and with it all of the below.
        val generation = ProcessState.generation()
        if (SecurityWipe.startupVerdict.isCompleted) return take(context, route, scope, generation, data())
        // The start may still have to finish an erase. Not in [scope]: that ends with the service.
        val app = (context.applicationContext as KyPostApp).appScope
        app.launch {
            SecurityWipe.startupVerdict.await()
            take(context, route, app, generation, data())
        }
    }

    private fun take(context: Context, route: String, scope: CoroutineScope, generation: Long, values: Map<String, String>) {
        // Before the graph, which opens the stores that the erase deletes.
        if (SecurityWipe.wipeOwed(context)) {
            android.util.Log.e(TAG, "Dropping push: a wipe is not finished")
            return
        }
        val graph = PushRuntime.graph(context)
        when (graph.repository.pushVerdict(route, values[DEVICE_FIELD], graph.syncCoordinator.replacing)) {
            PushVerdict.TAKE -> Unit
            PushVerdict.PULL -> {
                android.util.Log.w(TAG, "Not using a push that may be another account's; asking the server")
                PullScheduler.pullNow(context)
                return
            }
            PushVerdict.DROP -> {
                android.util.Log.w(TAG, "Dropping push: it is not the paired account's")
                return
            }
        }
        val incoming = IncomingPushRouter.route(values) ?: run {
            android.util.Log.w(TAG, "Dropping push: nothing in it to show")
            return
        }
        // Only what could be read proves that this way works: it holds back the pull that would bring the rest.
        scope.launch { graph.repository.markPushReceived(System.currentTimeMillis(), generation) }
        if (incoming is IncomingPush.Mail) scope.launch { graph.repository.appendPayload(incoming.payload, generation) }
        show(context, incoming, generation)
    }

    /** Shows [incoming] unless session [generation], which it came for, has ended. An unpair ends the
     *  session first and then clears the notifications, so what was posted before goes then. */
    fun show(context: Context, incoming: IncomingPush, generation: Long) = when (incoming) {
        is IncomingPush.Mfa -> {
            PushNotificationDispatcher.showMfaChallenge(context, incoming.payload, generation)
            // What is noted about it is written after it is posted, so maybe after the unpair cleared that.
            if (!ProcessState.isCurrent(generation)) {
                PushNotificationDispatcher.cancelMfaChallenge(context, incoming.payload.challengeId)
                PushRuntime.graph(context).mfaChallengeTracker.clear(incoming.payload.challengeId)
            }
            Unit
        }
        is IncomingPush.Mail -> PushNotificationDispatcher.show(context, incoming.payload, generation)
        IncomingPush.Test -> PushNotificationDispatcher.showTest(context, generation)
    }
}
