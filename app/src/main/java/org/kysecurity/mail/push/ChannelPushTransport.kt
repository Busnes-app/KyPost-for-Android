package org.kysecurity.mail.push

import android.content.Context

/** The push transport a distribution channel ships with.
 *
 *  Only `play` carries Firebase. `github` and `fdroid` carry none: F-Droid refuses proprietary
 *  dependencies, and a flavor that merely disables FCM at runtime still ships the library and is
 *  still refused. Exactly one `ChannelPush` is on the compile path per flavor: `src/gms` for play,
 *  or `src/fdroid`, shared by github and fdroid.
 *
 *  Everything that names `com.google.*` lives behind this interface. Nothing in `src/main` may
 *  import it, which is what makes the fdroid APK verifiably Google-free rather than
 *  Google-free-by-inspection. */
interface ChannelPushTransport {

    /** The credential to register with, or null when this build cannot produce one right now.
     *
     *  Null is not an error state to paper over: on a Firebase build it means Firebase could not
     *  mint a token, and on a Firebase-free one it usually means no UnifiedPush distributor is
     *  installed. Either way registering without it produces a device the server believes it can
     *  reach and cannot. */
    suspend fun registrationCredential(context: Context, store: PushStore): PushRegistrationCredential?

    /** Severs this transport's own delivery state, after the transport-neutral teardown has run.
     *  Called on unpair and on wipe, through [ChannelTeardown].
     *
     *  Returns whether nothing sent to the old registration can arrive any more, and only that: while
     *  it is false and the server was not told either, no account is paired
     *  ([PushRepository.cutOwedTransports]). */
    suspend fun tearDown(context: Context): Boolean

    /** Whether a failed or abandoned UnifiedPush registration can revert to this transport.
     *
     *  False on a build with no second transport, where "reverting to Firebase" would leave the
     *  device paired, registered, and permanently silent — which is worse than reporting the
     *  failure, because nothing about it is visible until mail stops arriving. */
    val canReplaceUnifiedPush: Boolean

    /** Whether Firebase can deliver push on this phone right now: always false without the
     *  library, and false on a Play build whose phone has no working Google Play services. */
    fun firebaseAvailable(context: Context): Boolean
}

/** The names in [org.kysecurity.mail.security.SecurityWipe.transportsOwed]: this build's own transport
 *  (Firebase on play), and UnifiedPush. */
internal const val CHANNEL_TRANSPORT = "channel"
internal const val UNIFIED_PUSH_TRANSPORT = "unifiedpush"

/** Added to a name when the server was told: only a push that was already queued can still arrive. It is
 *  dropped and the route still cut, but no account has to wait for that. */
internal const val ONLY_QUEUED = "-queued"

/** In a push's data: the device ID this phone got with the pairing it is for. See [PushRepository.isForThisPairing]. */
internal const val DEVICE_FIELD = "deviceId"

internal fun onlyQueued(routes: Set<String>): Set<String> = routes.mapTo(mutableSetOf()) { it + ONLY_QUEUED }

/** [ChannelPush.tearDown], bounded: false when it failed or took longer. Once it is through, nothing is
 *  owed for this route any more. */
internal object ChannelTeardown {
    /** Null in production. The Google-free builds the device tests run on have nothing that can fail. */
    @androidx.annotation.VisibleForTesting
    @Volatile
    var forTest: (suspend () -> Boolean)? = null

    suspend fun run(context: Context, timeoutMs: Long): Boolean = runCatching {
        kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { forTest?.invoke() ?: ChannelPush.tearDown(context) } == true
    }.onFailure { android.util.Log.e("ChannelTeardown", "push teardown threw", it) }.getOrDefault(false)
        .also { if (it) org.kysecurity.mail.security.SecurityWipe.transportCut(context, CHANNEL_TRANSPORT) }
}
