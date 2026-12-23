package org.kysecurity.mail.push

import android.content.Context
import org.kysecurity.mail.SingletonGraph
import okhttp3.Call

class PushGraph(context: Context) {
    private val appContext = context.applicationContext

    /** The single [SecurePairingStore] for the process; it owns the pairing StateFlow. */
    val securePairingStore = SecurePairingStore(appContext)

    val repository = PushRepository(appContext, securePairingStore)

    /** The single [MfaChallengeTracker] for the process. */
    val mfaChallengeTracker = MfaChallengeTracker(appContext)

    /** One per process: its lock is what makes a renewal cost one signed-pin fetch. */
    val tlsPinRollover = TlsPinRollover(
        currentPin = { repository.currentTlsPin() },
        replacePin = { expected, new -> repository.replaceTlsPin(expected, new) },
        serverUrl = { repository.pairedServerUrl() },
    )

    // Shares one pinned-or-fallback factory; unpinned only before the first pairing. See [TlsPinState].
    private val pinnedOrFallbackCallFactory: Call.Factory = PushRuntime.callFactoryForTest ?: PinnedOrFallbackCallFactory(
        pinnedProvider = PinnedCallFactoryProvider(tlsPinProvider = { repository.currentTlsPin() }, rollover = tlsPinRollover),
        pinStateProvider = { repository.tlsPinState() },
    )

    val pullCoordinator = PullSyncCoordinator(
        repository = repository,
        pullClient = PullNotificationClient(callFactory = pinnedOrFallbackCallFactory),
        // The same two exits a pushed message takes in the messaging services.
        notifier = { incoming, session -> PushReceiver.show(appContext, incoming, session) },
        ensurePeriodic = { PullScheduler.ensurePeriodic(appContext) },
        refreshCapabilities = { org.kysecurity.mail.pgp.EnrollmentStateWorker.enqueue(appContext) },
        eraseIfRevoked = { pairing, session -> revokedAccount.eraseIfRevoked(pairing, session) },
    )
    val syncCoordinator = PushSyncCoordinator(
        repository = repository,
        // The channel's own transport: Firebase on play, UnifiedPush on github and fdroid. This is
        // the single place the two builds diverge at runtime.
        fetchRegistrationCredential = { ChannelPush.registrationCredential(appContext, repository) },
        // First pairing pins to the link's `pin` when the relay published one, TOFU otherwise;
        // every resync afterward pins to the captured leaf.
        registrationClient = NativeRegistrationClient(callFactory = pinnedOrFallbackCallFactory),
        // A replacement that cannot prove the previous account's data is gone leaves rows no query
        // can attribute to an account. Erasing the device is the only state that is not "both".
        wipeOnIncompletePurge = { residue ->
            android.util.Log.e("PushGraph", "Wiping: account replacement could not purge $residue")
            org.kysecurity.mail.security.SecurityWipe.wipeAndResetApp(appContext)
        },
        // Refuse a new pairing while an interrupted wipe is owed its resume, or that resume erases it.
        // The same for an unpair that is not finished: what it left would be the new account's.
        wipeOwed = { repository.eraseUnfinished() },
        deregisterReplaced = { previous ->
            val result = deregisterClient.deregister(previous)
            if (result !is DeregisterResult.Success) {
                android.util.Log.w("PushGraph", "Replaced account not deregistered: $result")
            }
        },
        cutReplacedTransport = { repository.cutReplacedTransport() },
        renewUnifiedPush = { UnifiedPushRegistrar.registerAgain(appContext) },
        cutOwed = { repository.cutOwedTransports() },
    )
    val mfaResponseClient = MfaResponseClient(callFactory = pinnedOrFallbackCallFactory)

    /** Its own factory purely for the hard call timeout — see [DEREGISTER_CALL_TIMEOUT_MS]. */
    val deregisterClient = DeregisterClient(
        callFactory = PinnedOrFallbackCallFactory(
            pinnedProvider = PinnedCallFactoryProvider(
                tlsPinProvider = { repository.currentTlsPin() },
                callTimeoutMillis = DEREGISTER_CALL_TIMEOUT_MS,
            ),
            pinStateProvider = { repository.tlsPinState() },
            fallback = org.kysecurity.mail.pairingHttpClient(
                posture = org.kysecurity.mail.PinPosture.TofuWindow,
                callTimeoutMillis = DEREGISTER_CALL_TIMEOUT_MS,
            ),
        ),
    )

    val revokedAccount = RevokedAccount(
        callFactory = pinnedOrFallbackCallFactory,
        currentPairing = { repository.pairingForAuthenticatedCall() },
        held = { syncCoordinator.withRegistrationsHeld(it) },
        closeScreens = { org.kysecurity.mail.AccountScreens.closeAll(appContext) },
        unpair = { begun -> repository.unpairDevice(deregisterClient, serverRemovedIt = true, begun = begun) },
        wipe = {
            org.kysecurity.mail.security.SecurityWipe.wipeAndResetApp(appContext) is org.kysecurity.mail.security.WipeResult.Complete
        },
        tellPerson = { allDeleted -> PushNotificationDispatcher.showAccountRemoved(appContext, allDeleted) },
    )

    internal companion object {
        /** Internal, not private: [org.kysecurity.mail.security.SecurityWipe] reuses this ceiling. */
        const val DEREGISTER_CALL_TIMEOUT_MS = 3_000L
    }
}

object PushRuntime {
    private val holder = SingletonGraph(::PushGraph)

    /** Answers for the server in a graph that is built while this is set. */
    @androidx.annotation.VisibleForTesting
    @Volatile
    internal var callFactoryForTest: Call.Factory? = null

    fun graph(context: Context): PushGraph = holder.get(context)

    /** See [org.kysecurity.mail.SingletonGraph.invalidate] — used by
     *  [org.kysecurity.mail.security.AppRestart]. */
    fun invalidate() = holder.invalidate()
}

