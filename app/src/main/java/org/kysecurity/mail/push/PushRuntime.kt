package org.kysecurity.mail.push

import android.content.Context
import org.kysecurity.mail.SingletonGraph
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.kysecurity.mail.contacts.isHostedMail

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

    /** The single [AccountAccess] for the process. */
    val access = AccountAccess(
        state = securePairingStore.access,
        save = securePairingStore::saveAccessOfAccount,
        credentials = { repository.pairingForAuthenticatedCall() },
        deviceId = { securePairingStore.pairing.value?.deviceId },
        calls = { pinnedOrFallbackCallFactory },
        endAccount = ::endRevokedAccount,
        clock = { PhoneTime.now(appContext) },
        // A reconnect keeps the mail without a pairing, and with it the count.
        hosted = {
            val server = securePairingStore.pairing.value?.serverUrl ?: securePairingStore.reconnectExpectation()?.serverUrl
            server?.toHttpUrlOrNull()?.isHostedMail() == true
        },
        onPaused = {
            // The unlocked key and the posted mail, which come back with access, and attachments
            // handed to another app but not opened yet.
            org.kysecurity.mail.pgp.EnrollmentSession.clear()
            org.kysecurity.mail.security.EphemeralAttachmentBytes.resetForNewSession()
            PushNotificationDispatcher.cancelMail(appContext)
        },
    )

    // Shares one pinned-or-fallback factory; unpinned only before the first pairing. See [TlsPinState].
    private val pinnedOrFallbackCallFactory: Call.Factory = PushRuntime.callFactoryForTest ?: PinnedOrFallbackCallFactory(
        pinnedProvider = PinnedCallFactoryProvider(tlsPinProvider = { repository.currentTlsPin() }, rollover = tlsPinRollover, access = access),
        pinStateProvider = { repository.tlsPinState() },
        fallback = unpinnedPairingClient(access),
    )

    val pullCoordinator = PullSyncCoordinator(
        repository = repository,
        pullClient = PullNotificationClient(callFactory = pinnedOrFallbackCallFactory),
        // The same two exits a pushed message takes in the messaging services.
        notifier = { incoming, session -> PushReceiver.show(appContext, incoming, session) },
        ensurePeriodic = { PullScheduler.ensurePeriodic(appContext) },
        refreshCapabilities = { org.kysecurity.mail.pgp.EnrollmentStateWorker.enqueue(appContext) },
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
        capturePinBaseline = { pin, url -> captureTlsPinBaseline(pin, url, PushRuntime.callFactoryForTest) },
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

    /** What an unpair does, for a device two endpoints agree was revoked, and then a whole wipe: the phone may be
     *  lost. So attachments saved from the app, WebView's data, the database with its key and the app lock go too. */
    internal suspend fun endRevokedAccount(asked: PairingData) = syncCoordinator.withRegistrationsHeld {
        val current = repository.pairingForAuthenticatedCall()
        // A registration that finished while this waited gave the device a new credential.
        if (current?.deviceId != asked.deviceId || current?.deviceSecret != asked.deviceSecret) return@withRegistrationsHeld
        withContext(NonCancellable) {
            org.kysecurity.mail.security.RemovedAccountCover.cover()
            // The server has removed this device: there is nobody to tell and nothing it still sends.
            val result = try {
                repository.unpairDevice(
                    deregisterClient,
                    pairing = null,
                    serverRemovedIt = true,
                    // A stop from here on leaves the wipe owed, and the next start runs it before any screen.
                    begun = {
                        org.kysecurity.mail.security.SecurityWipe.markOwed(appContext)
                        org.kysecurity.mail.security.SecurityWipe.setAccountRemoved(appContext, true)
                    },
                )
            } catch (e: Exception) {
                // Nobody can cancel this block, so a CancellationException too is a step that failed.
                android.util.Log.e("PushGraph", "The removal stopped on an error", e)
                // The pause that hides the account goes with its pairing. So only while that is certainly
                // still here may the screens come back; otherwise the wipe below ends what was begun.
                val stillHere = runCatching { !repository.eraseUnfinished() && repository.pairingForAuthenticatedCall() != null }
                if (stillHere.getOrDefault(false)) UnpairOutcome.NotStarted else null
            }
            // Nothing was removed, so nothing may say it was. The pause that hides it all stays, and
            // the next recheck, or the one at the next start, asks again and tries again.
            if (result === UnpairOutcome.NotStarted) {
                android.util.Log.e("PushGraph", "The phone could not save that the account is ending; it stays paused")
                org.kysecurity.mail.security.RemovedAccountCover.lift()
                return@withContext
            }
            // What is left now is tried again at the next start, and no account is paired before that.
            val allDeleted = runCatching { org.kysecurity.mail.security.SecurityWipe.wipeAndResetApp(appContext) }
                .onFailure { android.util.Log.e("PushGraph", "The wipe did not finish", it) }
                .getOrNull() is org.kysecurity.mail.security.WipeResult.Complete
            // The account is gone, whatever fails here. [closeScreens] ends the cover in any case.
            runCatching { org.kysecurity.mail.security.AppRestart.closeScreens(appContext, allDeleted) }
                .onFailure { android.util.Log.e("PushGraph", "Could not open the start screen", it) }
            runCatching { PushNotificationDispatcher.showAccountRemoved(appContext, allDeleted) }
                .onFailure { android.util.Log.e("PushGraph", "Could not say that the account is gone", it) }
        }
    }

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

