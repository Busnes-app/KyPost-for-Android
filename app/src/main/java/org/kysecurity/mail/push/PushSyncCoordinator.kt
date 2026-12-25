package org.kysecurity.mail.push

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.kysecurity.mail.ProcessState

/** Every registration here mints a new `deviceSecret` and invalidates the previous one. */
class PushSyncCoordinator(
    private val repository: PushStore,
    private val registrationClient: NativeRegistrationClient,
    /** Called when an account replacement cannot prove the previous account's data is gone; see
     *  [attemptPairing]. Injected rather than called directly so the refusal is testable and so
     *  this class keeps needing no `Context`. */
    private val wipeOnIncompletePurge: suspend (List<String>) -> Unit,
    /** True when a security wipe started but has not finished (SecurityWipe.wipeInterrupted). A new
     *  pairing accepted in that state is erased by the wipe's resume at the next cold start, so
     *  attemptPairing refuses while it is true. A lambda, not a Context, so this class stays
     *  Context-free and the refusal is testable (mirrors wipeOnIncompletePurge). */
    private val wipeOwed: () -> Boolean,
    /** This build's push credential, or null when it cannot be obtained.
     *
     *  No default: it used to fall back to `FirebaseMessaging.getInstance()`, which named a
     *  library that only two of the three channels carry, from a file every channel compiles.
     *  [PushGraph] supplies the channel's own [ChannelPush], and a caller that forgets now fails
     *  to compile rather than silently registering the wrong transport. */
    private val fetchRegistrationCredential: suspend () -> PushRegistrationCredential?,
    /** Where UnifiedPush callback work runs; see [enqueueUnifiedPush]. */
    private val eventScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    /** Removes the replaced account's device from its server, signed with its own credentials.
     *  Best effort, like Unpair's deregister. */
    private val deregisterReplaced: suspend (PairingData) -> Unit = {},
    /** [PushRepository.cutReplacedTransport]. */
    private val cutReplacedTransport: suspend () -> Boolean = { true },
    /** [UnifiedPushRegistrar.registerAgain], once the new account is stored. */
    private val renewUnifiedPush: () -> Unit = {},
    /** [PushRepository.cutOwedTransports]. */
    private val cutOwed: suspend () -> Unit = {},
    private val capturePinBaseline: suspend (TlsPin, String) -> TlsPin = { pin, url -> captureTlsPinBaseline(pin, url) },
) {
    /** ONE registration at a time, process-wide.
     *
     *  Registration is triggered independently by Firebase token rotation, UnifiedPush endpoint
     *  changes, foreground resync, transport switches and the pairing screen. Each successful call
     *  invalidates the secret the previous one minted, so two in flight interleave like this:
     *  A mints secret A, B mints secret B (invalidating A), B persists B, then A's late reply
     *  persists A — and the installation is left holding a secret the server rejects, with no path
     *  back except a re-pair. `NonCancellable` never addressed this: it protects a persist from
     *  cancellation, not from a competing registration. */
    private val registrationGate = Mutex()

    /** From before another account is registered until the old pairing is gone. A push that comes in between may
     *  be the new account's, and would be kept and shown under the old one: none is taken. The pull brings what
     *  was missed. */
    @Volatile
    var replacing = false
        private set

    /** Caller holds [registrationGate]. */
    @androidx.annotation.VisibleForTesting
    internal suspend fun <T> whileReplacing(isReplacement: Boolean, block: suspend () -> T): T {
        replacing = isReplacement
        try {
            return block()
        } finally {
            replacing = false
        }
    }

    /** UnifiedPush callback work, one at a time in arrival order. Separate launches let a
     *  revocation run before the endpoint it revokes, which was then stored again. */
    private val unifiedPushEvents = Channel<suspend PushSyncCoordinator.() -> Unit>(Channel.UNLIMITED)

    init {
        eventScope.launch {
            for (event in unifiedPushEvents) {
                try {
                    event()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    android.util.Log.e("PushSyncCoordinator", "UnifiedPush event failed", e)
                }
            }
        }
    }

    /** The error every deferred registration reports, so the pairing screen shows one explanation
     *  rather than a transport-specific one per entry point. */
    private fun credentialGateDeferral() = NativeRegistrationResult.Error(CREDENTIAL_GATE_DEFERRAL)

    suspend fun attemptPairing(pairing: PairingData): NativeRegistrationResult = registrationGate.withLock {
        // Before the credential is fetched: this deletes the one the old account's server still has.
        registrationRefusal()?.let { return@withLock it }
        // Read INSIDE the gate: a registration that finished while this one queued may have
        // changed which account is current, and so whether this is a replacement at all.
        val existing = repository.state.first().pairing
        // Not "is there a pairing": a reconnect (PushRepository.resetPairingCredential) drops the
        // pairing and KEEPS the mail, contacts and keys, so a null pairing is not an empty device.
        // The marker it leaves names the account those survivors belong to.
        val isReplacement = isAccountReplacement(pairing, existing, repository.reconnectExpectation())

        // Taken BEFORE the network call and reused after it: the app can lock while it is in flight.
        val credentialState = repository.currentCredentialState()
        if (credentialState is PushRepository.PairingCredentialState.Unavailable) return credentialGateDeferral()
        // Unwrapped now, with the credential state: the app can lock during the register call.
        val replaced = if (isReplacement) repository.pairingForAuthenticatedCall() else null

        // A known UnifiedPush endpoint is the user's distributor choice, on either channel.
        val credential = repository.state.first().unifiedPushCredential()
            ?: fetchRegistrationCredential()
            ?: return NativeRegistrationResult.Error(UNAVAILABLE_CREDENTIAL)

        // The link's pin re-pins the pinned server only for the SAME account (owner decision); for a
        // replacement it is dropped, so the stored pin decides as it always did.
        val registering = if (isReplacement && repository.currentTlsPin() != null) pairing.copy(spkiPin = null) else pairing

        // NonCancellable: the server has already invalidated the previous secret by the time it answers.
        withContext(NonCancellable) { whileReplacing(isReplacement) {
            val asked = repository.phoneTime()
            val result = registrationClient.register(
                pairing = registering,
                token = credential.token,
                transport = credential.transport,
                p256dh = credential.p256dh,
                auth = credential.auth,
            )
            // A 202 is held for web approval: nothing is stored or purged until awaitApproval sees it approved.
            if (result !is NativeRegistrationResult.Success) return@whileReplacing result
            finishPairing(pairing, result, asked, credential, credentialState, isReplacement, replaced)
        } }
    }

    /** What a proven registration does, whether register answered 200 or a pending one was
     *  approved later. Caller holds [registrationGate] inside `NonCancellable`. */
    private suspend fun finishPairing(
        pairing: PairingData,
        result: NativeRegistrationResult.Success,
        /** From before the request [result] answers. */
        asked: PhoneTime,
        credential: PushRegistrationCredential,
        credentialState: PushRepository.PairingCredentialState,
        isReplacement: Boolean,
        /** The replaced account's pairing with its secret, read when [credentialState] was. */
        replaced: PairingData?,
    ): NativeRegistrationResult {
        // An erase that began during the request deletes what would be saved from here on.
        erasedMeanwhile()?.let { return it }
        // NOTHING is destroyed until the replacement is proven. Purging first meant a
        // replacement that failed at the FCM token fetch — offline, say — had already deleted
        // the mail, contacts, keys and pairing of the account that was working a moment ago.
        if (isReplacement) {
            // The replaced account's device row still holds this installation's push token, so its
            // mail and MFA prompts kept arriving under the new account. Its credentials go with the
            // purge below: this is the last moment they can sign the removal. The authenticated read
            // (the state flow's copy carries no secret while the credential gate is on), taken before
            // the register call.
            if (replaced != null) runCatching { deregisterReplaced(replaced) }
                .onFailure { android.util.Log.w("PushSyncCoordinator", "Could not deregister the replaced account", it) }
            // Nothing is destroyed yet: the old account goes on when its transport is neither cut nor noted.
            if (!cutReplacedTransport()) return NativeRegistrationResult.Error(CANNOT_SAVE)
            // Contacts stay until the user answers "Bring your N contacts into …?" (owner decision Q2).
            val residue = repository.clearPairing(keepContacts = true, routesDealtWith = true)
            if (residue.isNotEmpty()) {
                // No table carries a subscriber column, so survivors are readable by whoever
                // pairs next. Refuse the new account and wipe rather than leave the two mixed.
                wipeOnIncompletePurge(residue)
                return NativeRegistrationResult.Error(
                    "Could not remove the previous account's data ($residue); erasing this device instead",
                )
            }
        }

        // TOFU: capture the pin only on the pairing call, never on routine resyncs. BEFORE the
        // pairing, for the same reason SecurePairingStore.saveTlsPin writes its own three in
        // that order: a pin with no pairing is inert, but a pairing with no pin reads as
        // NeverPaired, and every credentialed call then goes out through the unpinned TOFU
        // window until some later resync happens to repair it.
        val pin = result.tlsPin?.let { capturePinBaseline(it, pairing.serverUrl) }
        // Again: the lines above ask the network.
        erasedMeanwhile()?.let { return it }
        pin?.let { repository.saveTlsPin(it) }
        persistSuccess(pairing, result, asked, credentialState)?.let { return it }
        // After the replacement purge above, which clears the endpoint along with the pairing.
        recordUnifiedPush(credential.transport, credential.token, credential.p256dh, credential.auth)
        // The server just got the credential that was cut above.
        if (isReplacement && credential.transport == PushTransport.UNIFIED_PUSH) {
            // Not before the purge: that ends the session, and an endpoint that came earlier would be dropped.
            runCatching { renewUnifiedPush() }
                .onFailure { android.util.Log.e("PushSyncCoordinator", "Could not ask for a new UnifiedPush endpoint", it) }
        } else if (isReplacement) {
            fetchRegistrationCredential()?.let { syncLocked(it.token, it.transport, it.p256dh, it.auth) }
                ?: notRegistered(UNAVAILABLE_CREDENTIAL)
        }
        return result
    }

    /** Why this phone may not be registered with a server now, or null. The one place that says so, for every
     *  kind of pairing. It also tries to cut what an account that is gone can still come by, and that deletes
     *  this phone's own token too: fetch the credential after asking, never before. A route that can't be cut
     *  refuses nobody, or a phone that never reaches Google again could never be paired: [pushVerdict] keeps out
     *  what comes by it. Caller holds [registrationGate]. */
    private suspend fun registrationRefusal(): NativeRegistrationResult.Error? {
        // A security wipe that started but did not finish is owed a resume at the next cold start
        // (SecurityWipe.enforceTripwire). Accepting a pairing now means that resume silently erases
        // it: the device reads as paired, then unpairs itself on relaunch. Refuse until the wipe
        // finishes, and tell the user to restart so it can.
        if (wipeOwed()) return NativeRegistrationResult.Error(
            "A security wipe must finish before this device can pair again.",
            wipeOwed = true,
        )
        cutOwed()
        return null
    }

    /** A wipe for wrong PINs doesn't wait for the registrations, so one can begin while the server answers. */
    private fun erasedMeanwhile(): NativeRegistrationResult.Error? =
        if (wipeOwed()) NativeRegistrationResult.Error(PHONE_WAS_RESET) else null

    /** [registrationRefusal] for the hosted sign-in, before its code is spent. In turn with registrations, or it
     *  could delete the token of a pairing made meanwhile. For an account that is paired already, call
     *  [registerPairedAccount]: a yes may just have deleted the token that its server has. */
    suspend fun mayRegister(): Boolean = registrationGate.withLock { registrationRefusal() == null }

    /** Registers the paired account's push address, on the transport it uses, if that is allowed now. At the start
     *  of the app after an old route was owed; safe to call at any time, also without an account. */
    suspend fun registerPairedAccount() {
        if (mayRegister() && repository.state.first().pairing != null) resyncActiveTransport()
    }

    private val owedGate = Mutex()

    /** After a browser sign-in, at the start and on every return to the app: gives the server this phone's push
     *  address if it has none yet ([PushState.registrationOwed]), or if this phone has not learned the key that
     *  signs the next certificate, which comes with the reply. One at a time, so the second of two callers finds
     *  it done. */
    suspend fun registerIfOwed() = owedGate.withLock {
        val state = repository.state.first()
        val keyMissing = state.pairedWithHosted && (repository.currentTlsPin()?.statementIssuedAt ?: 0L) <= 0L
        if (state.registrationOwed || keyMissing) registerPairedAccount()
    }

    /** Polls `pairing-status` for [pending] until the user approves it on the web, it is denied,
     *  or it expires (KyPost-Server `docs/device-approval.md`). Approval finishes the pairing
     *  exactly as a 200 from register does. Cancel the caller to stop: the secret is wiped on every
     *  way out, so a cancelled, denied or expired request leaves nothing behind.
     *
     *  Polls at the server's interval, doubling up to [MAX_POLL_MS] after a failed check and
     *  honouring `Retry-After`. [now] and [sleep] are seams for tests. */
    suspend fun awaitApproval(
        pending: NativeRegistrationResult.Pending,
        now: () -> Long = System::currentTimeMillis,
        sleep: suspend (Long) -> Unit = { delay(it) },
    ): NativeRegistrationResult {
        try {
            var waitMs = pollMs(pending.pollIntervalSeconds)
            while (true) {
                val remaining = pending.expiresAtEpochMs - now()
                if (remaining <= 0) return notApproved()
                sleep(waitMs.coerceAtMost(remaining))
                val asked = repository.phoneTime()
                waitMs = when (val status = registrationClient.pairingStatus(pending)) {
                    is PairingStatus.Approved -> return finishApproved(pending, status, asked, now, sleep)
                    PairingStatus.Rejected -> return notApproved()
                    is PairingStatus.Waiting -> pollMs(status.pollIntervalSeconds ?: pending.pollIntervalSeconds)
                    is PairingStatus.Retry -> maxOf(
                        (status.retryAfterSeconds ?: 0L) * 1_000L,
                        (waitMs * 2).coerceAtMost(MAX_POLL_MS),
                    )
                }
            }
        } finally {
            pending.wipe()
        }
    }

    /** Approved while the app is locked: the secret can be stored only once the PIN-derived key
     *  exists again, so hold it until unlock. Not bounded by expiry: the server row is already
     *  approved and needs no further call, and giving up wiped a secret nothing else could recover.
     *  Cancel, Unpair, a newer link and a wipe still end it by cancelling this job. */
    private suspend fun finishApproved(
        pending: NativeRegistrationResult.Pending,
        status: PairingStatus.Approved,
        asked: PhoneTime,
        now: () -> Long,
        sleep: suspend (Long) -> Unit,
    ): NativeRegistrationResult {
        while (true) {
            while (repository.currentCredentialState() is PushRepository.PairingCredentialState.Unavailable) {
                sleep(1_000L)
            }
            val done = completeApproval(pending, status, asked, now())
            // Locked again before the registration gate was free: wait for the next unlock.
            if (done is NativeRegistrationResult.Error && done.message == CREDENTIAL_GATE_DEFERRAL) continue
            return done
        }
    }

    private suspend fun completeApproval(
        pending: NativeRegistrationResult.Pending,
        approved: PairingStatus.Approved,
        asked: PhoneTime,
        nowEpochMs: Long,
    ): NativeRegistrationResult = registrationGate.withLock {
        // An erase since the request was made may be the reason.
        registrationRefusal()?.let { return@withLock it }
        // Read INSIDE the gate, as attemptPairing does: the current account may have changed while we waited.
        val existing = repository.state.first().pairing
        val isReplacement = isAccountReplacement(pending.pairing, existing, repository.reconnectExpectation())
        val credentialState = repository.currentCredentialState()
        if (credentialState is PushRepository.PairingCredentialState.Unavailable) return credentialGateDeferral()
        val replaced = if (isReplacement) repository.pairingForAuthenticatedCall() else null
        val secret = pending.deviceSecret ?: return@withLock notApproved()
        val success = NativeRegistrationResult.Success(
            syncedAtEpochMs = nowEpochMs,
            deviceId = approved.deviceId ?: pending.deviceId,
            deviceSecret = secret,
            deliveryMode = approved.deliveryMode,
            pullEndpoint = approved.pullEndpoint,
            transport = approved.transport,
            // The approval poll ran under the 202's leaf, so its key arrived under that pin.
            tlsPin = pending.tlsPin?.copy(relayIdentityKey = approved.relayIdentityKey),
        )
        // The server took this phone in when the person approved it, a poll earlier. A push from that time is
        // told apart only by the device ID it names.
        withContext(NonCancellable) {
            whileReplacing(isReplacement) {
                finishPairing(pending.pairing, success, asked, pending.credential, credentialState, isReplacement, replaced)
            }
        }
    }

    private fun notApproved() = NativeRegistrationResult.Error(
        "This pairing was denied or has expired",
        notApproved = true,
    )

    private fun pollMs(seconds: Long) = seconds.coerceIn(1L, MAX_POLL_MS / 1_000L) * 1_000L

    /** The error to report when the pairing could not be saved, else null. */
    private suspend fun persistSuccess(
        pairing: PairingData,
        result: NativeRegistrationResult.Success,
        asked: PhoneTime,
        credentialState: PushRepository.PairingCredentialState,
    ): NativeRegistrationResult.Error? {
        erasedMeanwhile()?.let { return it }
        try {
            repository.saveConfirmedPairing(
                pairing.copy(deviceId = result.deviceId ?: pairing.deviceId, deviceSecret = result.deviceSecret),
                credentialState,
                asked,
            )
        } catch (e: PairingNotSavedException) {
            return NativeRegistrationResult.Error(e.message.orEmpty())
        }
        persistDelivery(pairing, result)
        repository.updateTransport(result.transport)
        registered(result.deviceId ?: pairing.deviceId, result.syncedAtEpochMs)
        return null
    }

    private suspend fun registered(deviceId: String?, atEpochMs: Long) {
        repository.markRegistered(deviceId)
        repository.updateSyncState(lastSyncAtEpochMs = atEpochMs, syncError = null)
    }

    private suspend fun notRegistered(error: String?) {
        if (wipeOwed()) return // It would create the stores again.
        repository.markRegistered(null)
        repository.updateSyncState(lastSyncAtEpochMs = null, syncError = error)
    }

    /** Takes [registrationGate], so never call it from inside. */
    suspend fun syncCurrentPairingToken(): NativeRegistrationResult {
        val session = ProcessState.generation()
        val device = repository.state.first().pairing?.deviceId
        val credential = fetchRegistrationCredential()
            ?: return registrationGate.withLock {
                // This can take a while. A device paired meanwhile is none of this answer's business.
                if (ProcessState.isCurrent(session) && repository.state.first().pairing?.deviceId == device) {
                    notRegistered(UNAVAILABLE_CREDENTIAL)
                }
                NativeRegistrationResult.Error(UNAVAILABLE_CREDENTIAL)
            }

        return syncAndPersist(
            token = credential.token,
            transport = credential.transport,
            p256dh = credential.p256dh,
            auth = credential.auth,
        )
    }

    suspend fun syncProvidedToken(
        token: String,
        transport: PushTransport? = null,
        p256dh: String? = null,
        auth: String? = null,
    ): NativeRegistrationResult = registrationGate.withLock {
        erasedMeanwhile()?.let { return@withLock it }
        // Owed from here on: the process may end, or the app be locked, before the server has it.
        repository.markRegistered(null)
        syncLocked(token, transport, p256dh, auth)
    }

    /** Resyncs on the active transport; to force FCM call [syncCurrentPairingToken] directly. */
    suspend fun resyncActiveTransport(): NativeRegistrationResult {
        // Chosen inside the gate, so an endpoint forgotten meanwhile is not registered again.
        registrationGate.withLock {
            repository.state.first().unifiedPushCredential()
                ?.let { return syncLocked(it.token, it.transport, it.p256dh, it.auth) }
        }
        return syncCurrentPairingToken()
    }

    /** Runs [block] (an unpair) with no registration in flight. A resync whose reply landed after
     *  the unpair's clear persisted its fresh secret and re-paired the device; inside the gate, an
     *  in-flight one finishes first and the unpair then revokes the secret it minted. */
    suspend fun <T> withRegistrationsHeld(block: suspend () -> T): T = registrationGate.withLock { block() }

    /** Queues UnifiedPush callback work. Call it from the callback itself: arrival order is run order. */
    fun enqueueUnifiedPush(event: suspend PushSyncCoordinator.() -> Unit) {
        unifiedPushEvents.trySend(event)
    }

    /** A new endpoint from the distributor, captured in session [generation]. Stored even when
     *  unpaired, since the distributor often answers before pairing, then registered if paired. */
    suspend fun acceptUnifiedPushEndpoint(
        endpoint: String,
        p256dh: String?,
        auth: String?,
        generation: Long,
    ): NativeRegistrationResult = registrationGate.withLock {
        if (!repository.storeUnifiedPushEndpoint(endpoint, p256dh, auth, generation)) {
            return NativeRegistrationResult.Error("The session ended before the endpoint arrived")
        }
        syncLocked(endpoint, PushTransport.UNIFIED_PUSH, p256dh, auth)
    }

    /** The distributor revoked the endpoint, in session [generation]; it must never be registered
     *  again. False, clearing nothing, once that session has ended. */
    suspend fun forgetUnifiedPushEndpoint(generation: Long): Boolean = registrationGate.withLock {
        repository.storeUnifiedPushEndpoint(endpoint = null, p256dh = null, auth = null, generation = generation)
    }

    private suspend fun syncAndPersist(
        token: String,
        transport: PushTransport? = null,
        p256dh: String? = null,
        auth: String? = null,
    ): NativeRegistrationResult = registrationGate.withLock {
        syncLocked(token, transport, p256dh, auth)
    }

    /** Caller holds [registrationGate]. */
    private suspend fun syncLocked(
        token: String,
        transport: PushTransport?,
        p256dh: String?,
        auth: String?,
    ): NativeRegistrationResult {
        erasedMeanwhile()?.let { return it }
        // Read INSIDE the gate, not by the caller before it: a registration that completed while
        // this one queued replaced the deviceSecret, and re-registering with the stale one is the
        // request the server rejects.
        // The unwrapped secret, not the state flow's copy: with the credential PIN gate on, that copy
        // carries no secret, and a re-registration without one is refused as a rebind attempt.
        val rawPairing = repository.pairingForAuthenticatedCall()
            ?: return NativeRegistrationResult.Error("Device is not paired")

        // Re-derive the registration URL every use: a stored host divergence left clients unpinned.
        val resolution = NativeRegistrationEndpointResolver.resolve(
            rawPairing.registrationUrl,
            rawPairing.serverUrl,
        )
        val pairing = when (resolution) {
            is NativeRegistrationEndpointResolver.Resolution.Resolved ->
                rawPairing.copy(registrationUrl = resolution.registrationUrl)
            NativeRegistrationEndpointResolver.Resolution.MissingServerUrl -> {
                val error = NativeRegistrationResult.Error("Stored pairing has no server URL")
                notRegistered(error.message)
                return error
            }
        }

        // The single choke point for every resync, so none registers with nowhere to store the secret.
        val credentialState = repository.currentCredentialState()
        if (credentialState is PushRepository.PairingCredentialState.Unavailable) {
            val deferred = credentialGateDeferral()
            notRegistered(deferred.message)
            return deferred
        }

        // NonCancellable as in attemptPairing: the replacement secret is already minted by now.
        return withContext(NonCancellable) {
            registerAndPersist(pairing, token, transport, p256dh, auth, credentialState)
        }
    }

    private suspend fun registerAndPersist(
        pairing: PairingData,
        token: String,
        transport: PushTransport?,
        p256dh: String?,
        auth: String?,
        credentialState: PushRepository.PairingCredentialState,
    ): NativeRegistrationResult {
        // The pairing token register needs is single-use and expires in 90 s, so a paired device
        // refreshes with its own secret. Only a server without the route (null: 404) gets register.
        registrationClient.refresh(pairing = pairing, token = token, transport = transport, p256dh = p256dh, auth = auth)
            ?.let { refreshed ->
                erasedMeanwhile()?.let { return it }
                if (refreshed is NativeRegistrationResult.Success) {
                    // Same secret, and no delivery mode in the reply: keep the stored ones.
                    refreshed.transport?.let { repository.updateTransport(it) }
                    registered(pairing.deviceId, refreshed.syncedAtEpochMs)
                    refreshTlsPin(refreshed.tlsPin, pairing.serverUrl)
                    recordUnifiedPush(transport, token, p256dh, auth)
                } else if (refreshed is NativeRegistrationResult.Error) {
                    notRegistered(refreshed.message)
                }
                return refreshed
            }
        val asked = repository.phoneTime()
        val result = registrationClient.register(
            pairing = pairing,
            token = token,
            transport = transport,
            p256dh = p256dh,
            auth = auth,
        )
        when (result) {
            is NativeRegistrationResult.Success -> {
                persistSuccess(pairing, result, asked, credentialState)?.let { failed ->
                    // The same disk may refuse this too; the caller has the message either way.
                    runCatching { notRegistered(failed.message) }
                    return failed
                }
                refreshTlsPin(result.tlsPin, pairing.serverUrl)
                recordUnifiedPush(transport, token, p256dh, auth)
            }
            is NativeRegistrationResult.Error -> notRegistered(result.message)
            // A resync re-registers an approved device, so a 202 here is a server fault. Store nothing.
            is NativeRegistrationResult.Pending ->
                notRegistered("The server asked to approve this device again; scan a new pairing code")
        }
        return result
    }

    /** After a successful registration: a UnifiedPush one keeps its endpoint, any other drops it.
     *  Gated on the transport we requested: older servers return null and would wipe what we set. */
    private suspend fun recordUnifiedPush(transport: PushTransport?, token: String, p256dh: String?, auth: String?) {
        if (transport == PushTransport.UNIFIED_PUSH) {
            repository.updateUnifiedPushRegistration(endpoint = token, p256dh = p256dh, auth = auth)
        } else {
            repository.updateUnifiedPushRegistration(endpoint = null, p256dh = null, auth = null)
        }
    }

    /** After a resync validated under the stored pin: learn the relay identity key it carried,
     *  and narrow a legacy whole-chain set to the leaf [fresh] was observed on, once.
     *
     *  Neither is a renewal. Installs pinned under the old rule hold the whole chain, which admits
     *  every certificate the issuer signs; the first resync replaces it with the leaf actually
     *  presented. On a leaf-only set the observed leaf IS the stored one, so only the key can be
     *  new. Renewal is [TlsPinRollover], which verifies that key's signature over the new leaf.
     *
     *  A key is only ever replaced by another one, never cleared: an older server omits it. The
     *  host guard is not ceremony: a pin means nothing for a host it was not observed on. */
    private suspend fun refreshTlsPin(fresh: TlsPin?, serverUrl: String) {
        if (fresh == null) return
        val stored = repository.currentTlsPin()
        if (stored != null && stored.host != fresh.host) return
        val key = fresh.relayIdentityKey ?: stored?.relayIdentityKey
        val next = if (!repository.tlsPinIsLeafOnly()) fresh.copy(relayIdentityKey = key)
            else stored?.copy(relayIdentityKey = key) ?: return
        val floor = if (key == stored?.relayIdentityKey) stored?.statementIssuedAt ?: 0 else 0
        val baseline = next.copy(statementIssuedAt = floor)
        val ready = if (key != null && floor <= 0) capturePinBaseline(baseline, serverUrl) else baseline
        if (ready != stored && !wipeOwed()) repository.saveTlsPin(ready)
    }

    private suspend fun persistDelivery(pairing: PairingData, result: NativeRegistrationResult.Success) {
        val endpoint = resolvePullEndpoint(pairing.serverUrl, result.pullEndpoint)
        repository.updateDelivery(result.deliveryMode, endpoint)
    }

    companion object {
        /** The stored sync error of a registration deferred because the app was locked. */
        const val CREDENTIAL_GATE_DEFERRAL = "Unlock with your PIN to sync push registration"

        const val PHONE_WAS_RESET = "This app is being erased from this phone. Open it again and start over."

        /** Nothing was changed for the account that was to be replaced. */
        const val CANNOT_SAVE = "This phone could not save the change of account. Free some storage and try again."

        /** One message for both entry points, naming neither Firebase nor a distributor: which one
         *  is missing depends on the build, and the injected seam above is what decides. */
        private const val UNAVAILABLE_CREDENTIAL = "Unable to obtain a push registration token"

        /** Backoff ceiling for pairing-status polls. */
        private const val MAX_POLL_MS = 30_000L
    }
}
