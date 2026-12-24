package org.kysecurity.mail.pgp

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** The code's validity window, and the browser's. `deviceEnrollmentCode`'s bucket is
 *  `unixSeconds / 120`; changing this alone strands every honest enrollment. */
private const val BUCKET_SECONDS = 120L

/** How often the phone asks whether the browser has sealed yet. There is no browser-to-device
 *  channel — the publish step is device-to-server POST only — so polling is the only discovery
 *  mechanism this protocol has. */
private const val POLL_INTERVAL_MS = 3_000L

/** One polling window. Bounded: the tail needs a live BiometricPrompt and the user present. */
private const val POLL_WINDOW_MS = 5 * 60 * 1_000L

/** The device-enrollment state machine. No Android imports, and none may be added. */
internal class EnrollmentCeremony(
    private val identity: IdentitySource,
    private val transport: EnrollmentTransport,
    private val keys: EnrollmentKeys,
    private val sealer: VaultSealer,
    private val previousVault: VaultOpener,
    private val mailCache: DecryptedMailCache,
    private val clock: EnrollmentClock,
    private val hostileLocationEnabled: () -> Boolean,
    private val hasSecureLockScreen: () -> Boolean,
    private val onState: (EnrollmentUiState) -> Unit,
) {

    /** Taken before anything is asked about the account. */
    private val turn = EnrollmentTurn()

    private var deviceId: String? = null
    private var fingerprint: String? = null

    /** Set once a keypair exists, so [teardown] knows whether there is anything to destroy and
     *  cannot report a deletion it never performed. */
    private var keyPairLive = false

    private var unanswered = false

    private fun emit(state: EnrollmentUiState) = onState(state)

    /** True whenever no polling window is running; the Activity offers "Check again" on this. */
    var isIdle: Boolean = true
        private set

    suspend fun run() {
        isIdle = false
        try {
            runInner()
        } finally {
            isIdle = true
        }
    }

    private suspend fun runInner() {
        unanswered = false
        // Opened while the account was being removed.
        if (!turn.isCurrent()) return failAndDestroy(FailureReason.ACCOUNT_LEFT)
        emit(EnrollmentUiState.CheckingIdentity)

        // Local declarations first, and in this order. Hostile Location Protection means the user
        // has just said this network is hostile, so answering it must not require a request to a
        // server on that network.
        if (hostileLocationEnabled()) {
            emit(EnrollmentUiState.Unavailable(UnavailableReason.HOSTILE_LOCATION))
            return
        }
        if (!hasSecureLockScreen()) {
            emit(EnrollmentUiState.Unavailable(UnavailableReason.NO_SECURE_LOCK_SCREEN))
            return
        }

        val id = transport.deviceId()
        if (id.isNullOrBlank()) {
            emit(EnrollmentUiState.Unavailable(UnavailableReason.NOT_PAIRED))
            return
        }
        deviceId = id

        when (val check = identity.check()) {
            // Bootstrap's form is spaced; the server records and the AAD binds bare uppercase hex.
            is IdentityCheck.ClientProtected -> fingerprint = check.fingerprint.uppercase().filterNot { it.isWhitespace() }
            IdentityCheck.ServerHeld -> {
                emit(EnrollmentUiState.Unavailable(UnavailableReason.SERVER_HELD_KEY))
                return
            }
            IdentityCheck.NoIdentity -> {
                emit(EnrollmentUiState.Unavailable(UnavailableReason.NO_IDENTITY))
                return
            }
            IdentityCheck.CouldNotCheck -> {
                emit(EnrollmentUiState.Unavailable(UnavailableReason.COULD_NOT_CHECK))
                return
            }
        }

        publishAndPoll()
    }

    /** The code currently on screen, so [checkAgain] can resume without re-deriving from a bucket
     *  that has since moved — and so [EnrollmentUiState.WaitingTimedOut] can carry it. */
    private var shownCode: String = ""
    private var shownExpiresAtEpochMs: Long = 0L
    private var shownBucket: Long = Long.MIN_VALUE

    private suspend fun publishAndPoll() {
        emit(EnrollmentUiState.PublishingKey)

        // Answered before anything can be delivered: see RemovalReports.
        val begun = transport.beginSetup()
        if (begun is EnrollmentCallResult.Failed) return failAndDestroy(FailureReason.NO_ANSWER)
        if (begun !is EnrollmentCallResult.Ok) return failAndDestroy(refusal(begun))

        // Mints a FRESH keypair, destroying any previous one. A key that outlives a ceremony is a
        // standing unauthenticated path to every envelope the relay has retained.
        keyPairLive = true
        if (!keys.prepare()) {
            failAndDestroy(FailureReason.NO_DEVICE_KEY)
            return
        }

        val encoded = keys.encodedPublicKey()
        if (encoded == null) {
            failAndDestroy(FailureReason.NO_DEVICE_KEY)
            return
        }

        val published = transport.publishKey(encoded)
        if (published !is EnrollmentCallResult.Ok) return failAndDestroy(refusal(published))

        poll()
    }

    private fun refusal(result: EnrollmentCallResult): FailureReason = when (result) {
        is EnrollmentCallResult.Unauthorized -> FailureReason.UNAUTHORIZED
        is EnrollmentCallResult.RateLimited -> FailureReason.RATE_LIMITED
        // NotFound (the device row is gone), Failed, and an Envelope neither route can send.
        // None is retryable, and all leave a minted key that must not survive.
        else -> FailureReason.PUBLISH_REJECTED
    }

    /** Reopens a five-minute window against the **same** keypair: rotating would kill the code. Without
     *  one, nothing has begun yet ([FailureReason.NO_ANSWER]) and everything is asked again. */
    suspend fun checkAgain() {
        if (!keyPairLive && !unanswered) return
        isIdle = false
        try {
            if (keyPairLive) poll() else runInner()
        } finally {
            isIdle = true
        }
    }

    private suspend fun poll() {
        // Every window opens on a freshly derived code: a stale one fires this feature's one alarm.
        shownBucket = Long.MIN_VALUE

        val deadline = clock.elapsedRealtimeMs() + POLL_WINDOW_MS

        while (clock.elapsedRealtimeMs() < deadline) {
            val bucket = clock.epochSeconds() / BUCKET_SECONDS
            if (bucket != shownBucket) {
                // Re-read from the keystore on every recomputation rather than caching the point.
                // The code must describe the key material actually in hand.
                val raw = keys.rawPublicKey()
                if (raw == null) {
                    failAndDestroy(FailureReason.NO_DEVICE_KEY)
                    return
                }
                shownBucket = bucket
                shownCode = deviceEnrollmentCode(raw, requireNotNull(deviceId), bucket)
                shownExpiresAtEpochMs = (bucket + 1) * BUCKET_SECONDS * 1_000L
                emit(EnrollmentUiState.ShowingCode(shownCode, shownExpiresAtEpochMs))
            }

            when (val result = transport.fetchEnvelope()) {
                is EnrollmentCallResult.Envelope -> {
                    openAndSeal(result.envelope, result.delivery)
                    return
                }
                // 401 is the one polling answer that cannot improve: the credential this device
                // holds is not accepted, and no amount of waiting changes that.
                is EnrollmentCallResult.Unauthorized -> return failAndDestroy(FailureReason.UNAUTHORIZED)
                // 404 covers "never sealed" and "expired": keep waiting. 429 and drops are not teardown reasons.
                is EnrollmentCallResult.NotFound,
                is EnrollmentCallResult.RateLimited,
                is EnrollmentCallResult.Failed,
                is EnrollmentCallResult.Ok,
                is EnrollmentCallResult.Conflict,
                -> Unit
            }

            clock.sleep(POLL_INTERVAL_MS)
        }

        // The one exit that KEEPS the keypair — "Check again" resumes against it.
        emit(EnrollmentUiState.WaitingTimedOut(shownCode, shownExpiresAtEpochMs))
    }

    private fun failAndDestroy(reason: FailureReason) {
        teardown()
        unanswered = reason == FailureReason.NO_ANSWER
        // Whatever failed, it is no longer about this account.
        emit(EnrollmentUiState.Failed(if (turn.isCurrent()) reason else FailureReason.ACCOUNT_LEFT))
    }

    /** The envelope is still there, so "Check again" can finish it, unless the account was left. */
    private fun cancelled() {
        if (turn.isCurrent()) emit(EnrollmentUiState.ReadyToFinish) else failAndDestroy(FailureReason.ACCOUNT_LEFT)
    }

    private suspend fun openAndSeal(envelopeJson: String, delivery: DeliveryMetadata?) {
        emit(EnrollmentUiState.Opening)

        // A retired v2/v3 delivery is the server's to fix: refused before parsing, nothing opened.
        if (delivery?.version in RETIRED_ENVELOPE_VERSIONS) {
            failAndDestroy(FailureReason.RETIRED_ENVELOPE)
            return
        }

        val fields = parseDeviceEnvelope(envelopeJson)
        // Every envelope is validated against the delivery the server recorded (KyPost-Server #210):
        // this version, for this identity. Without that record it is not opened at all.
        if (fields == null || delivery == null || delivery.version != fields.version ||
            !delivery.fingerprint.equals(requireNotNull(fingerprint), ignoreCase = true)
        ) {
            failAndDestroy(FailureReason.ENVELOPE_MALFORMED)
            return
        }

        val ringDelivery = fields.version == ENVELOPE_VERSION_HPKE_KEYRING ||
            (fields.version == ENVELOPE_VERSION_XWING && (delivery.materialGeneration ?: 0) > 0)
        val expected = if (ringDelivery) {
            keyringDelivery(delivery) ?: run { failAndDestroy(FailureReason.ENVELOPE_MALFORMED); return }
        } else {
            null
        }

        // The HPKE info comes from this device's id and the checked fingerprint — never from the envelope.
        val info = runCatching {
            deviceEnvelopeAad(fields.version, requireNotNull(deviceId), requireNotNull(fingerprint))
        }.getOrNull()
        if (info == null) {
            failAndDestroy(FailureReason.ENVELOPE_MALFORMED)
            return
        }

        val ownPoint = keys.rawPublicKey()
        if (ownPoint == null) {
            failAndDestroy(FailureReason.NO_DEVICE_KEY)
            return
        }

        // RFC 9180: DH(skR, pkE) is the Keystore agreement. A failed one (a key the Keystore will
        // no longer agree with) is indistinguishable from a hostile envelope, and treated the same.
        // One publication has one key/suite; no downgrade from X-Wing to a P-256 delivery.
        if (fields.version !in enrollmentVersions(ownPoint)) {
            failAndDestroy(FailureReason.ENVELOPE_MALFORMED)
            return
        }
        val plaintext = try {
            keys.openEnvelope(fields, info)
        } catch (_: EnrollmentAuthenticationCancelled) {
            cancelled()
            return
        }
        if (plaintext == null) {
            failAndDestroy(FailureReason.COULD_NOT_OPEN)
            return
        }

        try {
            when {
                expected != null -> importAndReport(plaintext, expected, fields.version)
                legacyKeyMatches(plaintext) -> sealAndReport(plaintext)
                else -> failAndDestroy(FailureReason.KEYRING_REJECTED)
            }
        } finally {
            // The armored private key, zeroed in place on every path out — including the throw the
            // sealer is not supposed to produce. It never enters EnrollmentSession: that holder has
            // no reader until the deferred decryption work lands.
            plaintext.fill(0)
        }
    }

    /** A v4 plaintext is the account's one private key, and its primary must be the recorded identity. */
    private fun legacyKeyMatches(plaintext: ByteArray): Boolean {
        val ring = orderedSecretKeyRings(plaintext.inputStream())?.singleOrNull() ?: return false
        return ring.publicKey.fingerprint.joinToString("") { "%02X".format(it) } == fingerprint
    }

    private suspend fun sealAndReport(plaintext: ByteArray) {
        emit(EnrollmentUiState.AwaitingAuth)

        // Re-checked here as well as at the gate: the user can remove the lock screen between the
        // two, and EnrollmentVault.ensureKey() would then fail behind a prompt that never appears.
        if (!hasSecureLockScreen()) {
            failAndDestroy(FailureReason.NO_SECURE_LOCK_SCREEN)
            return
        }

        val hadPrevious = EnrollmentSession.isHeld()
        val openOutcome = if (hadPrevious) OpenOutcome.Opened else try {
            previousVault.open()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            OpenOutcome.Failed("The existing vault could not be opened")
        }

        val previousExpected = when (openOutcome) {
            OpenOutcome.Opened -> true
            OpenOutcome.NotEnrolled -> false
            OpenOutcome.Cancelled -> {
                cancelled()
                return
            }
            is OpenOutcome.Failed -> {
                failAndDestroy(FailureReason.SEAL_FAILED)
                return
            }
            OpenOutcome.NoSecureLockScreen -> {
                failAndDestroy(FailureReason.NO_SECURE_LOCK_SCREEN)
                return
            }
        }

        // From here on, so a lock during the prompt below stores nothing.
        val lastStep = turn.lastStep()
        var toSeal: ByteArray? = null
        try {
            toSeal = if (previousExpected) {
                EnrollmentSession.withLegacyArmor { previous -> mergeSecretKeyRings(plaintext, previous) }
            } else {
                plaintext
            }
            if (toSeal == null) {
                failAndDestroy(FailureReason.SEAL_FAILED)
                return
            }

            // NonCancellable around this call only: a cancel here would zero plaintext mid-read on the sealer.
            when (withContext(NonCancellable) { sealer.seal(toSeal, VaultRecordKind.LEGACY_ARMOR, lastStep) }) {
                is SealOutcome.Sealed -> {
                    // Sealed and durable by now; zero before cache deletion or report's network round trip.
                    plaintext.fill(0)
                    if (toSeal !== plaintext) toSeal.fill(0)
                    EnrollmentSession.clear()
                    mailCache.clearServerDecryptedBodies()
                    report()
                }
                is SealOutcome.NoSecureLockScreen -> failAndDestroy(FailureReason.NO_SECURE_LOCK_SCREEN)
                is SealOutcome.Failed -> failAndDestroy(FailureReason.SEAL_FAILED)
                is SealOutcome.Cancelled ->
                    // NOT back to the code: it would go stale with no window to refresh it. The envelope waits 7 days.
                    cancelled()
            }
        } finally {
            plaintext.fill(0)
            if (toSeal !== plaintext) toSeal?.fill(0)
        }
    }

    /** The values a keyring delivery must carry; null is a record this client cannot validate against. */
    private class KeyringDelivery(val generation: Long, val members: Set<String>, val inventory: Set<String>)

    private fun keyringDelivery(delivery: DeliveryMetadata): KeyringDelivery? {
        val generation = delivery.materialGeneration ?: return null
        val members = delivery.primaryFingerprints ?: return null
        val inventory = delivery.keyFingerprints ?: return null
        return KeyringDelivery(generation, members.map { it.uppercase() }.toSet(), inventory.map { it.uppercase() }.toSet())
    }

    private suspend fun importAndReport(plaintext: ByteArray, expected: KeyringDelivery, envelopeVersion: Int) {
        emit(EnrollmentUiState.AwaitingAuth)
        if (!hasSecureLockScreen()) {
            failAndDestroy(FailureReason.NO_SECURE_LOCK_SCREEN)
            return
        }

        val outcome = try {
            withContext(NonCancellable) {
                importKeyring(
                    plaintext = plaintext,
                    expectedActiveFingerprint = requireNotNull(fingerprint),
                    envelopeVersion = envelopeVersion,
                    previousVault = previousVault,
                    sealedKind = { previousVault.sealedKind() },
                    sealer = sealer,
                    turn = turn,
                    onLocalComplete = {},
                    validate = { ring ->
                        ring.materialGeneration == expected.generation &&
                            ring.members.map { it.fingerprint.uppercase() }.toSet() == expected.members &&
                            ring.keyFingerprints.map { it.uppercase() }.toSet() == expected.inventory
                    },
                )
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            KeyringImportOutcome.Failed("The existing vault could not be read")
        }
        when (outcome) {
            KeyringImportOutcome.Imported, KeyringImportOutcome.Replayed -> {
                plaintext.fill(0)
                mailCache.clearServerDecryptedBodies()
                // The values the ring was validated against, not the held ring: a lock may have dropped it.
                report(EnrollmentReport.Keyring(expected.generation, requireNotNull(fingerprint), envelopeVersion))
            }
            KeyringImportOutcome.InvalidRing, KeyringImportOutcome.RefusedIncomparable ->
                failAndDestroy(FailureReason.KEYRING_REJECTED)
            KeyringImportOutcome.Cancelled -> cancelled()
            KeyringImportOutcome.NoSecureLockScreen -> failAndDestroy(FailureReason.NO_SECURE_LOCK_SCREEN)
            is KeyringImportOutcome.Failed -> failAndDestroy(FailureReason.SEAL_FAILED)
        }
    }

    /** Tells the server what this device holds. A dropped report is not a failed enrollment and
     *  is retried durably. A refused one (409) is final: the server compared the claim with what
     *  it delivered and would not record this device as enrolled, and the same claim cannot
     *  become true by repeating it. The record stays sealed; the screen says to enroll again.
     *
     *  Nothing is reported for an account that was left. NonCancellable: a removal that comes while the
     *  report is on its way must still be corrected, also when the screen is gone. */
    private suspend fun report(report: EnrollmentReport = EnrollmentReport.Legacy): Unit = withContext(NonCancellable) {
        if (!turn.isCurrent()) return@withContext failAndDestroy(FailureReason.ACCOUNT_LEFT)
        val result = transport.report(report)
        if (!turn.isCurrent()) {
            transport.reportRemoval(turn)
            return@withContext failAndDestroy(FailureReason.ACCOUNT_LEFT)
        }
        when (result) {
            is EnrollmentCallResult.Ok -> Unit
            is EnrollmentCallResult.Conflict -> return@withContext failAndDestroy(FailureReason.ACKNOWLEDGEMENT_REFUSED)
            else -> transport.enqueueDurableReport()
        }
        teardown()
        emit(EnrollmentUiState.Enrolled)
    }

    /** Destroys the agreement key, whatever state the ceremony was in. Idempotent. */
    fun teardown() {
        transport.endSetup()
        if (!keyPairLive) return
        keys.deleteKeyPair()
        keyPairLive = false
    }
}
