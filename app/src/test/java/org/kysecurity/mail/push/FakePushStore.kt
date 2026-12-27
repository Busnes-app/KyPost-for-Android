package org.kysecurity.mail.push

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.Collections

/** In-memory [PushStore] that records the ORDER of everything the coordinators do to it.
 *
 *  The bugs these tests exist for are ordering bugs — a purge before the replacement is proven, a
 *  stale registration persisting after a newer one — so the order is the assertion, not the
 *  final value. */
internal class FakePushStore(
    pairing: PairingData? = null,
    /** What [clearPairing] reports as surviving the purge. Non-empty is the failed-purge case. */
    var purgeResidue: List<String> = emptyList(),
    /** The marker `PushRepository.resetPairingCredential` leaves: a pairing was cleared but the
     *  account-scoped data was KEPT. Written and cleared here exactly where the real store does. */
    var reconnectMarker: ReconnectExpectation? = null,
    var credentialState: PushRepository.PairingCredentialState =
        PushRepository.PairingCredentialState.NotGated,
) : PushStore {
    private val backing = MutableStateFlow(PushState(pairing = pairing, lastTokenSyncAtEpochMs = null, syncError = null, latestPayload = null, history = emptyList()))

    /** Synchronized: the serialization tests write to it from two threads on purpose. */
    val events: MutableList<String> = Collections.synchronizedList(mutableListOf<String>())

    var storedPin: TlsPin? = null
    var leafOnly: Boolean = true
    var cursor: Long = 0L
    val notified = mutableListOf<PushPayload>()
    /** Message ids [appendPayload] treats as already in history. */
    val knownMessageIds = mutableSetOf<String>()

    override val state: Flow<PushState> get() = backing

    fun currentPairing(): PairingData? = backing.value.pairing
    fun currentDeliveryMode(): DeliveryMode = backing.value.deliveryMode

    /** What the PIN-derived key unwraps; the state flow's pairing carries no secret when gated. */
    var unwrappedSecret: String? = null

    override fun pairingForAuthenticatedCall(): PairingData? =
        backing.value.pairing?.let { p -> unwrappedSecret?.let { p.copy(deviceSecret = it) } ?: p }
    override fun currentCredentialState(): PushRepository.PairingCredentialState = credentialState
    override fun currentTlsPin(): TlsPin? = storedPin
    override fun tlsPinIsLeafOnly(): Boolean = leafOnly
    override fun reconnectExpectation(): ReconnectExpectation? = reconnectMarker

    override suspend fun savePairing(pairing: PairingData, credentialState: PushRepository.PairingCredentialState) {
        if (refusesPairings) throw PairingNotSavedException()
        events += "persist:${pairing.deviceSecret}"
        backing.value = backing.value.copy(pairing = pairing.copy(spkiPin = null)) // the link's pin isn't stored
        // As in SecurePairingStore.savePairing: a pairing names the account again, marker spent.
        reconnectMarker = null
    }

    override suspend fun saveTlsPin(pin: TlsPin) {
        events += "savePin:${pin.host}"
        storedPin = pin
        leafOnly = true
    }

    /** Goes up by one each time it is read. */
    var phoneTime = PhoneTime(wallMs = 0L, elapsedMs = 1L, boot = 1)
        private set

    override fun phoneTime(): PhoneTime = phoneTime.also { phoneTime = it.copy(elapsedMs = it.elapsedMs + 1) }

    /** With what [accessConfirmed] was called, and how many [events] there were before. */
    val confirmed = mutableListOf<Pair<PhoneTime, Int>>()

    override suspend fun accessConfirmed(asked: PhoneTime) {
        confirmed += asked to events.size
    }

    /** As when the disk or the keystore refuses the write. */
    var refusesPairings = false

    /** What the last [clearPairing] was asked to keep. */
    var keptContacts: Boolean? = null
    var onClearPairing: () -> Unit = {}

    override suspend fun clearPairing(keepContacts: Boolean, routesDealtWith: Boolean): List<String> {
        events += "clearPairing"
        onClearPairing()
        keptContacts = keepContacts
        // Unconditional, as in SecurePairingStore.clearPairing(): the destructive clear drops the
        // marker whether or not the purge it wraps could prove itself complete.
        reconnectMarker = null
        if (purgeResidue.isEmpty()) {
            // As PushRepository.clearPairing: the UnifiedPush endpoint goes with the pairing.
            backing.value = backing.value.copy(
                pairing = null,
                unifiedPushEndpoint = null,
                unifiedPushP256dh = null,
                unifiedPushAuth = null,
            )
            storedPin = null
        }
        return purgeResidue
    }

    override suspend fun updateDelivery(mode: DeliveryMode, pullEndpoint: String?) {
        backing.value = backing.value.copy(deliveryMode = mode, pullEndpoint = pullEndpoint)
    }

    override suspend fun updateTransport(transport: PushTransport?) {
        backing.value = backing.value.copy(transport = transport)
    }

    override suspend fun updateUnifiedPushRegistration(endpoint: String?, p256dh: String?, auth: String?) {
        backing.value = backing.value.copy(unifiedPushEndpoint = endpoint, unifiedPushP256dh = p256dh, unifiedPushAuth = auth)
    }

    override suspend fun storeUnifiedPushEndpoint(
        endpoint: String?,
        p256dh: String?,
        auth: String?,
        generation: Long,
    ): Boolean {
        // As PushRepository.storeUnifiedPushEndpoint: an ended session stores nothing.
        if (!org.kysecurity.mail.ProcessState.isCurrent(generation)) return false
        updateUnifiedPushRegistration(endpoint, p256dh, auth)
        return true
    }

    override suspend fun updateSyncState(lastSyncAtEpochMs: Long?, syncError: String?) {
        backing.value = backing.value.copy(lastTokenSyncAtEpochMs = lastSyncAtEpochMs, syncError = syncError)
    }

    override suspend fun markRegistered(deviceId: String?) {
        backing.value = backing.value.copy(registeredDeviceId = deviceId)
    }

    override suspend fun pullCursor(subscriberId: String): Long {
        events += "readCursor:$cursor"
        return cursor
    }

    override suspend fun advancePullCursor(subscriberId: String, cursor: Long) {
        events += "advanceCursor:$cursor"
        this.cursor = maxOf(this.cursor, cursor)
    }

    override suspend fun markPushReceived(nowEpochMs: Long, generation: Long?) {
        if (generation != null && !org.kysecurity.mail.ProcessState.isCurrent(generation)) return
        backing.value = backing.value.copy(lastPushReceivedAtEpochMs = nowEpochMs)
    }

    override suspend fun appendPayload(payload: PushPayload, generation: Long?): Boolean {
        if (generation != null && !org.kysecurity.mail.ProcessState.isCurrent(generation)) return false
        events += "append:${payload.messageId}"
        return knownMessageIds.add(payload.messageId)
    }
}
