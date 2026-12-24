package org.kysecurity.mail.push

import kotlinx.coroutines.flow.Flow

/** Everything the sync coordinators touch, as an interface.
 *
 *  The seam exists because the rules worth testing in [PushSyncCoordinator] and
 *  [PullSyncCoordinator] are ORDERING rules — nothing is destroyed before the replacement is
 *  proven, no two registrations persist at once — and a rule about ordering can only be tested by
 *  observing the order. [PushRepository] needs a real Android `Context`, DataStore and Keystore to
 *  exist at all, so the coordinators would otherwise be reachable only from an instrumented test,
 *  which is exactly where concurrency bugs go undetected. */
interface PushStore {
    val state: Flow<PushState>

    fun pairingForAuthenticatedCall(): PairingData?
    fun currentCredentialState(): PushRepository.PairingCredentialState
    fun currentTlsPin(): TlsPin?
    fun tlsPinIsLeafOnly(): Boolean

    /** The account a credential-only reconnect kept data for, or null. See [ReconnectExpectation]. */
    fun reconnectExpectation(): ReconnectExpectation?

    /** The default is declared HERE, not on the override: Kotlin resolves default arguments from
     *  the declaring member, and an override may not restate them. */
    suspend fun savePairing(
        pairing: PairingData,
        credentialState: PushRepository.PairingCredentialState = currentCredentialState(),
    )
    suspend fun saveTlsPin(pin: TlsPin)

    /** The server has just issued this device a credential, so any [AccountAccess] pause is over.
     *  [asked] is the [phoneTime] from before the request: the app may store the answer much later. */
    suspend fun accessConfirmed(asked: PhoneTime)

    /** Saves the credential the server has just issued, and only then ends a pause: a pause must
     *  outlive a save that fails. For pairing and hosted sign-in alike. */
    suspend fun saveConfirmedPairing(
        pairing: PairingData,
        credentialState: PushRepository.PairingCredentialState,
        asked: PhoneTime,
    ) {
        savePairing(pairing, credentialState)
        accessConfirmed(asked)
    }

    fun phoneTime(): PhoneTime

    /** Purges every account-scoped store, then drops the pairing proof and the TOFU pin.
     *
     *  Returns the stores that could NOT be shown to be gone, empty when the purge was complete.
     *  A caller about to activate a DIFFERENT account must treat a non-empty result as a refusal:
     *  no table in this database carries a subscriber column, so data that survives is data the
     *  next account can read.
     *
     *  [keepContacts] keeps the contacts, groups and contact outbox (owner decision Q2): they are an
     *  intended survivor, held for [org.kysecurity.mail.contacts.ContactsOwnerStore]'s account until
     *  the user decides where they go. */
    suspend fun clearPairing(keepContacts: Boolean = false, routesDealtWith: Boolean = false): List<String>

    suspend fun updateDelivery(mode: DeliveryMode, pullEndpoint: String?)
    suspend fun updateTransport(transport: PushTransport?)
    suspend fun updateUnifiedPushRegistration(endpoint: String?, p256dh: String?, auth: String?)
    /** Stores (null: clears) a distributor endpoint for session [generation]; false, touching
     *  nothing, once that session has ended. */
    suspend fun storeUnifiedPushEndpoint(endpoint: String?, p256dh: String?, auth: String?, generation: Long): Boolean
    suspend fun updateSyncState(lastSyncAtEpochMs: Long?, syncError: String?)
    /** The server has [deviceId]'s push address, or null: the last attempt to give it one failed. */
    suspend fun markRegistered(deviceId: String?)
    /** A push arrived over the transport; resets the heartbeat's quiet clock. */
    suspend fun markPushReceived(nowEpochMs: Long, generation: Long? = null)

    suspend fun pullCursor(subscriberId: String): Long
    suspend fun advancePullCursor(subscriberId: String, cursor: Long)
    /** Adds to history; false when [PushPayload.messageId] was already there. */
    /** False, storing nothing, once [generation] (when given) has ended; checked inside the write. */
    suspend fun appendPayload(payload: PushPayload, generation: Long? = null): Boolean
}
