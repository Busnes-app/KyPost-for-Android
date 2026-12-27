package org.kysecurity.mail.contacts

import org.kysecurity.mail.data.AppDatabase
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.PendingContactChangeEntity
import org.kysecurity.mail.data.RecipientPinEntity
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.pgp.PgpFingerprint
import org.kysecurity.mail.pgp.withVerifiedRevocation
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.ReconnectExpectation
import org.kysecurity.mail.signon.relayOrigin
import org.kysecurity.mail.mail.addressKey
import androidx.room.withTransaction
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID

sealed class ContactSyncOutcome {
    object Success : ContactSyncOutcome()
    object NotPaired : ContactSyncOutcome()
    /** Contacts held for another account (or made while unpaired): nothing is sent or pulled until
     *  the user answers "Bring your N contacts into …?" ([ContactSyncRepository.bringKeptContacts]). */
    object AwaitingAccountChoice : ContactSyncOutcome()
    object Unauthorized : ContactSyncOutcome()
    data class ServiceUnavailable(val message: String) : ContactSyncOutcome()
    data class Retry(val message: String) : ContactSyncOutcome()
}

sealed class ContactDedupeOutcome {
    data class Success(val report: ContactDedupeReportDto) : ContactDedupeOutcome()
    object NotPaired : ContactDedupeOutcome()
    object Unauthorized : ContactDedupeOutcome()
    data class ServiceUnavailable(val message: String) : ContactDedupeOutcome()
    data class Retry(val message: String) : ContactDedupeOutcome()
}

/** How this device's contact book should be accessed for UI routing and refusal copy. */
internal enum class ContactBookAccess { LEGACY, HOSTED, UNPAIRED }

internal fun contactBookAccessOf(demoActive: Boolean, origin: String?): ContactBookAccess = when {
    demoActive -> ContactBookAccess.LEGACY
    origin.isNullOrBlank() -> ContactBookAccess.UNPAIRED
    org.kysecurity.mail.push.pairingUrl(origin)?.requiresEncryptedBook() == false -> ContactBookAccess.LEGACY
    else -> ContactBookAccess.HOSTED
}

/** Raised inside the Room transaction so callers cannot commit a partial import or a phantom link. */
internal class ContactWriteRefused : IllegalStateException("Contact account unavailable")

class ContactSyncRepository(
    private val db: AppDatabase,
    private val client: ContactSyncClient,
    private val cursorStore: ContactCursorStore,
    /** Null only in tests that predate the account check: production always passes PushRepository.
     *  Before [pairingProvider], so callers passing that as a trailing lambda still bind it. */
    private val ownerStore: ContactsOwnerStore? = null,
    // Independent of the app-lock credential. Tests without a store use their pairing fixture.
    private val storedServerUrl: (() -> String?)? = null,
    private val pairingProvider: suspend () -> PairingData?,
) {
    private val json = Json { ignoreUnknownKeys = true }

    /** Guards the contacts table against the other sync writer, `DeviceContactRepository.syncAll`. */
    val syncMutex = Mutex()

    val health = ContactSyncHealth()

    fun observeContacts(): Flow<List<ContactEntity>> = db.contactDao().observeAll()

    fun observeSyncStatus(now: () -> Long = System::currentTimeMillis): Flow<ContactSyncStatus> =
        combine(db.pendingContactChangeDao().observeSummary(), health.failures) { pending, failures ->
            contactSyncStatusOf(pending, failures, now())
        }

    /** Recorded before unlocking, so a waiting caller cannot record ahead of this one. */
    suspend fun sync(): ContactSyncOutcome = syncMutex.withLock {
        val session = ProcessState.generation()
        try {
            syncLocked(session)
        } catch (_: SessionEnded) {
            // An unpair or wipe ran while the reply was in flight; its rows must not come back.
            ContactSyncOutcome.NotPaired
        }.also(health::record)
    }

    private class SessionEnded : Exception()

    /** Called INSIDE each write transaction: a purge advances the generation before it clears, so
     *  a reply either commits before that clear (and is purged) or sees the session over. */
    private fun requireSession(session: Long) {
        if (!ProcessState.isCurrent(session)) throw SessionEnded()
    }

    // A hosted pairing must never adopt, discard or requeue a previous account's rows.
    private fun PairingData.requiresEncryptedBook() =
        org.kysecurity.mail.push.pairingUrl(serverUrl)?.requiresEncryptedBook() == true

    internal suspend fun bookAccess(): ContactBookAccess {
        if (org.kysecurity.mail.demo.DemoMode.isActive()) return ContactBookAccess.LEGACY
        val read = storedServerUrl
        val origin = if (read != null) read() else pairingProvider()?.serverUrl
        return contactBookAccessOf(demoActive = false, origin = origin)
    }

    internal suspend fun requiresEncryptedBook(): Boolean {
        val read = storedServerUrl ?: return pairingProvider()?.requiresEncryptedBook() == true
        return contactBookAccessOf(org.kysecurity.mail.demo.DemoMode.isActive(), read()) != ContactBookAccess.LEGACY
    }

    private suspend fun syncLocked(session: Long): ContactSyncOutcome = run {
        if (org.kysecurity.mail.demo.DemoMode.isActive()) return@run ContactSyncOutcome.Success
        val pairing = pairingProvider() ?: return@run ContactSyncOutcome.NotPaired
        val deviceId = pairing.deviceId
        val deviceSecret = pairing.deviceSecret
        if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return@run ContactSyncOutcome.NotPaired
        if (pairing.requiresEncryptedBook()) return@run ContactSyncOutcome.ServiceUnavailable("Encrypted address book required")
        if (accountCheck(pairing) == ContactsAccountCheck.ASK) return@run ContactSyncOutcome.AwaitingAccountChoice
        val pendingChanges = db.pendingContactChangeDao().getAllPending()
        val startCursor = cursorStore.cursor(pairing.subscriberId)
        // Owed until a since=0 pull commits; until then a push acks its changes but leaves the
        // stored cursor at zero, so a failed pull is retried by the next sync.
        val snapshotOwed = startCursor == 0L
        var cursor = startCursor

        // Fail closed BEFORE the network call. A row this app cannot encode used to become an
        // empty ContactDto, which the server accepts as a real update and applyDelta then clears
        // from the outbox -- silently replacing the contact with a blank one, original gone.
        val wireChanges = pendingChanges.map { it to it.toWireDtoOrNull(json) }
        val undecodable = wireChanges.mapNotNull { (row, dto) -> row.takeIf { dto == null } }
        if (undecodable.isNotEmpty()) {
            return@run ContactSyncOutcome.Retry(
                "Contact sync stopped: ${undecodable.size} queued change(s) are unreadable " +
                    "(${undecodable.joinToString { it.changeType }}). Nothing was sent or discarded.",
            )
        }

        // Each batch is atomic server-side and acked here on its own, so a failure keeps the
        // batches before it. A rejected batch (413 over the count cap, 400 over the body cap)
        // is split; a single change still rejected stays queued and the rest go on.
        val sendable = wireChanges.map { (row, dto) -> row to requireNotNull(dto) }
        val batches = ArrayDeque(pushBatches(sendable) { (_, dto) -> wireBytes(dto) })
        val refused = mutableListOf<String>()
        var tooOld = false
        while (batches.isNotEmpty()) {
            val batch = batches.removeFirst()
            val result = client.push(
                serverUrl = pairing.serverUrl,
                deviceId = deviceId,
                deviceSecret = deviceSecret,
                baseCursor = cursor,
                changes = batch.map { it.second },
            )
            if (result is ContactSyncResult.BadRequest) {
                if (batch.size > 1) batches.addAll(0, batch.chunked((batch.size + 1) / 2)) else refused += result.message
                continue
            }
            val response = (result as? ContactSyncResult.Success)?.response ?: return@run failureOutcome(result)
            applyDelta(session, pairing.subscriberId, response, batch.map { it.first }, advanceCursor = !snapshotOwed)
            // Keep pushing on the stale cursor once tooOld: the server keeps answering tooOld
            // without contact lists, and one full pull below replaces them all.
            tooOld = tooOld || response.tooOld
            if (!tooOld) cursor = response.cursor
        }

        // A sync starting at zero owes the snapshot even with pushes queued: a tooOld whose sync
        // failed before its pull leaves only the reset cursor behind.
        // A refused change stays queued for good; without a pull here it stopped every incoming one.
        var pullFrom: Long? = if (tooOld || startCursor == 0L) 0L else cursor.takeIf { pendingChanges.isEmpty() || refused.isNotEmpty() }
        while (pullFrom != null) {
            val result = client.pull(pairing.serverUrl, deviceId, deviceSecret, pullFrom)
            val response = (result as? ContactSyncResult.Success)?.response ?: return@run failureOutcome(result)
            // A server that has never held a contact cannot be the one these came from: a lost or
            // replaced book, not a deletion of every contact.
            if (pullFrom == 0L && !response.tooOld && response.cursor == 0L && db.contactDao().getAll().any { it.rev > 0 }) {
                return@run ContactSyncOutcome.Retry("The server's address book is empty. The contacts on this device were kept.")
            }
            applyDelta(session, pairing.subscriberId, response, emptyList(), snapshot = pullFrom == 0L)
            pullFrom = if (response.tooOld && pullFrom != 0L) 0L else null
        }

        if (refused.isEmpty()) {
            ContactSyncOutcome.Success
        } else {
            ContactSyncOutcome.Retry(
                "The server refused ${refused.size} queued contact change(s); they stay queued " +
                    "(${refused.first()}).",
            )
        }
    }

    /** Decides, and on [ContactsAccountCheck.ADOPT] records, whose contacts these are. Caller holds [syncMutex]. */
    private suspend fun accountCheck(pairing: PairingData): ContactsAccountCheck {
        val store = ownerStore ?: return ContactsAccountCheck.PROCEED
        val current = pairing.contactsAccount()
        val owner = store.contactsOwner()
        // Read before cursorStore.cursor() creates a row (or imports the legacy cursor).
        val syncedWithCurrent = cursorStore.hasSynced(pairing.subscriberId)
        val check = contactsAccountCheck(owner, current, db.contactDao().allUids().isNotEmpty(), syncedWithCurrent)
        if (check == ContactsAccountCheck.ADOPT) {
            if (owner != null && owner != current) {
                // Any account change restarts from a full pull, and the other account's queued
                // changes (deletes and updates of contacts no longer here) mean nothing in this one.
                db.withTransaction {
                    db.pendingContactChangeDao().clearAll()
                    db.contactSyncStateDao().clearAll()
                }
            }
            store.setContactsOwner(current)
        }
        return check
    }

    /** Contacts with a change not yet on the server; the unpair dialog warns with it. */
    suspend fun unsyncedChangeCount(): Int = db.pendingContactChangeDao().getAllPending().distinctBy { it.localUid }.size

    /** The "Bring your N contacts into …?" question, or null when there is none to ask (unpaired,
     *  or the contacts are this account's). Its [KeptContactsQuestion.account] is what an answer
     *  must still match. */
    suspend fun keptContactsQuestion(): KeptContactsQuestion? = syncMutex.withLock {
        val pairing = pairingProvider() ?: return@withLock null
        if (pairing.requiresEncryptedBook() || accountCheck(pairing) != ContactsAccountCheck.ASK) return@withLock null
        KeptContactsQuestion(db.contactDao().allUids().size, pairing.contactsAccount())
    }

    /** "Yes": every held contact goes to [account] as new. The other account's pending updates and
     *  deletes mean nothing there and are dropped, as are its group ids and photo refs (as on Mac).
     *  False, changing nothing, when [account] is no longer paired or the question was answered.
     *  The caller syncs afterwards. */
    suspend fun bringKeptContacts(account: ReconnectExpectation): Boolean = answerKeptContacts(account) {
        db.pendingContactChangeDao().clearAll()
        db.groupDao().clearAll()
        val now = System.currentTimeMillis()
        db.contactDao().getAll().forEach { entity ->
            val dto = entity.toDto().copy(
                rev = 0, groupIDs = emptyList(), photoRef = null,
                omitUnusableKey = !entity.pgpKey.isNullOrEmpty(),
            )
            db.contactDao().upsertAll(listOf(entity.copy(rev = 0, groupIDsJson = "[]", photoRef = null)))
            db.pendingContactChangeDao().enqueue(
                PendingContactChangeEntity(
                    localUid = dto.uid,
                    rev = 0,
                    changeType = CHANGE_CREATE,
                    payloadJson = json.encodeToString(dto),
                    createdAtEpochMs = now,
                ),
            )
        }
    }

    /** "No": the held contacts are removed from this device; [account]'s are pulled next. */
    suspend fun removeKeptContacts(account: ReconnectExpectation): Boolean = answerKeptContacts(account) {
        clearHeldContacts()
    }

    private suspend fun clearHeldContacts() {
        db.contactDao().clearAll()
        db.pendingContactChangeDao().clearAll()
        db.groupDao().clearAll()
        db.importedDeviceContactDao().clearAll()
    }

    /** What the phone holds that is not known to be [account]'s, or null when there is nothing: contacts, and
     *  groups and unsent changes even without one. Owners don't count once nothing of theirs is left. */
    internal suspend fun heldForAnother(account: ReconnectExpectation): Int? {
        if (ownerStore?.contactsOwner() == account) return null
        val contacts = db.contactDao().allUids().size
        val rest = db.pendingContactChangeDao().getAllPending().isNotEmpty() || db.groupDao().getAll().isNotEmpty()
        return contacts.takeIf { it > 0 || rest }
    }

    /** The user's answer when [account] could not sign in for them. False, changing nothing, once session
     *  [session] has ended, another account is paired or reconnecting, or they are [account]'s. For callers that hold
     *  the registrations ([org.kysecurity.mail.push.PushSyncCoordinator.withRegistrationsHeld]): a sign-in stores its
     *  account and the owner under that lock. */
    internal suspend fun removeHeldForAnother(account: ReconnectExpectation, session: Long): Boolean = syncMutex.withLock {
        val store = ownerStore ?: return@withLock false
        if (heldForAnother(account) == null) return@withLock false
        val removed = db.withTransaction {
            // Asked here: whoever was paired while the question was open has their own contacts in these tables, and
            // somebody who is reconnecting still has theirs.
            val stored = store.storedAccount()
            if (!ProcessState.isCurrent(session) || stored != null && stored != account) return@withTransaction false
            clearHeldContacts()
            db.contactSyncStateDao().clearAll()
            true
        }
        if (removed) store.setContactsOwner(null)
        removed
    }

    private suspend fun answerKeptContacts(account: ReconnectExpectation, change: suspend () -> Unit): Boolean =
        syncMutex.withLock {
            // Before the account check: a pairing change after it ends this session, and the
            // transaction below then changes nothing (the purge advances it before clearing).
            val session = ProcessState.generation()
            val pairing = pairingProvider() ?: return@withLock false
            val store = ownerStore ?: return@withLock false
            // The answer was given for the account the question named, and only while it is still open.
            if (pairing.requiresEncryptedBook() || pairing.contactsAccount() != account || accountCheck(pairing) != ContactsAccountCheck.ASK) {
                return@withLock false
            }
            val applied = db.withTransaction {
                if (!ProcessState.isCurrent(session)) return@withTransaction false
                change()
                db.contactSyncStateDao().clearAll()
                true
            }
            if (applied) store.setContactsOwner(account)
            applied
        }

    private fun PairingData.contactsAccount() = ReconnectExpectation(subscriberId, serverUrl)

    private fun wireBytes(dto: ContactDto): Int =
        json.encodeToString(ContactDto.serializer(), dto).toByteArray(Charsets.UTF_8).size + 1

    private fun failureOutcome(result: ContactSyncResult): ContactSyncOutcome = when (result) {
        is ContactSyncResult.Success -> ContactSyncOutcome.Success
        is ContactSyncResult.Unauthorized -> ContactSyncOutcome.Unauthorized
        is ContactSyncResult.ServiceUnavailable -> ContactSyncOutcome.ServiceUnavailable(result.message)
        is ContactSyncResult.BadRequest -> ContactSyncOutcome.Retry(result.message)
        is ContactSyncResult.Retryable -> ContactSyncOutcome.Retry(result.message)
    }

    /** Where this device's contact changes go: the relay's canonical origin and the account on
     *  it. Null when unpaired or the relay URL would be refused. */
    suspend fun destination(): String? = pairingProvider()?.let { pairing ->
        if (pairing.requiresEncryptedBook()) return@let null
        relayOrigin(pairing.serverUrl)?.let { "$it\n${pairing.subscriberId}" }
    }

    /** Deliberately does not call [sync]; the caller must trigger the follow-up sync itself. */
    suspend fun dedupe(): ContactDedupeOutcome = resolveDedupeOutcome(pairingProvider) { pairing ->
        val deviceId = pairing.deviceId
        val deviceSecret = pairing.deviceSecret
        if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) {
            ContactDedupeResult.Unauthorized("Device is not registered yet")
        } else {
            client.dedupe(pairing.serverUrl, deviceId, deviceSecret)
        }
    }

    /** System mirroring has no foreground session and can never enqueue hosted changes. */
    private suspend fun requireEditor(session: Long?) {
        if (session != null && !ProcessState.isCurrent(session)) throw ContactWriteRefused()
        if (!requiresEncryptedBook()) return
        if (session == null) throw ContactWriteRefused()
        val pair = pairingProvider() ?: throw ContactWriteRefused()
        val record = db.hostedBookDao().read() ?: throw ContactWriteRefused()
        if (record.revision < 0 || record.wrapped.isEmpty() || pair.deviceId != record.device || pair.subscriberId != record.subscriber ||
            ownerStore?.contactsOwner() != pair.contactsAccount() || !pair.requiresEncryptedBook() ||
            !ProcessState.isCurrent(session)) throw ContactWriteRefused()
    }

    /** The local uid is permanent: the server stores an unknown uid as a create, so a replayed
     *  push lands on the same contact. [verifiedInPerson] as for [queueUpdate]. [session], when
     *  given, is the editor's: a write from an ended session changes nothing, checked inside the
     *  transaction so it cannot land after an account purge. */
    suspend fun queueCreate(contact: ContactDto, verifiedInPerson: Boolean = false, session: Long? = null): String {
        val localUid = UUID.randomUUID().toString()
        val localCopy = contact.copy(uid = localUid, omitUnusableKey = false)
        db.withTransaction {
            requireEditor(session)
            db.contactDao().upsertAll(listOf(localCopy.toEntity(verifiedInPerson = verifiedInPerson)))
            if (verifiedInPerson) recordVerifiedKey(localCopy)
            recordRevocations(localCopy)
            db.pendingContactChangeDao().enqueue(
                PendingContactChangeEntity(
                    localUid = localUid,
                    rev = 0,
                    changeType = CHANGE_CREATE,
                    payloadJson = json.encodeToString(localCopy),
                    createdAtEpochMs = System.currentTimeMillis(),
                ),
            )
        }
        return localUid
    }

    /** All or nothing, and only into an empty outbox: until the push is batched, a larger push
     *  could pass the server's 500-change cap and wedge the outbox. False means it was not empty. */
    suspend fun queueImport(contacts: List<ContactDto>): Boolean {
        val session = ProcessState.generation()
        return db.withTransaction {
            if (db.pendingContactChangeDao().getAllPending().isNotEmpty()) return@withTransaction false
            contacts.forEach { queueCreate(it, session = session) }
            true
        }
    }

    /** [verifiedInPerson] is set only by the PGP QR flow, after an out-of-band comparison. It is
     *  the one way a key becomes this device's pin for the contact's addresses, replacing any
     *  earlier pin for them; see [recordVerifiedKey]. */
    suspend fun queueUpdate(
        contact: ContactDto,
        identityChanged: Boolean,
        verifiedInPerson: Boolean = false,
        session: Long? = null,
    ) {
        db.withTransaction {
            requireEditor(session)
            val previous = db.contactDao().getByUid(contact.uid)
            db.contactDao().upsertAll(listOf(contact.toEntity(previous, verifiedInPerson, identityChanged)))
            if (verifiedInPerson) recordVerifiedKey(contact)
            recordRevocations(contact)
            enqueueCoalesced(
                PendingContactChangeEntity(
                    localUid = contact.uid,
                    rev = contact.rev,
                    changeType = CHANGE_UPDATE,
                    payloadJson = json.encodeToString(contact.copy(omitUnusableKey = false)),
                    createdAtEpochMs = System.currentTimeMillis(),
                ),
                preserveReplayKey = !verifiedInPerson,
            )
        }
    }

    suspend fun queueDelete(uid: String, rev: Long, session: Long? = null) {
        db.withTransaction {
            requireEditor(session)
            db.contactDao().deleteByUids(listOf(uid))
            enqueueCoalesced(
                PendingContactChangeEntity(
                    localUid = uid,
                    rev = rev,
                    changeType = CHANGE_DELETE,
                    payloadJson = "",
                    createdAtEpochMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    /** Pins [contact]'s key for each of its addresses, replacing what was pinned there. Sync never
     *  calls this: a key the server supplies is not this device's verification. A key that will
     *  not fingerprint is pinned with an empty fingerprint, which the sender refuses. */
    private suspend fun recordVerifiedKey(contact: ContactDto) {
        val key = contact.pgpKey?.takeIf { it.isNotBlank() } ?: return
        val addresses = contact.emails.map { addressKey(it.value) }.filter { it.isNotEmpty() }.distinct()
        if (addresses.isEmpty()) return
        val fingerprint = PgpFingerprint.compute(key).orEmpty()
        val dao = db.recipientPinDao()
        dao.deleteForAddresses(addresses + addresses.flatMap { dao.forAddress(it) }.map { it.address })
        dao.upsertAll(addresses.map { RecipientPinEntity(it, fingerprint, key, confirmed = true) })
    }

    /** Folds a verifiable revocation in [synced]'s key into each pin for its addresses. */
    internal suspend fun recordRevocations(synced: ContactDto) {
        val key = synced.pgpKey?.takeIf { it.isNotBlank() } ?: return
        val dao = db.recipientPinDao()
        val revoked = synced.emails.map { addressKey(it.value) }.filter { it.isNotEmpty() }.distinct()
            .flatMap { dao.forAddress(it) }
            .mapNotNull { pin -> withVerifiedRevocation(pin.publicKey, key)?.let { pin.copy(publicKey = it) } }
        if (revoked.isNotEmpty()) dao.upsertAll(revoked)
    }

    /** One pending row per uid. The old rows are replaced, never edited in place: a sync may
     *  already have read them, and its ack clears by row id. */
    private suspend fun enqueueCoalesced(change: PendingContactChangeEntity, preserveReplayKey: Boolean = true) {
        val dao = db.pendingContactChangeDao()
        val existing = dao.getByUid(change.localUid)
        if (existing.isNotEmpty()) dao.clearFlushed(existing.map { it.id })
        dao.enqueue(coalescedChange(existing, change, preserveReplayKey))
    }

    /** [snapshot] marks a since=0 reply: every live contact, so absence means deleted. */
    private suspend fun applyDelta(
        session: Long,
        subscriberId: String,
        response: ContactSyncPullResponseDto,
        flushedChanges: List<PendingContactChangeEntity>,
        snapshot: Boolean = false,
        advanceCursor: Boolean = true,
    ) {
        if (response.tooOld) {
            // Wire contract: the server applies the pushed changes BEFORE it computes tooOld, so
            // they are already persisted and the outbox rows are cleared. Only the cursor is
            // discarded; sync() follows with a since=0 snapshot.
            db.withTransaction {
                requireSession(session)
                cursorStore.resetCursor(subscriberId)
                if (flushedChanges.isNotEmpty()) {
                    db.pendingContactChangeDao().clearFlushed(flushedChanges.map { it.id })
                }
            }
            return
        }

        val changed = response.changed.orEmpty()
        db.withTransaction {
            requireSession(session)
            // Keys verified on this device live in recipient_pins. Sync never adds to them; the one
            // thing it may do is revoke one, and that is stored here, with the sync that brought
            // it, so it holds after the synced contact itself is replaced or removed.
            val incomingEntities = changed.map { dto ->
                dto.toEntity(previous = db.contactDao().getByUid(dto.uid))
            }
            db.contactDao().upsertAll(incomingEntities)
            changed.forEach { recordRevocations(it) }
            val removed = response.deleted.orEmpty().map { it.uid }.toMutableSet()
            if (snapshot) {
                // Queued changes are not on the server yet; everything else absent was deleted there.
                val keep = changed.mapTo(HashSet()) { it.uid } +
                    db.pendingContactChangeDao().getAllPending().map { it.localUid }
                removed += db.contactDao().allUids().filterNot { it in keep }
            }
            db.contactDao().deleteByUids(removed.toList())
            if (flushedChanges.isNotEmpty()) {
                db.pendingContactChangeDao().clearFlushed(flushedChanges.map { it.id })
            }
            if (advanceCursor) cursorStore.advanceCursor(subscriberId, response.cursor)
        }
    }

    companion object {
        const val CHANGE_CREATE = "create"
        const val CHANGE_UPDATE = "update"
        const val CHANGE_DELETE = "delete"
    }
}

/** Null when this outbox row cannot be turned into a wire change -- corrupt payload or a change
 *  type this build does not know. Callers must abandon the sync rather than send a substitute. */
internal fun PendingContactChangeEntity.toWireDtoOrNull(json: Json): ContactDto? = when (changeType) {
    ContactSyncRepository.CHANGE_DELETE -> ContactDto(uid = localUid, rev = rev, deleted = true)
    ContactSyncRepository.CHANGE_CREATE -> decodePayload(json)?.copy(uid = localUid)
    ContactSyncRepository.CHANGE_UPDATE -> decodePayload(json)?.copy(uid = localUid, rev = rev)
    else -> null
}

/** kypost-server answers 413 above 500 changes and 400 above a 1 MiB body. */
internal const val MAX_PUSH_CHANGES = 500
internal const val MAX_PUSH_BYTES = 900 * 1024

/** Greedy, order-preserving split under both caps. A change over the byte cap travels alone. */
internal fun <T> pushBatches(items: List<T>, sizeOf: (T) -> Int): List<List<T>> {
    val batches = mutableListOf<MutableList<T>>()
    var bytes = 0
    for (item in items) {
        val size = sizeOf(item)
        val last = batches.lastOrNull()
        if (last == null || last.size == MAX_PUSH_CHANGES || bytes + size > MAX_PUSH_BYTES) {
            batches += mutableListOf(item)
            bytes = size
        } else {
            last += item
            bytes += size
        }
    }
    return batches
}

/** An update to an unsynced create stays a create carrying the new payload. A delete stays a
 *  delete even after an unsynced create: that create may already be on the server from a push
 *  whose reply has not arrived, and the server ignores a delete for a uid it never saw. */
internal fun coalescedChange(
    existing: List<PendingContactChangeEntity>,
    change: PendingContactChangeEntity,
    preserveReplayKey: Boolean = true,
): PendingContactChangeEntity =
    if (change.changeType == ContactSyncRepository.CHANGE_UPDATE &&
        existing.any { it.changeType == ContactSyncRepository.CHANGE_CREATE }
    ) {
        val previous = existing.maxByOrNull { it.id }?.decodePayload(Json)
        val next = change.decodePayload(Json)
        val replay = next?.takeIf {
            preserveReplayKey && previous?.omitUnusableKey == true && it.pgpKey == previous.pgpKey
        }
        change.copy(
            changeType = ContactSyncRepository.CHANGE_CREATE,
            payloadJson = replay?.let { Json.encodeToString(it.copy(omitUnusableKey = true)) } ?: change.payloadJson,
        )
    } else {
        change
    }

private fun PendingContactChangeEntity.decodePayload(json: Json): ContactDto? =
    runCatching { json.decodeFromString<ContactDto>(payloadJson) }.getOrNull()

internal suspend fun resolveDedupeOutcome(
    pairingProvider: suspend () -> PairingData?,
    dedupeCall: suspend (PairingData) -> ContactDedupeResult,
): ContactDedupeOutcome {
    val pairing = pairingProvider() ?: return ContactDedupeOutcome.NotPaired
    return contactDedupeOutcomeOf(dedupeCall(pairing))
}

internal fun contactDedupeOutcomeOf(result: ContactDedupeResult): ContactDedupeOutcome = when (result) {
    is ContactDedupeResult.Success -> ContactDedupeOutcome.Success(result.report)
    is ContactDedupeResult.Unauthorized -> ContactDedupeOutcome.Unauthorized
    is ContactDedupeResult.ServiceUnavailable -> ContactDedupeOutcome.ServiceUnavailable(result.message)
    is ContactDedupeResult.BadRequest -> ContactDedupeOutcome.Retry(result.message)
    is ContactDedupeResult.Retryable -> ContactDedupeOutcome.Retry(result.message)
}
