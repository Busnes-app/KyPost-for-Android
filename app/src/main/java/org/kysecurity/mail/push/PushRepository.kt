package org.kysecurity.mail.push

import android.content.Context
import android.content.SharedPreferences
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import org.kysecurity.mail.ScopedValue
import org.kysecurity.mail.contacts.contactsDataStore
import org.kysecurity.mail.contacts.isHostedMail
import org.kysecurity.mail.mail.mailSyncDataStore
import org.kysecurity.mail.security.AppLockStore
import org.kysecurity.mail.security.SecurityRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.IOException

internal val Context.pushDataStore by preferencesDataStore(
    name = "push_state",
    // Metadata only: a corrupt file reads as empty instead of blocking every wipe and unpair.
    corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
)

private val KEY_LAST_SYNC_AT = longPreferencesKey("sync_last_at")
private val KEY_REGISTERED_DEVICE = stringPreferencesKey("sync_registered_device")
private val KEY_LAST_PUSH_AT = longPreferencesKey("push_last_received_at")
private val KEY_SYNC_ERROR = stringPreferencesKey("sync_error")
private val KEY_DELIVERY_MODE = stringPreferencesKey("delivery_mode")
private val KEY_PULL_ENDPOINT = stringPreferencesKey("pull_endpoint")
private val KEY_PULL_CURSOR = longPreferencesKey("pull_cursor")
private val KEY_PULL_CURSOR_SUB = stringPreferencesKey("pull_cursor_sub")
private val KEY_TRANSPORT = stringPreferencesKey("transport")

private const val HISTORY_LIMIT = 30
/** Firebase needs the network; an unpair and the next start wait no longer than this for it. */
private const val TEARDOWN_TIMEOUT_MS = 10_000L

private const val TAG = "PushRepository"

class PushRepository(
    private val context: Context,
    // Injected: PushGraph owns the single instance that holds the pairing StateFlow.
    private val securePairingStore: SecurePairingStore = SecurePairingStore(context),
    private val securePushState: SecurePushState = SecurePushState(context),
) : PushStore, org.kysecurity.mail.contacts.ContactsOwnerStore {
    private val json = Json { ignoreUnknownKeys = true }
    private val hostileLocationSettings = SecurityRuntime.graph(context).hostileLocationSettings

    /** Null in production. Called with each purge step's name just before the step runs. */
    @androidx.annotation.VisibleForTesting
    internal var purgeStepObserverForTest: ((String) -> Unit)? = null
    private val pullCursorValue = ScopedValue(
        dataStore = context.pushDataStore,
        scopeKey = KEY_PULL_CURSOR_SUB,
        valueKey = KEY_PULL_CURSOR,
    )

    /** Push history while Hostile Location Protection is on: nothing may touch disk. */
    private val inMemoryHistory = MutableStateFlow<List<PushPayload>>(emptyList())

    private val migration = Mutex()

    @Volatile
    private var migrationDone = false

    /** Every `push_state` write and every [securePushState] access waits for this, so nothing
     *  lands in either store while [migratePlaintextPushState] is moving keys between them. */
    private suspend fun migrated(): SecurePushState {
        if (!migrationDone) {
            migration.withLock {
                if (!migrationDone) {
                    withContext(Dispatchers.IO) {
                        val dropHistory = hostileLocationSettings.isEnabled()
                        if (migratePlaintextPushState(context.pushDataStore, securePushState, dropHistory)) {
                            org.kysecurity.mail.clearAndDelete(context, "push_state", context.pushDataStore)
                        }
                    }
                    migrationDone = true
                }
            }
        }
        return securePushState
    }

    private suspend fun editPlain(block: suspend (MutablePreferences) -> Unit) {
        migrated()
        context.pushDataStore.edit(block)
    }

    /** Blocking file and Keystore I/O, off the caller's thread. */
    private suspend fun editSecure(block: (Map<String, String>, SharedPreferences.Editor) -> Unit) =
        withContext(Dispatchers.IO) { migrated().edit(block) }

    override val state: Flow<PushState> = combine(
        context.pushDataStore.data.catch { ex ->
            if (ex is IOException) emit(emptyPreferences()) else throw ex
        },
        flow { emitAll(migrated().values) }.catch { ex ->
            if (ex is IOException) emit(emptyMap()) else throw ex
        },
        securePairingStore.pairing,
        inMemoryHistory,
    ) { prefs, secure, pairing, volatileHistory -> toState(prefs, secure, pairing, volatileHistory) }

    /** Whether this install has ever paired; unpairing does not reset it. */
    val everPaired: StateFlow<Boolean> get() = securePairingStore.everPaired

    /** Whether a pairing exists right now, read straight from the store — for cold-path callers. */
    fun isPairedNow(): Boolean = securePairingStore.pairing.value != null

    override fun pairingForAuthenticatedCall(): PairingData? =
        securePairingStore.pairingSnapshot(SecurityRuntime.graph(context).appLockManager.cachedCredentialKeys())

    /** For [MfaApprovalActivity]: the app is legitimately still locked when the decision is sent. */
    fun pairingForAuthenticatedCall(keys: org.kysecurity.mail.security.CredentialKeys?): PairingData? =
        securePairingStore.pairingSnapshot(keys)

    /** The TOFU TLS pin with its host, or null. Read fresh — it changes on re-pairing. */
    override fun currentTlsPin(): TlsPin? = securePairingStore.currentTlsPin()

    /** The paired relay's base URL, no credential; for [TlsPinRollover]. */
    fun pairedServerUrl(): String? = securePairingStore.pairing.value?.serverUrl

    /** See [SecurePairingStore.tlsPinState] — distinguishes "never pinned" from "pin lost". */
    fun tlsPinState(): TlsPinState = securePairingStore.tlsPinState()

    /** See [SecurePairingStore.tlsPinIsLeafOnly] — false means a legacy whole-chain set is stored. */
    override fun tlsPinIsLeafOnly(): Boolean = securePairingStore.tlsPinIsLeafOnly()

    /** See [SecurePairingStore.reconnectExpectation] — whose data survived a credential-only reset. */
    override fun reconnectExpectation(): ReconnectExpectation? = securePairingStore.reconnectExpectation()

    /** Whether pairing [pairing] would activate a different account than the one whose data is on
     *  this device — the dialog wording must match what [PushSyncCoordinator.attemptPairing] does.
     *  Read from the store, not `state`: the confirmation runs on the cold path. */
    fun replacesAnotherAccount(pairing: PairingData): Boolean =
        isAccountReplacement(pairing, securePairingStore.pairing.value, reconnectExpectation())

    /** See [isRepin]. */
    fun repinsServer(pairing: PairingData): Boolean =
        isRepin(pairing, currentTlsPin(), replacesAnotherAccount(pairing))

    /** Persist a TLS pin observed on a just-succeeded call: the TOFU capture in
     *  [PushSyncCoordinator.attemptPairing], and the one-way narrowing in
     *  [PushSyncCoordinator.refreshTlsPin]. */
    val access: StateFlow<AccessState> get() = securePairingStore.access

    override suspend fun accessConfirmed(asked: PhoneTime) = withContext(Dispatchers.IO) { securePairingStore.saveAccess(AccessState(asked)) }

    override fun phoneTime() = PhoneTime.now(context)

    override suspend fun saveTlsPin(pin: TlsPin) = securePairingStore.saveTlsPin(pin)

    /** See [SecurePairingStore.replaceTlsPin]; for [TlsPinRollover]. */
    suspend fun replaceTlsPin(expected: TlsPin, pin: TlsPin): Boolean = securePairingStore.replaceTlsPin(expected, pin)

    /** True when the stored `deviceSecret` still needs wrapping (or re-wrapping) under the current
     *  credential-key scheme; see [SecurePairingStore.needsCredentialRewrap]. */
    fun needsCredentialRewrap(): Boolean = securePairingStore.needsCredentialRewrap()

    /** Captured before the network call and reused after: the app can lock in between. */
    sealed class PairingCredentialState {
        /** The credential gate is off: secrets are stored as they arrive. */
        object NotGated : PairingCredentialState()

        /** Not a `data class`: identity `equals`/`hashCode` over [salt] behind a promise of
         *  structural equality. Only ever matched with `is`. Enforced by `SourceRulesTest`. */
        class Available(
            val keys: org.kysecurity.mail.security.CredentialKeys,
            val salt: ByteArray,
        ) : PairingCredentialState()

        /** The gate is on and no PIN-derived key exists here — nothing may be wrapped, and nothing
         *  that is already stored may be replaced. */
        object Unavailable : PairingCredentialState()
    }

    /** Callers about to mint a secret must take this first and hand it back to [savePairing]. */
    override fun currentCredentialState(): PairingCredentialState {
        val securityGraph = SecurityRuntime.graph(context)
        if (!securityGraph.appLockStore.isCredentialPinGateEnabled()) return PairingCredentialState.NotGated
        val keys = securityGraph.appLockManager.cachedCredentialKeys() ?: return PairingCredentialState.Unavailable
        val salt = securityGraph.appLockStore.credentialSalt() ?: return PairingCredentialState.Unavailable
        return PairingCredentialState.Available(keys, salt)
    }

    /** Saves pairing data, wrapping `deviceSecret` when the credential gate is on. */
    override suspend fun savePairing(
        pairing: PairingData,
        credentialState: PairingCredentialState,
    ) {
        when (credentialState) {
            is PairingCredentialState.Available ->
                securePairingStore.savePairing(
                    pairing,
                    gateEnabled = true,
                    credentialKeys = credentialState.keys,
                    credentialSalt = credentialState.salt,
                )
            is PairingCredentialState.Unavailable -> {
                if (!pairing.deviceSecret.isNullOrBlank()) {
                    android.util.Log.e(
                        TAG,
                        "Refusing to store a device secret with the credential gate on and no PIN-derived key; " +
                            "the caller should have taken currentCredentialState() before registering",
                    )
                }
                securePairingStore.savePairing(pairing, SecretWrite.Preserve)
            }
            is PairingCredentialState.NotGated ->
                securePairingStore.savePairing(pairing, gateEnabled = false)
        }
        // It was about the account before. Not earlier: a pairing that could not be saved threw above.
        PushNotificationDispatcher.dismissAccountRemoved(context)
        org.kysecurity.mail.security.SecurityWipe.setAccountRemoved(context, false)
        editPlain { prefs ->
            prefs.remove(KEY_SYNC_ERROR)
        }
    }

    /** Whether no account's data is kept here, or only what an unfinished unpair has yet to remove. */
    fun keepsNoAccount(): Boolean =
        securePairingStore.storedAccount() == null || securePairingStore.unfinishedLeaving() != null

    /** The account's rows in Room, or the whole file when no graph is open in this process. */
    override fun contactsOwner(): ReconnectExpectation? = securePairingStore.contactsOwner()

    override fun setContactsOwner(owner: ReconnectExpectation?) = securePairingStore.setContactsOwner(owner)

    override fun storedAccount(): ReconnectExpectation? = securePairingStore.storedAccount()

    private suspend fun purgeDatabase(keepContacts: Boolean) {
        if (keepContacts) {
            // Not a wipe, so opening the database is fine, and deleting its file would take the
            // contacts with it. Contacts, groups, the outbox and the import record stay; the sync
            // cursor goes (any account change restarts from a full pull), and so does everything
            // tied to the phone's address book, whose KyPost rows the purge removes.
            val db = org.kysecurity.mail.data.DataRuntime.graph(context).database
            db.emailDao().clearAll()
            db.recipientPinDao().clearAll()
            db.groupLinkDao().clearAll()
            db.deviceContactLinkDao().deleteAll()
            db.hostedBookDao().forget()
            db.hostedBookDao().clearSnapshot()
            db.contactSyncStateDao().clearAll()
            return
        }
        // peek, not graph: building one during a wipe recreates the database, disk-backed.
        val db = org.kysecurity.mail.data.DataRuntime.peekGraph()?.database
        if (db != null) {
            db.emailDao().clearAll()
            db.contactDao().clearAll()
            db.recipientPinDao().clearAll()
            db.pendingContactChangeDao().clearAll()
            db.groupDao().clearAll()
            db.groupLinkDao().clearAll()
            db.deviceContactLinkDao().deleteAll()
            db.importedDeviceContactDao().clearAll()
            // The contact-sync cursor lives here now; without this a re-pair resumes from the old cursor.
            db.hostedBookDao().forget()
            db.hostedBookDao().clearSnapshot()
            db.contactSyncStateDao().clearAll()
        } else {
            // No graph in this process does NOT mean no data: the encrypted file is still on
            // disk, and treating the null as "already purged" is how one account's cached mail
            // reached the next one. Nothing holds the file open, so deleting it is both safe
            // and the only proof available. Throws if the file survives.
            org.kysecurity.mail.security.SecurityWipe.closeAndDeleteDatabase(context)
        }
    }

    /** Drops everything scoped to the account we are leaving; no table carries a subscriber column.
     *
     *  Returns the stores that could NOT be shown to be gone. Every failure below used to be a
     *  `Log.e` the caller could not see, so an account replacement whose purge failed activated
     *  the new account over the old one's mail. Naming the survivors is what lets
     *  [PushSyncCoordinator] refuse. */
    private suspend fun purgeAccountScopedData(keepContacts: Boolean): List<String> {
        // Before any data is touched: work from the outgoing session reads as stale for the whole
        // purge, not only after the processMemory step below.
        org.kysecurity.mail.ProcessState.advanceGeneration()
        val residue = mutableListOf<String>()

        /** Runs [body] and records [name] if it throws or reports incomplete. */
        suspend fun step(name: String, body: suspend () -> Boolean) {
            purgeStepObserverForTest?.invoke(name)
            val ok = runCatching { body() }
                .onFailure { android.util.Log.e(TAG, "Failed to purge $name", it) }
                .getOrDefault(false)
            if (!ok) residue += name
        }

        // The OS contact rows go FIRST, while the link table that indexes them still exists.
        // DeviceContactPurge, not the graph: building that graph rebuilds the database during a wipe.
        step("deviceContactRows") {
            org.kysecurity.mail.contacts.device.DeviceContactPurge.deleteSyncedRows(context) >= 0
        }
        step("deviceContactAccount") {
            val accounts = org.kysecurity.mail.contacts.device.DeviceContactAccountManager(context)
            !accounts.accountExists() || accounts.removeAccountBlocking()
        }
        step("deviceContactWorker") {
            org.kysecurity.mail.contacts.device.DeviceContactSyncScheduler.cancelPeriodic(context)
            true
        }

        // Under the import consent lock, which it also clears: a contact import running now either
        // queued before this (and is purged) or finds no consent after, so it cannot slip a row
        // into the outbox the next account inherits.
        step("database") {
            org.kysecurity.mail.contacts.device.DeviceContactSyncSettings(context).clearConsentDuring {
                purgeDatabase(keepContacts)
            }
            if (!keepContacts) setContactsOwner(null)
            true
        }

        // Device-contact sync gates only on its own toggle and Hostile Location Protection, never
        // on having a pairing, so it has to be switched off explicitly here.
        step("deviceContactSyncSetting") {
            org.kysecurity.mail.contacts.device.DeviceContactSyncSettings(context).setEnabled(false)
            true
        }
        step("keywordSettings") {
            context.deleteSharedPreferences(org.kysecurity.mail.KeywordSettings.PREFS_NAME)
        }
        step("mailSignature") {
            context.deleteSharedPreferences(org.kysecurity.mail.MailSignature.PREFS_NAME)
        }
        step("inviteAnswers") {
            context.deleteSharedPreferences(org.kysecurity.mail.mail.InviteAnswers.PREFS_NAME)
        }
        step("mfaChallenges") { MfaChallengeTracker(context).clearAll() }
        // Scoping makes a stale value unreadable, not absent — these files must actually be deleted.
        // contacts_state is legacy: kept in this list so older installs do not keep the old file.
        listOf(
            "mail_sync_state" to context.mailSyncDataStore,
            "contacts_state" to context.contactsDataStore,
        ).forEach { (name, store) ->
            step("datastore/$name") { org.kysecurity.mail.clearAndDelete(context, name, store) }
        }
        // Every process-static holder at once via the registry, not by name — enumeration missed one.
        step("hostedMailKey") { org.kysecurity.mail.hosted.MailVault.forget(); true }
        step("enrollment") { org.kysecurity.mail.pgp.EnrollmentTeardown.destroy(context).isEmpty() }
        // The teardown above asks the worker to tell the server "not enrolled". With the pairing
        // gone there is no device row to correct, and the marker must not speak for the next one.
        step("enrollmentTeardownMarker") { org.kysecurity.mail.pgp.EnrollmentVault(context).clearTeardownReport() }
        step("processMemory") { org.kysecurity.mail.InMemoryPlaintext.clearAll().isEmpty() }

        if (residue.isNotEmpty()) {
            android.util.Log.e(TAG, "Account-scoped purge left $residue behind")
        }
        return residue
    }

    /** Drops pairing proof and the TOFU pin, KEEPING account-scoped data.
     *
     *  Recovering from a rotated certificate or a stranded device secret is not a change of
     *  account, and must not cost the user their mail. [clearPairing] stays the destructive one,
     *  for a deliberate unpair and for [PushSyncCoordinator.attemptPairing]'s genuine
     *  account-replacement branch. Clearing the pin reopens the TOFU window so the next pairing
     *  can capture a fresh chain.
     *
     *  It also records which account the kept data belongs to. Without that marker the next
     *  [PushSyncCoordinator.attemptPairing] saw no pairing, concluded there was nothing to replace,
     *  and activated a DIFFERENT account over this one's mail, contacts, PGP vault and pending
     *  contact changes — none of which carries a subscriber column. */
    suspend fun resetPairingCredential() {
        if (!securePairingStore.clearPairing(rememberForReconnect = true)) {
            android.util.Log.e(TAG, "Could not drop the pairing for a reconnect; it stays")
            return
        }
        editPlain { prefs ->
            prefs.remove(KEY_SYNC_ERROR)
            prefs.remove(KEY_LAST_SYNC_AT)
            prefs.remove(KEY_REGISTERED_DEVICE)
            prefs.remove(KEY_LAST_PUSH_AT)
            // Registration state that belongs to the credential being reset, not to the account.
            // The UnifiedPush endpoint stays: the distributor is still registered, and re-pairing needs it.
            prefs.remove(KEY_TRANSPORT)
        }
    }

    /** Removes the pairing, and cuts the routes its pushes come by or writes them down as owed. Not when
     *  [routesDealtWith]: a wipe and a replacement do that themselves. */
    override suspend fun clearPairing(keepContacts: Boolean, routesDealtWith: Boolean): List<String> = when {
        routesDealtWith -> leave(keepContacts, emptySet())
        // As in unpairDevice: nothing is cut for an account that has to stay.
        !leavingRecorded(keepContacts) -> listOf("pairing")
        else -> leave(keepContacts, tearDownPushTransport())
    }

    /** On IO: it waits for an enrollment that is writing, and erases keys and files.
     *  [stillDelivering]: the routes the account that is left can still arrive by; see [cutOwedTransports]. */
    private suspend fun leave(keepContacts: Boolean, stillDelivering: Set<String>): List<String> = withContext(Dispatchers.IO) {
        // Mail work stays held until the outgoing pairing is gone: a task started after the purge's
        // reset but before this clear would carry the new session yet send with the old credentials.
        org.kysecurity.mail.MailBackgroundExecutor.quiesce()
        try {
            // No enrollment can begin or write until the pairing is gone, so the purge below is final.
            org.kysecurity.mail.pgp.EnrollmentTurn.whileLeaving { clearPairingHeld(keepContacts, stillDelivering) }
        } finally {
            // Queued for the account that is left; the purge above may have queued a report itself.
            runCatching {
                PullScheduler.cancelNow(context)
                org.kysecurity.mail.pgp.EnrollmentStateWorker.cancel(context)
            }.onFailure { android.util.Log.e(TAG, "Could not cancel queued work", it) }
            org.kysecurity.mail.MailBackgroundExecutor.resume()
        }
    }

    /** An install that synced contacts before the owner was recorded: its cursor row proves whose they
     *  are, and the purge clears it. A failure stops nothing: contacts nobody is named for wait for the
     *  "Bring your N contacts" answer at the next pairing. */
    private suspend fun unrecordedContactsOwner(): ReconnectExpectation? = runCatching {
        val leaving = securePairingStore.storedAccount()
        if (contactsOwner() != null || leaving == null) return@runCatching null
        val db = org.kysecurity.mail.data.DataRuntime.graph(context).database
        leaving.takeIf { org.kysecurity.mail.contacts.ContactCursorStore(context, db).hasSynced(it.subscriberId) }
    }.onFailure { android.util.Log.e(TAG, "Could not tell whose the contacts are", it) }.getOrNull()

    /** An unpair that a stop or a failed write left unfinished; [org.kysecurity.mail.KyPostApp] runs it at
     *  the start, before any screen. Until it is done the old pairing is not readable. */
    suspend fun finishLeaving() {
        val keepContacts = securePairingStore.unfinishedLeaving() ?: return
        // It may have stopped before the routes were cut, and the old account's pushes would reach the next
        // one. Cutting them needs the network and the first screen waits for this, so they are only written
        // down here. KyPostApp cuts them right after.
        val residue = leave(keepContacts, setOf(UNIFIED_PUSH_TRANSPORT, CHANNEL_TRANSPORT))
        PullScheduler.cancelPeriodic(context)
        // What is left is written down already, as an owed wipe or as this same unfinished unpair.
        if (residue.isNotEmpty()) android.util.Log.e(TAG, "Unpair still unfinished: $residue")
    }

    /** A wipe is owed or [finishLeaving] is not through: no account may be paired over what is left. */
    fun eraseUnfinished(): Boolean = securePairingStore.unfinishedLeaving() != null ||
        org.kysecurity.mail.security.SecurityWipe.wipeInterrupted(context)

    /** Cuts the routes by which an account that is gone can still be delivered to this phone: its unpair or
     *  wipe could not. Only what is still owed: the UnifiedPush endpoint may already be the next account's.
     *  Call it through [PushSyncCoordinator.mayRegister], which keeps registrations out.
     *
     *  ponytail: a UnifiedPush route that is cut only after another account came in takes that account's endpoint
     *  along. Unregistering is local and hasn't been seen to fail; if it does, ask for a new endpoint here. */
    suspend fun cutOwedTransports() {
        val owed = org.kysecurity.mail.security.SecurityWipe.transportsOwed(context)
        // Written down already, so what it returns is not needed: a route that is cut now is taken off the list.
        if (owed.isNotEmpty()) tearDownPushTransport(only = owed)
    }

    /** For an account that is being replaced: the new one must not go on with the same transport. Also when
     *  the old server was told, because a push that was already queued may name no account.
     *  False when a route is neither cut nor written down as owed. */
    suspend fun cutReplacedTransport(): Boolean {
        val before = state.first()
        val owed = mutableSetOf<String>()
        // Whatever the server confirmed last: the answer that would have said so may never have arrived.
        if (before.unifiedPushEndpoint != null) {
            runCatching { UnifiedPushRegistrar.unregister(context, keepDistributor = true) }.onFailure {
                android.util.Log.e(TAG, "Could not drop the UnifiedPush endpoint", it)
                owed += UNIFIED_PUSH_TRANSPORT
            }
        }
        if (!ChannelTeardown.run(context, TEARDOWN_TIMEOUT_MS)) owed += CHANNEL_TRANSPORT
        return owed.isEmpty() || org.kysecurity.mail.security.SecurityWipe.oweTransports(context, owed)
    }

    /** [pushVerdict] for a push that just arrived by [route] and names device [named], while an account is being
     *  replaced ([PushSyncCoordinator.replacing]) or not. */
    internal fun pushVerdict(route: String, named: String?, replacing: Boolean): PushVerdict = pushVerdict(
        route = route,
        named = named,
        ours = securePairingStore.pairing.value?.deviceId,
        paired = isPairedNow() && securePairingStore.unfinishedLeaving() == null && !replacing,
        routeOwed = route in org.kysecurity.mail.security.SecurityWipe.transportsOwed(context),
        accountLeft = org.kysecurity.mail.security.SecurityWipe.accountLeft(context),
    )

    /** Nothing may be destroyed before this. A wipe goes on without it: it has its own mark. */
    private suspend fun leavingRecorded(keepContacts: Boolean): Boolean {
        purgeStepObserverForTest?.invoke("leaving")
        val owner = if (keepContacts) unrecordedContactsOwner() else null
        return securePairingStore.markLeaving(keepContacts, owner) || org.kysecurity.mail.security.SecurityWipe.wipeInterrupted(context)
    }

    /** What the pairing screen shows of the old account: senders, subjects, times. True when all of it is gone. */
    private suspend fun clearPushState(): Boolean = runCatching {
        // Again after the purge ended the session: a pull in flight could post until then.
        context.getSystemService(android.app.NotificationManager::class.java)?.cancelAll()
        inMemoryHistory.value = emptyList()
        editPlain { prefs ->
            prefs.remove(KEY_LAST_SYNC_AT)
            prefs.remove(KEY_REGISTERED_DEVICE)
            prefs.remove(KEY_LAST_PUSH_AT)
            prefs.remove(KEY_SYNC_ERROR)
            prefs.remove(KEY_DELIVERY_MODE)
            prefs.remove(KEY_PULL_ENDPOINT)
            prefs.remove(KEY_PULL_CURSOR)
            prefs.remove(KEY_PULL_CURSOR_SUB)
            prefs.remove(KEY_TRANSPORT)
        }
        editSecure { _, editor -> SECURE_PUSH_KEYS.forEach { editor.remove(it) } }
    }.onFailure { android.util.Log.e(TAG, "Could not clear the push state", it) }.isSuccess

    private suspend fun clearPairingHeld(keepContacts: Boolean, stillDelivering: Set<String>): List<String> {
        if (!leavingRecorded(keepContacts)) return listOf("pairing")
        // Before anything goes: from here on a push has to prove whose it is.
        if (!org.kysecurity.mail.security.SecurityWipe.markAccountLeft(context)) return listOf("pushTransport")
        val residue = purgeAccountScopedData(keepContacts)
        // Before the pairing goes, which is the last sign of whose data was left: from here on no
        // account can be paired until a wipe has finished, whatever the caller does with the result
        // and even if the process dies first. If that can't be written down, the unpair stays
        // unfinished: no account is paired before the next start has tried again.
        if (residue.isNotEmpty() && !org.kysecurity.mail.security.SecurityWipe.markOwed(context)) {
            android.util.Log.e(TAG, "Could not record the owed wipe; the pairing stays")
            return residue + "wipeMarker"
        }
        // Before the pairing goes, for the same reason. The account's data is gone by now either way.
        if (stillDelivering.isNotEmpty()) purgeStepObserverForTest?.invoke("pushTransport")
        if (stillDelivering.isNotEmpty() && !org.kysecurity.mail.security.SecurityWipe.oweTransports(context, stillDelivering)) {
            android.util.Log.e(TAG, "Could not record that $stillDelivering still deliver; the unpair stays unfinished")
            return residue + "pushTransport"
        }
        // The pairing and its mark LAST, in one commit, after everything else. While something is left
        // the mark is on disk, so the next start finishes this and nothing is paired before.
        purgeStepObserverForTest?.invoke("pushState")
        if (!clearPushState()) return residue + "pushState"
        purgeStepObserverForTest?.invoke("pairing")
        if (!securePairingStore.clearPairing()) return residue + "pairing"
        purgeStepObserverForTest?.invoke("pairingGone")
        return residue
    }

    /** Best-effort deregister then unconditional clear; SecurityWipe passes a pre-captured pairing.
     *
     *  Returns [clearPairing]'s residue as well as the network result. Dropping it here was the
     *  hole: pairing proof is gone either way, so the next [PushSyncCoordinator.attemptPairing]
     *  sees no existing pairing, skips its replacement purge, and the new account inherits
     *  whatever survived. No table carries a subscriber column, so survivors are readable by
     *  whoever pairs next -- the caller must escalate a non-empty residue to a full wipe. */
    suspend fun unpairDevice(
        deregisterClient: DeregisterClient,
        pairing: PairingData? = pairingForAuthenticatedCall(),
        keepContacts: Boolean = false,
        /** The server removed this device itself, so there is nobody to tell and nothing it still sends. */
        serverRemovedIt: Boolean = false,
        /** Once this unpair is written down, before anything is deleted. */
        begun: suspend () -> Unit = {},
    ): UnpairOutcome {
        // Before the server is told: if this phone can't save anything, all of it stays usable.
        if (!leavingRecorded(keepContacts)) return UnpairOutcome.NotStarted
        begun()
        purgeStepObserverForTest?.invoke("deregister")
        val networkResult = if (serverRemovedIt) {
            DeregisterResult.Success
        } else if (pairing != null) {
            deregisterClient.deregister(pairing)
        } else {
            DeregisterResult.Error("Device is not paired")
        }
        val residue = leave(keepContacts, tearDownPushTransport())
        PullScheduler.cancelPeriodic(context)
        return UnpairOutcome(networkResult, residue)
    }

    /** Severs the delivery channel itself, or [only] these routes of it; returns those that can still
     *  deliver. Not called from [PushSyncCoordinator]'s replacement path. */
    private suspend fun tearDownPushTransport(only: Set<String>? = null): Set<String> {
        purgeStepObserverForTest?.invoke("transport")
        runCatching {
            context.getSystemService(android.app.NotificationManager::class.java)?.cancelAll()
        }
        val stillDelivering = mutableSetOf<String>()
        if (only == null || UNIFIED_PUSH_TRANSPORT in only) {
            // Unregister before deleting the connector's state, or the device stays subscribed. It needs
            // no server: from here on the library drops what the distributor still sends.
            runCatching { UnifiedPushRegistrar.unregister(context) }.onFailure {
                android.util.Log.e(TAG, "Could not unregister from UnifiedPush", it)
                stillDelivering += UNIFIED_PUSH_TRANSPORT
            }
            // Holds the WebPush ECDH private key and auth secret.
            runCatching { context.deleteDatabase("unifiedpush-connector") }
            // UnifiedPush.unregister keeps the distributor selection on purpose so a later re-register
            // reuses it; after an unpair that record should not outlive the pairing.
            runCatching { context.deleteSharedPreferences("unifiedpush.connector") }
        }
        // Whatever this channel's own transport keeps. On a Firebase build that is the messaging
        // token and the installation Fid; on the Firebase-free one there is nothing left to do.
        if (only == null || CHANNEL_TRANSPORT in only) {
            // Also when the account came by UnifiedPush last: Google may hold a push from before that.
            if (!ChannelTeardown.run(context, TEARDOWN_TIMEOUT_MS)) stillDelivering += CHANNEL_TRANSPORT
        }
        return stillDelivering
    }

    /** Persist the authoritative delivery mode and (derived or server-provided) pull endpoint. */
    override suspend fun updateDelivery(mode: DeliveryMode, pullEndpoint: String?) {
        editPlain { prefs ->
            prefs[KEY_DELIVERY_MODE] = mode.wire
            if (pullEndpoint.isNullOrBlank()) prefs.remove(KEY_PULL_ENDPOINT) else prefs[KEY_PULL_ENDPOINT] = pullEndpoint
        }
    }

    /** Persist the transport the server confirmed for the last successful registration. */
    override suspend fun updateTransport(transport: PushTransport?) {
        editPlain { prefs ->
            if (transport == null) prefs.remove(KEY_TRANSPORT) else prefs[KEY_TRANSPORT] = transport.wire
        }
    }

    /** Persisted so pairing and resyncs can send them; they only ever arrive via onNewEndpoint. Null clears. */
    override suspend fun updateUnifiedPushRegistration(endpoint: String?, p256dh: String?, auth: String?) {
        editSecure { _, editor -> editor.putUnifiedPush(endpoint, p256dh, auth) }
    }

    private fun SharedPreferences.Editor.putUnifiedPush(endpoint: String?, p256dh: String?, auth: String?) {
        if (endpoint.isNullOrBlank()) remove(KEY_UNIFIEDPUSH_ENDPOINT) else putString(KEY_UNIFIEDPUSH_ENDPOINT, endpoint)
        if (p256dh.isNullOrBlank()) remove(KEY_UNIFIEDPUSH_P256DH) else putString(KEY_UNIFIEDPUSH_P256DH, p256dh)
        if (auth.isNullOrBlank()) remove(KEY_UNIFIEDPUSH_AUTH) else putString(KEY_UNIFIEDPUSH_AUTH, auth)
    }

    override suspend fun storeUnifiedPushEndpoint(
        endpoint: String?,
        p256dh: String?,
        auth: String?,
        generation: Long,
    ): Boolean {
        var stored = false
        // Checked inside the write: a purge or wipe advances the generation before its own
        // clear, so this either lands before that clear or sees the session already over.
        editSecure { _, editor ->
            if (org.kysecurity.mail.ProcessState.isCurrent(generation)) {
                editor.putUnifiedPush(endpoint, p256dh, auth)
                stored = true
            }
        }
        return stored
    }

    /** The durable pull cursor for [subscriberId], scoped so a new subscriber starts clean. */
    override suspend fun pullCursor(subscriberId: String): Long {
        migrated()
        return pullCursorValue.get(subscriberId) ?: 0L
    }

    /** Advance the cursor to max(existing, [cursor]); resets when the subscriber changes. */
    override suspend fun advancePullCursor(subscriberId: String, cursor: Long) {
        migrated()
        pullCursorValue.update(subscriberId) { current -> maxOf(current ?: 0L, cursor) }
    }

    override suspend fun updateSyncState(lastSyncAtEpochMs: Long?, syncError: String?) {
        editPlain { prefs ->
            if (lastSyncAtEpochMs == null) prefs.remove(KEY_LAST_SYNC_AT) else prefs[KEY_LAST_SYNC_AT] = lastSyncAtEpochMs
            if (syncError.isNullOrBlank()) prefs.remove(KEY_SYNC_ERROR) else prefs[KEY_SYNC_ERROR] = syncError
        }
    }

    override suspend fun markRegistered(deviceId: String?) {
        editPlain { prefs ->
            if (deviceId == null) prefs.remove(KEY_REGISTERED_DEVICE) else prefs[KEY_REGISTERED_DEVICE] = deviceId
        }
    }

    override suspend fun markPushReceived(nowEpochMs: Long, generation: Long?) {
        editPlain { prefs ->
            // Inside the write, as in [appendPayload].
            if (generation == null || org.kysecurity.mail.ProcessState.isCurrent(generation)) prefs[KEY_LAST_PUSH_AT] = nowEpochMs
        }
    }

    override suspend fun appendPayload(payload: PushPayload, generation: Long?): Boolean {
        // An overdue confirmation says nothing against the mail: it is kept, and hidden until then.
        if (access.value.pause.let { it != null && it != PauseReason.OUTAGE }) return false
        // Checked inside the write, as storeUnifiedPushEndpoint does: the purge advances the
        // generation before its own history clear, so this lands before that clear or not at all.
        fun ended() = generation != null && !org.kysecurity.mail.ProcessState.isCurrent(generation)
        if (hostileLocationSettings.isEnabled()) {
            var isNew = false
            inMemoryHistory.update { current ->
                if (ended()) return@update current.also { isNew = false }
                isNew = current.none { it.messageId == payload.messageId }
                (listOf(payload) + current).distinctBy { it.messageId }.take(HISTORY_LIMIT)
            }
            return isNew
        }
        var isNew = false
        editSecure { values, editor ->
            if (ended()) return@editSecure
            val current = decodeHistory(values[KEY_HISTORY_JSON])
            isNew = current.none { it.messageId == payload.messageId }
            val updated = (listOf(payload) + current)
                .distinctBy { it.messageId }
                .take(HISTORY_LIMIT)
            editor.putString(KEY_HISTORY_JSON, json.encodeToString(updated))
        }
        return isNew
    }

    /** Drops the stored history; for turning Hostile Location Protection on. */
    suspend fun clearStoredHistory() {
        editSecure { _, editor -> editor.remove(KEY_HISTORY_JSON) }
    }

    private fun toState(
        prefs: Preferences,
        secure: Map<String, String>,
        pairing: PairingData?,
        volatileHistory: List<PushPayload>,
    ): PushState {
        val history = if (hostileLocationSettings.isEnabled()) volatileHistory else decodeHistory(secure[KEY_HISTORY_JSON])
        val pullEndpoint = prefs[KEY_PULL_ENDPOINT]
            ?: pairing?.serverUrl?.let { resolvePullEndpoint(it, null) }
        return PushState(
            pairing = pairing,
            lastTokenSyncAtEpochMs = prefs[KEY_LAST_SYNC_AT],
            lastPushReceivedAtEpochMs = prefs[KEY_LAST_PUSH_AT],
            syncError = prefs[KEY_SYNC_ERROR],
            registeredDeviceId = prefs[KEY_REGISTERED_DEVICE],
            history = history,
            latestPayload = history.firstOrNull(),
            deliveryMode = DeliveryMode.fromWire(prefs[KEY_DELIVERY_MODE]),
            pullEndpoint = pullEndpoint,
            transport = PushTransport.fromWire(prefs[KEY_TRANSPORT]),
            unifiedPushEndpoint = secure[KEY_UNIFIEDPUSH_ENDPOINT],
            unifiedPushP256dh = secure[KEY_UNIFIEDPUSH_P256DH],
            unifiedPushAuth = secure[KEY_UNIFIEDPUSH_AUTH],
        )
    }

    private fun decodeHistory(value: String?): List<PushPayload> {
        if (value.isNullOrBlank()) return emptyList()
        return runCatching { json.decodeFromString<List<PushPayload>>(value) }
            .onFailure { android.util.Log.w(TAG, "Dropping unreadable push history", it) }
            .getOrDefault(emptyList())
    }
}

data class PushState(
    val pairing: PairingData?,
    val lastTokenSyncAtEpochMs: Long?,
    val syncError: String?,
    /** When a push last reached this device over its transport; the heartbeat's quiet clock. */
    val lastPushReceivedAtEpochMs: Long? = null,
    val latestPayload: PushPayload?,
    val history: List<PushPayload>,
    val deliveryMode: DeliveryMode = DeliveryMode.PUSH,
    val pullEndpoint: String? = null,
    val transport: PushTransport? = null,
    /** The distributor's current endpoint, stored on arrival, paired or not. Known, not
     *  necessarily registered: [transport] says what the server has. */
    val unifiedPushEndpoint: String? = null,
    val unifiedPushP256dh: String? = null,
    val unifiedPushAuth: String? = null,
    /** The device whose push address the server took at the last attempt; see [PushStore.markRegistered]. */
    val registeredDeviceId: String? = null,
) {
    /** The browser sign-in stores a pairing before the server has a push address for it, unlike every other way
     *  to pair. [lastTokenSyncAtEpochMs] can't tell: a pull writes it too. */
    val registrationOwed: Boolean get() = pairedWithHosted && pairing?.deviceId != registeredDeviceId

    val pairedWithHosted: Boolean
        get() = pairing?.deviceId != null && pairingUrl(pairing.serverUrl)?.isHostedMail() == true

    fun unifiedPushCredential(): PushRegistrationCredential? =
        unifiedPushEndpoint?.takeIf { it.isNotBlank() }?.let {
            PushRegistrationCredential(it, PushTransport.UNIFIED_PUSH, unifiedPushP256dh, unifiedPushAuth)
        }
}
