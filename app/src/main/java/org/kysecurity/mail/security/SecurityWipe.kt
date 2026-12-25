package org.kysecurity.mail.security

import android.content.Context
import android.provider.ContactsContract
import org.kysecurity.mail.InMemoryPlaintext
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.contacts.device.DeviceContactAccountManager
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.push.PushRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.mail.contacts.contactsDataStore
import org.kysecurity.mail.mail.mailSyncDataStore
import org.kysecurity.mail.push.pushDataStore
import java.io.File
import java.io.IOException

/** Every preferences DataStore, by file name. Each is cleared through DataStore before its file
 *  goes: see [org.kysecurity.mail.clearAndDelete]. */
private fun dataStores(context: Context) = mapOf(
    "push_state" to context.pushDataStore,
    "contacts_state" to context.contactsDataStore,
    "mail_sync_state" to context.mailSyncDataStore,
)

/** Retained because a later step still needs them: ordering, the wipe marker and the ledger.
 *  These are retained by the MID-wipe sweep only; [PREFS_NAMES_RETAINED_FINAL] is what actually
 *  outlives the wipe. */
private val PREFS_NAMES_RETAINED = setOf(
    "app_lock_secure",
    "app_lock_tripwire",
    "org.kysecurity.mail.wipe_state",
    "unifiedpush.connector",
    DownloadedAttachmentLedger.PREFS_NAME,
    CryptoPolicySettings.PREFS_NAME,
)

/** Plaintext mail metadata, no credentials; shared by the full wipe and the HLP enable path. */
private val METADATA_PREFS_NAMES = listOf(
    org.kysecurity.mail.KeywordSettings.PREFS_NAME,
    org.kysecurity.mail.mail.InviteAnswers.PREFS_NAME,
)

/** Listed in [PREFS_NAMES_RETAINED]: the wipe's own progress marker must outlive the wipe's own
 *  deletions, or an interruption erases the evidence that a wipe was ever started. */
private const val WIPE_STATE_PREFS = "org.kysecurity.mail.wipe_state"
private const val KEY_WIPE_IN_PROGRESS = "wipe_in_progress"
private const val KEY_WIPE_ATTEMPTS = "wipe_attempts"

/** See [SecurityWipe.transportsOwed]. */
private const val KEY_TRANSPORTS_OWED = "transports_owed"

/** The files that may outlive the wipe, and the ONLY ones: destruction that is still owed, and
 *  the posture the wipe re-asserts.
 *
 *  All four are PLAIN prefs, which is what makes retaining them free — none holds a secret,
 *  none is account-scoped, and none needs the master key the final step destroys.
 *
 *  [DownloadedAttachmentLedger] is not optional and is the trap here. It is the only record of
 *  decrypted mail that escaped the sandbox into shared Downloads; [DownloadedAttachmentLedger
 *  .deleteAll] deliberately keeps the file when the provider refused a row, so a later wipe can
 *  retry it. Sweeping it away makes that plaintext permanently unreachable while the wipe reports
 *  Complete — a worse outcome than the surviving key this whole step exists to remove.
 *  `WipeResurrectionTest.wipe_completesButReportsAttachmentsItCouldNotRemove` is the guard.
 *
 *  [HostileLocationSettings] holds one boolean and its MAC, written back by
 *  `restoreHostileLocationProtection` below. Without it here this sweep deleted that restore,
 *  and the posture read ENABLED afterwards only because a missing marker fails towards
 *  tampering — a permanent false alarm standing in for the flag.
 *  `WipeResurrectionTest.wipe_persistsTheRestoredHostileLocationFlag` is the guard.
 *
 *  [CryptoPolicySettings] is one boolean the user chose to tighten; a wipe must not loosen it. */
private val PREFS_NAMES_RETAINED_FINAL = setOf(
    WIPE_STATE_PREFS,
    DownloadedAttachmentLedger.PREFS_NAME,
    HostileLocationSettings.PREFS_NAME,
    CryptoPolicySettings.PREFS_NAME,
)

/** Set when the wipe gives up. Must NOT clear [KEY_WIPE_IN_PROGRESS]; that marker outlives it. */
private const val KEY_WIPE_ABANDONED = "wipe_abandoned"

/** See [SecurityWipe.accountLeft]. */
private const val KEY_ACCOUNT_LEFT = "account_left"

/** The step names of the abandoned wipe, so the permanent state can name what was left behind on
 *  every later launch rather than only on the run that gave up. */
private const val KEY_WIPE_FAILED_STEPS = "wipe_failed_steps"

/** How many saved attachments the sweep could not remove from shared Downloads. Reported to the
 *  user once and then acknowledged; it is NOT a failed step — see the sweep's call site. */
private const val KEY_STRANDED_DOWNLOADS = "stranded_downloads"

/** Captured at wipe start: the sweep deletes the flag's own file, so a resume reads it here. */
private const val KEY_HOSTILE_LOCATION_WAS_ENABLED = "hostile_location_was_enabled"

/** An [EraseReason], kept for a start that has to go on with the wipe. */
private const val KEY_WIPE_REASON = "wipe_reason"

/** For each thing outside the app's own storage. None may hold up the others or the reset. */
private const val OUTSIDE_TIMEOUT_MS = 2_000L

/** Android ends the process within a second. Alive after this, the reset did not happen. */
private const val RESET_TIMEOUT_MS = 10_000L

/** Enough to ride out a transient failure, few enough that a permanent one gets reported. */
private const val MAX_WIPE_RESUMES = 3

/** Short: a hostile network must not be able to hold the wipe open. */
private const val FCM_TEARDOWN_TIMEOUT_MS = 3_000L

/** Scoped to local destruction; the server deregister is logged, not reported here. */
sealed class WipeResult {
    object Complete : WipeResult()

    /** `willRetry = false` is terminal: gated screens stay blocked until a reinstall. */
    data class Incomplete(
        val failedSteps: List<String>,
        val willRetry: Boolean = true,
    ) : WipeResult()
}

/** Why this phone is erased; the erase screen says it. */
enum class EraseReason { ACCOUNT_REMOVED, WRONG_PINS, OTHER }

/** Must never report [WipeResult.Complete] unless every step really ran. */
object SecurityWipe {
    private const val TAG = "SecurityWipe"

    /** Called before each step. What it throws stops the wipe there, as the end of the process would. */
    @androidx.annotation.VisibleForTesting
    @Volatile
    internal var stepObserverForTest: ((String) -> Unit)? = null

    /** Two entry points reach a wipe — [enforceTripwire] at startup and the failed-attempt
     *  threshold in [AppLockManager] — and the screens that raise the second (UnlockActivity,
     *  MfaApprovalActivity) sit outside [LockedActivity]'s startup gate. Concurrently, the two
     *  double-counted [KEY_WIPE_ATTEMPTS] against one episode and raced each other's
     *  `deleteSharedPreferences`, which reports a file the OTHER run already deleted as a failed
     *  step: a clean wipe reported to the user as incomplete, having burnt two of three resumes. */
    private val wipeGate = kotlinx.coroutines.sync.Mutex()

    /** Erases this app from the phone. Android does it ([PhoneReset.clear]): it ends the process and deletes the
     *  app's files and Keystore keys, so nothing that still runs here can write them again. Before that comes what
     *  lies outside. The mark is among the files, so a stop at any point leaves it, and the next start begins
     *  again; the key goes first, so what a power cut in the middle of the reset might leave can't be read.
     *
     *  Only if Android refuses, or three starts ended before the reset, the app erases by hand ([runWipe]).
     *  This process then ends too. So in production it never returns; the result is for tests.
     *
     *  [NonCancellable]: a half-finished wipe is worse than either outcome.
     *  [webViewMayBeLoaded] is false only from [enforceTripwire]: every screen waits on
     *  [startupVerdict], so nothing can have loaded WebView in this process yet. */
    suspend fun wipeAndResetApp(
        context: Context,
        reason: EraseReason = EraseReason.OTHER,
        webViewMayBeLoaded: Boolean = true,
    ): WipeResult = withContext(Dispatchers.IO + NonCancellable) {
        wipeGate.withLock {
            val appContext = context.applicationContext
            // Before anything else, as in the account purge: outgoing-session work reads as stale.
            org.kysecurity.mail.ProcessState.advanceGeneration()
            // Captured before destruction and restored after a wipe by hand; it must not downgrade posture.
            val currentlyEnabled = runCatching { HostileLocationSettings(appContext).isEnabled() }
                .onFailure { android.util.Log.e(TAG, "Could not read the protection flag before wiping", it) }
                .getOrDefault(false)
            // Makes an interrupted wipe resumable; commit(), before anything is destroyed.
            val hostileLocationWasEnabled = markWipeInProgress(appContext, currentlyEnabled, reason)
            runCatching { EraseScreen.replaceScreens(appContext) }
                .onFailure { android.util.Log.e(TAG, "Could not close the screens", it) }
            if (wipeAttempts(appContext) <= MAX_WIPE_RESUMES) resetPhone(appContext)

            // Still here. Mail work stays suspended for the WHOLE wipe, not just the database step: a task
            // submitted after that step builds a fresh [org.kysecurity.mail.mail.MailGraph], and building one
            // builds a [DataRuntime] graph, which recreates on disk the database this routine has just deleted.
            android.util.Log.e(TAG, "Android did not reset the app; erasing by hand")
            org.kysecurity.mail.MailBackgroundExecutor.quiesce()
            val result = try {
                runWipe(appContext, webViewMayBeLoaded, hostileLocationWasEnabled)
            } finally {
                // Graphs from before still hold the deleted files' contents and the key set whose master key is
                // gone. Before resume, or mail work in between uses them and creates the database again.
                try {
                    AppRestart.invalidateGraphs()
                } finally {
                    org.kysecurity.mail.MailBackgroundExecutor.resume()
                }
            }
            EraseScreen.awaitRead()
            PhoneReset.endProcess(appContext)
            result
        }
    }

    /** What Android's reset leaves alone, then the reset. Returns only if that did not happen. */
    private suspend fun resetPhone(appContext: Context) {
        stepObserverForTest?.invoke("outside")
        // The server has removed the device itself: there is nobody to tell. And with the key gone, an earlier
        // start came past this.
        val tellServer = eraseReason(appContext) != EraseReason.ACCOUNT_REMOVED && masterKeyExists()
        val account = if (!tellServer) null else limited("pairing") {
            val repository = PushRuntime.graph(appContext).repository
            repository.pairingForAuthenticatedCall() to repository.currentTlsPin()
        }
        listOf(
            outside.async { limited("contacts") { removePhoneContacts(appContext) } },
            outside.async {
                // Too slow: names the recorded ones until the sweep, which goes on, knows better.
                limited("downloads") { sweepDownloads(appContext).also { EraseScreen.filesLeft.value = it } }
                    ?: DownloadedAttachmentLedger.recordedCount(appContext).let { EraseScreen.filesLeft.compareAndSet(0, it) }
            },
            outside.async { limited("unifiedPush") { org.kysecurity.mail.push.UnifiedPushRegistrar.unregister(appContext) } },
        ).forEach { it.await() }

        stepObserverForTest?.invoke("key")
        limited("key") { check(deleteKeystoreKey(ENCRYPTED_PREFS_MASTER_KEY_ALIAS)) { "it is still there" } }

        stepObserverForTest?.invoke("network")
        listOf(
            outside.async { org.kysecurity.mail.push.ChannelTeardown.run(appContext, FCM_TEARDOWN_TIMEOUT_MS) },
            outside.async {
                limited("server", org.kysecurity.mail.push.PushGraph.DEREGISTER_CALL_TIMEOUT_MS) {
                    deregisterForWipe(account?.first, account?.second) { client, pairing -> client.deregister(pairing) }
                        ?.let { android.util.Log.i(TAG, "Told the server: $it") }
                }
            },
        ).forEach { it.await() }

        EraseScreen.awaitRead()
        stepObserverForTest?.invoke("reset")
        val accepted = runCatching { PhoneReset.clear(appContext) }
            .onFailure { android.util.Log.e(TAG, "Android refused the reset", it) }
            .getOrDefault(false)
        if (accepted) delay(RESET_TIMEOUT_MS)
    }

    /** Not a child of the wipe: a call into another app can't be cancelled, only left behind. */
    private val outside = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + Dispatchers.IO)

    /** Null when [work] failed or took too long. It may still go on, until the process ends. */
    private suspend fun <T> limited(name: String, ms: Long = OUTSIDE_TIMEOUT_MS, work: suspend () -> T): T? {
        val running = outside.async {
            runCatching { work() }.onFailure { android.util.Log.e(TAG, "Before the reset, failed: $name", it) }.getOrNull()
        }
        return withTimeoutOrNull(ms) { running.await() }
            ?: null.also { if (!running.isCompleted) android.util.Log.e(TAG, "Before the reset, too slow: $name") }
    }

    private fun masterKeyExists(): Boolean = runCatching {
        java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(ENCRYPTED_PREFS_MASTER_KEY_ALIAS)
    }.getOrDefault(false)

    /** The account first: with it Android deletes its contacts, also when that takes longer than this process has. */
    private fun removePhoneContacts(appContext: Context) {
        val accounts = DeviceContactAccountManager(appContext)
        if (accounts.accountExists()) {
            accounts.oweRemoval()
            check(accounts.removeAccountBlocking()) { "the contacts account is still there" }
        }
        deleteSyncedDeviceContactRows(appContext)
    }

    /** How many saved attachments are left in shared Downloads, where only the user can delete them.
     *
     *  The count on the throwing path is the ledger's own size, read BEFORE the sweep. A placeholder list's
     *  `.size` was reported to the user as a fact, on the one screen whose purpose is telling them the truth
     *  about what survived, when the ledger might hold two hundred. */
    private fun sweepDownloads(appContext: Context): Int {
        val recordedBeforeSweep = DownloadedAttachmentLedger.recordedCount(appContext)
        val stranded = runCatching { DownloadedAttachmentLedger.deleteAll(appContext).size }
            .onFailure { android.util.Log.e(TAG, "Downloads sweep threw", it) }
            .getOrElse { maxOf(recordedBeforeSweep, 1) }
        if (stranded > 0) android.util.Log.e(TAG, "$stranded saved attachment(s) stay in shared Downloads")
        return stranded
    }

    private suspend fun runWipe(
        appContext: Context,
        webViewMayBeLoaded: Boolean,
        hostileLocationWasEnabled: Boolean,
    ): WipeResult {
        val failed = mutableListOf<String>()

        /** Records the failure in [failed]; no step below may catch its own exceptions. */
        suspend fun step(name: String, body: suspend () -> Unit) {
            runCatching { body() }.onFailure {
                failed += name
                android.util.Log.e(TAG, "Wipe step failed: $name", it)
            }
        }

        // Captured before sharedPrefs deletes the credential the deregister authenticates with.
        val pairingForDeregister = runCatching { PushRuntime.graph(appContext).repository.pairingForAuthenticatedCall() }
            .onFailure { android.util.Log.w(TAG, "Could not read the pairing before wiping; deregister will be skipped", it) }
            .getOrNull()

        // The pin too: cleared state reads NeverPaired, which would send this request unpinned.
        val pinForDeregister = runCatching { PushRuntime.graph(appContext).repository.currentTlsPin() }
            .onFailure { android.util.Log.w(TAG, "Could not read the TLS pin before wiping", it) }
            .getOrNull()

        // ORDER IS THE POINT: local plaintext first, network last. A force-stop must lose nothing.
        step("inMemoryPlaintext") {
            val unclearedHolders = InMemoryPlaintext.clearAll()
            if (unclearedHolders.isNotEmpty()) {
                throw IOException("Process-scoped plaintext holders failed to clear: $unclearedHolders")
            }
        }
        step("database") { closeAndDeleteDatabase(appContext) }
        step("datastores") {
            // Checked, like every other step.
            // Through DataStore, not just the file: the process survives the relaunch.
            // Per store: one that fails must not stop the others from being cleared.
            val undeleted = dataStores(appContext).filterNot { (name, store) ->
                runCatching { org.kysecurity.mail.clearAndDelete(appContext, name, store) }
                    .onFailure { android.util.Log.e(TAG, "Failed to clear datastore $name", it) }
                    .getOrDefault(false)
            }.keys
            if (undeleted.isNotEmpty()) {
                throw IOException("Failed to delete datastores: $undeleted")
            }
        }

        // Local push teardown BEFORE the network call; the connector DB holds the WebPush key.
        step("cancelNotifications") {
            // A mail notification posted while unlocked keeps sender and subject in the shade after
            // the wipe, readable with no forensics at all.
            appContext.getSystemService(android.app.NotificationManager::class.java)?.cancelAll()
        }
        // UNREGISTER FIRST, THEN DELETE THE CONNECTOR'S STATE — reversed, the unregister has no
        // registration records left to unsubscribe with and the device stays subscribed.
        step("unifiedPushUnregister") { org.kysecurity.mail.push.UnifiedPushRegistrar.unregister(appContext) }
        step("unifiedPushDatabase") {
            // Lives in our sandbox but is not ours to name elsewhere. Holds the WebPush ECDH
            // private key and auth secret.
            appContext.deleteDatabase("unifiedpush-connector")
            check(!appContext.getDatabasePath("unifiedpush-connector").exists()) { "the UnifiedPush store survived" }
        }
        step("unifiedPushPrefs") {
            // `UnifiedPush.unregister` keeps the distributor selection; nothing else removes it.
            if (!appContext.deleteSharedPreferences("unifiedpush.connector")) {
                // Absent is the normal case (UnifiedPush was never selected); only a file that is
                // there and will not go is a failure.
                val file = File(File(appContext.dataDir, "shared_prefs"), "unifiedpush.connector.xml")
                if (file.exists()) throw IOException("Failed to delete unifiedpush.connector preferences")
            }
        }
        // NOT a `step`, deliberately. These rows live in shared storage, in a provider this app
        // does not own; a row it can never delete would otherwise fail this wipe on every resume
        // until MAX_WIPE_RESUMES bricked the app permanently, over a file the user can remove
        // themselves in ten seconds. Reported instead — see [WipeResult.Complete]'s scope.
        val strandedDownloads = sweepDownloads(appContext)
        EraseScreen.filesLeft.value = strandedDownloads
        if (strandedDownloads > 0) {
            // Persisted too: this process ends, and nobody may have seen the erase screen. Same shape as
            // `credentialResetsPending`, and in the retained prefs file so it outlives the sweep.
            recordStrandedDownloads(appContext, strandedDownloads)
        }
        // Before the sharedPrefs sweep: creating the store would recreate its file and keyset.
        step("enrollmentTeardown") {
            // A named step, so a surviving key lands in the incomplete-wipe list.
            val leftBehind = org.kysecurity.mail.pgp.EnrollmentTeardown.destroy(appContext)
            check(leftBehind.isEmpty()) { "enrollment teardown left $leftBehind" }
        }
        // The sweep removes the sealed blob but not the Keystore alias.
        step("biometricUnlockVault") {
            val leftBehind = BiometricUnlockVault(appContext).destroy()
            check(leftBehind.isEmpty()) { "biometric unlock vault left $leftBehind" }
        }
        // Same for the MFA gate key: a Keystore entry outliving a wipe must be reported.
        step("hostedMailKey") { org.kysecurity.mail.hosted.MailVault.forget() }
        step("authGateKey") {
            val leftBehind = AuthGateKey.destroy()
            check(leftBehind.isEmpty()) { "auth gate key left $leftBehind" }
        }
        // An encrypted database is only as destroyed as its key. Runs AFTER `database`.
        step("databaseKey") {
            val leftBehind = DatabaseKey.destroy(appContext)
            check(leftBehind.isEmpty()) { "database key left $leftBehind" }
        }
        step("pullWorker") { org.kysecurity.mail.push.PullScheduler.cancelPeriodic(appContext) }
        step("deviceContactWorker") { org.kysecurity.mail.contacts.device.DeviceContactSyncScheduler.cancelPeriodic(appContext) }

        // BEFORE the sharedPrefs sweep: clearPairing() writes, and would recreate the files.
        step("clearPairingState") {
            val residue = PushRuntime.graph(appContext).repository.clearPairing(routesDealtWith = true)
            check(residue.isEmpty()) { "account-scoped purge left $residue" }
        }

        // After the connector teardown above, which needs `unifiedpush.connector` to still hold the
        // distributor selection that `UnifiedPush.unregister` reads.
        step("sharedPrefs") { deleteAllSharedPrefs(appContext) }
        step("webViewState") { clearWebViewState(appContext, webViewMayBeLoaded) }
        step("deviceContactRows") { deleteSyncedDeviceContactRows(appContext) }
        // Removing the account is what makes CP2 hard-delete the raw contacts under it.
        step("deviceContactAccount") {
            val accounts = DeviceContactAccountManager(appContext)
            if (accounts.accountExists() && !accounts.removeAccountBlocking()) {
                throw IOException("Could not remove the contacts sync account; its raw contacts remain")
            }
        }

        step("appLock") {
            // Reports rather than merely resets: the tripwire's durable half is a Keystore alias,
            // and an alias outliving a wipe is exactly what the incomplete result exists to name.
            val leftBehind = AppLockStore(appContext).resetReportingLeftovers()
            check(leftBehind.isEmpty()) { "app lock teardown left $leftBehind" }
        }

        // AFTER `appLock`, which is the last thing that can still need to evaluate the verifier.
        // The peppers are useless once the hash and the wrapped secret are gone, but "useless" is
        // not "absent": two aliases named `kypost_*` surviving in the Keymaster blob store are a
        // durable, attributable record that this app was installed and a PIN was configured, on a
        // device this routine has just told the user is clean.
        step("credentialPeppers") {
            val leftBehind = listOfNotNull(
                "deleteCredentialPepper".takeIf { !KeystoreCredentialPepper.destroy() },
                "deletePinPepper".takeIf { !KeystorePinPepper.destroy() },
            )
            check(leftBehind.isEmpty()) { "credential peppers left $leftBehind" }
        }

        // Re-assert the posture the deletions erased. After `sharedPrefs`, which would delete it
        // again — and the LAST sweep, `androidxMasterKey`, keeps the file it writes here only
        // because [PREFS_NAMES_RETAINED_FINAL] names it.
        if (hostileLocationWasEnabled) {
            step("restoreHostileLocationProtection") { HostileLocationSettings(appContext).setEnabled(true) }
        }

        // Everything below touches the network; nothing below it destroys local data.

        // NOT a `step`, for the same reason the downloads sweep above is not one and the deregister
        // call below is not either: it needs a reachable push service, and nothing the user can do
        // makes one appear. As a step it failed the wipe on every resume of an offline device until
        // MAX_WIPE_RESUMES marked it abandoned, at which point LockedActivity blocks the app for
        // good — bricking the client because the network was down during a wipe. The local half of
        // the token is already gone with the sandbox; what survives is a server-side subscription,
        // which is exactly what the deregister below reports rather than fails on.
        //
        // What the teardown actually is depends on the channel — see ChannelPush. On the
        // Firebase-free build it is a no-op that completes instantly, so this whole branch is
        // free there rather than skipped.
        val fcmTornDown = org.kysecurity.mail.push.ChannelTeardown.run(appContext, FCM_TEARDOWN_TIMEOUT_MS)
        if (!fcmTornDown) {
            android.util.Log.e(
                TAG,
                "Local wipe finished but FCM teardown did not complete within ${FCM_TEARDOWN_TIMEOUT_MS}ms; " +
                    "this device may stay subscribed and linkable until it is removed server-side",
            )
        }

        // Network LAST, bounded by the client's own callTimeout; not folded into `failed`.
        val deregistered = runCatching {
            deregisterForWipe(pairingForDeregister, pinForDeregister) { client, pairing ->
                // Residue is deliberately ignored here: this IS the wipe, and purgeAccountScopedData
                // already logs survivors. Escalating would recurse back into wipeAndResetApp.
                PushRuntime.graph(appContext).repository.unpairDevice(client, pairing).deregister
            }
        }.getOrElse { org.kysecurity.mail.push.DeregisterResult.Error(it.message ?: "deregister threw") }
        if (deregistered is org.kysecurity.mail.push.DeregisterResult.Error) {
            android.util.Log.e(
                TAG,
                "Local wipe finished but server deregistration failed (${deregistered.message}); " +
                    "the relay may keep pushing to this device until it is removed server-side",
            )
        }

        // Firebase would still deliver: the erased account's senders and subjects would reach the next one. Not a
        // failed wipe, see above, but nothing that comes this way is used before it is cut. A wipe that stops
        // before this line is resumed and comes here again.
        if (!fcmTornDown) {
            step("pushTransportMark") {
                check(oweTransports(appContext, setOf(org.kysecurity.mail.push.CHANNEL_TRANSPORT))) { "could not save it" }
            }
        }

        // ABSOLUTELY LAST, and it is a `step` because a survivor is exactly what an incomplete
        // wipe exists to name.
        //
        // Every EncryptedSharedPreferences file in this app -- the pairing store, the app-lock
        // store, the database passphrase, the enrollment vault -- is sealed under ONE
        // AndroidKeyStore alias. Deleting those FILES while the key that opens them stays in the
        // Keymaster blob store leaves a recovered blob decryptable: the same argument
        // `credentialPeppers` already makes, applied to the key that actually opens something.
        //
        // WHY LAST, and not next to `credentialPeppers`: the deregister above ends in
        // clearPairing(), which WRITES to an encrypted store. That write recreates both the file
        // and this alias, so destroying it any earlier is undone by the network phase on every
        // wipe that reaches the relay. The sweep here removes whatever came back.
        step("androidxMasterKey") {
            deleteAllSharedPrefs(appContext, retained = PREFS_NAMES_RETAINED_FINAL)
            check(deleteKeystoreKey(ENCRYPTED_PREFS_MASTER_KEY_ALIAS)) {
                "the androidx security master key survived the wipe"
            }
        }

        if (failed.isEmpty() && !clearWipeMarker(appContext)) failed += "wipeMarker"
        return if (failed.isEmpty()) {
            WipeResult.Complete
        } else {
            android.util.Log.e(TAG, "WIPE INCOMPLETE — failed steps: $failed")
            // Past the ceiling, stop auto-retrying — the marker and failed steps must persist.
            val givingUp = wipeAttempts(appContext) >= MAX_WIPE_RESUMES
            if (givingUp) {
                android.util.Log.e(TAG, "Wipe failed $MAX_WIPE_RESUMES times; giving up on resuming it")
            }
            recordFailedSteps(appContext, failed, abandoned = givingUp)
            WipeResult.Incomplete(failed, willRetry = !givingUp)
        }
    }

    /** Null when nothing was paired: nothing to deregister, so a missing pin is no refusal. An
     *  unpair that escalates to a wipe lands here, having sent its own deregister and cleared the
     *  pin with the pairing; reporting "no TLS pin" then blamed the unpair for a skipped call. */
    internal suspend fun deregisterForWipe(
        pairing: org.kysecurity.mail.push.PairingData?,
        pin: org.kysecurity.mail.push.TlsPin?,
        send: suspend (org.kysecurity.mail.push.DeregisterClient, org.kysecurity.mail.push.PairingData) ->
            org.kysecurity.mail.push.DeregisterResult,
    ): org.kysecurity.mail.push.DeregisterResult? {
        if (pairing == null) return null
        // Fail closed: no captured pin is TlsPinState.Lost, which must not be downgraded.
        val client = pinnedDeregisterClient(pin) ?: return org.kysecurity.mail.push.DeregisterResult.Error(
            "no TLS pin was captured before the wipe; refusing to send the device secret unpinned",
        )
        return send(client, pairing)
    }

    /** Bound to a pin captured before deletion, since the state a factory would read is gone. */
    internal fun pinnedDeregisterClient(
        pin: org.kysecurity.mail.push.TlsPin?,
    ): org.kysecurity.mail.push.DeregisterClient? {
        if (pin == null) return null
        return org.kysecurity.mail.push.DeregisterClient(
            callFactory = org.kysecurity.mail.pairingHttpClient(
                posture = org.kysecurity.mail.PinPosture.Pinned(host = pin.host, spkiSha256 = pin.spkiSha256),
                callTimeoutMillis = org.kysecurity.mail.push.PushGraph.DEREGISTER_CALL_TIMEOUT_MS,
            ),
        )
    }

    /** Whether a previously started wipe never reached the end — see [wipeAndResetApp]. */
    fun wipeInterrupted(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_WIPE_IN_PROGRESS, false)

    /** Owes this device a wipe that has not started: an unpair left data behind. The next start runs
     *  it ([enforceTripwire]), and no account is paired before that. False when that is not on disk. */
    fun markOwed(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        val editor = prefs.edit().putBoolean(KEY_WIPE_IN_PROGRESS, true)
        // A new episode: the last one's attempts must not count against it.
        if (!prefs.getBoolean(KEY_WIPE_IN_PROGRESS, false)) editor.putInt(KEY_WIPE_ATTEMPTS, 0)
        // Also when it is set already: that may be only in memory, from a commit that failed.
        return editor.commit()
    }

    /** The server removed this phone: owes the wipe, and says why, in ONE write, before anything else is written
     *  or deleted. So a stop at any point after it leaves a wipe that the next start runs. False when that is not
     *  on disk; then nothing has begun, and what was there before still counts. */
    fun beginRemoval(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        val owed = prefs.getBoolean(KEY_WIPE_IN_PROGRESS, false)
        val reason = prefs.getString(KEY_WIPE_REASON, null)
        val editor = prefs.edit().putBoolean(KEY_WIPE_IN_PROGRESS, true).putString(KEY_WIPE_REASON, EraseReason.ACCOUNT_REMOVED.name)
        if (!owed) editor.putInt(KEY_WIPE_ATTEMPTS, 0)
        if (editor.commit()) return true
        // A failed commit stays in memory and would be written with the next one.
        prefs.edit().putString(KEY_WIPE_REASON, reason).apply { if (!owed) remove(KEY_WIPE_IN_PROGRESS) }.commit()
        return false
    }

    fun eraseReason(context: Context): EraseReason =
        context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .getString(KEY_WIPE_REASON, null)?.let { name -> EraseReason.entries.firstOrNull { it.name == name } } ?: EraseReason.OTHER

    /** The routes by which an account that is gone may still be delivered to this phone. Nobody is kept from
     *  pairing for them, since some phones never reach Google again; but nothing that comes by one is used
     *  ([org.kysecurity.mail.push.pushVerdict]), and cutting it is tried at each start and before each pairing.
     *  In this file because it outlives both sweeps of a wipe. */
    fun transportsOwed(context: Context): Set<String> =
        context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_TRANSPORTS_OWED, emptySet()).orEmpty().toSet()

    /** False when that is not on disk. */
    fun oweTransports(context: Context, add: Set<String>): Boolean =
        saveTransportsOwed(context, transportsOwed(context) + add)

    /** [name] can deliver nothing any more. If this can't be saved, the next start cuts it again. */
    fun transportCut(context: Context, name: String) {
        val owed = transportsOwed(context)
        if (name in owed) saveTransportsOwed(context, owed - name)
    }

    private fun saveTransportsOwed(context: Context, owed: Set<String>): Boolean =
        context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE).edit()
            .apply { if (owed.isEmpty()) remove(KEY_TRANSPORTS_OWED) else putStringSet(KEY_TRANSPORTS_OWED, owed) }
            .commit()

    /** Whether another pairing has been on this phone. Never taken back, and a wipe keeps it: Google may hold a
     *  push of that account for weeks. An install that left an account before this existed doesn't know it. */
    fun accountLeft(context: Context): Boolean =
        context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ACCOUNT_LEFT, false)

    /** False when that is not on disk. */
    fun markAccountLeft(context: Context): Boolean =
        context.applicationContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ACCOUNT_LEFT, true).commit()

    private fun wipeAttempts(appContext: Context): Int =
        appContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE).getInt(KEY_WIPE_ATTEMPTS, 0)

    /** The terminal state, or null while the wipe is still resumable — the two mean opposites. */
    fun abandonedWipe(context: Context): WipeResult.Incomplete? {
        val prefs = context.applicationContext
            .getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_WIPE_ABANDONED, false)) return null
        val steps = prefs.getStringSet(KEY_WIPE_FAILED_STEPS, emptySet()).orEmpty().sorted()
        return WipeResult.Incomplete(steps, willRetry = false)
    }

    /** Refuse-everything check for non-Activity entry points; two booleans, no graph or Keystore. True from the
     *  first write of a wipe until every step of it is done, also after it gave up. */
    fun wipeOwed(context: Context): Boolean = wipeInterrupted(context) || abandonedWipe(context) != null

    /** For work that starts without a screen. Waits until the start has settled, which may first finish an erase,
     *  and is false while one is still owed. Ask before building any graph: that alone creates the stores and
     *  keys again that the erase deletes. */
    suspend fun awaitOpen(context: Context): Boolean {
        startupVerdict.await()
        return !wipeOwed(context)
    }

    /** For a wipe that is owed while the app runs, because it could not begin or stopped on an error. Waits for one
     *  that is under way. */
    suspend fun finishOwed(context: Context) {
        startupVerdict.await()
        wipeGate.withLock { }
        if (wipeInterrupted(context) && abandonedWipe(context) == null) wipeAndResetApp(context)
    }

    /** How many saved attachments the last wipe could not remove from shared Downloads; zero when
     *  there is nothing to report. Survives the wipe's own sweep — see [PREFS_NAMES_RETAINED]. */
    fun strandedDownloadsPending(context: Context): Int =
        context.applicationContext
            .getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .getInt(KEY_STRANDED_DOWNLOADS, 0)

    fun acknowledgeStrandedDownloads(context: Context) {
        context.applicationContext
            .getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .edit().remove(KEY_STRANDED_DOWNLOADS).commit()
    }

    /** The high-water mark across resumes, NOT a running total.
     *
     *  [DownloadedAttachmentLedger.deleteAll] keeps every row it could not delete, so each sweep
     *  reports the whole surviving set rather than only what it newly failed on — summing would
     *  count the same file once per resume. The previous comment here claimed accumulation over
     *  code that has always taken a maximum; the code was right. commit(), like every write here. */
    private fun recordStrandedDownloads(appContext: Context, count: Int) {
        val prefs = appContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        prefs.edit().putInt(KEY_STRANDED_DOWNLOADS, maxOf(prefs.getInt(KEY_STRANDED_DOWNLOADS, 0), count)).commit()
    }

    /** commit(): the process may be killed at any point during a wipe. */
    private fun recordFailedSteps(appContext: Context, failed: List<String>, abandoned: Boolean) {
        appContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
            .edit()
            .putStringSet(KEY_WIPE_FAILED_STEPS, failed.toSet())
            .putBoolean(KEY_WIPE_ABANDONED, abandoned)
            .commit()
    }

    /** Returns the posture the first run observed, sticky across resumes. */
    private fun markWipeInProgress(appContext: Context, hostileLocationEnabled: Boolean, reason: EraseReason): Boolean {
        val prefs = appContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        val alreadyRecorded = prefs.getBoolean(KEY_HOSTILE_LOCATION_WAS_ENABLED, false)
        val posture = hostileLocationEnabled || alreadyRecorded
        // The attempt counter belongs to one wipe episode, not to the install.
        val resuming = prefs.getBoolean(KEY_WIPE_IN_PROGRESS, false) &&
            !prefs.getBoolean(KEY_WIPE_ABANDONED, false)
        val attempts = if (resuming) prefs.getInt(KEY_WIPE_ATTEMPTS, 0) + 1 else 1
        prefs.edit()
            .putBoolean(KEY_WIPE_IN_PROGRESS, true)
            .putBoolean(KEY_HOSTILE_LOCATION_WAS_ENABLED, posture)
            .putInt(KEY_WIPE_ATTEMPTS, attempts)
            .putBoolean(KEY_WIPE_ABANDONED, false)
            // Here too: the pairing's file goes even when the push graph can't be opened.
            .putBoolean(KEY_ACCOUNT_LEFT, true)
            // A wipe that goes on keeps the reason it began with.
            .apply { if (reason != EraseReason.OTHER || !resuming) putString(KEY_WIPE_REASON, reason.name) }
            .commit()
        return posture
    }

    /** Keeps [KEY_WIPE_ATTEMPTS]: clear() would reset the budget and unbound the ceiling. */
    private fun clearWipeMarker(appContext: Context): Boolean {
        val prefs = appContext.getSharedPreferences(WIPE_STATE_PREFS, Context.MODE_PRIVATE)
        val posture = prefs.getBoolean(KEY_HOSTILE_LOCATION_WAS_ENABLED, false)
        val cleared = prefs.edit()
            .remove(KEY_WIPE_IN_PROGRESS)
            .remove(KEY_HOSTILE_LOCATION_WAS_ENABLED)
            // Only ever reached from the clean-run branch, which is the one place these may go:
            // they record that destruction is still owed.
            .remove(KEY_WIPE_ABANDONED)
            .remove(KEY_WIPE_FAILED_STEPS)
            .remove(KEY_WIPE_REASON)
            .commit()
        // Still on disk, so the next start wipes. In memory too, or an account paired until then would go with it.
        if (!cleared) {
            prefs.edit().putBoolean(KEY_WIPE_IN_PROGRESS, true).putBoolean(KEY_HOSTILE_LOCATION_WAS_ENABLED, posture).commit()
        }
        return cleared
    }

    /** Drops [DataRuntime] too; shared with the Hostile Location Protection enable path. */
    suspend fun closeAndDeleteDatabase(context: Context) = withContext(Dispatchers.IO + NonCancellable) {
        val appContext = context.applicationContext

        // ORDER MATTERS: quiesce first, then take() — invalidate()+graph() would close a new DB.
        // The suspension covers the delete as well as the close, or a task submitted in between
        // writes to the database this is erasing. Re-entrant: [runWipe] already holds one.
        val settled = org.kysecurity.mail.MailBackgroundExecutor.quiesce()
        try {
            val doomed = DataRuntime.takeGraph()
            runCatching { doomed?.database?.close() }
                .onFailure { android.util.Log.e(TAG, "Failed to close the database before deleting it", it) }
            val deleted = appContext.deleteDatabase(org.kysecurity.mail.data.DATABASE_NAME)
            // Reported, not merely logged: a false return means the file is still there.
            if (!deleted && appContext.getDatabasePath(org.kysecurity.mail.data.DATABASE_NAME).exists()) {
                throw IOException(
                    "${org.kysecurity.mail.data.DATABASE_NAME} still exists after deletion" +
                        if (!settled) " (mail work did not quiesce first)" else "",
                )
            }
        } finally {
            org.kysecurity.mail.MailBackgroundExecutor.resume()
        }
    }

    /** Removes metadata written before Hostile Location Protection was turned on. */
    suspend fun deletePlaintextMetadataStores(context: Context) = withContext(Dispatchers.IO + NonCancellable) {
        val appContext = context.applicationContext
        dataStores(appContext).forEach { (name, store) ->
            runCatching { org.kysecurity.mail.clearAndDelete(appContext, name, store) }
                .onFailure { android.util.Log.e(TAG, "Failed to delete datastore $name", it) }
        }
        // History is in the encrypted push store now, which this would otherwise keep.
        runCatching { PushRuntime.graph(appContext).repository.clearStoredHistory() }
            .onFailure { android.util.Log.e(TAG, "Failed to clear push history", it) }
        METADATA_PREFS_NAMES.forEach { name ->
            runCatching { appContext.deleteSharedPreferences(name) }
                .onFailure { android.util.Log.e(TAG, "Failed to delete prefs $name", it) }
        }
    }

    /** Throws on the first failure so [wipeAndResetApp] records the step as failed. */
    private fun deleteAllSharedPrefs(appContext: Context, retained: Set<String> = PREFS_NAMES_RETAINED) {
        val dir = File(appContext.dataDir, "shared_prefs")
        // Null means the directory could not be enumerated, which is not "nothing here".
        val files = dir.listFiles { file -> file.name.endsWith(".xml") }
            ?: if (dir.exists()) throw IOException("Could not enumerate $dir") else emptyArray()
        val names = files
            .map { it.name.removeSuffix(".xml") }
            .filterNot { it in retained }
        val undeleted = names.filterNot { appContext.deleteSharedPreferences(it) }
        if (undeleted.isNotEmpty()) {
            throw IOException("Failed to delete shared preferences: $undeleted")
        }
    }

    /** Nothing is caught: failures must reach `failed`. WebView statics must run on Main. */
    private suspend fun clearWebViewState(appContext: Context, webViewMayBeLoaded: Boolean) {
        val clearLiveWebView: (suspend () -> Unit)? = if (webViewMayBeLoaded) {
            {
                withContext(Dispatchers.Main) {
                    android.webkit.WebStorage.getInstance().deleteAllData()
                    android.webkit.CookieManager.getInstance().removeAllCookies(null)
                    android.webkit.CookieManager.getInstance().flush()
                }
            }
        } else {
            null
        }
        clearWebViewProfile(File(appContext.dataDir, "app_webview"), clearLiveWebView)

        // Logged rather than thrown: files are still being created underneath in a live process.
        listOf(appContext.cacheDir, appContext.codeCacheDir).forEach { dir ->
            dir.listFiles().orEmpty().forEach { child ->
                if (!child.deleteRecursively()) {
                    android.util.Log.w(TAG, "Could not fully delete cache entry ${child.name}")
                }
            }
        }
    }

    /** Clears a live WebView through its statics, then deletes [profile], which holds the
     *  host-level record.
     *
     *  On a cold start pass null. The statics load Chromium, which recreates [profile] under the
     *  delete, so a resumed wipe failed this step on every launch: each launch re-ran the whole
     *  wipe and erased whatever pairing had been made since. With nothing loaded, the directory
     *  is all of WebView's state. Its delete reports false, not throws. */
    internal suspend fun clearWebViewProfile(profile: File, clearLiveWebView: (suspend () -> Unit)?) {
        clearLiveWebView?.invoke()
        if (profile.exists() && !profile.deleteRecursively()) {
            throw IOException("Failed to delete the WebView profile directory")
        }
    }

    /** CALLER_IS_SYNCADAPTER makes the delete immediate; these rows live outside the sandbox. */
    private fun deleteSyncedDeviceContactRows(context: Context) {
        // Via DeviceContactPurge: building a graph here would rebuild the deleted database.
        val deleted = org.kysecurity.mail.contacts.device.DeviceContactPurge.deleteSyncedRows(context)
        // Negative means the rows could not be reached; zero is legitimate, not assumed.
        if (deleted < 0) {
            throw IOException("Contacts provider refused to delete this app's raw contacts")
        }
    }

    /** Fires when the encrypted app-lock file is empty while the marker says a lock was set. */
    suspend fun enforceTripwire(context: Context): WipeResult? {
        val appContext = context.applicationContext

        // Resume first: the interrupted run may have deleted the state tripwireBroken() reads.
        abandonedWipe(appContext)?.let {
            android.util.Log.e(TAG, "Previous wipe was abandoned with steps still failing: ${it.failedSteps}")
            return it
        }

        if (wipeInterrupted(appContext)) {
            android.util.Log.e(TAG, "Previous wipe did not complete; resuming")
            return wipeAndResetApp(appContext, eraseReason(appContext), webViewMayBeLoaded = false)
        }

        // Tri-state. `null` is "the encrypted store would not open", which is NOT "the PIN hash is
        // gone" — the store is opened through [openEncryptedPrefs], which now refuses to reset
        // anything it cannot prove is destroyed. Wiping on it turned a transient AndroidKeyStore
        // fault into the loss of every message on the device. [LockedActivity] blocks instead.
        val broken = AppLockStore(appContext).tripwireBroken()
        lockStoreUnreadable = broken == null
        return when (broken) {
            false -> null
            true -> {
                android.util.Log.e(TAG, "App-lock state vanished while a lock was configured; wiping")
                wipeAndResetApp(appContext, webViewMayBeLoaded = false)
            }
            null -> {
                android.util.Log.e(TAG, "App-lock store is unreadable; refusing to wipe on an unproven tripwire")
                null
            }
        }
    }

    /** A gate: Application.onCreate cannot promise to run before the launcher Activity.
     *
     *  `private set` and reassigned by nothing in production: `KyPostApp` completes this one
     *  instance, once. The setter exists only for [reopenStartupVerdictForTest], because the
     *  screens that wait on the gate — `UnlockActivity`, `MfaApprovalActivity` — reach that branch
     *  only while it is open, and by the time any test runs the app process has already closed it. */
    @Volatile
    var startupVerdict: kotlinx.coroutines.CompletableDeferred<WipeResult?> =
        kotlinx.coroutines.CompletableDeferred()
        private set

    /** Reopens the startup gate so a test can drive the awaiting-verdict path. `internal`, so it
     *  cannot be reached from outside this module, and a caller that leaves the gate open hangs
     *  only itself — every waiter is scoped to the screen that opened it. */
    @androidx.annotation.VisibleForTesting
    internal fun reopenStartupVerdictForTest() {
        startupVerdict = kotlinx.coroutines.CompletableDeferred()
    }

    /** Set by [enforceTripwire] when the app-lock store could not be opened, so [LockedActivity]
     *  can block without paying for the check itself.
     *
     *  Deliberately a cached boolean rather than a probe at each screen: opening the store is a
     *  Tink keyset load, an AndroidKeyStore round trip and an XML parse, and asking in every
     *  `onCreate` put all three on the main thread on the way into every screen in the app. It is
     *  answered once, on IO, by the routine that already had to ask. */
    @Volatile
    var lockStoreUnreadable: Boolean = false
        private set
}
