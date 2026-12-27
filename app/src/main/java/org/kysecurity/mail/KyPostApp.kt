package org.kysecurity.mail

import android.app.Application
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.kysecurity.mail.contacts.ContactsRuntime
import org.kysecurity.mail.contacts.device.DeviceContactsRuntime
import org.kysecurity.mail.push.PushNotificationDispatcher
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.security.AppLockManager
import org.kysecurity.mail.security.AppLockSettings
import org.kysecurity.mail.security.SecurityRuntime
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.WipeResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/** Re-reads the delivery mode on every foreground and kicks a pull in "App Pull" mode. */
class KyPostApp : Application(), DefaultLifecycleObserver {

    internal val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super<Application>.onCreate()
        installStrictModeInDebug()
        PushNotificationDispatcher.ensureChannel(this)

        appScope.launch {
            // Warm the security graph on IO: building it is a Keystore round trip plus a Tink load.
            // Not while a wipe is owed: that comes first and needs none.
            if (!SecurityWipe.wipeOwed(this@KyPostApp)) {
                runCatching { SecurityRuntime.graph(this@KyPostApp) }
                    .onFailure { android.util.Log.e("KyPostApp", "Failed to warm the security graph", it) }
            }

            // Encrypted lock state gone while the tripwire says one existed: destroy the local database.
            val verdict = runCatching { SecurityWipe.enforceTripwire(this@KyPostApp) }
                .onFailure { android.util.Log.e("KyPostApp", "Startup tripwire check failed", it) }
                .getOrElse { WipeResult.Incomplete(listOf("startupTripwireCheck")) }
            // Off the main thread, before any screen opens: the screens wait for the verdict and read
            // the pairing as they open. Not after a wipe: it has already removed all of it.
            if (verdict == null) {
                runCatching { org.kysecurity.mail.contacts.device.DeviceContactAccountManager(this@KyPostApp).finishRemoval() }
                    .onFailure { android.util.Log.e("KyPostApp", "Could not finish removing the contacts account", it) }
                runCatching { PushRuntime.graph(this@KyPostApp).repository.finishLeaving() }
                    .onFailure { android.util.Log.e("KyPostApp", "Could not finish an unpair", it) }
            }
            // Again: an unpair that couldn't be finished owes a wipe, and no store may be opened then.
            val open = verdict == null && !SecurityWipe.wipeOwed(this@KyPostApp)
            // Here, or the first screen builds it on the main thread: its key takes a Keystore round trip. Not
            // before the unpair above, which deletes the file as long as nobody has it open.
            if (open) {
                runCatching { org.kysecurity.mail.data.DataRuntime.graph(this@KyPostApp) }
                    .onFailure { android.util.Log.e("KyPostApp", "Could not prepare the database", it) }
            }
            // Android rebuilds screens from what they saved before the process ended, a draft included.
            if (!open ||
                runCatching { PushRuntime.graph(this@KyPostApp).repository.keepsNoAccount() }.getOrDefault(false)
            ) {
                org.kysecurity.mail.security.RemovedAccountCover.closeRestored()
            }
            SecurityWipe.startupVerdict.complete(verdict)
            if (!open) return@launch

            // Also the first look at the start: [onStart] came before the verdict then.
            launch { SecurityRuntime.graph(this@KyPostApp).appLockManager.locked.collect {
                    if (!it) {
                        askIfRemoved()
                        registerIfOwed()
                    }
                }
            }

            // Not before the screens: it needs the network, and nothing is paired until it is through.
            if (SecurityWipe.transportsOwed(this@KyPostApp).isNotEmpty()) {
                runCatching { PushRuntime.graph(this@KyPostApp).syncCoordinator.registerPairedAccount() }
                    .onFailure { android.util.Log.e("KyPostApp", "Could not cut off an old account's notifications", it) }
            }

            runCatching { DeviceContactsRuntime.graph(this@KyPostApp).bootstrapIfEnabled() }
                .onFailure { android.util.Log.e("KyPostApp", "Failed to bootstrap device contacts", it) }
        }

        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
    }

    /** The lock, or null while a wipe is owed or the start has not settled: nothing is open then, so there is
     *  nothing to lock, and the graph would open the stores before that is decided. Also null when the Keystore
     *  can't be read; [org.kysecurity.mail.security.LockedActivity] shows nothing then. */
    private fun lockIfOpen(): AppLockManager? {
        if (!SecurityWipe.startupVerdict.isCompleted || SecurityWipe.wipeOwed(this)) return null
        return runCatching { SecurityRuntime.graph(this).appLockManager }
            .onFailure { android.util.Log.e("KyPostApp", "The app lock can't be read", it) }.getOrNull()
    }

    override fun onStart(owner: LifecycleOwner) {
        // Nothing below runs while locked, mid-wipe, or before the verdict: these are credentialed syncs.
        val lock = lockIfOpen() ?: return
        applyLockGrace(lock)

        if (lock.isLockedNow()) return

        val access = runCatching { PushRuntime.graph(this).access }.getOrNull()
        if (access?.isPaused == true) return access.recheckAsync()

        runCatching { PushRuntime.graph(this).pullCoordinator.pullNowAsync() }
            .onFailure { android.util.Log.e("KyPostApp", "Failed to pull", it) }
        askIfRemoved()
        registerIfOwed()
        runCatching { ContactsRuntime.graph(this).coordinator.syncNowAsync() }
            .onFailure { android.util.Log.e("KyPostApp", "Failed to sync contacts (relay)", it) }
        runCatching { DeviceContactsRuntime.graph(this).coordinator.syncNowAsync() }
            .onFailure { android.util.Log.e("KyPostApp", "Failed to sync contacts (device)", it) }
    }

    private fun askIfRemoved() = whileOpen("Could not ask whether this phone was removed") {
        PushRuntime.graph(this@KyPostApp).access.recheckOnReturn()
    }

    private fun registerIfOwed() = whileOpen("Could not register for notifications") {
        val graph = PushRuntime.graph(this@KyPostApp)
        if (!graph.access.isPaused) graph.syncCoordinator.registerIfOwed()
    }

    /** While the app is in front and open only, like the syncs in [onStart]. */
    private fun whileOpen(failure: String, ask: suspend () -> Unit) {
        appScope.launch {
            if (!ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return@launch
            if (lockIfOpen()?.isLockedNow() != false) return@launch
            runCatching { ask() }.onFailure { android.util.Log.e("KyPostApp", failure, it) }
        }
    }

    /** Monotonic. Zero means "foreground, or the grace window is already resolved". */
    private var backgroundedAtElapsedMs: Long = 0L

    /** Fires [AppLockSettings.graceMillis] after the app backgrounds; see [onStop]. */
    private val lockHandler = Handler(Looper.getMainLooper())
    private val engageLock = Runnable {
        backgroundedAtElapsedMs = 0L
        // Resolve the deadline instead of locking unconditionally: foregrounding or a successful
        // unlock may have cancelled it while this already-queued callback was waiting.
        lockIfOpen()?.isLockedNow()
    }

    /** Locking is deferred by [AppLockSettings.graceMillis] so a file-picker trip cannot lock. */
    override fun onStop(owner: LifecycleOwner) {
        val lock = lockIfOpen() ?: return
        runCatching { PushRuntime.graph(this).access.onLeft() }
            .onFailure { android.util.Log.e("KyPostApp", "Could not note that the app was left", it) }
        val grace = AppLockSettings(this).graceMillis()
        if (grace <= 0L) {
            lockHandler.removeCallbacks(engageLock)
            lock.lockNow()
            backgroundedAtElapsedMs = 0L
            return
        }
        backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
        // The Handler runs on uptimeMillis, which stops in deep sleep; scheduleLock uses elapsedRealtime.
        lock.scheduleLock(backgroundedAtElapsedMs + grace)
        lockHandler.removeCallbacks(engageLock)
        lockHandler.postDelayed(engageLock, grace)
    }

    /** Re-checks the elapsed time itself: a Handler callback dies with the process, and Doze delays it. */
    private fun applyLockGrace(appLockManager: AppLockManager) {
        lockHandler.removeCallbacks(engageLock)
        val backgroundedAt = backgroundedAtElapsedMs
        backgroundedAtElapsedMs = 0L
        if (backgroundedAt == 0L) {
            appLockManager.cancelScheduledLock()
            return
        }
        // elapsedRealtime, not wall clock: a wall-clock window is defeated by changing the device
        // date, exactly as AppLockState.lockoutUntilElapsedMs already documents.
        val away = SystemClock.elapsedRealtime() - backgroundedAt
        if (away >= AppLockSettings(this).graceMillis()) {
            appLockManager.lockNow()
        } else {
            appLockManager.cancelScheduledLock()
        }
    }

    /** Debug only, and log-only rather than penaltyDeath.
     *
     *  This app opens Keystore-backed EncryptedSharedPreferences in a dozen places and is careful
     *  to keep every one off the main thread — carefully enough that the comments say so, and not
     *  carefully enough that they all did. A reviewer found the exceptions by reading. This finds
     *  the next one. `penaltyLog`, because a hard failure on a device the user is holding is a
     *  worse outcome than the jank it is reporting. */
    private fun installStrictModeInDebug() {
        if (!BuildConfig.DEBUG) return
        android.os.StrictMode.setThreadPolicy(
            android.os.StrictMode.ThreadPolicy.Builder()
                .detectDiskReads()
                .detectDiskWrites()
                .detectNetwork()
                .penaltyLog()
                .build(),
        )
    }

    /** [level] is load-bearing: TRIM_MEMORY_UI_HIDDEN fires on every picker trip, not real pressure. */
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        // Only a held key: clearing nothing would still cancel an unlock the user is answering.
        val session = org.kysecurity.mail.pgp.EnrollmentSession
        if (level >= TRIM_MEMORY_RUNNING_LOW && session.isHeld()) session.clear()
    }
}
