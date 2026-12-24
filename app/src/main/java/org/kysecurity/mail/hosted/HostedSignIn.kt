package org.kysecurity.mail.hosted

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.net.toUri
import androidx.lifecycle.lifecycleScope
import androidx.room.withTransaction
import java.security.MessageDigest
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.KyPostApp
import org.kysecurity.mail.MainActivity
import org.kysecurity.mail.ProcessScopedState
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.contacts.ContactsRuntime
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.HostedBook
import org.kysecurity.mail.push.*
import org.kysecurity.mail.security.AppLockOffer
import org.kysecurity.mail.security.LockedActivity
import org.kysecurity.mail.showThemed
import org.kysecurity.mail.signon.KyIdentitySignOnClient
import org.kysecurity.mail.signon.SignOnConfigResult

/** The sign-in that waits for the browser, and its answer while the app is locked. In memory only. */
internal class PendingSignIn {
    private var flow: MailHandoff? = null
    private var answer: String? = null

    @Synchronized
    fun begin(next: MailHandoff) {
        end()
        flow = next
    }

    @Synchronized
    fun end() {
        flow?.clear()
        flow = null
        answer = null
    }

    /** False, keeping nothing, unless [raw] answers the sign-in that is waiting. */
    @Synchronized
    fun keep(raw: String): Boolean {
        if (flow?.matches(raw) != true) return false
        answer = raw
        return true
    }

    @Synchronized
    fun hasAnswer(): Boolean = answer != null

    /** The sign-in and its answer, once: [raw], or without one what [keep] took. */
    @Synchronized
    fun take(raw: String): Pair<MailHandoff, String>? {
        val current = flow ?: return null
        val given = raw.ifEmpty { answer } ?: return null
        if (!current.matches(given)) return null
        flow = null
        answer = null
        return current to given
    }
}

internal object HostedSignIn : ProcessScopedState {
    private val pending = PendingSignIn()
    private val handler = Handler(Looper.getMainLooper())
    private val expiry = Runnable { pending.end() }

    init { ProcessState.register(this) }

    override fun resetForNewSession() = pending.end()

    private val browsers = mapOf(
        "com.android.chrome" to "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
        "org.mozilla.firefox" to "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
    )

    private fun browser(context: Context): String? {
        val pm = context.packageManager
        return browsers.keys.firstOrNull { name ->
            val service = Intent("android.support.customtabs.action.CustomTabsService").setPackage(name)
            if (pm.resolveService(service, 0) == null) return@firstOrNull false
            val info = pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
            val signatures = info?.apkContentsSigners.orEmpty()
            signatures.isNotEmpty() && signatures.all {
                MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { b -> "%02X".format(b) } == browsers[name]
            }
        }
    }

    fun begin(activity: LockedActivity) {
        val origin = if (BuildConfig.APPLICATION_ID.endsWith(".staging")) "https://mail.staging.krotri.app" else BuildConfig.HOSTED_SERVER
        if (origin.isEmpty()) return
        val domain = origin.toUri().host ?: return
        val state = activity.getSystemService(DomainVerificationManager::class.java)
            .getDomainVerificationUserState(activity.packageName)
        if (state?.isLinkHandlingAllowed != true || state.hostToStateMap[domain] != DomainVerificationUserState.DOMAIN_STATE_VERIFIED) {
            Toast.makeText(activity, R.string.book_link_required, Toast.LENGTH_LONG).show()
            return
        }
        val issuer = if (domain == "mail.staging.krotri.app") "https://id.staging.krotri.app" else "https://id.krotri.app"
        activity.lifecycleScope.launch {
            var flow: MailHandoff? = null
            try {
                val target = browser(activity) ?: run {
                    Toast.makeText(activity, R.string.book_browser, Toast.LENGTH_LONG).show()
                    return@launch
                }
                val calls = pinnedPairingCallFactory(activity)
                val config = (KyIdentitySignOnClient(calls).config(origin) as SignOnConfigResult.Ready).config
                require(config.issuerUrl.trimEnd('/') == issuer && config.clientId.isNotBlank())
                flow = MailHandoff(origin, issuer, config.clientId, ProcessState.generation())
                val url = flow.authorize(HostedTransport(calls, origin).post("/api/auth/native/oidc/start", flow.start()))
                check(ProcessState.isCurrent(flow.session) && activity.hasWindowFocus())
                waitFor(flow)
                // No FLAG_ACTIVITY_NO_HISTORY: it closes the tab when the user leaves to approve the
                // sign-in in Auth, which killed every push-approved sign-in.
                val tab = Intent(Intent.ACTION_VIEW, url.toUri()).setPackage(target)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtras(Bundle().apply { putBinder("android.support.customtabs.extra.SESSION", null) })
                activity.startActivity(tab)
            } catch (e: CancellationException) {
                flow?.clear()
                throw e
            } catch (e: Exception) {
                flow?.clear()
                Toast.makeText(activity, signInFailure(activity, e), Toast.LENGTH_LONG).show()
            }
        }
    }

    @androidx.annotation.VisibleForTesting
    internal fun waitFor(flow: MailHandoff) {
        pending.begin(flow)
        handler.removeCallbacks(expiry)
        handler.postDelayed(expiry, 18 * 60_000L)
    }

    fun claim(raw: String): Pair<MailHandoff, String>? =
        pending.take(raw)?.also { handler.removeCallbacks(expiry) }

    /** The app is locked: [raw] waits for the unlock, no longer than the sign-in itself. */
    fun keep(raw: String) = pending.keep(raw)

    /** Where the unlock goes on to when an answer is waiting. */
    fun intentToGoOn(context: Context): Intent? = if (!pending.hasAnswer()) null else
        Intent(context, HostedCallbackActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
}

/** The phone is connected to another account, or still belongs to it after a reconnect. */
internal class OtherAccountException : IllegalStateException("Another account is on this phone")

/** [count] contacts are still here that are not known to be [account]'s; 0 when only groups or unsent changes are. */
internal class HeldContactsException(val account: ReconnectExpectation, val count: Int) :
    IllegalStateException("Contacts of another account are on this phone")

/** An unfinished erase is the one thing that keeps an account out, and only a restart ends it: say that. */
internal fun signInFailure(context: Context, e: Exception): String = when {
    PushRuntime.graph(context).repository.eraseUnfinished() -> context.getString(R.string.push_pairing_blocked_wipe)
    e is OtherAccountException -> context.getString(R.string.hosted_signin_other_account)
    else -> (e as? PairingNotSavedException)?.message ?: context.getString(R.string.book_signin_failed)
}

/** A verified HTTPS callback is still an untrusted Intent. Only a live matching flow may proceed. */
class HostedCallbackActivity : LockedActivity() {
    override val openWhilePaused = true

    override fun onLockedOut() {
        HostedSignIn.keep(intent.dataString.orEmpty())
    }

    /** Opened by the unlock, which left no other screen of the app behind this one. */
    private var alone = false

    override fun onCreateUnlocked(savedInstanceState: Bundle?) {
        val raw = intent.dataString.orEmpty()
        intent = Intent()
        alone = raw.isEmpty()
        val (flow, answer) = HostedSignIn.claim(raw) ?: return leave()
        lifecycleScope.launch {
            try {
                HostedCompletion.complete(this@HostedCallbackActivity, flow, answer, pinnedPairingCallFactory(this@HostedCallbackActivity),
                    { isLocked() }) { pair, scope, secret ->
                    MailVault.wrap(this@HostedCallbackActivity, pair.subscriberId, requireNotNull(pair.deviceId), scope.encode(), secret)
                }
                openApp(InboxActivity::class.java)
            } catch (e: CancellationException) {
                throw e
            } catch (e: HeldContactsException) {
                offerToRemoveContacts(e, flow.session)
            } catch (e: Exception) {
                Toast.makeText(applicationContext, signInFailure(this@HostedCallbackActivity, e), Toast.LENGTH_LONG).show()
                leave()
            } finally {
                flow.clear()
            }
        }
    }

    /** In the app's own task: this one is hidden from the recents. */
    private fun openApp(screen: Class<*>) {
        startActivity(
            Intent(this, screen).putExtra(AppLockOffer.EXTRA_AFTER_SIGN_IN, true)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK),
        )
        finish()
    }

    private fun leave() = if (alone) openApp(MainActivity::class.java) else finish()

    /** The code is spent by now, so the person signs in again afterwards. */
    private fun offerToRemoveContacts(held: HeldContactsException, session: Long) {
        AlertDialog.Builder(this)
            .setTitle(R.string.hosted_signin_contacts_title)
            .setMessage(
                if (held.count == 0) getString(R.string.hosted_signin_groups_message)
                else resources.getQuantityString(R.plurals.hosted_signin_contacts_message, held.count, held.count),
            )
            .setPositiveButton(R.string.hosted_signin_contacts_remove) { _, _ ->
                lifecycleScope.launch {
                    val removed = withContext(Dispatchers.IO) {
                        ContactsRuntime.graph(this@HostedCallbackActivity).repository.removeHeldForAnother(held.account, session)
                    }
                    val message = if (removed) R.string.hosted_signin_contacts_removed else R.string.book_signin_failed
                    Toast.makeText(applicationContext, message, Toast.LENGTH_LONG).show()
                    leave()
                }
            }
            .setNegativeButton(R.string.cancel) { _, _ -> leave() }
            .setOnCancelListener { leave() }
            .showThemed()
    }
}

/** What the callback does, apart from its screen. [wrap] asks the person to unlock. */
internal object HostedCompletion {
    suspend fun complete(
        context: Context, flow: MailHandoff, raw: String, calls: okhttp3.Call.Factory, isLocked: () -> Boolean,
        deregister: suspend (PairingData) -> Unit = { PushRuntime.graph(context).deregisterClient.deregister(it) },
        wrap: suspend (PairingData, MailScope, ByteArray) -> HostedBook?,
    ) {
        val graph = PushRuntime.graph(context)
        val repo = graph.repository
        val transport = HostedTransport(calls, flow.origin)
        check(!isLocked() && ProcessState.isCurrent(flow.session))
        // Before the code is spent. It also cuts what the previous account could still come by.
        check(graph.syncCoordinator.mayRegister()) { "an erase is unfinished" }
        val asked = repo.phoneTime()
        var new: PairingData? = null
        try {
            // From here on the server has a device for this phone, so its answer may not get lost to a lock.
            val exchanged = withContext(NonCancellable) {
                transport.post("/api/auth/native/oidc/exchange", flow.exchange(raw)).also { new = pairingOf(it, flow.origin) }
            }
            store(context, flow, raw, transport, exchanged, requireNotNull(new), asked, isLocked, wrap)
        } catch (e: Throwable) {
            withContext(NonCancellable) {
                // Unless it is stored: then it is this phone's, and the next sign-in or an unpair ends it.
                new?.takeIf { repo.state.first().pairing?.deviceId != it.deviceId }?.let { device ->
                    runCatching { deregister(device) }
                        .onFailure { android.util.Log.w("HostedSignIn", "Could not take the new device back", it) }
                }
            }
            throw e
        }
        // Not waited for: it needs Google or a distributor too. What it misses is owed, see registerIfOwed.
        (context.applicationContext as KyPostApp).appScope.launch {
            runCatching { graph.syncCoordinator.registerIfOwed() }
                .onFailure { android.util.Log.e("HostedSignIn", "Could not register for notifications", it) }
            graph.pullCoordinator.pullNowAsync()
        }
    }

    private fun pairingOf(exchanged: kotlinx.serialization.json.JsonObject, origin: String) = PairingData(
        exchanged.string("subscriberId"), origin, "$origin/api/notifications/native/register", "native-oidc",
        exchanged.string("deviceId"), exchanged.string("deviceSecret"), System.currentTimeMillis(),
    )

    private suspend fun refuseOtherAccount(context: Context, pair: PairingData) {
        if (PushRuntime.graph(context).repository.replacesAnotherAccount(pair)) throw OtherAccountException()
        val account = ReconnectExpectation(pair.subscriberId, pair.serverUrl)
        ContactsRuntime.graph(context).repository.heldForAnother(account)?.let { throw HeldContactsException(account, it) }
    }

    private suspend fun store(
        context: Context, flow: MailHandoff, raw: String, transport: HostedTransport,
        exchanged: kotlinx.serialization.json.JsonObject, pair: PairingData, asked: PhoneTime, isLocked: () -> Boolean,
        wrap: suspend (PairingData, MailScope, ByteArray) -> HostedBook?,
    ) {
        val graph = PushRuntime.graph(context)
        val repo = graph.repository
        val binding = transport.post("/api/auth/sso/keyring-binding", kotlinx.serialization.json.buildJsonObject {},
            exchanged.string("setupToken"))
        val (scope, secret) = flow.finish(raw, exchanged, binding)
        try {
            val db = DataRuntime.graph(context).database
            refuseOtherAccount(context, pair)
            val row = requireNotNull(wrap(pair, scope, secret))
            graph.syncCoordinator.withRegistrationsHeld {
                check(!isLocked() && ProcessState.isCurrent(flow.session) && !repo.eraseUnfinished())
                refuseOtherAccount(context, pair)
                val credentials = repo.currentCredentialState()
                check(credentials !is PushRepository.PairingCredentialState.Unavailable)
                val dao = db.hostedBookDao()
                val old = dao.read()
                check(old == null || (old.subscriber == row.subscriber && old.coordinates().let {
                    it.org == scope.org && it.subject == scope.subject && it.origin == scope.origin &&
                        it.client == scope.client && it.issuer == scope.issuer
                }))
                currentCoroutineContext().ensureActive()
                // All of it or nothing, also when the screen is closed meanwhile.
                withContext(NonCancellable) {
                    repo.saveTlsPin(requireNotNull(transport.observed))
                    repo.saveConfirmedPairing(pair, credentials, asked)
                    repo.setContactsOwner(ReconnectExpectation(pair.subscriberId, pair.serverUrl))
                    db.withTransaction {
                        check(ProcessState.isCurrent(flow.session) && !isLocked())
                        dao.save(row.copy(revision = old?.revision ?: -1))
                    }
                }
            }
        } finally { secret.fill(0) }
    }
}
