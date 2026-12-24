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
import androidx.core.net.toUri
import androidx.lifecycle.lifecycleScope
import androidx.room.withTransaction
import java.security.MessageDigest
import kotlinx.coroutines.*
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.HostedBook
import org.kysecurity.mail.push.*
import org.kysecurity.mail.security.LockedActivity
import org.kysecurity.mail.signon.KyIdentitySignOnClient
import org.kysecurity.mail.signon.SignOnConfigResult

internal object HostedSignIn {
    private var pending: MailHandoff? = null
    private val handler = Handler(Looper.getMainLooper())
    private val expiry = Runnable { pending?.clear(); pending = null }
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
                expiry.run()
                pending = flow
                handler.removeCallbacks(expiry)
                handler.postDelayed(expiry, 18 * 60_000L)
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

    fun claim(raw: String): MailHandoff? {
        val current = pending ?: return null
        if (!current.matches(raw)) return null
        handler.removeCallbacks(expiry)
        pending = null
        return current
    }
}

/** An unfinished erase is the one thing that keeps an account out, and only a restart ends it: say that. */
internal fun signInFailure(context: Context, e: Exception): String = when {
    PushRuntime.graph(context).repository.eraseUnfinished() -> context.getString(R.string.push_pairing_blocked_wipe)
    else -> (e as? PairingNotSavedException)?.message ?: context.getString(R.string.book_signin_failed)
}

/** A verified HTTPS callback is still an untrusted Intent. Only a live matching flow may proceed. */
class HostedCallbackActivity : LockedActivity() {
    override val openWhilePaused = true

    override fun onCreateUnlocked(savedInstanceState: Bundle?) {
        val raw = intent.dataString.orEmpty()
        intent = Intent()
        val flow = HostedSignIn.claim(raw) ?: return finish()
        lifecycleScope.launch {
            try {
                HostedCompletion.complete(this@HostedCallbackActivity, flow, raw, pinnedPairingCallFactory(this@HostedCallbackActivity),
                    { isLocked() }) { pair, scope, secret ->
                    MailVault.wrap(this@HostedCallbackActivity, pair.subscriberId, requireNotNull(pair.deviceId), scope.encode(), secret)
                }
                startActivity(Intent(this@HostedCallbackActivity, ContactsListActivity::class.java))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Toast.makeText(this@HostedCallbackActivity, signInFailure(this@HostedCallbackActivity, e), Toast.LENGTH_LONG).show()
            } finally {
                flow.clear()
                finish()
            }
        }
    }
}

/** What the callback does, apart from its screen. [wrap] asks the person to unlock. */
internal object HostedCompletion {
    suspend fun complete(
        context: Context, flow: MailHandoff, raw: String, calls: okhttp3.Call.Factory, isLocked: () -> Boolean,
        wrap: suspend (PairingData, MailScope, ByteArray) -> HostedBook?,
    ) {
        val graph = PushRuntime.graph(context)
        val repo = graph.repository
        val transport = HostedTransport(calls, flow.origin)
        check(!isLocked() && ProcessState.isCurrent(flow.session))
        // Before the code is spent. It also cuts what the previous account could still come by.
        check(graph.syncCoordinator.mayRegister()) { "an erase is unfinished" }
        val asked = repo.phoneTime()
        val exchanged = transport.post("/api/auth/native/oidc/exchange", flow.exchange(raw))
        val binding = transport.post("/api/auth/sso/keyring-binding", kotlinx.serialization.json.buildJsonObject {},
            exchanged.string("setupToken"))
        val (scope, secret) = flow.finish(raw, exchanged, binding)
        try {
            val pair = PairingData(exchanged.string("subscriberId"), flow.origin,
                flow.origin + "/api/notifications/native/register", "native-oidc",
                exchanged.string("deviceId"), exchanged.string("deviceSecret"), System.currentTimeMillis())
            val db = DataRuntime.graph(context).database
            val owner = ReconnectExpectation(pair.subscriberId, pair.serverUrl)
            check(!repo.replacesAnotherAccount(pair) && repo.contactsOwner()?.let { it == owner } != false)
            val row = requireNotNull(wrap(pair, scope, secret))
            graph.syncCoordinator.withRegistrationsHeld {
                check(!isLocked() && ProcessState.isCurrent(flow.session) && !repo.replacesAnotherAccount(pair) &&
                    !repo.eraseUnfinished())
                val credentials = repo.currentCredentialState()
                check(credentials !is PushRepository.PairingCredentialState.Unavailable)
                val dao = db.hostedBookDao()
                val old = dao.read()
                check(old == null || (old.subscriber == row.subscriber && old.coordinates().let {
                    it.org == scope.org && it.subject == scope.subject && it.origin == scope.origin &&
                        it.client == scope.client && it.issuer == scope.issuer
                }))
                if (repo.contactsOwner() == null) {
                    check(db.contactDao().allUids().isEmpty() && db.pendingContactChangeDao().getAllPending().isEmpty() &&
                        db.groupDao().getAll().isEmpty())
                }
                repo.saveTlsPin(requireNotNull(transport.observed))
                repo.saveConfirmedPairing(pair, credentials, asked)
                repo.setContactsOwner(owner)
                db.withTransaction {
                    check(ProcessState.isCurrent(flow.session) && !isLocked())
                    dao.save(row.copy(revision = old?.revision ?: -1))
                }
            }
        } finally { secret.fill(0) }
    }
}
