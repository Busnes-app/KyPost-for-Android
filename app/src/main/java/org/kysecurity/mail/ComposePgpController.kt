package org.kysecurity.mail

import android.content.Context
import org.kysecurity.mail.contacts.HOSTED_MAIL_DOMAIN
import org.kysecurity.mail.contacts.requiresEncryptedBook
import org.kysecurity.mail.mail.mailAddress
import org.kysecurity.mail.mail.mailDomain
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.hostedCheckOf
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpBootstrapResult
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.pgp.RecipientKeyResult
import org.kysecurity.mail.pgp.isEnrolled
import org.kysecurity.mail.pgp.ownFingerprintFromBootstrap
import org.kysecurity.mail.pgp.pgpComposeStateOf
import org.kysecurity.mail.pgp.probeEnrollment
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pairingUrl
import org.kysecurity.mail.push.pinnedPairingCallFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Flattens and dedupes case-insensitively; the first spelling the user typed wins. */
fun splitAddresses(vararg commaJoined: String): List<String> {
    val seen = mutableSetOf<String>()
    return commaJoined
        .flatMap { it.split(',') }
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .filter { seen.add(it.lowercase()) }
}

/** A recipient field as it goes to a hosted server: each address once, in its one form. */
internal fun oneFormOf(commaJoined: String): String =
    splitAddresses(splitAddresses(commaJoined).joinToString(",", transform = ::mailAddress)).joinToString(",")

/** Nothing here decides whether to send: the relay's 409 is the gate, not this preflight. */
class ComposePgpController(
    private val pairingProvider: () -> PairingData?,
    private val bootstrapClient: PgpBootstrapClient,
    private val recipientKeyClient: RecipientKeyClient,
    private val enrollmentProbe: suspend () -> Boolean = { false },
    private val demoModeProvider: () -> Boolean = { org.kysecurity.mail.demo.DemoMode.isActive() },
) {

    /** Bootstrap is cached on success only; enrollment is re-probed. Null means couldn't-check
     *  (unpaired or the fetch failed), which is not "no identity": custody stays unknown and
     *  compose keeps Send blocked, because all-false flags would let a client-custody account send
     *  in the clear. */
    suspend fun composeState(): PgpComposeState? {
        val bootstrap = bootstrap() ?: return null
        return pgpComposeStateOf(
            hasIdentity = bootstrap.hasIdentity,
            protection = bootstrap.protection,
            deviceEnrolled = enrollmentProbe(),
            accountAddress = bootstrap.accountAddress,
        )
    }

    internal suspend fun draftHandoffMode(): org.kysecurity.mail.pgp.DraftHandoffMode {
        val state = bootstrap() ?: return org.kysecurity.mail.pgp.DraftHandoffMode.REFUSE
        return org.kysecurity.mail.pgp.draftHandoffMode(
            state.hasIdentity, state.protection, enrollmentProbe(), state.accountAddress,
        )
    }

    /** The address every client-encrypted delivery's `From` must carry. Blank when unknown, which
     *  [pgpComposeStateOf] already degrades to the webmail handoff. */
    suspend fun accountAddress(): String = bootstrap()?.accountAddress.orEmpty()

    /** Every address this account sends as; empty when unknown. */
    suspend fun accountAddresses(): List<String> = bootstrap()?.addresses.orEmpty()

    /** The account's key fingerprint as the server has it now, computed here from the key itself.
     *  Never from the cache: after a key change and a new enrollment the cached key would refuse
     *  the right one. Null means couldn't-check. */
    suspend fun accountFingerprint(): String? = bootstrap(fresh = true)?.let {
        withContext(Dispatchers.Default) { ownFingerprintFromBootstrap(it) }
    }

    /** The bootstrap, cached unless [fresh]; null when unpaired or the fetch failed. */
    private suspend fun bootstrap(fresh: Boolean = false): PgpBootstrapResult.Success? {
        if (!fresh) cachedBootstrap?.let { return it }
        // Before the pairing read: a fetch that outlives an unpair must not seed the next account.
        val session = ProcessState.generation()
        // pairingProvider() reads Keystore-backed prefs and does an AES unwrap: disk plus crypto.
        val pairing = withContext(Dispatchers.IO) { pairingProvider() }
        val deviceId = pairing?.deviceId
        val deviceSecret = pairing?.deviceSecret
        if (pairing == null || deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) {
            // Offline store-review demo has no server pairing; return a non-cached local no-PGP
            // bootstrap ONLY when DemoMode is active and no real pairing exists. Real paired (and
            // non-demo unpaired) accounts stay fail-closed and return null.
            if (pairing == null && demoModeProvider()) {
                return PgpBootstrapResult.Success(
                    hasIdentity = false,
                    protection = "",
                    publicKey = "",
                    accountAddress = org.kysecurity.mail.demo.DemoMode.DEMO_ADDRESS,
                    addresses = listOf(org.kysecurity.mail.demo.DemoMode.DEMO_ADDRESS),
                )
            }
            return null
        }
        return when (val result = bootstrapClient.fetch(pairing.serverUrl, deviceId, deviceSecret)) {
            is PgpBootstrapResult.Success -> result.takeIf { cacheIfCurrent(it, session) }
            is PgpBootstrapResult.Failed -> null
        }
    }

    /** What the hosted server says about [addresses], each in its one form ([mailAddress]);
     *  [HostedCheck.NotHosted] without any request. */
    internal suspend fun hostedCheck(addresses: List<String>): HostedCheck {
        val pairing = withContext(Dispatchers.IO) { pairingProvider() }
        if (pairing == null || pairingUrl(pairing.serverUrl)?.requiresEncryptedBook() != true) return HostedCheck.NotHosted
        val deviceId = pairing.deviceId
        val deviceSecret = pairing.deviceSecret
        if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return HostedCheck.Unknown
        val unusable = addresses.filter { mailAddress(it).isEmpty() }
        if (unusable.isNotEmpty()) return HostedCheck.NotAddresses(unusable)
        val asked = addresses.map(::mailAddress).distinctBy { it.lowercase() }
        return when (val result = recipientKeyClient.check(pairing.serverUrl, deviceId, deviceSecret, asked)) {
            is RecipientKeyResult.Success -> if (result.unanswered.isNotEmpty()) {
                HostedCheck.Unknown
            } else {
                // Without the account's own addresses the answer can't be checked against them.
                val account = bootstrap() ?: return HostedCheck.Unknown
                hostedCheckOf(
                    result,
                    (account.addresses + account.accountAddress).map(::mailDomain).filterTo(mutableSetOf(HOSTED_MAIL_DOMAIN)) { it.isNotEmpty() },
                )
            }
            is RecipientKeyResult.Failed -> HostedCheck.Unknown
        }
    }

    /** A lower bound, never a promise: the send path also runs WKD and keyserver discovery. */
    suspend fun keylessRecipients(addresses: List<String>): List<String> {
        // Same off-main-thread rationale as composeState() above.
        val pairing = withContext(Dispatchers.IO) { pairingProvider() }
        val deviceId = pairing?.deviceId
        val deviceSecret = pairing?.deviceSecret
        if (pairing == null || deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return emptyList()
        return when (val result = recipientKeyClient.check(pairing.serverUrl, deviceId, deviceSecret, addresses)) {
            is RecipientKeyResult.Success -> result.keyless
            is RecipientKeyResult.Failed -> emptyList()
        }
    }

    companion object : ProcessScopedState {
        /** Process-scoped: an account switch does not restart the process, so it must be reset. */
        @Volatile
        private var cachedBootstrap: PgpBootstrapResult.Success? = null

        init {
            ProcessState.register(this)
        }

        override fun resetForNewSession() = resetSessionCache()

        private val lock = Any()

        fun resetSessionCache() {
            synchronized(lock) { cachedBootstrap = null }
        }

        /** Under the reset's lock, so a store cannot land between the generation check and a reset.
         *  False (nothing stored) once [session] has ended. */
        private fun cacheIfCurrent(result: PgpBootstrapResult.Success, session: Long): Boolean = synchronized(lock) {
            if (!ProcessState.isCurrent(session)) return false
            cachedBootstrap = result
            true
        }

        fun from(context: Context): ComposePgpController = ComposePgpController(
            pairingProvider = { PushRuntime.graph(context).repository.pairingForAuthenticatedCall() },
            bootstrapClient = PgpBootstrapClient(callFactory = pinnedPairingCallFactory(context)),
            recipientKeyClient = RecipientKeyClient(callFactory = pinnedPairingCallFactory(context)),
            // Probes the Keystore, not our bookkeeping, so it stays honest across an OS key wipe.
            enrollmentProbe = {
                withContext(Dispatchers.IO) { probeEnrollment(EnrollmentVault(context)).isEnrolled() }
            },
        )
    }
}
