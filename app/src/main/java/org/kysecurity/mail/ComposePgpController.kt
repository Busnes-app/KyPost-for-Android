package org.kysecurity.mail

import android.content.Context
import org.kysecurity.mail.contacts.HOSTED_MAIL_DOMAIN
import org.kysecurity.mail.contacts.requiresEncryptedBook
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.mailAccount
import org.kysecurity.mail.mail.mailAddress
import org.kysecurity.mail.mail.mailDomain
import org.kysecurity.mail.mail.splitRecipients
import org.kysecurity.mail.pgp.AccountKeys
import org.kysecurity.mail.pgp.CheckedRecipients
import org.kysecurity.mail.pgp.EnrollmentVault
import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.accountKeysFromBootstrap
import org.kysecurity.mail.pgp.hostedCheckOf
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpBootstrapResult
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.pgp.RecipientKeyResult
import org.kysecurity.mail.pgp.isEnrolled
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
        .flatMap(::splitRecipients)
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
    /** The addresses of every mailbox of the account, null when they can't be read. */
    private val mailboxAddresses: suspend (MailAccount) -> List<String>? = { null },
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
        ).copy(readableDrafts = !hosted())
    }

    /** Unknown counts as hosted; the demo has no server. */
    private suspend fun hosted(): Boolean =
        withContext(Dispatchers.IO) { pairingProvider() }?.let { isHosted(it.serverUrl) } ?: !demoModeProvider()

    private fun isHosted(serverUrl: String): Boolean = pairingUrl(serverUrl)?.requiresEncryptedBook() == true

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

    /** The account's keys as the server has them now, their fingerprints computed here from the key itself.
     *  Never from the cache: after a key change and a new enrollment the cached key would refuse
     *  the right one. Null means couldn't-check. */
    internal suspend fun accountKeys(): AccountKeys? = bootstrap(fresh = true)?.let {
        withContext(Dispatchers.Default) { accountKeysFromBootstrap(it) }
    }

    /** Why these files can't go to [recipients]; null when they can. The cached rule can be older than a payment
     *  or a new domain, so it is asked again, and used only if the server doesn't answer. */
    suspend fun fileRefusal(recipients: List<String>, files: Int): FileRefusal? {
        if (files == 0) return null
        val rule = (bootstrap(fresh = true) ?: bootstrap())?.outboundFiles
        return fileRefusal(rule, recipients, files)
    }

    /** True while the account can't send files to anybody. */
    suspend fun filesNotAllowedYet(): Boolean =
        bootstrap()?.outboundFiles?.allowed == false && fileRefusal(emptyList(), files = 1) == FileRefusal.NotYet

    /** The bootstrap of the paired account, cached unless [fresh]; null when unpaired, when that is
     *  not [of], or when the fetch failed. */
    private suspend fun bootstrap(fresh: Boolean = false, of: MailAccount? = null): PgpBootstrapResult.Success? {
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
        val account = pairing.mailAccount()
        if (of != null && of != account) return null
        // By account: "Reconnect to server" can bring another one without a new session.
        if (!fresh) cachedBootstrap?.takeIf { it.first == account }?.let { return it.second }
        return when (val result = bootstrapClient.fetch(pairing.serverUrl, deviceId, deviceSecret)) {
            is PgpBootstrapResult.Success -> result.takeIf { cacheIfCurrent(session) { cachedBootstrap = account to it } }
            is PgpBootstrapResult.Failed -> null
        }
    }

    /** What the hosted server says about [addresses], each in its one form ([mailAddress]);
     *  [HostedCheck.NotHosted] without any request. Without a pairing nobody can be asked: during a
     *  reconnect the next account may well be a hosted one. */
    internal suspend fun hostedCheck(addresses: List<String>, sign: Boolean): CheckedRecipients {
        val pairing = withContext(Dispatchers.IO) { pairingProvider() }
            ?: return if (demoModeProvider()) {
                CheckedRecipients(HostedCheck.NotHosted, org.kysecurity.mail.demo.DemoMode.demoAccount())
            } else {
                CheckedRecipients(HostedCheck.Unknown)
            }
        val account = pairing.mailAccount()
        return CheckedRecipients(if (isHosted(pairing.serverUrl)) hostedAnswer(pairing, account, addresses, sign) else HostedCheck.NotHosted, account)
    }

    private suspend fun hostedAnswer(pairing: PairingData, account: MailAccount, addresses: List<String>, sign: Boolean): HostedCheck {
        val deviceId = pairing.deviceId
        val deviceSecret = pairing.deviceSecret
        if (deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return HostedCheck.Unknown
        val unusable = addresses.filter { mailAddress(it).isEmpty() }
        if (unusable.isNotEmpty()) return HostedCheck.NotAddresses(unusable)
        val asked = addresses.map(::mailAddress).distinctBy { it.lowercase() }
        return when (val result = recipientKeyClient.check(pairing.serverUrl, deviceId, deviceSecret, asked, sign)) {
            // Without the account's own domains the answer can't be checked against them.
            is RecipientKeyResult.Success -> if (result.unanswered.isNotEmpty()) {
                HostedCheck.Unknown
            } else {
                ownDomains(account)?.let { hostedCheckOf(result, it) } ?: HostedCheck.Unknown
            }
            RecipientKeyResult.LookupLimit -> HostedCheck.LookupLimit
            RecipientKeyResult.TooMany -> HostedCheck.TooMany
            is RecipientKeyResult.Failed -> HostedCheck.Unknown
        }
    }

    /** The domains surely on this server: the hosted service's and those of every address the person
     *  has, in any mailbox. The bootstrap names only the primary address there. */
    private suspend fun ownDomains(account: MailAccount): Set<String>? {
        val session = ProcessState.generation()
        val named = bootstrap(of = account) ?: return null
        val mailboxes = cachedMailboxes?.takeIf { it.first == account }?.second
            ?: mailboxAddresses(account)?.takeIf { read ->
                read.isNotEmpty() && cacheIfCurrent(session) { cachedMailboxes = account to read }
            }
            ?: return null
        return (named.addresses + named.accountAddress + mailboxes).map(::mailDomain)
            .filterTo(mutableSetOf(HOSTED_MAIL_DOMAIN)) { it.isNotEmpty() }
    }

    /** A lower bound, never a promise: the send path also runs WKD and keyserver discovery. */
    suspend fun keylessRecipients(addresses: List<String>, sign: Boolean): List<String> {
        // Same off-main-thread rationale as composeState() above.
        val pairing = withContext(Dispatchers.IO) { pairingProvider() }
        val deviceId = pairing?.deviceId
        val deviceSecret = pairing?.deviceSecret
        if (pairing == null || deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return emptyList()
        return when (val result = recipientKeyClient.check(pairing.serverUrl, deviceId, deviceSecret, addresses, sign)) {
            is RecipientKeyResult.Success -> result.keyless
            else -> emptyList()
        }
    }

    companion object : ProcessScopedState {
        /** Process-scoped: an account switch does not restart the process, so it must be reset. */
        @Volatile
        private var cachedBootstrap: Pair<MailAccount, PgpBootstrapResult.Success>? = null

        @Volatile
        private var cachedMailboxes: Pair<MailAccount, List<String>>? = null

        init {
            ProcessState.register(this)
        }

        override fun resetForNewSession() = resetSessionCache()

        private val lock = Any()

        fun resetSessionCache() {
            synchronized(lock) {
                cachedBootstrap = null
                cachedMailboxes = null
            }
        }

        /** Under the reset's lock, so a store cannot land between the generation check and a reset.
         *  False (nothing stored) once [session] has ended. */
        private fun cacheIfCurrent(session: Long, store: () -> Unit): Boolean = synchronized(lock) {
            if (!ProcessState.isCurrent(session)) return false
            store()
            true
        }

        fun from(context: Context): ComposePgpController = ComposePgpController(
            pairingProvider = { PushRuntime.graph(context).repository.pairingForAuthenticatedCall() },
            bootstrapClient = PgpBootstrapClient(callFactory = pinnedPairingCallFactory(context)),
            recipientKeyClient = RecipientKeyClient(callFactory = pinnedPairingCallFactory(context)),
            mailboxAddresses = { account ->
                withContext(Dispatchers.IO) { (MailRuntime.graph(context).repository.mailboxAddresses(account) as? MailOutcome.Success)?.value }
            },
            // Probes the Keystore, not our bookkeeping, so it stays honest across an OS key wipe.
            enrollmentProbe = {
                withContext(Dispatchers.IO) { probeEnrollment(EnrollmentVault(context)).isEnrolled() }
            },
        )
    }
}
