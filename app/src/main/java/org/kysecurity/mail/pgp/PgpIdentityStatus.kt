package org.kysecurity.mail.pgp

import android.content.Context
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pinnedPairingCallFactory

/** null means "couldn't check" — callers must not render it as "no identity". */
internal fun pgpIdentityFromMintResult(result: PgpQrTokenResult): Boolean? = when (result) {
    is PgpQrTokenResult.Success -> true
    is PgpQrTokenResult.NoIdentity -> false
    else -> null
}

/** `GET /api/pgp/identity` is web-session-only, so the QR mint doubles as the identity probe. */
suspend fun hasPgpIdentity(
    context: Context,
    client: PgpQrClient = PgpQrClient(callFactory = pinnedPairingCallFactory(context)),
): Boolean? {
    val pairing = PushRuntime.graph(context).repository.pairingForAuthenticatedCall()
    val deviceId = pairing?.deviceId
    val deviceSecret = pairing?.deviceSecret
    if (pairing == null || deviceId.isNullOrBlank() || deviceSecret.isNullOrBlank()) return null
    return pgpIdentityFromMintResult(client.mintToken(pairing.serverUrl, deviceId, deviceSecret))
}

/** Hashed locally from the bootstrap public key, never the response's `fingerprint` field. */
internal fun ownFingerprintFromBootstrap(result: PgpBootstrapResult): String? = when (result) {
    is PgpBootstrapResult.Success -> result.publicKey.takeIf { it.isNotBlank() }
        ?.let { PgpFingerprint.compute(it) }
    is PgpBootstrapResult.Failed -> null
}

/** Whether [fingerprint], as [PgpFingerprint] writes it, is a v6 key's (32 bytes) and not a v4 one's (20). */
internal fun isV6Fingerprint(fingerprint: String): Boolean = fingerprint.count { it != ' ' } == 64

/** The account's current certificates, as fingerprints computed here from the keys themselves. */
internal data class AccountKeys(
    private val fingerprints: Set<String>,
    /** From the server: it only chooses which of the held keys the account's own copies go to. */
    val v6Ready: Boolean = false,
) {
    fun hasVersion(version: Int): Boolean = fingerprints.any { isV6Fingerprint(it) == (version == 6) }

    operator fun contains(ring: org.bouncycastle.openpgp.PGPSecretKeyRing): Boolean = PgpFingerprint.of(ring.publicKey) in fingerprints
}

/** Null when it can't be told: no answer, or a certificate that does not hold together. */
internal fun accountKeysFromBootstrap(result: PgpBootstrapResult): AccountKeys? {
    val success = result as? PgpBootstrapResult.Success ?: return null
    val named = listOf(success.publicKey, success.publicKeyV6).filter { it.isNotBlank() }
    val fingerprints = named.map { PgpFingerprint.compute(it) ?: return null }
    return if (fingerprints.isEmpty()) null else AccountKeys(fingerprints.toSet(), success.v6Ready)
}

/** The held ring the account's own copies are encrypted to and signed with: the v6 one once every
 *  device can read it or when there is no other. */
internal fun ActiveSigners.forOwnCopies(account: AccountKeys): org.bouncycastle.openpgp.PGPSecretKeyRing? =
    if (account.v6Ready) this[6] ?: this[4] else this[4] ?: this[6]

internal sealed class OwnFingerprint {
    /** From this device's own private key: the only fingerprint the QR may carry. */
    data class Local(val fingerprint: String) : OwnFingerprint()

    /** The server's report, hashed locally but not tied to any key this device holds. */
    data class ServerReported(val fingerprint: String?) : OwnFingerprint()
}

/** The open vault's signer when there is one; the server is asked only when there is not. */
internal suspend fun ownFingerprint(serverReport: suspend () -> PgpBootstrapResult): OwnFingerprint =
    EnrollmentSession.withSigner { signer -> signer?.let { PgpFingerprint.of(it.publicKey) } }
        ?.let { OwnFingerprint.Local(it) }
        ?: OwnFingerprint.ServerReported(ownFingerprintFromBootstrap(serverReport()))
