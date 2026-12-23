package org.kysecurity.mail.pgp

import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import java.security.MessageDigest

/**
 * Whether [newer] may take the place of the keys the session holds, so that nothing the phone has is
 * lost: every primary and subkey is in it under the same primary with the same secret part, and so is
 * every revocation. Over a keyring it must also have a higher generation; the older one-key record has
 * none. [sealed] is what the disk holds: if that is another kind than the session, the session does not
 * say what would be replaced. Any doubt, including a key that can't be compared, is false.
 */
internal fun replacesHeldKeys(newer: PgpKeyring, sealed: VaultRecordKind?): Boolean = runCatching {
    EnrollmentSession.withKeyring { held ->
        sealed != VaultRecordKind.LEGACY_ARMOR && newer.materialGeneration > held.materialGeneration &&
            held.members.all { newer.keeps(it.ring, it.revocationCertificate) }
    } ?: EnrollmentSession.withLegacyArmor { armor ->
        sealed != VaultRecordKind.KEYRING &&
            armor.useArmoredStream(::orderedSecretKeyRings)?.all { newer.keeps(it, null) } == true
    }
}.getOrNull() ?: false

private fun PgpKeyring.keeps(held: PGPSecretKeyRing, revocationCertificate: String?): Boolean {
    val kept = members.singleOrNull { it.ring.publicKey.isSameKeyAs(held.publicKey) } ?: return false
    if (revocationCertificate != null &&
        kept.revocationCertificate?.filterNot { it.isWhitespace() } != revocationCertificate.filterNot { it.isWhitespace() }
    ) {
        return false
    }
    // publicKeys, not secretKeys: a subkey the phone only has the public half of counts too.
    return held.publicKeys.asSequence().all { key ->
        val successor = kept.ring.secretKeys.asSequence().singleOrNull { it.publicKey.isSameKeyAs(key) } ?: return false
        val secret = held.secretKeys.asSequence().singleOrNull { it.publicKey.isSameKeyAs(key) }
        (secret == null || secret.isPrivateKeyEmpty || successor.hasSameSecretAs(secret)) &&
            revocations(successor.publicKey).containsAll(revocations(key))
    }
}

private fun PGPPublicKey.isSameKeyAs(other: PGPPublicKey) = fingerprint.contentEquals(other.fingerprint)

/** The parser already refused a [PgpKeyring] member whose secret part is missing or protected. */
private fun PGPSecretKey.hasSameSecretAs(held: PGPSecretKey): Boolean {
    // Under a passphrase it can't be compared.
    if (held.keyEncryptionAlgorithm != SymmetricKeyAlgorithmTags.NULL) return false
    val ours = extractPrivateKey(null).privateKeyDataPacket.encoded
    val theirs = held.extractPrivateKey(null).privateKeyDataPacket.encoded
    return MessageDigest.isEqual(ours, theirs).also { ours.fill(0); theirs.fill(0) }
}

/** Of the key itself, of a subkey, or of a user ID; as hex because arrays compare by identity. */
private fun revocations(key: PGPPublicKey): Set<String> = key.signatures.asSequence()
    .filter { it.signatureType in REVOCATION_TYPES }
    .map { signature -> signature.encoded.joinToString("") { "%02x".format(it) } }
    .toSet()

private val REVOCATION_TYPES =
    setOf(PGPSignature.KEY_REVOCATION, PGPSignature.SUBKEY_REVOCATION, PGPSignature.CERTIFICATION_REVOCATION)
