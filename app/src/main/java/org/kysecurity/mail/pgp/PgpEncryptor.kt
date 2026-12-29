package org.kysecurity.mail.pgp

import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPCompressedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Date

internal sealed class EncryptResult {
    data class Ok(val armored: String) : EncryptResult()

    data class Failed(val message: String) : EncryptResult()
}

/** How a message to a key is written: by the version of its certificate, and whether what encrypts to it
 *  is post-quantum. One message never mixes versions; see [PgpEncryptor.encrypt]. */
internal data class KeyProfile(val version: Int, val postQuantum: Boolean)

/** Bc* operators, never Jce*: Android's stripped "BC" JCE provider makes the Jce path differ. */
internal object PgpEncryptor {

    /** Legacy armor: the first (current) ring signs. A key that will not parse is unusable, never
     *  silently unsigned. */
    fun encrypt(
        plaintext: ByteArray,
        recipientPublicKeys: List<String>,
        /** Armored private key to sign with, or null to encrypt without signing. A [CharArray]
         *  for the same reason [PgpDecryptor.decrypt]'s is. */
        armoredSigningKey: CharArray?,
    ): EncryptResult {
        val ring = armoredSigningKey?.let { armor ->
            runCatching { armor.useArmoredStream(::orderedSecretKeyRings)?.firstOrNull() }.getOrNull()
                ?: return EncryptResult.Failed("the signing key is unusable")
        }
        return encrypt(plaintext, recipientPublicKeys, ring, expected = null)
    }

    fun encrypt(
        plaintext: ByteArray,
        /** Armored recipient public keys. Empty is refused rather than producing a message nobody
         *  can open. */
        recipientPublicKeys: List<String>,
        /** The one ring that signs, or null to encrypt without signing. Only this ring's own
         *  signing key is considered: a historical member is never a fallback. */
        signingRing: PGPSecretKeyRing?,
        /** What the caller took every one of these keys for. The key that encrypts is picked here, and one
         *  that was good a moment ago can have expired since: then another kind may be left. Null only for
         *  the account's own copies. No default, so that no caller forgets it. */
        expected: KeyProfile?,
    ): EncryptResult = runCatching {
        if (plaintext.size > MAX_DECRYPTED_PLAINTEXT_BYTES) {
            return EncryptResult.Failed("this message is too large to encrypt")
        }
        if (recipientPublicKeys.isEmpty()) {
            return EncryptResult.Failed("no recipient keys to encrypt to")
        }

        // An unparseable recipient key is a hard failure, never a skip.
        val encryptionKeys = recipientPublicKeys.map { armored ->
            encryptionKeyOf(armored) ?: return EncryptResult.Failed("a recipient key is unusable")
        }

        if (expected != null && encryptionKeys.any { (primary, key) -> profileOf(primary, key) != expected }) {
            return EncryptResult.Failed("a recipient key expired just now; try again")
        }

        // A v6 key takes a v6 PKESK with SEIPDv2, a v4 key a v3 PKESK with SEIPDv1; RFC 9580 lets no
        // message carry both, and a signature follows its message.
        val version = encryptionKeys.map { it.first.version }.distinct().singleOrNull()
            ?: return EncryptResult.Failed("the recipient keys are of different versions")
        if (signingRing != null && signingRing.publicKey.version != version) {
            return EncryptResult.Failed("the signing key is of another version than the recipient keys")
        }

        val generator = PGPEncryptedDataGenerator(
            BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                // Integrity protection is not optional: PgpDecryptor fails closed on a message
                // without it, so omitting it would make our own output unreadable by our own reader.
                .apply {
                    if (version == 6) {
                        setWithAEAD(AEADAlgorithmTags.OCB, AEAD_CHUNK_SIZE).setUseV6AEAD()
                    } else {
                        setWithIntegrityPacket(true)
                    }
                }
                .setSecureRandom(SecureRandom()),
        )
        encryptionKeys.forEach { generator.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(it.second)) }

        val signer = signingRing?.let { ring ->
            signatureGeneratorFor(ring, intendedRecipients = encryptionKeys.map { it.first })
                ?: return EncryptResult.Failed("the signing key is unusable")
        }

        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { armoredOut ->
            generator.open(armoredOut, ByteArray(BUFFER_BYTES)).use { encryptedOut ->
                val compressor = PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP)
                val compressedOut = compressor.open(encryptedOut)

                // One-pass contract: one-pass header, then literal data, then signature.
                signer?.generateOnePassVersion(false)?.encode(compressedOut)

                val literalGenerator = PGPLiteralDataGenerator()
                literalGenerator.open(
                    compressedOut,
                    // BINARY, not TEXT: we already emit canonical CRLF ourselves, and TEXT
                    // invites a second round of line-ending canonicalization on the way out.
                    PGPLiteralData.BINARY,
                    "",
                    plaintext.size.toLong(),
                    Date(),
                ).use { literalOut -> literalOut.write(plaintext) }
                signer?.update(plaintext)
                // The literal packet must be closed before the signature packet is written, or the
                // signature lands inside it.
                literalGenerator.close()

                signer?.generate()?.encode(compressedOut)
                compressor.close()
            }
        }
        EncryptResult.Ok(out.toString(Charsets.UTF_8.name()))
    }.getOrElse { EncryptResult.Failed(it.message ?: "could not encrypt this message") }

    /** Legacy armor: the first (current) ring. */
    fun ownPublicKey(armoredPrivateKey: CharArray): String? = runCatching {
        armoredPrivateKey.useArmoredStream(::orderedSecretKeyRings)?.firstOrNull()?.let { ownPublicKey(it) }
    }.getOrNull()

    /** Derived from the private key, never fetched; the whole ring, since only the subkey encrypts. */
    fun ownPublicKey(ring: PGPSecretKeyRing): String? = runCatching {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { armoredOut ->
            PGPPublicKeyRing(ring.publicKeys.asSequence().toList()).encode(armoredOut)
        }
        out.toString(Charsets.UTF_8.name())
    }.getOrNull()

    /** How [encrypt] writes to this key, or null when it can't. */
    fun profileOf(armoredPublicKey: String): KeyProfile? = encryptionKeyOf(armoredPublicKey)?.let { (primary, key) -> profileOf(primary, key) }

    private fun profileOf(primary: PGPPublicKey, key: PGPPublicKey) = KeyProfile(primary.version, key.isPostQuantum())

    private fun PGPPublicKey.isPostQuantum(): Boolean = algorithm == PublicKeyAlgorithmTags.MLKEM768_X25519

    /** (primary, encryption key): only the subkey encrypts, and the relay-supplied blob is
     *  validated locally before use. */
    private fun encryptionKeyOf(armoredPublicKey: String): Pair<PGPPublicKey, PGPPublicKey>? = runCatching {
        if (PgpFingerprint.compute(armoredPublicKey) == null) return@runCatching null
        PGPPublicKeyRingCollection(
            PGPUtil.getDecoderStream(armoredPublicKey.byteInputStream(Charsets.UTF_8)),
            BcKeyFingerprintCalculator(),
        ).keyRings.asSequence()
            .flatMap { ring -> ring.publicKeys.asSequence().map { ring.publicKey to it } }
            .filter { (primary, key) ->
                (primary.version == 4 || primary.version == 6) && key.isEncryptionKey && !key.hasRevocation() && !key.hasExpired() &&
                    !primary.hasRevocation() && !primary.hasExpired() && key.mayEncrypt(primary)
            }
            .filter { (primary, key) -> PgpStrengthPolicy.memberAllowed(primary, key) }
            // Newest, not "last in the serialisation": a ring may carry a rotated-away subkey.
            // Made at the same time, the post-quantum one: the server's choice too.
            .maxWithOrNull(compareBy({ it.second.creationTime.time }, { it.second.isPostQuantum() }))
    }.getOrNull()

    /** Key flags, as [SignerBinding] reads them for signing: `isEncryptionKey` only says the
     *  algorithm can, so a newer RSA authentication subkey was chosen and the recipient could not
     *  decrypt. No flags asserted at all falls back to the algorithm. */
    private fun PGPPublicKey.mayEncrypt(primary: PGPPublicKey): Boolean {
        val flags = newestKeyFlagsAssertedBy(primary)
        if (flags == 0) return true
        return flags and (org.bouncycastle.bcpg.sig.KeyFlags.ENCRYPT_COMMS or org.bouncycastle.bcpg.sig.KeyFlags.ENCRYPT_STORAGE) != 0
    }

    /** `validSeconds == 0` means no expiry; [PGPPublicKey.isEncryptionKey] ignores expiry. */
    private fun PGPPublicKey.hasExpired(nowMillis: Long = System.currentTimeMillis()): Boolean {
        val validSeconds = validSeconds
        if (validSeconds <= 0L) return false
        return nowMillis > creationTime.time + validSeconds * 1000L
    }

    /** Empty passphrase: the key came out of the device envelope already unwrapped. A revoked or
     *  expired signing key is unusable, not a reason to look elsewhere. [intendedRecipients] are
     *  primary keys, named in hashed RFC 9580 Intended Recipient Fingerprint subpackets. */
    private fun signatureGeneratorFor(
        ring: PGPSecretKeyRing,
        intendedRecipients: List<PGPPublicKey>,
    ): PGPSignatureGenerator? = runCatching {
        val secretKey = ring.secretKeys.asSequence()
            .firstOrNull { it.isSigningKey && !it.publicKey.hasRevocation() && !it.publicKey.hasExpired() }
            ?: return null

        if (!PgpStrengthPolicy.memberAllowed(ring.publicKey, secretKey.publicKey)) return null

        val privateKey = secretKey.extractPrivateKey(
            BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(CharArray(0)),
        )
        PGPSignatureGenerator(
            BcPGPContentSignerBuilder(secretKey.publicKey.algorithm, HashAlgorithmTags.SHA256),
            secretKey.publicKey,
        ).apply {
            init(PGPSignature.BINARY_DOCUMENT, privateKey)
            // Non-critical, so a verifier that does not know the subpacket still accepts it.
            setHashedSubpackets(
                PGPSignatureSubpacketGenerator().apply {
                    intendedRecipients.distinctBy { it.keyID }.forEach { addIntendedRecipientFingerprint(false, it) }
                }.generate(),
            )
        }
    }.getOrNull()

    private const val BUFFER_BYTES = 1 shl 16

    /** Chunks of 2^(6+6) = 4 KiB. */
    private const val AEAD_CHUNK_SIZE = 6
}
