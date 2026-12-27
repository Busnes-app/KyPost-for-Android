package org.kysecurity.mail.pgp

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import java.nio.ByteBuffer

/** One calculated key: only the two secret-key packets, with no user ID and no signature, because
 *  this app opens mail with it and never publishes it. */
internal class AddressKey(val ring: PGPSecretKeyRing) {
    /** Uppercase hex, as a list record names them. */
    val fingerprint: String = hexUpper(ring.publicKey.fingerprint)
    val subkey: String = hexUpper(ring.publicKeys.asSequence().last().fingerprint)

    override fun toString() = "AddressKey(redacted)"
}

/**
 * The calculation called v1 in ky-primitives `addresskey`: the OpenPGP keys of one private address
 * from the 32-byte secret in the key ring. Frozen; `address-key-v1.json` holds the shared vectors.
 * A change is a new version beside this one, or mail encrypted to these keys can't be opened again.
 */
internal object AddressKeyV1 {
    const val VERSION = "v1"
    const val SECRET_BYTES = 32

    private const val CONTEXT = "kypost-address-key/v1"
    private const val CREATED_AT = 1796083200
    private const val MAX_ADDRESS = 254
    private const val REFUSED = "\"(),:;<>[\\]"

    private const val SECRET_KEY = 5
    private const val SECRET_SUBKEY = 7

    // Each with its length byte in front, as RFC 9580 section 9.2 writes them.
    private val ED25519_LEGACY_OID = bytes(0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01)
    private val CURVE25519_LEGACY_OID = bytes(0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01)

    /** SHA-512 and AES-256 for the key wrap. */
    private val ECDH_KDF = bytes(0x03, 0x01, 0x0a, 0x09)

    /** The spelling keys are calculated for, or null for anything but one plain ASCII address. */
    fun normalize(address: String): String? {
        val at = address.indexOf('@')
        if (address.length > MAX_ADDRESS || at < 1 || at == address.length - 1 || at != address.lastIndexOf('@')) return null
        if (address.any { it <= ' ' || it.code >= 0x7f || it in REFUSED }) return null
        return String(CharArray(address.length) { i -> address[i].let { if (it in 'A'..'Z') it + 32 else it } })
    }

    fun v4(secret: ByteArray, address: String): AddressKey = wiping {
        val name = checked(secret, address)
        val sign = own(derive(secret, "v4-sign", name, 32))
        val encrypt = own(derive(secret, "v4-encrypt", name, 32))
        // RFC 9580 section 5.5.5.6.1.1 stores the X25519 secret clamped and with its bytes reversed.
        val stored = own(encrypt.reversedArray())
        stored[0] = (stored[0].toInt() and 0x7f or 0x40).toByte()
        stored[31] = (stored[31].toInt() and 0xf8).toByte()
        key(
            v4Packet(
                SECRET_KEY, PublicKeyAlgorithmTags.EDDSA_LEGACY,
                ED25519_LEGACY_OID + mpi(PREFIX + Ed25519PrivateKeyParameters(sign, 0).generatePublicKey().encoded), sign,
            ),
            v4Packet(
                SECRET_SUBKEY, PublicKeyAlgorithmTags.ECDH,
                CURVE25519_LEGACY_OID + mpi(PREFIX + X25519PrivateKeyParameters(encrypt, 0).generatePublicKey().encoded) + ECDH_KDF, stored,
            ),
        )
    }

    fun v6(secret: ByteArray, address: String): AddressKey = wiping {
        val name = checked(secret, address)
        val sign = own(derive(secret, "v6-sign", name, 32 + 32))
        val encrypt = own(derive(secret, "v6-encrypt", name, 32 + 64))
        val mldsa = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, own(sign.copyOfRange(32, 64)))
        val mlkem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, own(encrypt.copyOfRange(32, 96)))
        key(
            v6Packet(
                SECRET_KEY, PublicKeyAlgorithmTags.MLDSA65_Ed25519,
                Ed25519PrivateKeyParameters(sign, 0).generatePublicKey().encoded + mldsa.publicKey, sign,
            ),
            v6Packet(
                SECRET_SUBKEY, PublicKeyAlgorithmTags.MLKEM768_X25519,
                X25519PrivateKeyParameters(encrypt, 0).generatePublicKey().encoded + mlkem.publicKey, encrypt,
            ),
        )
    }

    private fun checked(secret: ByteArray, address: String): String {
        require(secret.size == SECRET_BYTES) { "the secret must be 32 bytes" }
        return requireNotNull(normalize(address)) { "not a plain address" }
    }

    private fun derive(secret: ByteArray, label: String, address: String, length: Int): ByteArray =
        ByteArray(length).also { out ->
            HKDFBytesGenerator(SHA512Digest()).run {
                init(HKDFParameters(secret, null, "$CONTEXT\u0000$label\u0000$address".toByteArray(Charsets.US_ASCII)))
                generateBytes(out, 0, out.size)
            }
        }

    private fun PrivateArrays.key(primary: ByteArray, subkey: ByteArray): AddressKey =
        AddressKey(PGPSecretKeyRing(own(concat(primary, subkey)), BcKeyFingerprintCalculator()))

    private fun PrivateArrays.v4Packet(tag: Int, algorithm: Int, public: ByteArray, secret: ByteArray): ByteArray {
        val value = own(mpi(secret))
        val sum = value.sumOf { it.toInt() and 0xff }
        return packet(tag, bytes(4), int(CREATED_AT), bytes(algorithm), public, bytes(0), value, bytes(sum shr 8, sum))
    }

    private fun PrivateArrays.v6Packet(tag: Int, algorithm: Int, public: ByteArray, secret: ByteArray): ByteArray =
        packet(tag, bytes(6), int(CREATED_AT), bytes(algorithm), int(public.size), public, bytes(0), secret)

    private fun PrivateArrays.packet(tag: Int, vararg body: ByteArray): ByteArray {
        val size = body.sumOf { it.size }
        val length = if (size < 192) bytes(size) else (size - 192).let { bytes((it shr 8) + 192, it) }
        return own(concat(bytes(0xc0 or tag), length, *body))
    }

    /** In one array: `+` would leave a copy of the secret at every step. */
    private fun concat(vararg parts: ByteArray): ByteArray =
        ByteBuffer.allocate(parts.sumOf { it.size }).also { all -> parts.forEach { all.put(it) } }.array()

    /** RFC 9580 section 3.2: the length in bits, then the bytes without leading zeros. */
    private fun mpi(value: ByteArray): ByteArray {
        val start = value.indexOfFirst { it != 0.toByte() }.let { if (it < 0) value.size else it }
        val size = value.size - start
        val bits = if (size == 0) 0 else size * 8 - (value[start].toInt() and 0xff).countLeadingZeroBits() + 24
        return ByteArray(2 + size).also {
            it[0] = (bits shr 8).toByte()
            it[1] = bits.toByte()
            value.copyInto(it, 2, start)
        }
    }

    private val PREFIX = bytes(0x40)
    private fun int(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
}

/** The arrays of one calculation that hold a private key. */
internal class PrivateArrays {
    private val arrays = mutableListOf<ByteArray>()
    fun own(array: ByteArray): ByteArray = array.also { arrays += it }
    fun wipe() = arrays.forEach { it.fill(0) }
}

/** Clears them all when [calculate] ends, also when it fails. What Bouncy Castle copies into its own
 *  objects can't be cleared. */
internal fun <T> wiping(calculate: PrivateArrays.() -> T): T = PrivateArrays().run {
    try {
        calculate()
    } finally {
        wipe()
    }
}

internal fun hexUpper(bytes: ByteArray): String = bytes.joinToString("") { "%02X".format(it) }
