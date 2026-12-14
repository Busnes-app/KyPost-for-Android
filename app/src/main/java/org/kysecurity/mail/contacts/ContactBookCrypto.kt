package org.kysecurity.mail.contacts

import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.add
import org.kysecurity.mail.push.hkdfSha256

/** Webmail keyring/1. Scope comes from the verified handoff, never from the downloaded book.
 * The caller owns the unlocked app subkey and clears it when the foreground operation ends. */
internal class ContactBookCrypto(private val org: String, private val subject: String, private val keyVersion: Int) {
    init {
        require(keyVersion > 0)
        for (part in listOf(org, subject)) {
            require(part.isNotBlank() && '\u0000' !in part && part.toByteArray().decodeToString() == part)
        }
    }

    private fun context(revision: Long): ByteArray {
        require(revision in 1..9_007_199_254_740_991L)
        return listOf("kypost/keyring-wrap/v1", org, subject, "contacts/1/$revision", keyVersion.toString())
            .joinToString("\u0000").toByteArray()
    }

    private inline fun <T> derived(subkey: ByteArray, info: ByteArray, use: (ByteArray) -> T): T {
        require(subkey.size == 32)
        val key = hkdfSha256(subkey, ByteArray(32), info, 32)
        return try { use(key) } finally { key.fill(0) }
    }

    fun open(subkey: ByteArray, revision: Long, envelope: ByteArray): ByteArray {
        require(envelope.size in 33..MAX_ENVELOPE)
        val input = ByteBuffer.wrap(envelope)
        require(input.get() == 1.toByte() && input.int == keyVersion)
        val info = context(revision)
        return derived(subkey, info) { key ->
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, envelope, 5, 12))
            cipher.updateAAD(info)
            cipher.doFinal(envelope, 17, envelope.size - 17)
        }
    }

    fun seal(subkey: ByteArray, revision: Long, plaintext: ByteArray): ByteArray {
        require(plaintext.size <= MAX_ENVELOPE - 33)
        val info = context(revision)
        val nonce = ByteArray(12).also(random::nextBytes)
        return derived(subkey, info) { key ->
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(info)
            ByteBuffer.allocate(plaintext.size + 33).put(1).putInt(keyVersion).put(nonce)
                .put(cipher.doFinal(plaintext)).array()
        }
    }

    /** Batch once per snapshot. Webmail uses JSON here, unlike the NUL-separated envelope AAD. */
    fun addressTags(subkey: ByteArray, emails: Sequence<String>): List<String> {
        val info = buildJsonArray {
            add("kypost/contacts/index/1")
            add(org)
            add(subject)
            add(keyVersion)
        }.toString().toByteArray()
        return derived(subkey, info) { key ->
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            buildList {
                for (email in emails) {
                    val address = normalizedAddress(email)
                    if (address.isEmpty()) continue
                    require(size < 100_000)
                    add(Base64.getEncoder().encodeToString(mac.doFinal(address.toByteArray())))
                }
            }
        }
    }

    private companion object {
        const val MAX_ENVELOPE = 24 * 1024 * 1024 // 32 MiB wire limit before base64 and JSON overhead.
        val random = SecureRandom()
    }
}

internal fun normalizedAddress(email: String) = email.trim { it == '\uFEFF' || (it.isWhitespace() && it !in '\u001C'..'\u001F') }.lowercase()
