package org.kysecurity.mail.hosted

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.*
import org.kysecurity.mail.R
import org.kysecurity.mail.data.HostedBook

// A new provider-generated nonce for each wrap. Stored IVs are only accepted by the opener.
internal fun newMailWrapCipher(key: SecretKey): Cipher =
    Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

internal fun newMailOpenCipher(key: SecretKey, iv: ByteArray): Cipher {
    require(iv.size == 12)
    return Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
    }
}

internal fun mailKeyBinding(subscriber: String, device: String, scope: String) =
    buildJsonArray { add(subscriber); add(device); add(scope) }.toString().encodeToByteArray()

/** The device key is gone or Android invalidated it (a new fingerprint does that); only a fresh
 *  sign-in, which wraps the book key again, recovers. */
internal class MailKeyLost : Exception()

internal object MailVault {
    private const val alias = "mail.hosted.subkey.v1"
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun forget() {
        store().apply {
            if (containsAlias(alias)) deleteEntry(alias)
            check(!containsAlias(alias))
        }
    }

    private fun key(create: Boolean): SecretKey {
        (store().getKey(alias, null) as? SecretKey)?.let { return it }
        if (!create) throw MailKeyLost()
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setUnlockedDeviceRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .build()
        return KeyGenerator.getInstance("AES", "AndroidKeyStore").apply { init(spec) }.generateKey()
    }

    suspend fun wrap(
        activity: FragmentActivity,
        subscriber: String,
        device: String,
        scope: String,
        secret: ByteArray,
    ): HostedBook? {
        // A key invalidated since the last sign-in can never wrap again: replace it.
        val fresh = try { newMailWrapCipher(key(true)) } catch (_: KeyPermanentlyInvalidatedException) {
            forget()
            newMailWrapCipher(key(true))
        }
        val cipher = authorize(activity, fresh) ?: return null
        cipher.updateAAD(mailKeyBinding(subscriber, device, scope))
        return HostedBook(subscriber = subscriber, device = device, scope = scope,
            iv = cipher.iv, wrapped = cipher.doFinal(secret))
    }

    suspend fun open(activity: FragmentActivity, record: HostedBook): ByteArray? {
        val opening = try { newMailOpenCipher(key(false), record.iv) } catch (_: KeyPermanentlyInvalidatedException) {
            throw MailKeyLost()
        }
        val cipher = authorize(activity, opening) ?: return null
        cipher.updateAAD(mailKeyBinding(record.subscriber, record.device, record.scope))
        return cipher.doFinal(record.wrapped)
    }

    private suspend fun authorize(activity: FragmentActivity, cipher: Cipher): Cipher? =
        suspendCancellableCoroutine { pending ->
            val prompt = BiometricPrompt(activity, activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (pending.isActive) pending.resume(result.cryptoObject?.cipher)
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (pending.isActive) pending.resume(null)
                }
            })
            pending.invokeOnCancellation { activity.runOnUiThread { prompt.cancelAuthentication() } }
            prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(activity.getString(R.string.book_unlock))
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                .build(), BiometricPrompt.CryptoObject(cipher))
        }
}

internal fun HostedBook.coordinates(): MailScope {
    val parts = Json.parseToJsonElement(scope).jsonArray
    require(parts.size == 7)
    fun field(index: Int) = parts[index].jsonPrimitive.content
    return MailScope(field(0), field(1), field(2), field(3), field(4), field(5), field(6).toInt())
}
