package org.kysecurity.mail.hosted

import android.security.keystore.KeyGenParameterSpec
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
        check(create)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setUnlockedDeviceRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .build()
        return KeyGenerator.getInstance("AES", "AndroidKeyStore").apply { init(spec) }.generateKey()
    }

    suspend fun authorize(activity: FragmentActivity, record: HostedBook, incoming: ByteArray? = null): Pair<ByteArray, ByteArray>? {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (incoming != null) cipher.init(Cipher.ENCRYPT_MODE, key(true))
        else cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, record.iv))
        val unlocked = suspendCancellableCoroutine<Cipher?> { pending ->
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
        } ?: return null
        unlocked.updateAAD(buildJsonArray { add(record.subscriber); add(record.device); add(record.scope) }.toString().toByteArray())
        return unlocked.iv to unlocked.doFinal(incoming ?: record.wrapped)
    }
}

internal fun HostedBook.coordinates(): MailScope {
    val parts = Json.parseToJsonElement(scope).jsonArray
    require(parts.size == 7)
    fun field(index: Int) = parts[index].jsonPrimitive.content
    return MailScope(field(0), field(1), field(2), field(3), field(4), field(5), field(6).toInt())
}
