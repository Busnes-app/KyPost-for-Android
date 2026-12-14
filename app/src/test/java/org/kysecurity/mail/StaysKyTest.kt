package org.kysecurity.mail

import org.junit.Test
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.pgp.LEGACY_OUTER_PLACEHOLDER_SUBJECT
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The Krotri rename changes display names only. These identifiers keep users' data, keys,
 *  pairings and installs working, so they stay Ky. */
class StaysKyTest {

    private fun file(path: String): File =
        listOf(File(path), File("app/$path")).firstOrNull { it.exists() }
            ?: error("Could not locate $path from ${File(".").absolutePath}")

    @Test
    fun applicationIdsAndNamespace() {
        val expectedId = mapOf(
            "krotriPlay" to "org.kysecurity.mail",
            "krotriGithub" to "org.kysecurity.mail.github",
            "krotriFdroid" to "org.kysecurity.mail.krotri.fdroid",
            "kyGithub" to "org.kysecurity.mail.ky.github",
            "kyFdroid" to "org.kysecurity.mail.fdroid",
        ).getValue(BuildConfig.FLAVOR)
        assertEquals(expectedId, BuildConfig.APPLICATION_ID)
        assertEquals("org.kysecurity.mail", BuildConfig::class.java.packageName)
    }

    /** AccountManager finds the synced contacts by name plus type; a new name orphans them. */
    @Test
    fun contactsAccount() {
        assertEquals("KyPost", DeviceContactAccount.ACCOUNT_NAME)
        assertEquals("${BuildConfig.APPLICATION_ID}.contacts", DeviceContactAccount.ACCOUNT_TYPE)
    }

    @Test
    fun oldEncryptedSubjectIsStillRecognised() {
        assertEquals("[Encrypted] Email Sent by KyPost", LEGACY_OUTER_PLACEHOLDER_SUBJECT)
    }

    @Test
    fun identifiersInSource() {
        val pins = mapOf(
            // Notification channel ids: a new id is a new channel, losing the user's settings.
            "src/main/java/org/kysecurity/mail/push/PushNotificationDispatcher.kt" to listOf(
                "CHANNEL_ID = \"kypost_push\"",
                "MFA_CHANNEL_ID = \"kypost_mfa\"",
            ),
            "src/main/AndroidManifest.xml" to listOf(
                "android:value=\"kypost_push\"",
                // The pairing link the server emits and the phishing scanner matches.
                "android:host=\"native-pair\"\n                    android:scheme=\"kypost\"",
            ),
            // Keystore aliases: the keys under them protect stored credentials.
            "src/main/java/org/kysecurity/mail/security/CredentialCipher.kt" to listOf(
                "PEPPER_KEY_ALIAS = \"kypost_credential_pepper\"",
                "PIN_PEPPER_KEY_ALIAS = \"kypost_pin_pepper\"",
            ),
            "src/main/java/org/kysecurity/mail/push/PairingModels.kt" to listOf("\"kypost://native-pair?\""),
            "src/main/java/org/kysecurity/mail/mail/CalendarInvite.kt" to listOf("\"PRODID:-//KyPost//Android//EN\""),
            // Release signing reads these; the release workflow sets them.
            "build.gradle.kts" to listOf("\"KYPOST_KEYSTORE\"", "\"KYPOST_STORE_PASSWORD\"", "namespace = \"org.kysecurity.mail\""),
        )
        pins.forEach { (path, texts) ->
            val text = file(path).readText()
            texts.forEach { assertTrue(it in text, "$path no longer has $it") }
        }
    }
}
