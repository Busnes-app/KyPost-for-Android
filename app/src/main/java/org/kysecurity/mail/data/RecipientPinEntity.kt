package org.kysecurity.mail.data

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Query
import androidx.room.Upsert
import org.kysecurity.mail.mail.addressKey

/**
 * A key verified on this device (the PGP QR flow) for one address. While an address has a pin,
 * only its pinned keys are accepted for it; keys that arrive through sync are never pins, so a
 * contact replaced or rewritten by the server cannot change what is accepted. Re-verifying
 * replaces the pin; only a local wipe or unpair clears the table.
 */
@Entity(tableName = "recipient_pins", primaryKeys = ["address", "fingerprint"])
data class RecipientPinEntity(
    /** [org.kysecurity.mail.mail.addressKey]; rows from before it are lowercased and trimmed only. */
    val address: String,
    /** Empty when the key would not fingerprint; the sender refuses such a pin. */
    val fingerprint: String,
    val publicKey: String,
    val confirmed: Boolean,
)

@Dao
interface RecipientPinDao {
    @Query("SELECT * FROM recipient_pins")
    suspend fun all(): List<RecipientPinEntity>

    /** However the address was written when it was pinned: a miss would skip the pin in silence.
     *  Compared here, since SQL can't; the table holds only keys checked in person. */
    suspend fun forAddress(address: String): List<RecipientPinEntity> {
        val key = addressKey(address)
        return all().filter { addressKey(it.address) == key }
    }

    @Upsert
    suspend fun upsertAll(pins: List<RecipientPinEntity>)

    @Query("DELETE FROM recipient_pins WHERE address IN (:addresses)")
    suspend fun deleteForAddresses(addresses: List<String>)

    @Query("DELETE FROM recipient_pins")
    suspend fun clearAll()
}

/**
 * The pins one pre-migration contact row stands for: the key the earlier lookup trusted for each
 * of its addresses. That lookup required both a key and a fingerprint and matched addresses
 * trimmed and case-insensitively, so the same rules apply here.
 */
internal fun legacyPins(
    emailsJson: String?,
    publicKey: String?,
    fingerprint: String?,
    confirmed: Boolean,
): List<RecipientPinEntity> {
    if (publicKey.isNullOrBlank() || fingerprint.isNullOrBlank()) return emptyList()
    // Keyed on what the bytes are: a row whose new key was rejected kept the previous fingerprint.
    // Confirmation stays only with a key that is the one its fingerprint names; a key that will
    // not fingerprint becomes a refusal pin, as the sender treats it.
    val actual = org.kysecurity.mail.pgp.PgpFingerprint.compute(publicKey)
    val keyConfirmed = confirmed && actual == fingerprint
    val addresses = runCatching {
        legacyJson.decodeFromString(
            kotlinx.serialization.builtins.ListSerializer(org.kysecurity.mail.contacts.ContactFieldDto.serializer()),
            emailsJson.orEmpty(),
        )
    }.getOrDefault(emptyList())
    return addresses.map { it.value.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()
        .map { RecipientPinEntity(it, actual.orEmpty(), publicKey, keyConfirmed) }
}

private val legacyJson = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
