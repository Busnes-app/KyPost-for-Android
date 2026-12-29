package org.kysecurity.mail.pgp

import android.content.Context
import androidx.room.withTransaction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.mail.contacts.toDto
import org.kysecurity.mail.data.AppDatabase
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.RecipientPinEntity
import org.kysecurity.mail.mail.addressKey
import org.kysecurity.mail.mail.mailAddress

internal class RoomLocalSignerKeys(private val database: () -> AppDatabase) : LocalSignerKeyLookup {
    constructor(context: Context) : this({ DataRuntime.graph(context.applicationContext).database })

    override suspend fun keysFor(address: String): List<LocalSignerKey> = keysForAll(listOf(address)).getValue(address)

    /** One transaction: a contact sync that writes meanwhile is seen for every address or for none. */
    override suspend fun keysForAll(addresses: List<String>): Map<String, List<LocalSignerKey>> {
        if (addresses.all { it.isBlank() }) return addresses.associateWith { emptyList() }
        return withContext(Dispatchers.IO) {
            val db = database()
            db.withTransaction { addresses.associateWith { keysIn(db, it) } }
        }
    }

    private suspend fun keysIn(db: AppDatabase, address: String): List<LocalSignerKey> {
        if (address.isBlank()) return emptyList()
        // pinnedForEmail, never search: search is capped at five name-ordered rows, which let
        // relay-supplied contacts evict the pin. Exact match in Kotlin, not the SQL LIKE, so a
        // substring cannot admit a lookalike. Asked for the part before the @ only: the domain
        // may be written in another way there.
        val contactKeys = db.contactDao().pinnedForEmail(mailAddress(address).ifEmpty { address.trim() }.substringBeforeLast('@'))
            .filter { it.hasEmail(address) }
            .mapNotNull { it.toLocalSignerKey() }
        // Read-only: revocations reach pins when a contact is saved (ContactSyncRepository).
        return authoritativeKeys(db.recipientPinDao().forAddress(address), contactKeys)
    }
}

/** Keys verified on this device are the only ones accepted for their address; a synced contact
 *  key is consulted only for an address with no pin, which is the behaviour before pins existed.
 *  A pin is confirmed only while its bytes are the key its fingerprint names; one that is not
 *  is still returned, so the sender refuses it. */
internal fun authoritativeKeys(pins: List<RecipientPinEntity>, contactKeys: List<LocalSignerKey>): List<LocalSignerKey> =
    if (pins.isEmpty()) {
        contactKeys
    } else {
        pins.map {
            val intact = it.fingerprint.isNotEmpty() && PgpFingerprint.compute(it.publicKey) == it.fingerprint
            LocalSignerKey(publicKey = it.publicKey, confirmed = it.confirmed && intact, pinned = true)
        }
    }

/** Exact match of one address against a DECODED one, however either is written. */
internal fun ContactEntity.hasEmail(address: String): Boolean =
    runCatching { addressKey(address).let { key -> toDto().emails.any { addressKey(it.value) == key } } }
        .getOrDefault(false)

/** Never confirmed: sync can create the row, and only a pin records an in-person check. Still
 *  returned, alarms or not, so a foreign signature reads KEY_CHANGED. */
internal fun ContactEntity.toLocalSignerKey(): LocalSignerKey? {
    val key = pgpKey?.takeIf { it.isNotBlank() } ?: return null
    if (pgpKeyFingerprint.isNullOrBlank()) return null
    return LocalSignerKey(publicKey = key, confirmed = false)
}
