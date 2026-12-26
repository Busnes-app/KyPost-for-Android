package org.kysecurity.mail.pgp

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.Request
import org.kysecurity.mail.executeDecoding
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.push.pairingEndpoint
import org.kysecurity.mail.security.openEncryptedPrefs

@Serializable
private data class AddressKeysDto(val records: List<AddressRecordDto>? = null) {
    override fun toString() = "AddressKeysDto(redacted)"
}

private val JSON = Json { ignoreUnknownKeys = true }

/** `GET /api/addresses/keys`: which private addresses have keys, and those keys' fingerprints. */
internal class AddressKeyClient(private val callFactory: Call.Factory) {
    /** Null when the server did not answer; see [AddressKeyList.fetch]. */
    suspend fun fetch(serverUrl: String, deviceId: String, deviceSecret: String): List<AddressRecordDto>? {
        val url = pairingEndpoint(serverUrl, "/api/addresses/keys") ?: return null
        val request = Request.Builder().url(url).get().pairingAuthHeaders(deviceId, deviceSecret).build()
        val response = withContext(Dispatchers.IO) {
            callFactory.executeDecoding(request, JSON, AddressKeysDto.serializer())
        }.getOrNull() ?: return null
        return when (response.code) {
            200 -> response.decoded?.records
            // A server without this route has no such keys.
            404 -> emptyList()
            else -> null
        }
    }
}

/** This device's copy of that list. Encrypted, because it names the account's private addresses. */
internal class AddressKeyStore(private val context: Context) {
    fun read(): String? = runCatching { openEncryptedPrefs(context, FILE).getString(RECORDS, null) }.getOrNull()

    fun write(records: String) {
        runCatching { openEncryptedPrefs(context, FILE).edit().putString(RECORDS, records).commit() }
            .onFailure { Log.w(TAG, "The list of address keys was not kept", it) }
    }

    /** False when something is left behind. */
    fun erase(): Boolean = context.deleteSharedPreferences(FILE)

    private companion object {
        const val TAG = "AddressKeyStore"
        const val FILE = "address_keys"
        const val RECORDS = "records"
    }
}

/** For one read. [turn] is taken before the pairing that [fetchList] asks with is read: after an
 *  unpair or a removal nothing of the old account is used or written any more. */
internal class PairedAddressKeyList(
    private val store: AddressKeyStore,
    private val turn: EnrollmentTurn,
    private val fetchList: suspend () -> List<AddressRecordDto>?,
) : AddressKeyList {
    override suspend fun fetch() = fetchList().takeIf { turn.isCurrent() }
    override fun kept() = store.read()
    override fun keep(records: String) {
        turn.take { store.write(records) }
    }
}
