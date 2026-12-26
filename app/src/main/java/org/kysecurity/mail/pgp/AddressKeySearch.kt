package org.kysecurity.mail.pgp

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection
import org.kysecurity.mail.pgp.AddressKeyV1.VERSION
import java.util.concurrent.ConcurrentHashMap

/** One record of the account's list, as the server sends it and as this device keeps it. Every
 *  field is read loosely: a record of a later version may use the same name for something else. */
@Serializable
internal data class AddressRecordDto(
    val version: JsonElement? = null,
    val address: JsonElement? = null,
    val secret: JsonElement? = null,
    val v4: JsonElement? = null,
    val v6: JsonElement? = null,
) {
    /** Redacted: it names a private address. */
    override fun toString() = "AddressRecordDto(redacted)"
}

@Serializable
internal data class AddressKeyPrints(@SerialName("fingerprint") val primary: String, val subkey: String)

/** A record never changes. [v4] and [v6] are null in one a newer version of the app made: that one
 *  is known only by its address and never read as if it were ours. */
@Serializable
internal data class AddressRecord(
    val version: String,
    val address: String,
    /** The fingerprint of the ring member its keys are calculated from. */
    val secret: String = "",
    val v4: AddressKeyPrints? = null,
    val v6: AddressKeyPrints? = null,
) {
    fun prints(keyVersion: Int): AddressKeyPrints? = if (keyVersion == 4) v4 else v6

    /** Redacted: it names a private address. */
    override fun toString() = "AddressRecord(redacted)"
}

/** Where the list comes from. The kept copy is what makes old mail readable without a server. */
internal interface AddressKeyList {
    /** Null: the server did not answer. Empty: it has no such keys, or doesn't know about them. */
    suspend fun fetch(): List<AddressRecordDto>?

    /** Null: nothing is kept, or it can't be read. The server has the list. */
    fun kept(): String?
    fun keep(records: String)
}

/**
 * What one held ring needs to open mail to private addresses: the secrets, and what was calculated
 * and read so far. It belongs to the ring and goes with it, see [PgpKeyring.wipe].
 */
internal class AddressKeys(val secrets: Map<String, PGPSecretKeyRing>) {
    @Volatile var records: List<AddressRecord> = emptyList()
    @Volatile var readKept = false
    @Volatile var loadedAt: Long? = null
    val calculated = ConcurrentHashMap<String, AddressKey>()

    /** One search at a time: the next one finds the list and the keys the first one got. */
    val turn = Mutex()

    fun clear() {
        records = emptyList()
        readKept = false
        loadedAt = null
        calculated.clear()
    }

    override fun toString() = "AddressKeys(redacted)"
}

/** How a search ended. */
internal sealed class AddressSearch {
    /** A key was right, whatever opening the message with it then gave. */
    class Tried(val result: DecryptResult) : AddressSearch() {
        override fun toString() = "Tried(redacted)"
    }

    /** The message was not opened, and this is what to say. */
    class Ended(val outcome: ReadOutcome) : AddressSearch()

    /** Nothing to do with a private address, as far as this device can tell. */
    object NoKey : AddressSearch()
}

/** How many records one opening tries when the message doesn't say whose key it needs. */
internal const val ADDRESS_KEY_LIMIT = 20
private const val LIST_FRESH_MS = 60_000L

private val JSON = Json { ignoreUnknownKeys = true; explicitNulls = false }

/** Opens a message that fits no key of the ring itself, with a key calculated for one of the
 *  account's private addresses. No Android imports. */
internal class AddressKeySearch(
    private val list: AddressKeyList,
    /** Milliseconds on a clock that only runs forward. */
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    /** [writtenTo]: the message's To and Cc. [from]: where an earlier try stopped, see
     *  [ReadOutcome.MoreAddresses]. [decrypt] tries the keys it is given. */
    suspend fun open(
        armoredMessage: String,
        writtenTo: List<String>,
        from: Int,
        decrypt: (PGPSecretKeyRingCollection) -> DecryptResult,
    ): AddressSearch {
        val epoch = EnrollmentSession.epoch
        val keys = EnrollmentSession.withKeyring { it.addressKeys } ?: return AddressSearch.NoKey
        if (keys.secrets.isEmpty()) return AddressSearch.NoKey
        val wanted = PgpDecryptor.messageKeys(armoredMessage)
        return keys.turn.withLock { Attempt(keys, epoch, wanted, decrypt).run(writtenTo, from) }
    }

    private inner class Attempt(
        private val keys: AddressKeys,
        private val epoch: Long,
        private val wanted: List<MessageKey>,
        private val decrypt: (PGPSecretKeyRingCollection) -> DecryptResult,
    ) {
        private var problem: ReadOutcome.DecryptFailed? = null

        suspend fun run(writtenTo: List<String>, from: Int): AddressSearch {
            openKept()

            // Named: a kept record is enough, so old mail opens without the server.
            var found = named()
            var answered = true
            if (found.isEmpty()) {
                answered = refresh()
                found = named()
            }
            tryKeys(found)?.let { return it }

            val versions = listOf(4, 6).filter { version ->
                val algorithm = if (version == 4) PublicKeyAlgorithmTags.ECDH else PublicKeyAlgorithmTags.MLKEM768_X25519
                wanted.any { it.hidden && it.algorithm == algorithm }
            }
            val written = writtenTo.map(::spelling).toSet()
            if (versions.isNotEmpty()) {
                // The addresses it is written to first. A blind copy is written to none of them.
                val (likely, others) = usable().asReversed().partition { it.address in written }
                val order = likely + others
                tryKeys(order.drop(from).take(ADDRESS_KEY_LIMIT).flatMap { r -> versions.map { r to it } })?.let { return it }
                if (order.size > from + ADDRESS_KEY_LIMIT) return AddressSearch.Ended(ReadOutcome.MoreAddresses(from + ADDRESS_KEY_LIMIT))
            }

            problem?.let { return AddressSearch.Ended(it) }
            if (!answered) return AddressSearch.Ended(ReadOutcome.DecryptFailed(NOT_ANSWERED, tryAgain = true))
            if (keys.records.any { it.v4 == null && (it.address in written || versions.isNotEmpty()) }) {
                return AddressSearch.Ended(ReadOutcome.DecryptFailed(NEWER_VERSION))
            }
            return AddressSearch.NoKey
        }

        private fun locked() = EnrollmentSession.epoch != epoch

        private fun usable() = keys.records.filter { it.v4 != null }

        private fun named(): List<Pair<AddressRecord, Int>> = usable().flatMap { record ->
            listOf(4, 6).filter { version -> record.prints(version)?.let { p -> wanted.any { it.names(version, p.subkey) } } == true }
                .map { record to it }
        }

        /** Null when none of [candidates] is the right key. */
        private suspend fun tryKeys(candidates: List<Pair<AddressRecord, Int>>): AddressSearch? {
            val rings = LinkedHashMap<String, PGPSecretKeyRing>()
            for ((record, version) in candidates) {
                currentCoroutineContext().ensureActive()
                if (locked()) return AddressSearch.Ended(ReadOutcome.NeedsUnlock)
                calculate(record, version)?.let { rings[it.fingerprint] = it.ring }
            }
            if (locked()) return AddressSearch.Ended(ReadOutcome.NeedsUnlock)
            if (rings.isEmpty()) return null
            val result = decrypt(PGPSecretKeyRingCollection(rings.values))
            return if (result is DecryptResult.Failed && result.noKey) null else AddressSearch.Tried(result)
        }

        /** Null when the key can't be used; [problem] then says why. */
        private fun calculate(record: AddressRecord, version: Int): AddressKey? {
            val expected = record.prints(version) ?: return null
            keys.calculated[expected.primary]?.let { return it }
            // Exactly the member the record names. Another secret would give another key.
            val member = keys.secrets[record.secret] ?: return refuse(
                "the key for ${record.address} is not among the keys on this device",
                noKey = true,
            )
            val key = runCatching {
                val secret = member.secretKey.extractPrivateKey(null).privateKeyDataPacket.encoded
                try {
                    if (version == 4) AddressKeyV1.v4(secret, record.address) else AddressKeyV1.v6(secret, record.address)
                } finally {
                    secret.fill(0)
                }
            }.getOrNull() ?: return refuse("the key for ${record.address} could not be calculated")
            if (key.fingerprint != expected.primary || key.subkey != expected.subkey) {
                return refuse("the key for ${record.address} does not match the one in the account's list, so it was not used")
            }
            keys.calculated[expected.primary] = key
            return key
        }

        private fun refuse(message: String, noKey: Boolean = false): AddressKey? {
            if (problem == null) problem = ReadOutcome.DecryptFailed(message, noKey)
            return null
        }

        private fun openKept() {
            if (keys.readKept) return
            val kept = runCatching { list.kept()?.let { JSON.decodeFromString(RECORDS, it) } }.getOrNull()
            merge(kept.orEmpty())
            keys.readKept = true
        }

        /** False: the server did not answer. */
        private suspend fun refresh(): Boolean {
            keys.loadedAt?.let { if (now() - it < LIST_FRESH_MS) return true }
            val answer = list.fetch() ?: return false
            // The keys went while the list was on its way: nothing of this account stays behind.
            if (locked()) return true
            keys.loadedAt = now()
            if (merge(answer)) runCatching { list.keep(JSON.encodeToString(ListSerializer(AddressRecord.serializer()), keys.records)) }
            return true
        }

        /** Adds what is new and takes nothing away: an answer that is empty or shorter never makes
         *  old mail unreadable. True: something was added. */
        private fun merge(answer: List<AddressRecordDto>): Boolean {
            val merged = LinkedHashSet(keys.records)
            answer.forEach { dto -> readAddressRecord(dto)?.let(merged::add) }
            if (merged.size == keys.records.size) return false
            keys.records = merged.toList()
            return true
        }
    }

    private companion object {
        val RECORDS = ListSerializer(AddressRecordDto.serializer())
        const val NOT_ANSWERED = "the list of your private addresses could not be loaded, and this message may need " +
            "a key from it. Check your connection, then try again"
        const val NEWER_VERSION = "it may need a key from a newer version of this app. Update the app, then open it again"
    }
}

/** Null for a record that makes no sense. */
internal fun readAddressRecord(dto: AddressRecordDto): AddressRecord? {
    val version = dto.version.text() ?: return null
    val address = spelling(dto.address.text() ?: return null)
    if (version != VERSION) return AddressRecord(version, address)
    return AddressRecord(
        version = version,
        address = address,
        secret = dto.secret.text().fingerprint(64) ?: return null,
        v4 = prints(dto.v4, 40) ?: return null,
        v6 = prints(dto.v6, 64) ?: return null,
    )
}

private fun prints(value: JsonElement?, length: Int): AddressKeyPrints? {
    val pair = value as? JsonObject ?: return null
    return AddressKeyPrints(
        primary = pair["fingerprint"].text().fingerprint(length) ?: return null,
        subkey = pair["subkey"].text().fingerprint(length) ?: return null,
    )
}

private fun spelling(address: String) = address.trim().lowercase()

private fun JsonElement?.text(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content

private fun String?.fingerprint(length: Int): String? =
    this?.uppercase()?.takeIf { it.length == length && it.all { c -> c in '0'..'9' || c in 'A'..'F' } }
