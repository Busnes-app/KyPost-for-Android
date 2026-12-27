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

/** A record never changes. One that a newer version of the app made is never read as if it were
 *  ours: its address, and its prints if they are where ours are, only serve to say that a message
 *  needs an update. */
@Serializable
internal data class AddressRecord(
    val version: String,
    val address: String,
    /** The fingerprint of the ring member its keys are calculated from. */
    val secret: String = "",
    val v4: AddressKeyPrints? = null,
    val v6: AddressKeyPrints? = null,
) {
    val isOurs get() = version == VERSION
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

internal data class Calculation(val secret: String, val address: String, val version: Int) {
    /** Redacted: it names a private address. */
    override fun toString() = "Calculation(redacted)"
}

/** [prints] is null when there is no key for it, and [key] when the key didn't match the list: of one
 *  that isn't used only the fingerprints stay. */
internal class Calculated(val prints: AddressKeyPrints?, val key: AddressKey?)

/**
 * What one held ring needs to open mail to private addresses: the secrets, and what was calculated
 * and read so far. It belongs to the ring and goes with it, see [PgpKeyring.wipe].
 */
internal class AddressKeys(val secrets: Map<String, PGPSecretKeyRing>) {
    @Volatile var records: List<AddressRecord> = emptyList()

    /** Newer than those, and more than are kept. */
    @Volatile var unkept: List<AddressRecord> = emptyList()
    @Volatile var readKept = false
    @Volatile var loadedAt: Long? = null

    /** When a request last failed, null after one that was answered. */
    @Volatile var failedAt: Long? = null
    val calculated = ConcurrentHashMap<Calculation, Calculated>()

    /** One search at a time: the next one finds the list and the keys the first one got. */
    val turn = Mutex()

    fun clear() {
        records = emptyList()
        unkept = emptyList()
        readKept = false
        loadedAt = null
        failedAt = null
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

/** How many records one opening tries when the message doesn't say whose key it needs, and how many
 *  keys it calculates when it does. */
internal const val ADDRESS_KEY_LIMIT = 20

/** How many records are kept. A kept one never makes room: what comes after them lasts as long as
 *  the ring is held. */
internal const val ADDRESS_RECORD_LIMIT = 10_000
private const val LIST_FRESH_MS = 60_000L

/** The wait after a failed request. Short, for somebody whose connection comes back. */
private const val LIST_RETRY_MS = 10_000L

private val JSON = Json { ignoreUnknownKeys = true; explicitNulls = false }

/** Opens a message that fits no key of the ring itself, with a key calculated for one of the
 *  account's private addresses. No Android imports. */
internal class AddressKeySearch(
    private val list: AddressKeyList,
    /** Milliseconds on a clock that only runs forward. */
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    /** [writtenTo]: the message's To and Cc. [from]: where an earlier try stopped, see
     *  [ReadOutcome.MoreAddresses]. [refusedKey]: a key of the ring fits, but is too weak to use.
     *  [decrypt] tries the keys it is given. */
    suspend fun open(
        armoredMessage: String,
        writtenTo: List<String>,
        from: Int,
        refusedKey: Boolean,
        decrypt: (PGPSecretKeyRingCollection) -> DecryptResult,
    ): AddressSearch {
        val epoch = EnrollmentSession.epoch
        val keys = EnrollmentSession.withKeyring { it.addressKeys } ?: return AddressSearch.NoKey
        if (keys.secrets.isEmpty()) return AddressSearch.NoKey
        val wanted = MessageKeys(PgpDecryptor.messageKeys(armoredMessage))
        return keys.turn.withLock { Attempt(keys, epoch, wanted, decrypt).run(writtenTo, from, refusedKey) }
    }

    private inner class Attempt(
        private val keys: AddressKeys,
        private val epoch: Long,
        private val wanted: MessageKeys,
        private val decrypt: (PGPSecretKeyRingCollection) -> DecryptResult,
    ) {
        private var problem: ReadOutcome.DecryptFailed? = null

        /** Keys that may still be calculated for a message that names the one it needs. */
        private var left = ADDRESS_KEY_LIMIT
        private var more = false
        private val tried = mutableSetOf<Pair<Calculation, String>>()

        suspend fun run(writtenTo: List<String>, from: Int, refusedKey: Boolean): AddressSearch {
            openKept()

            // Named: a kept record is enough, so old mail opens without the server. When none is
            // right, the server may have a better one.
            tryNamed()?.let { return it }
            val answered = refresh()
            if (locked()) return AddressSearch.Ended(ReadOutcome.NeedsUnlock)
            tryNamed()?.let { return it }
            if (more) return AddressSearch.Ended(ReadOutcome.MoreAddresses(from))

            val versions = listOf(4, 6).filter { version ->
                wanted.hides(if (version == 4) PublicKeyAlgorithmTags.ECDH else PublicKeyAlgorithmTags.MLKEM768_X25519)
            }
            val written = writtenTo.map(::spelling).toSet()
            if (versions.isNotEmpty()) {
                // The addresses it is written to first. A blind copy is written to none of them.
                val (likely, others) = usable().partition { it.address in written }
                val order = likely + others
                tryKeys(order.drop(from).take(ADDRESS_KEY_LIMIT).flatMap { r -> versions.map { r to it } })?.let { return it }
                if (order.size > from + ADDRESS_KEY_LIMIT) return AddressSearch.Ended(ReadOutcome.MoreAddresses(from + ADDRESS_KEY_LIMIT))
            }

            if (!answered) {
                // The message names the refused key, so the list would not help.
                if (refusedKey && versions.isEmpty()) return AddressSearch.NoKey
                return AddressSearch.Ended(ReadOutcome.DecryptFailed(NOT_ANSWERED, noKey = true, tryAgain = true))
            }
            problem?.let { return AddressSearch.Ended(it) }
            val newer = (keys.records + keys.unkept).filterNot { it.isOurs }
            if (newer.any { it.address in written || versions.isNotEmpty() || names(4, it.v4?.subkey) || names(6, it.v6?.subkey) }) {
                return AddressSearch.Ended(ReadOutcome.DecryptFailed(NEWER_VERSION))
            }
            return AddressSearch.NoKey
        }

        private fun locked() = EnrollmentSession.epoch != epoch

        /** Newest first. */
        private fun usable() = (keys.records + keys.unkept).filter { it.isOurs }.asReversed()

        private fun names(version: Int, subkey: String?) = subkey != null && wanted.names(version, subkey)

        /** One key at a time, so the right one ends the search. Only a wrong list has many that fail. */
        private suspend fun tryNamed(): AddressSearch? {
            for (record in usable()) for (version in listOf(4, 6)) {
                val prints = record.prints(version) ?: continue
                val calculation = Calculation(record.secret, record.address, version)
                if (!names(version, prints.subkey) || !tried.add(calculation to prints.primary)) continue
                // A record without its secret costs no calculation, so it doesn't count.
                if (record.secret in keys.secrets && !keys.calculated.containsKey(calculation) && left-- <= 0) {
                    more = true
                    return null
                }
                tryKeys(listOf(record to version))?.let { return it }
            }
            return null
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
            if (locked()) {
                (result as? DecryptResult.Ok)?.plaintext?.fill(0)
                return AddressSearch.Ended(ReadOutcome.NeedsUnlock)
            }
            return if (result is DecryptResult.Failed && result.noKey) null else AddressSearch.Tried(result)
        }

        /** Null when the key can't be used; [problem] then says why. What the record says is checked
         *  every time, also when the key was calculated before. */
        private fun calculate(record: AddressRecord, version: Int): AddressKey? {
            val expected = record.prints(version) ?: return null
            // Exactly the member the record names. Another secret would give another key.
            val member = keys.secrets[record.secret] ?: return refuse(
                "the key for ${record.address} is not among the keys on this device",
                noKey = true,
            )
            val calculation = Calculation(record.secret, record.address, version)
            val calculated = keys.calculated[calculation]?.takeUnless { it.key == null && it.prints == expected }
                ?: calculate(member, record.address, version).let { key ->
                    val prints = key?.let { AddressKeyPrints(it.fingerprint, it.subkey) }
                    Calculated(prints, key.takeIf { prints == expected }).also { keys.calculated[calculation] = it }
                }
            if (calculated.prints == null) return refuse("the key for ${record.address} could not be calculated")
            return calculated.key?.takeIf { calculated.prints == expected }
                ?: refuse("the key for ${record.address} does not match the one in the account's list, so it was not used")
        }

        private fun calculate(member: PGPSecretKeyRing, address: String, version: Int): AddressKey? = runCatching {
            val secret = member.secretKey.extractPrivateKey(null).privateKeyDataPacket.encoded
            try {
                if (version == 4) AddressKeyV1.v4(secret, address) else AddressKeyV1.v6(secret, address)
            } finally {
                secret.fill(0)
            }
        }.getOrNull()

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

        /** False: the server did not answer, now or a moment ago. */
        private suspend fun refresh(): Boolean {
            keys.loadedAt?.let { if (now() - it < LIST_FRESH_MS) return true }
            keys.failedAt?.let { if (now() - it < LIST_RETRY_MS) return false }
            // One with more than can be held is refused as a whole, so none is left out unsaid.
            val answer = list.fetch()?.takeIf { it.size <= 2 * ADDRESS_RECORD_LIMIT }
            // The keys went while the list was on its way: nothing of this account stays behind.
            if (locked()) return true
            if (answer == null) {
                keys.failedAt = now()
                return false
            }
            keys.loadedAt = now()
            keys.failedAt = null
            if (merge(answer)) runCatching { list.keep(JSON.encodeToString(ListSerializer(AddressRecord.serializer()), keys.records)) }
            return true
        }

        /** Adds what is new and takes no kept record away: no answer makes old mail unreadable.
         *  True: there is more to keep. */
        private fun merge(answer: List<AddressRecordDto>): Boolean {
            val added = answer.mapNotNullTo(LinkedHashSet(), ::readAddressRecord) - (keys.records + keys.unkept).toSet()
            val fits = added.take(ADDRESS_RECORD_LIMIT - keys.records.size)
            keys.records += fits
            keys.unkept = (keys.unkept + added.drop(fits.size)).takeLast(ADDRESS_RECORD_LIMIT)
            return fits.isNotEmpty()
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
    if (version.length > 32 || address.length > 254) return null
    if (version != VERSION) return AddressRecord(version, address, v4 = prints(dto.v4, 40), v6 = prints(dto.v6, 64))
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
