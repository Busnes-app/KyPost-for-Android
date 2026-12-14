package org.kysecurity.mail.contacts

import java.io.ByteArrayInputStream
import java.time.Instant
import java.util.Base64
import kotlinx.serialization.json.*
import org.bouncycastle.bcpg.PacketFormat
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.kysecurity.mail.data.PendingContactChangeEntity
import org.kysecurity.mail.hosted.MailScope
import org.kysecurity.mail.hosted.string

internal val bookJson = Json { ignoreUnknownKeys = true }
private val emptyBook = """{"rows":[],"groups":[]}""".encodeToByteArray()

internal class HostedSnapshot(val revision: Long, val plain: ByteArray) {
    val document = Json.parseToJsonElement(plain.decodeToString(throwOnInvalidSequence = true)).jsonObject
    val rows = document.getValue("rows").jsonArray.map { it.jsonObject }
    val groups = document.getValue("groups").jsonArray.map { it.jsonObject }

    init {
        require(rows.size <= 10_000 && rows.map { it.string("uid") }.toSet().size == rows.size)
        require(groups.map { it.string("id") }.toSet().size == groups.size)
    }

    /** Patch fields actually changed by the editor. Keep untouched nested web JSON verbatim. */
    fun edited(changes: List<PendingContactChangeEntity>): ByteArray {
        val byId = rows.associateBy { it.string("uid") }.toMutableMap()
        for (change in changes) {
            val dto = requireNotNull(change.toWireDtoOrNull(bookJson))
            val old = byId[dto.uid]
            if (dto.deleted) {
                byId.remove(dto.uid)
                continue
            }
            val previous = old?.let { bookJson.decodeFromJsonElement<ContactDto>(it) } ?: ContactDto()
            val before = bookJson.encodeToJsonElement(previous).jsonObject
            val after = bookJson.encodeToJsonElement(dto).jsonObject
            val record = old.orEmpty().toMutableMap()
            // The Kotlin serializer omits defaults. Webmail still needs a name when it is cleared.
            record["fn"] = JsonPrimitive(dto.fn)
            for (name in before.keys + after.keys) {
                if (before[name] == after[name] || name in setOf("fn", "omitUnusableKey", "rev", "createdAt", "updatedAt")) continue
                val updated = after[name]
                when {
                    updated is JsonArray && before[name] is JsonArray -> {
                        // Preserve additional web fields on unchanged entries after a reorder or deletion.
                        val original = record.getValue(name).jsonArray
                        val remaining = before.getValue(name).jsonArray.withIndex().toMutableList()
                        record[name] = JsonArray(updated.map { item ->
                            val match = remaining.indexOfFirst { it.value == item }
                            if (match < 0) item else original[remaining.removeAt(match).index]
                        })
                    }
                    updated == null -> record.remove(name)
                    else -> record[name] = updated
                }
            }
            val stamp = JsonPrimitive(Instant.ofEpochMilli(change.createdAtEpochMs).toString())
            record["createdAt"] = old?.get("createdAt") ?: stamp
            record["updatedAt"] = stamp
            record["rev"] = JsonPrimitive(previous.rev + 1)
            record["discoveryCreated"] = JsonPrimitive(false)
            val replaced = previous.pgpKey?.trim() != dto.pgpKey?.trim()
            if (replaced || previous.emails != dto.emails) {
                for (flag in listOf("pgpKeyVerified","pgpKeyV6Verified","discoverySuppressed")) record[flag] = JsonPrimitive(false)
            }
            if (replaced) {
                for (field in listOf("pgpKeyV6","pgpKeyV6Fingerprint","pgpKeyFingerprint","pgpKeySource")) record.remove(field)
                dto.pgpKey?.takeIf { it.isNotBlank() }?.let {
                    record["pgpKeyFingerprint"] = JsonPrimitive(publicKey(it).fingerprint.joinToString("") { b -> "%02x".format(b) })
                    record["pgpKeySource"] = JsonPrimitive("manual")
                }
            }
            byId[dto.uid] = JsonObject(record)
        }
        return JsonObject(document + ("rows" to JsonArray(byId.values.toList()))).toString().encodeToByteArray()
    }

    fun payload(scope: MailScope, key: ByteArray): JsonObject {
        val crypto = ContactBookCrypto(scope.org, scope.subject, scope.version)
        val envelope = crypto.seal(key, revision + 1, plain)
        val check = crypto.open(key, revision + 1, envelope)
        try { require(check.contentEquals(plain)) } finally { check.fill(0) }
        val addresses = rows.asSequence().flatMap { row ->
            row["emails"]?.jsonArray.orEmpty().asSequence().map { it.jsonObject.getValue("value").jsonPrimitive.content }
        }
        val tags = crypto.addressTags(key, addresses).iterator()
        val index = buildJsonArray {
            for (row in rows) {
                val cert = sequenceOf("pgpKey", "pgpKeyV6").mapNotNull { row[it]?.jsonPrimitive?.contentOrNull }.firstOrNull { it.isNotBlank() }
                val primary = cert?.let {
                    val packet = publicKey(it).publicKeyPacket.getEncoded(PacketFormat.CURRENT)
                    require(packet.size <= 16384 && packet.first() == 0xc6.toByte())
                    Base64.getEncoder().encodeToString(packet)
                }
                for (email in row["emails"]?.jsonArray.orEmpty()) {
                    if (normalizedAddress(email.jsonObject.getValue("value").jsonPrimitive.content).isEmpty()) continue
                    addJsonObject {
                        put("tag", tags.next())
                        if (primary != null) put("primary", primary)
                    }
                }
            }
        }
        return buildJsonObject {
            put("revision", revision); put("subject", scope.subject); put("org", scope.org)
            putJsonObject("book") {
                put("envelope", Base64.getEncoder().encodeToString(envelope)); put("index", index)
                putJsonArray("photos") {
                    for (row in rows) row["photoRef"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotEmpty() }?.let {
                        require(it.matches(Regex("[a-f0-9]{64}\\.enc")))
                        add(it)
                    }
                }
            }
        }
    }

    companion object {
        fun open(scope: MailScope, key: ByteArray, wire: JsonObject): HostedSnapshot {
            require(wire.string("org") == scope.org && wire.string("subject") == scope.subject)
            require("legacy" !in wire && "groups" !in wire)
            val revision = wire.getValue("revision").jsonPrimitive.long
            require(revision in 0..9_007_199_254_740_991L)
            val book = wire.getValue("book")
            if (book == JsonNull) return HostedSnapshot(revision, emptyBook.copyOf())
            val envelope = Base64.getDecoder().decode(book.jsonObject.string("envelope"))
            return HostedSnapshot(revision, ContactBookCrypto(scope.org, scope.subject, scope.version).open(key, revision, envelope))
        }

        private fun publicKey(armored: String): org.bouncycastle.openpgp.PGPPublicKey {
            val factory = BcPGPObjectFactory(PGPUtil.getDecoderStream(ByteArrayInputStream(armored.toByteArray())))
            val ring = factory.nextObject() as PGPPublicKeyRing
            require(factory.nextObject() == null && ring.publicKey.isMasterKey)
            return ring.publicKey
        }
    }
}
