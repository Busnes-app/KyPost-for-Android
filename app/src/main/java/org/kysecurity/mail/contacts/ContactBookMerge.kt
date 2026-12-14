package org.kysecurity.mail.contacts

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Only authenticated, decrypted snapshots enter this layer. Keep full web records, including
 * fields older clients cannot edit. A conflict has no publishable bytes. */
internal sealed interface ContactBookMerge {
    class Ready(val plaintext: ByteArray) : ContactBookMerge
    class Conflict(val contactIds: Set<String>, val groupIds: Set<String>) : ContactBookMerge
}

private fun JsonPrimitive.recordId(): String {
    require(isString && content.isNotBlank())
    return content
}

private fun JsonObject.records(collection: String, key: String): Map<String, JsonObject> {
    val records = getValue(collection).jsonArray
    if (collection == "rows") require(records.size <= 10_000)
    return buildMap {
        for (item in records) {
            val row = item.jsonObject
            require(put(row.getValue(key).jsonPrimitive.recordId(), row) == null)
        }
    }
}

/** Rebase a complete local snapshot on the latest web revision. An identical remote result
 * also covers an acknowledged write whose response was lost. Never guess at same-row edits. */
internal fun mergeContactBook(baseline: ByteArray, local: ByteArray, latest: ByteArray): ContactBookMerge {
    fun decode(bytes: ByteArray) = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    val before = decode(baseline)
    val edited = decode(local)
    val web = decode(latest)
    val contacts = mutableSetOf<String>()
    val groups = mutableSetOf<String>()

    fun rebase(collection: String, key: String, conflicts: MutableSet<String>): Map<String, JsonObject> {
        val base = before.records(collection, key)
        val changes = edited.records(collection, key)
        val result = web.records(collection, key).toMutableMap()
        for (id in base.keys + changes.keys) {
            val next = changes[id]
            if (next == base[id] || next == result[id]) continue
            if (result[id] != base[id]) conflicts.add(id)
            else if (next == null) result.remove(id)
            else result[id] = next
        }
        return result
    }

    val rows = rebase("rows", "uid", contacts)
    val memberships = rebase("groups", "id", groups)
    // A group deletion can overlap a new membership on a different row.
    for ((uid, row) in rows) {
        for (value in row["groupIDs"]?.jsonArray.orEmpty()) {
            val id = value.jsonPrimitive.recordId()
            if (id !in memberships) {
                contacts.add(uid)
                groups.add(id)
            }
        }
    }
    if (contacts.isNotEmpty() || groups.isNotEmpty()) return ContactBookMerge.Conflict(contacts, groups)
    require(rows.size <= 10_000)
    val merged = JsonObject(web + mapOf("rows" to JsonArray(rows.values.toList()), "groups" to JsonArray(memberships.values.toList())))
    return ContactBookMerge.Ready(merged.toString().encodeToByteArray())
}
