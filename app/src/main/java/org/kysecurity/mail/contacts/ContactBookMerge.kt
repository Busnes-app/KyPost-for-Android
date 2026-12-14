package org.kysecurity.mail.contacts

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal enum class ContactChoice { KEEP_PHONE, KEEP_WEB, DECIDE_LATER }

/** In-memory choices belong to a single foreground account session. Null means deleted. */
internal data class ContactVersions(
    val baseline: JsonObject?,
    val phone: JsonObject?,
    val web: JsonObject?,
    val deletedGroups: Set<String> = emptySet(),
) {
    override fun toString() = "ContactVersions(redacted)"
}

/** Only authenticated, decrypted snapshots enter this layer. Keep full web records, including
 * fields older clients cannot edit. A conflict has no publishable bytes. */
internal sealed interface ContactBookMerge {
    class Ready(val plaintext: ByteArray) : ContactBookMerge
    class Conflict(
        val contactIds: Set<String>,
        val groupIds: Set<String>,
        val versions: Map<String, ContactVersions>,
    ) : ContactBookMerge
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
internal fun mergeContactBook(
    baseline: ByteArray,
    local: ByteArray,
    latest: ByteArray,
    choices: Map<ContactVersions, ContactChoice> = emptyMap(),
): ContactBookMerge {
    fun decode(bytes: ByteArray) = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    val before = decode(baseline)
    val edited = decode(local)
    val web = decode(latest)
    val contacts = mutableSetOf<String>()
    val groups = mutableSetOf<String>()
    val versions = mutableMapOf<String, ContactVersions>()

    fun rebase(collection: String, key: String, conflicts: MutableSet<String>, deletedGroups: Set<String> = emptySet()): Map<String, JsonObject> {
        val base = before.records(collection, key)
        val changes = edited.records(collection, key)
        val result = web.records(collection, key).toMutableMap()
        for (id in base.keys + changes.keys) {
            val next = changes[id]
            if (next == base[id] || next == result[id]) continue
            // A phone edit cannot recreate a group removed in webmail. Include those
            // deletions in the choice so a later group change invalidates the decision.
            val memberships = if (collection == "rows") next?.get("groupIDs")?.jsonArray.orEmpty() else emptyList()
            val removed = memberships.map { it.jsonPrimitive.recordId() }.intersect(deletedGroups)
            if (result[id] != base[id] || removed.isNotEmpty()) {
                if (collection == "groups") {
                    conflicts.add(id)
                    continue
                }
                val reviewed = ContactVersions(base[id], next, result[id], removed)
                when (choices[reviewed] ?: ContactChoice.DECIDE_LATER) {
                    ContactChoice.KEEP_WEB -> continue
                    ContactChoice.KEEP_PHONE -> if (removed.isNotEmpty()) {
                        val kept = memberships.filterNot { it.jsonPrimitive.content in removed }
                        result[id] = JsonObject(requireNotNull(next) + ("groupIDs" to JsonArray(kept)))
                        continue
                    }
                    ContactChoice.DECIDE_LATER -> {
                        versions[id] = reviewed
                        conflicts.add(id)
                        continue
                    }
                }
            }
            if (next == null) result.remove(id) else result[id] = next
        }
        return result
    }

    val memberships = rebase("groups", "id", groups)
    val deletedGroups = before.records("groups", "id").keys - web.records("groups", "id").keys
    val rows = rebase("rows", "uid", contacts, deletedGroups)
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
    if (contacts.isNotEmpty() || groups.isNotEmpty()) return ContactBookMerge.Conflict(contacts, groups, versions)
    require(rows.size <= 10_000)
    val merged = JsonObject(web + mapOf("rows" to JsonArray(rows.values.toList()), "groups" to JsonArray(memberships.values.toList())))
    return ContactBookMerge.Ready(merged.toString().encodeToByteArray())
}
