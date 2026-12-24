package org.kysecurity.mail.contacts

import androidx.room.withTransaction
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.data.*
import org.kysecurity.mail.hosted.*
import org.kysecurity.mail.push.*

/** A foreground run owns one key. Workers never call this path. */
internal class HostedBookSync(
    private val db: AppDatabase,
    private val repo: ContactSyncRepository,
    private val pairing: () -> PairingData?,
    private val owner: () -> ReconnectExpectation?,
    private val origin: String,
    private val request: suspend (PairingData, JsonObject?) -> JsonObject,
    private val active: () -> Boolean,
) {
    private val generation = ProcessState.generation()
    private val dao = db.hostedBookDao()

    private suspend fun current(record: HostedBook): PairingData {
        currentCoroutineContext().ensureActive()
        check(active() && ProcessState.isCurrent(generation))
        val pair = requireNotNull(pairing())
        check(pair.deviceId == record.device && pair.serverUrl == origin && pair.subscriberId == record.subscriber)
        check(owner() == ReconnectExpectation(record.subscriber, origin))
        return pair
    }

    suspend fun run(record: HostedBook, key: ByteArray, choose: suspend (ContactVersions) -> ContactChoice): Boolean =
        repo.syncMutex.withLock {
            val scope = record.coordinates()
            check(scope.origin == origin)
            val pending = db.withTransaction {
                current(record)
                check(dao.read()?.let { it.device == record.device && it.revision == record.revision } == true)
                db.pendingContactChangeDao().getAllPending()
            }
            val baseline = if (record.revision >= 0) withContext(Dispatchers.Default) {
                val buffer = ByteArrayOutputStream()
                dao.snapshot().forEachIndexed { i, part ->
                    require(i == part.position)
                    buffer.write(part.bytes)
                }
                HostedSnapshot(record.revision, buffer.toByteArray())
            } else null
            val choices = mutableMapOf<ContactVersions, ContactChoice>()
            repeat(3) {
                val response = request(current(record), null)
                current(record)
                val web = withContext(Dispatchers.Default) { HostedSnapshot.open(scope, key, response) }
                check(web.revision >= record.revision)
                if (baseline != null) {
                    require(response["book"] != JsonNull || (web.revision == baseline.revision && baseline.rows.isEmpty() && baseline.groups.isEmpty()))
                    if (web.revision == record.revision) require(baseline.plain.contentEquals(web.plain))
                } else {
                    // A first sync that finds no book says nothing about contacts already synced here.
                    require(!emptyBookContradicts(response, db.contactDao().getAll().any { it.rev > 0 }))
                }
                var final = web
                if (pending.isNotEmpty()) {
                    // An old unacknowledged edit has no encrypted baseline. Never infer that
                    // today's web row is what the editor saw before migration.
                    val base = baseline ?: web
                    val selected = if (baseline != null) pending else {
                        val remoteIds = web.rows.associateBy { it.string("uid") }
                        pending.filter { change ->
                            val existing = remoteIds[change.localUid]
                            val edited = requireNotNull(change.toWireDtoOrNull(bookJson))
                            if (edited.deleted && existing == null) return@filter false
                            if (change.changeType == ContactSyncRepository.CHANGE_CREATE && existing == null) return@filter true
                            val versions = ContactVersions(null, if (edited.deleted) null else
                                bookJson.encodeToJsonElement(edited).jsonObject, existing)
                            when (choose(versions)) {
                                ContactChoice.DECIDE_LATER -> return@withLock false
                                ContactChoice.KEEP_WEB -> false
                                ContactChoice.KEEP_PHONE -> true
                            }
                        }
                    }
                    val local = withContext(Dispatchers.Default) { base.edited(selected) }
                    var merged: ContactBookMerge
                    while (true) {
                        current(record)
                        merged = withContext(Dispatchers.Default) { mergeContactBook(base.plain, local, web.plain, choices) }
                        if (merged !is ContactBookMerge.Conflict) break
                        check(merged.versions.isNotEmpty())
                        for (versions in merged.versions.values) {
                            val selection = choose(versions)
                            if (selection == ContactChoice.DECIDE_LATER) return@withLock false
                            choices[versions] = selection
                        }
                    }
                    val candidate = HostedSnapshot(web.revision, (merged as ContactBookMerge.Ready).plaintext)
                    if (candidate.document != web.document) {
                        val payload = withContext(Dispatchers.Default) { candidate.payload(scope, key) }
                        try {
                            check(request(current(record), payload)["ok"] == JsonPrimitive(true))
                        } catch (e: BookResponse) {
                            if (e.status == 409 && e.reason != "web_migration_required") return@repeat
                            throw e
                        }
                        final = HostedSnapshot(web.revision + 1, candidate.plain)
                    }
                }
                db.withTransaction {
                    current(record)
                    check(dao.read()?.let { it.device == record.device && it.revision == record.revision } == true)
                    val outbox = db.pendingContactChangeDao()
                    pending.map { it.id }.chunked(500).forEach { outbox.clearFlushed(it) }
                    val retained = outbox.getAllPending().mapTo(mutableSetOf()) { it.localUid }
                    val rows = final.rows.map { bookJson.decodeFromJsonElement<ContactDto>(it) }
                    val keep = rows.mapTo(retained.toMutableSet()) { it.uid }
                    val contacts = db.contactDao()
                    contacts.allUids().filterNot { it in keep }.chunked(500).forEach { contacts.deleteByUids(it) }
                    contacts.upsertAll(rows.filterNot { it.uid in retained }.map { it.toEntity(contacts.getByUid(it.uid)) })
                    rows.forEach { repo.recordRevocations(it) }
                    db.groupDao().clearAll()
                    db.groupDao().upsertAll(final.groups.map {
                        val group = bookJson.decodeFromJsonElement<GroupDto>(it)
                        GroupEntity(group.id, group.name, group.rev)
                    })
                    dao.clearSnapshot()
                    val chunk = 512 * 1024
                    for (start in final.plain.indices step chunk) {
                        dao.insert(BookChunk(start / chunk, final.plain.copyOfRange(start, minOf(start + chunk, final.plain.size))))
                    }
                    dao.save(record.copy(revision = final.revision))
                    current(record)
                }
                return@withLock true
            }
            error("Address book changed during sync")
        }
}

/** True when the server holds no book at all while this device holds [syncedContacts]. */
internal fun emptyBookContradicts(response: JsonObject, syncedContacts: Boolean): Boolean =
    response["book"] == JsonNull && syncedContacts
