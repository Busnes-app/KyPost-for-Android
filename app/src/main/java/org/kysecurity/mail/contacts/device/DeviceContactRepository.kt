package org.kysecurity.mail.contacts.device

import android.content.Context
import android.provider.ContactsContract
import android.provider.ContactsContract.CommonDataKinds.Event as EVT
import android.provider.ContactsContract.CommonDataKinds.Im as IM
import android.provider.ContactsContract.CommonDataKinds.Relation as REL
import android.provider.ContactsContract.CommonDataKinds.Website as WEB
import org.kysecurity.mail.contacts.ContactAddressDto
import org.kysecurity.mail.contacts.ContactDto
import org.kysecurity.mail.contacts.ContactEventDto
import org.kysecurity.mail.contacts.ContactFieldDto
import org.kysecurity.mail.contacts.ContactImDto
import org.kysecurity.mail.contacts.ContactRelationDto
import org.kysecurity.mail.contacts.ContactSyncRepository
import org.kysecurity.mail.contacts.ContactUrlDto
import org.kysecurity.mail.contacts.GroupSyncRepository
import org.kysecurity.mail.contacts.device.DeviceContactMappers.toContactDto
import org.kysecurity.mail.contacts.device.DeviceContactMappers.toDto
import org.kysecurity.mail.data.AppDatabase
import org.kysecurity.mail.data.ImportedDeviceContactEntity
import androidx.room.withTransaction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

class DeviceContactRepository(
    private val context: Context,
    private val db: AppDatabase,
    private val syncRepository: ContactSyncRepository,
    private val groupSyncRepository: GroupSyncRepository,
    private val now: () -> Long = System::currentTimeMillis,
    /** Runs just before each import or row created elsewhere is queued; tests use it to change
     *  consent or the pairing mid-scan. */
    private val beforeImport: suspend () -> Unit = {},
) {
    private val contentResolver = context.contentResolver
    private val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }

    /** The session of the pass that is running; an erase ends it. */
    @Volatile
    private var session = org.kysecurity.mail.ProcessState.generation()

    private val groupLinker = DeviceGroupLinker(context, db) { session }

    private fun <T> write(block: () -> T): T = PhoneBook.write(context, session, block)
    private val hostileLocationSettings = org.kysecurity.mail.security.HostileLocationSettings(context)

    /** Re-read rather than captured, so a long-running sync notices protection being switched on
     *  mid-flight. The coordinator and the worker both gate on entry; this is the in-loop check. */
    private fun syncPermitted(): Boolean = !hostileLocationSettings.isEnabled() && PhoneBook.isOpen(context, session)

    // CancellationException is an Exception, so it is rethrown: a cancelled sync must not run on.
    private suspend fun stage(name: String, body: suspend () -> Unit): String? =
        try {
            if (PhoneBook.isOpen(context, session)) body()
            null
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            android.util.Log.e("DeviceContactSync", "Sync stage failed: $name", e)
            name
        }

    // Shares syncRepository.syncMutex with ContactSyncRepository.sync(); both write the same table.
    /** [asked] is the session this pass belongs to; an erase ends it, also while the pass waits for its turn. */
    suspend fun syncAll(asked: Long = org.kysecurity.mail.ProcessState.generation()): List<String> = syncRepository.syncMutex.withLock {
        if (!PhoneBook.isOpen(context, asked) || syncRepository.requiresEncryptedBook()) return@withLock emptyList()
        session = asked
        listOfNotNull(
            stage("ensureAccountVisible") { ensureAccountContactsVisible() },
            stage("pruneForeignLinks") { pruneForeignLinks() },
            stage("refreshGroups") {
                // sync() reports failure as an outcome, not a throw; the stage must still fail.
                val outcome = groupSyncRepository.sync()
                val refreshed = outcome is org.kysecurity.mail.contacts.GroupSyncOutcome.Success
                reconcileGroups(removeGone = refreshed)
                check(refreshed) { "Group refresh: $outcome" }
            },
            stage("adoptLostLinks") { adoptLostLinks() },
            stage("queueRowsCreatedElsewhere") { queueRowsCreatedElsewhere(session) },
            stage("repairTitleBases") { repairTitleBasesOnce() },
            stage("pullDeviceChanges") { pullDeviceChangesForOwnAccount() },
            stage("removeDeletedContacts") { removeRowsOfDeletedContacts() },
            stage("importNewDeviceContacts") { importNewDeviceContacts() },
            stage("pushRoomChanges") { pushRoomChangesToDevice() },
            // What the end of the account stopped is not to be tried again.
        ).takeIf { PhoneBook.isOpen(context, asked) }.orEmpty()
    }

    /** Once per install, before the first merge: links created before `organizationRowOf` recorded
     *  a title the phone never got, so their next merge read it as deleted. Their base title becomes
     *  unknown (Room's wins and is written back). Only once, so a title the user later clears on
     *  the phone is honoured. */
    private suspend fun repairTitleBasesOnce() = withContext(Dispatchers.IO) {
        val settings = DeviceContactSyncSettings(context)
        if (settings.titleBasesRepaired()) return@withContext
        for (link in db.deviceContactLinkDao().getAll()) {
            val snapshot = readRawContactSnapshot(link.rawContactId) ?: continue
            val base = baseOf(link) ?: continue
            val repaired = repairedBase(base, snapshot) ?: continue
            if (repaired != base) db.deviceContactLinkDao().upsert(link.copy(syncedJson = syncedJsonOf(repaired)))
        }
        settings.markTitleBasesRepaired()
    }

    /** Runs every sync, not just at enable time, so installs that predate the fix repair themselves. */
    private suspend fun ensureAccountContactsVisible() = withContext(Dispatchers.IO) {
        write { DeviceContactAccount.makeContactsVisible(context) }
        Unit
    }

    /** Renames every already-linked group, not only those a brand-new contact references, and,
     *  only after a refresh that succeeded, removes the device groups the server deleted. */
    private suspend fun reconcileGroups(removeGone: Boolean) = withContext(Dispatchers.IO) {
        val links = db.groupLinkDao().getAll()
        if (links.isEmpty()) return@withContext
        val groups = db.groupDao().getAll()
        for ((androidGroupRowId, freshName) in groupRenameTargets(links, groups)) {
            groupLinker.renameIfNeeded(androidGroupRowId, freshName)
        }
        if (removeGone) {
            for ((link, deleteRow) in groupRemovals(links, groups)) {
                if (deleteRow) groupLinker.removeAndroidGroup(link) else db.groupLinkDao().deleteByGroupId(link.groupId)
            }
        }
    }

    private suspend fun pullDeviceChangesForOwnAccount() = withContext(Dispatchers.IO) {
        val projection = arrayOf(
            ContactsContract.RawContacts._ID,
            ContactsContract.RawContacts.CONTACT_ID,
            ContactsContract.RawContacts.DELETED,
            // DIRTY has to be read, not assumed: a no-op UPDATE wakes our own observer into a loop.
            ContactsContract.RawContacts.DIRTY,
            ContactsContract.RawContacts.VERSION,
        )

        val selection = "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?"
        val selectionArgs = arrayOf(DeviceContactAccount.ACCOUNT_TYPE)

        // Raw contact id to the VERSION read here; the dirty flag is cleared only at that version.
        val dirtyRawContacts = mutableMapOf<Long, Long>()

        // Loaded once; this used to be a Room query per row from inside the cursor loop.
        val linksByRawContactId = db.deviceContactLinkDao().getAll().associateBy { it.rawContactId }

        contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val rawContactId = cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts._ID))
                val deleted = cursor.getInt(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.DELETED)) != 0
                val dirty = cursor.getInt(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.DIRTY)) != 0

                val link = linksByRawContactId[rawContactId]

                if (deleted && link != null) {
                    // A device-side delete is a PROPOSAL: any app can set DELETED=1 on our rows,
                    // so a contact holding a key is restored rather than tombstoned.
                    val existing = db.contactDao().getByUid(link.uid)
                    if (existing?.isSelf == true || !existing?.pgpKey.isNullOrBlank()) {
                        restoreDeletedRawContact(rawContactId)
                    } else {
                        syncRepository.queueDelete(link.uid, 0)
                        // Purges the tombstone: CP2 keeps DELETED=1 rows until their adapter does.
                        deleteDeviceRawContact(link.uid)
                    }
                } else if (!deleted && dirty && link != null) {
                    dirtyRawContacts[rawContactId] =
                        cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.VERSION))
                }
            }
        }

        // Same reasoning as linksByRawContactId above: one read of the contacts table instead of a
        // getByUid per dirty row.
        val roomByUid = db.contactDao().observeAll().first().associateBy { it.uid }

        for ((rawContactId, version) in dirtyRawContacts) {
            val snapshot = readRawContactSnapshot(rawContactId) ?: continue
            val link = linksByRawContactId[rawContactId] ?: continue

            val roomEntity = roomByUid[link.uid] ?: continue
            val roomDto = roomEntity.toDto()

            val roomUpdatedAtEpochMs = roomDto.updatedAt?.let { DeviceContactConflictResolver.parseIso(it) }
            val deviceUpdatedAtEpochMs = snapshot.lastUpdatedEpochMs

            val base = baseOf(link)
            fun <T> merge(field: (ContactDto) -> T, device: T, twoWay: (T, T, Long?, Long?) -> T): T =
                DeviceContactFieldMerge.againstBase(field(roomDto), device, base?.let(field), base != null) { r, d ->
                    twoWay(r, d, roomUpdatedAtEpochMs, deviceUpdatedAtEpochMs)
                }

            val mergedFn = merge({ it.fn }, snapshot.fn, DeviceContactFieldMerge::mergeStringField)
            val mergedOrg = merge({ it.org }, snapshot.org, DeviceContactFieldMerge::mergeStringField)
            val mergedNotes = merge({ it.notes }, snapshot.notes, DeviceContactFieldMerge::mergeStringField)
            val mergedBirthday = merge({ it.birthday }, snapshot.birthday, DeviceContactFieldMerge::mergeStringField)
            val mergedEmails = merge({ it.emails }, snapshot.emails, DeviceContactFieldMerge::mergeEmailList)
            val mergedPhones = merge({ it.phones }, snapshot.phones, DeviceContactFieldMerge::mergePhoneList)
            val mergedAddresses = merge({ it.addresses }, snapshot.addresses, DeviceContactFieldMerge::mergeAddressList)
            val mergedIms = merge({ it.ims }, snapshot.ims, DeviceContactFieldMerge::mergeImList)
            val mergedWebsites = merge({ it.websites }, snapshot.websites, DeviceContactFieldMerge::mergeWebsiteList)
            val mergedRelations = merge({ it.relations }, snapshot.relations, DeviceContactFieldMerge::mergeRelationList)
            val mergedEvents = merge({ it.events }, snapshot.events, DeviceContactFieldMerge::mergeEventList)
            val mergedDepartment = merge({ it.department }, snapshot.department, DeviceContactFieldMerge::mergeStringField)
            val mergedPhoneticGivenName =
                merge({ it.phoneticGivenName }, snapshot.phoneticGivenName, DeviceContactFieldMerge::mergeStringField)
            val mergedPhoneticFamilyName =
                merge({ it.phoneticFamilyName }, snapshot.phoneticFamilyName, DeviceContactFieldMerge::mergeStringField)
            val mergedTitle = merge({ it.title }, snapshot.title, DeviceContactFieldMerge::mergeStringField)
            val mergedGivenName = merge({ it.givenName }, snapshot.givenName, DeviceContactFieldMerge::mergeStringField)
            val mergedFamilyName = merge({ it.familyName }, snapshot.familyName, DeviceContactFieldMerge::mergeStringField)
            val mergedMiddleName = merge({ it.middleName }, snapshot.middleName, DeviceContactFieldMerge::mergeStringField)
            val mergedPrefix = merge({ it.prefix }, snapshot.prefix, DeviceContactFieldMerge::mergeStringField)
            val mergedSuffix = merge({ it.suffix }, snapshot.suffix, DeviceContactFieldMerge::mergeStringField)

            val mergedDto = roomDto.copy(
                fn = mergedFn ?: "",
                org = mergedOrg,
                notes = mergedNotes,
                birthday = mergedBirthday,
                emails = mergedEmails,
                phones = mergedPhones,
                addresses = mergedAddresses,
                ims = mergedIms,
                websites = mergedWebsites,
                relations = mergedRelations,
                events = mergedEvents,
                department = mergedDepartment,
                phoneticGivenName = mergedPhoneticGivenName,
                phoneticFamilyName = mergedPhoneticFamilyName,
                title = mergedTitle,
                givenName = mergedGivenName,
                familyName = mergedFamilyName,
                middleName = mergedMiddleName,
                prefix = mergedPrefix,
                suffix = mergedSuffix,
            )
            val changed = mergedDto != roomDto
            if (changed) {
                // Any device-side change to a keyed contact changes who that key is displayed
                // beside, and the carried-over key hides it from toEntity's rotation check.
                syncRepository.queueUpdate(mergedDto, identityChanged = changed)
            }

            clearDirtyFlag(rawContactId, version)
            // The base stays put: the phone still holds its own values until the push writes the
            // merge back, and a base advanced now reads that pending write as a device change.
            db.deviceContactLinkDao().upsert(link.copy(deviceUpdatedAtEpochMs = System.currentTimeMillis()))
        }
    }

    private fun isSystemContact(snapshot: DeviceRawContactSnapshot): Boolean {
        val name = snapshot.fn.lowercase()
        return (name.contains("customer care") || name.contains("customer service") ||
            name.contains("411") || name.contains("611") ||
            name.contains("voicemail") || name.contains("support") ||
            name.contains("carrier") || name.contains("emergency") ||
            name.startsWith("*") || name.startsWith("#"))
    }

    /** Undoes a device-side delete of a row we refuse to tombstone. */
    private suspend fun restoreDeletedRawContact(rawContactId: Long) = withContext(Dispatchers.IO) {
        val uri = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()
        val ops = arrayListOf(
            android.content.ContentProviderOperation.newUpdate(uri)
                .withSelection("${ContactsContract.RawContacts._ID} = ?", arrayOf(rawContactId.toString()))
                .withValue(ContactsContract.RawContacts.DELETED, 0)
                .withValue(ContactsContract.RawContacts.DIRTY, 0)
                .withValue(
                    ContactsContract.RawContacts.AGGREGATION_MODE,
                    ContactsContract.RawContacts.AGGREGATION_MODE_DEFAULT,
                )
                .build(),
        )
        runCatching { write { contentResolver.applyBatch(ContactsContract.AUTHORITY, ops) } }
            .onFailure {
                android.util.Log.e("DeviceContactSync", "Could not restore raw contact $rawContactId", it)
            }
        Unit
    }

    /** Only at [version]: an edit landing after the read bumps it, keeps the row dirty, and is
     *  merged on the next pass instead of being marked clean unread. */
    internal suspend fun clearDirtyFlag(rawContactId: Long, version: Long) = withContext(Dispatchers.IO) {
        val uri = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()
        val ops = arrayListOf(
            android.content.ContentProviderOperation.newUpdate(uri)
                .withSelection(
                    "${ContactsContract.RawContacts._ID} = ? AND ${ContactsContract.RawContacts.VERSION} = ?",
                    arrayOf(rawContactId.toString(), version.toString()),
                )
                .withValue(ContactsContract.RawContacts.DIRTY, 0)
                .build(),
        )
        runCatching {
            write { contentResolver.applyBatch(ContactsContract.AUTHORITY, ops) }
        }
    }

    private suspend fun importNewDeviceContacts() = withContext(Dispatchers.IO) {
        val settings = DeviceContactSyncSettings(context)
        // Importing uploads to the server: only from accounts the user picked for this pairing,
        // and none by default.
        val destination = syncRepository.destination() ?: return@withContext
        // The session this scan belongs to; a pairing replacement or wipe ends it.
        val session = org.kysecurity.mail.ProcessState.generation()
        val revision = settings.consentRevision()
        val consented = settings.importAccounts(destination)
        if (consented.isEmpty()) return@withContext
        val watermarkMs = settings.lastForeignScanAtEpochMs()
        // The next watermark is when this scan began: a contact edited while it runs is newer.
        val scanStartedAtMs = now()

        val projection = arrayOf(
            ContactsContract.RawContacts._ID,
            ContactsContract.RawContacts.CONTACT_ID,
            ContactsContract.RawContacts.ACCOUNT_TYPE,
            ContactsContract.RawContacts.ACCOUNT_NAME,
            ContactsContract.RawContacts.SOURCE_ID,
        )

        val selection = FOREIGN_LIVE_ROWS
        val selectionArgs = arrayOf(DeviceContactAccount.ACCOUNT_TYPE)

        val imported = db.importedDeviceContactDao().allKeys().toHashSet()
        // Raw contact id to its source key.
        val rawContactCandidates = mutableListOf<Pair<Long, String>>()
        contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val rawContactId = cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts._ID))
                val contactId = cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.CONTACT_ID))
                val account = DeviceAccount(
                    cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.ACCOUNT_TYPE)),
                    cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.ACCOUNT_NAME)),
                )
                if (account.key !in consented) continue
                val sourceKey = importSourceKey(
                    account,
                    cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.SOURCE_ID)),
                    rawContactId,
                )
                if (sourceKey in imported) continue

                val lastUpdated = queryContactLastUpdated(contactId)
                if (lastUpdated > watermarkMs) {
                    rawContactCandidates.add(rawContactId to sourceKey)
                }
            }
        }

        if (rawContactCandidates.isEmpty()) {
            return@withContext
        }

        val existing = db.contactDao().observeAll().first().mapTo(mutableListOf()) { it.toDto() }
        // Built once for the whole loop; findMatch(…, existing) was O(candidates x contacts).
        // Each create joins both, so the same person in two accounts is uploaded once.
        val matchIndex = DeviceContactMatcher.Index.of(existing)

        for ((rawContactId, sourceKey) in rawContactCandidates) {
            val candidate = readRawContactSnapshot(rawContactId)
            if (candidate == null) continue

            if (isSystemContact(candidate)) continue

            val candidateEmails = candidate.emails.map { it.value }
            val candidatePhones = candidate.phones.map { it.value }

            // The WHOLE email and phone lists: matching only the head created duplicates.
            val alreadyInKyPost = matchIndex.findMatch(candidateEmails, candidatePhones) != null ||
                existing.any { existingContact ->
                    existingContact.fn.equals(candidate.fn, ignoreCase = true) &&
                        sharesAnyIdentifier(existingContact, candidateEmails, candidatePhones)
                }
            if (!alreadyInKyPost && candidateEmails.isEmpty() && candidatePhones.isEmpty()) continue

            if (!alreadyInKyPost) beforeImport()
            // Consent read now, not at scan start: it may have been withdrawn since.
            val account = DeviceAccount(candidate.accountType, candidate.accountName).key
            val current = settings.whileConsented(destination, account) {
                // Checked under the consent lock the purge also takes, so the session and
                // the pairing cannot change between this check and the write.
                val stillCurrent = org.kysecurity.mail.ProcessState.isCurrent(session) &&
                    syncRepository.destination() == destination
                if (stillCurrent) {
                    db.withTransaction {
                        if (!alreadyInKyPost) {
                            val newDto = candidate.toContactDto("", 0)
                            val created = newDto.copy(uid = syncRepository.queueCreate(newDto))
                            existing += created
                            matchIndex.add(created)
                        }
                        // Taken once: a contact later deleted in KyPost is not imported back.
                        db.importedDeviceContactDao().insert(ImportedDeviceContactEntity(sourceKey))
                    }
                }
                stillCurrent
            }
            // The pairing this scan started under is gone: nothing more may be queued.
            if (current == false) return@withContext
        }

        settings.advanceScanWatermark(revision, scanStartedAtMs)
    }

    /** Accounts other than ours holding live contacts, for the import consent screen. */
    suspend fun foreignContactAccounts(): List<DeviceAccount> = withContext(Dispatchers.IO) {
        val found = linkedSetOf<DeviceAccount>()
        contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            arrayOf(ContactsContract.RawContacts.ACCOUNT_TYPE, ContactsContract.RawContacts.ACCOUNT_NAME),
            FOREIGN_LIVE_ROWS,
            arrayOf(DeviceContactAccount.ACCOUNT_TYPE),
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) found += DeviceAccount(cursor.getString(0), cursor.getString(1))
        }
        found.toList()
    }

    /** True when [existingContact] and the candidate share any email or phone, normalized the same
     *  way [DeviceContactMatcher] does so "+1 555…" and "555…" are the same number here too. */
    private fun sharesAnyIdentifier(
        existingContact: ContactDto,
        candidateEmails: List<String>,
        candidatePhones: List<String>,
    ): Boolean {
        // Blanks are dropped on both sides, or every blank-valued candidate looks like a match.
        val existingEmails = existingContact.emails
            .mapNotNull { DeviceContactMatcher.normalizeEmail(it.value).takeIf(String::isNotBlank) }.toSet()
        val existingPhones = existingContact.phones
            .mapNotNull { DeviceContactMatcher.normalizePhone(it.value).takeIf(String::isNotBlank) }.toSet()
        return candidateEmails.any {
            DeviceContactMatcher.normalizeEmail(it).let { v -> v.isNotBlank() && v in existingEmails }
        } || candidatePhones.any {
            DeviceContactMatcher.normalizePhone(it).let { v -> v.isNotBlank() && v in existingPhones }
        }
    }

    private suspend fun pushRoomChangesToDevice() = withContext(Dispatchers.IO) {
        val currentRoomContacts = db.contactDao().observeAll().first()
        // One read of the link table for the whole loop rather than a getByUid per contact.
        val linksByUid = db.deviceContactLinkDao().getAll().associateBy { it.uid }
        val rowsByUid = ownRawContactsBySourceId(linksByUid.values)

        for (entity in currentRoomContacts) {
            // Policy can change mid-loop: protection can be enabled while this is still running.
            if (!syncPermitted()) return@withContext

            val dto = entity.toDto()
            // adoptLostLinks already ran; this catches a row it missed, as a failed stage, so a
            // lost link never becomes a duplicate.
            val existingLink = linksByUid[dto.uid] ?: rowsByUid[dto.uid]?.let { rawContactId ->
                org.kysecurity.mail.data.DeviceContactLinkEntity(dto.uid, rawContactId, 0L)
                    .also { db.deviceContactLinkDao().upsert(it) }
            }

            if (existingLink == null) {
                createRawContactForDto(dto)
            } else {
                updateRawContactForDto(dto, existingLink)
            }
        }
    }

    private suspend fun createRawContactForDto(dto: ContactDto) = withContext(Dispatchers.IO) {
        val ops = arrayListOf<android.content.ContentProviderOperation>()

        val rawContactUriBase = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()

        val rawContactUriIndex = ops.size
        ops.add(
            android.content.ContentProviderOperation.newInsert(rawContactUriBase)
                .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, DeviceContactAccount.ACCOUNT_TYPE)
                .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, DeviceContactAccount.ACCOUNT_NAME)
                .withValue(ContactsContract.RawContacts.SOURCE_ID, dto.uid)
                .build(),
        )

        val dataUriBase = ContactsContract.Data.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()

        ops.add(
            android.content.ContentProviderOperation.newInsert(dataUriBase)
                .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, dto.fn)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.GIVEN_NAME, dto.givenName)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.FAMILY_NAME, dto.familyName)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.MIDDLE_NAME, dto.middleName)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.PREFIX, dto.prefix)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.SUFFIX, dto.suffix)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.PHONETIC_GIVEN_NAME, dto.phoneticGivenName)
                .withValue(ContactsContract.CommonDataKinds.StructuredName.PHONETIC_FAMILY_NAME, dto.phoneticFamilyName)
                .build(),
        )

        organizationRowOf(dto)?.let { (company, title, department) ->
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Organization.COMPANY, company)
                    .withValue(ContactsContract.CommonDataKinds.Organization.TITLE, title)
                    .withValue(ContactsContract.CommonDataKinds.Organization.DEPARTMENT, department)
                    .build(),
            )
        }

        if (!dto.notes.isNullOrBlank()) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Note.NOTE, dto.notes)
                    .build(),
            )
        }

        if (!dto.birthday.isNullOrBlank()) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Event.START_DATE, dto.birthday)
                    .withValue(ContactsContract.CommonDataKinds.Event.TYPE, ContactsContract.CommonDataKinds.Event.TYPE_BIRTHDAY)
                    .build(),
            )
        }

        for (email in dto.emails) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Email.ADDRESS, email.value)
                    .withValue(ContactsContract.CommonDataKinds.Email.TYPE, DeviceContactFieldCoding.emailType(email.label))
                    .withValue(ContactsContract.CommonDataKinds.Email.LABEL, DeviceContactFieldCoding.emailCustomLabel(email.label))
                    .build(),
            )
        }

        for (phone in dto.phones) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, phone.value)
                    .withValue(ContactsContract.CommonDataKinds.Phone.TYPE, DeviceContactFieldCoding.phoneType(phone.label))
                    .withValue(ContactsContract.CommonDataKinds.Phone.LABEL, DeviceContactFieldCoding.phoneCustomLabel(phone.label))
                    .build(),
            )
        }

        for (address in dto.addresses) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.STREET, address.street)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.CITY, address.city)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.REGION, address.region)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.POSTCODE, address.postalCode)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.COUNTRY, address.country)
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.TYPE, DeviceContactFieldCoding.postalType(address.label))
                    .withValue(ContactsContract.CommonDataKinds.StructuredPostal.LABEL, DeviceContactFieldCoding.postalCustomLabel(address.label))
                    .build(),
            )
        }

        fun newRow(mimeType: String) = android.content.ContentProviderOperation.newInsert(dataUriBase)
            .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
            .withValue(ContactsContract.Data.MIMETYPE, mimeType)
        ops += imRows(dto.ims, ::newRow)
        ops += websiteRows(dto.websites, ::newRow)
        ops += relationRows(dto.relations, ::newRow)
        // Additional dates beyond birthday, which keeps its own TYPE_BIRTHDAY row above.
        ops += eventRows(dto.events, ::newRow)

        // Resolved before the batch: GROUP_ROW_ID is a plain value, not a back-reference target.
        for (androidGroupRowId in androidGroupRowIdsOf(dto.groupIDs)) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, rawContactUriIndex)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.GroupMembership.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.GroupMembership.GROUP_ROW_ID, androidGroupRowId)
                    .build(),
            )
        }

        val results = runCatching {
            write { contentResolver.applyBatch(ContactsContract.AUTHORITY, ops) }
        }.getOrNull() ?: return@withContext

        if (results.isNotEmpty() && results[0] != null) {
            val rawContactUri = results[0].uri
            val rawContactId = rawContactUri?.lastPathSegment?.toLongOrNull() ?: return@withContext
            db.deviceContactLinkDao().upsert(
                org.kysecurity.mail.data.DeviceContactLinkEntity(
                    uid = dto.uid,
                    rawContactId = rawContactId,
                    deviceUpdatedAtEpochMs = System.currentTimeMillis(),
                    // organizationRowOf writes all three of company, title and department, so the
                    // phone holds exactly dto.
                    syncedJson = syncedJsonOf(dto),
                ),
            )
        }
    }

    private suspend fun updateRawContactForDto(
        dto: ContactDto,
        link: org.kysecurity.mail.data.DeviceContactLinkEntity,
    ) = withContext(Dispatchers.IO) {
        val currentSnapshot = readRawContactSnapshot(link.rawContactId) ?: return@withContext

        // Never write to a raw contact another account owns; as a sync adapter CP2 skips its guards.
        if (currentSnapshot.accountType != DeviceContactAccount.ACCOUNT_TYPE) {
            db.deviceContactLinkDao().deleteByUid(dto.uid)
            return@withContext
        }

        val base = baseOf(link)
        val plan = DeviceContactUpdatePlan.of(
            dto = dto,
            snapshot = currentSnapshot,
            roomUpdatedAtEpochMs = dto.updatedAt?.let { DeviceContactConflictResolver.parseIso(it) },
            deviceUpdatedAtEpochMs = link.deviceUpdatedAtEpochMs,
            base = base,
        )
        // Each field's base advances only once the phone holds Room's value for it; an empty plan
        // alone may mean the merge kept a device value Room does not have.
        val synced = plan.nextBase(dto, currentSnapshot, base)?.let(::syncedJsonOf) ?: link.syncedJson

        val dataUriBase = ContactsContract.Data.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()
        val rawContactIdArg = link.rawContactId.toString()

        // Memberships are outside the plan and the base: membership only flows Room -> device, so
        // Room's groupIDs are reconciled on every update, within this app's own groups only.
        val currentGroups = groupRowIdsOf(link.rawContactId)
        val wantedGroups = androidGroupRowIdsOf(dto.groupIDs)
        val (groupsToAdd, groupsToRemove) = if (currentGroups.isEmpty() && wantedGroups.isEmpty()) {
            emptySet<Long>() to emptySet()
        } else {
            membershipChanges(currentGroups, wantedGroups, groupLinker.ownedGroupRowIds())
        }

        if (plan.isEmpty() && groupsToAdd.isEmpty() && groupsToRemove.isEmpty()) {
            if (link.syncedJson != synced) db.deviceContactLinkDao().upsert(link.copy(syncedJson = synced))
            return@withContext
        }

        val ops = arrayListOf<android.content.ContentProviderOperation>()
        for (groupRowId in groupsToRemove) {
            ops.add(
                android.content.ContentProviderOperation.newDelete(dataUriBase)
                    .withSelection(
                        "${ContactsContract.Data.RAW_CONTACT_ID} = ? AND ${ContactsContract.Data.MIMETYPE} = ? AND " +
                            "${ContactsContract.CommonDataKinds.GroupMembership.GROUP_ROW_ID} = ?",
                        arrayOf(
                            rawContactIdArg,
                            ContactsContract.CommonDataKinds.GroupMembership.CONTENT_ITEM_TYPE,
                            groupRowId.toString(),
                        ),
                    )
                    .build(),
            )
        }
        for (groupRowId in groupsToAdd) {
            ops.add(
                android.content.ContentProviderOperation.newInsert(dataUriBase)
                    .withValue(ContactsContract.Data.RAW_CONTACT_ID, link.rawContactId)
                    .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.GroupMembership.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.GroupMembership.GROUP_ROW_ID, groupRowId)
                    .build(),
            )
        }

        fun insertRow(mimeType: String) =
            android.content.ContentProviderOperation.newInsert(dataUriBase)
                .withValue(ContactsContract.Data.RAW_CONTACT_ID, link.rawContactId)
                .withValue(ContactsContract.Data.MIMETYPE, mimeType)

        // Replace-the-rows-for-this-mimetype: CP2 has no upsert, and an UPDATE whose selection
        // matches nothing is a silent no-op, so a group gained since the insert would be dropped.
        fun deleteRows(mimeType: String, extraSelection: String = "") {
            ops.add(
                android.content.ContentProviderOperation.newDelete(dataUriBase)
                    .withSelection(
                        "${ContactsContract.Data.RAW_CONTACT_ID} = ? AND " +
                            "${ContactsContract.Data.MIMETYPE} = ?$extraSelection",
                        arrayOf(rawContactIdArg, mimeType),
                    )
                    .build(),
            )
        }

        // A null plan field is untouched; a blank one is cleared (written as null, or rows removed).
        if (plan.hasNameChange()) {
            ops.add(
                android.content.ContentProviderOperation.newUpdate(dataUriBase)
                    .withSelection(
                        "${ContactsContract.Data.RAW_CONTACT_ID} = ? AND ${ContactsContract.Data.MIMETYPE} = ?",
                        arrayOf(rawContactIdArg, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE),
                    )
                    .apply {
                        listOf(
                            ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME to plan.displayName,
                            ContactsContract.CommonDataKinds.StructuredName.GIVEN_NAME to plan.givenName,
                            ContactsContract.CommonDataKinds.StructuredName.FAMILY_NAME to plan.familyName,
                            ContactsContract.CommonDataKinds.StructuredName.MIDDLE_NAME to plan.middleName,
                            ContactsContract.CommonDataKinds.StructuredName.PREFIX to plan.prefix,
                            ContactsContract.CommonDataKinds.StructuredName.SUFFIX to plan.suffix,
                            ContactsContract.CommonDataKinds.StructuredName.PHONETIC_GIVEN_NAME to plan.phoneticGivenName,
                            ContactsContract.CommonDataKinds.StructuredName.PHONETIC_FAMILY_NAME to plan.phoneticFamilyName,
                        ).forEach { (column, value) -> if (value != null) withValue(column, value.ifBlank { null }) }
                    }
                    .build(),
            )
        }

        // One row holds company, title and department, so it is rebuilt from all three.
        if (plan.hasOrganizationChange()) {
            deleteRows(ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE)
            val company = (plan.org ?: currentSnapshot.org)?.ifBlank { null }
            val title = (plan.title ?: currentSnapshot.title)?.ifBlank { null }
            val department = plan.departmentAfter(currentSnapshot)
            if (company != null || title != null || department != null) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Organization.COMPANY, company)
                        .withValue(ContactsContract.CommonDataKinds.Organization.TITLE, title)
                        .withValue(ContactsContract.CommonDataKinds.Organization.DEPARTMENT, department)
                        .build(),
                )
            }
        }

        plan.notes?.let { notes ->
            deleteRows(ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE)
            if (notes.isNotBlank()) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Note.NOTE, notes)
                        .build(),
                )
            }
        }

        plan.birthday?.let { birthday ->
            // Narrowed to TYPE_BIRTHDAY: anniversaries and other dates share the Event mimetype.
            deleteRows(
                ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE,
                " AND ${ContactsContract.CommonDataKinds.Event.TYPE} = " +
                    "${ContactsContract.CommonDataKinds.Event.TYPE_BIRTHDAY}",
            )
            if (birthday.isNotBlank()) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Event.START_DATE, birthday)
                        .withValue(
                            ContactsContract.CommonDataKinds.Event.TYPE,
                            ContactsContract.CommonDataKinds.Event.TYPE_BIRTHDAY,
                        )
                        .build(),
                )
            }
        }

        plan.emails?.let { emails ->
            deleteRows(ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE)
            for (email in emails) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Email.ADDRESS, email.value)
                        .withValue(ContactsContract.CommonDataKinds.Email.TYPE, DeviceContactFieldCoding.emailType(email.label))
                        .withValue(ContactsContract.CommonDataKinds.Email.LABEL, DeviceContactFieldCoding.emailCustomLabel(email.label))
                        .build(),
                )
            }
        }

        plan.phones?.let { phones ->
            deleteRows(ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
            for (phone in phones) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, phone.value)
                        .withValue(ContactsContract.CommonDataKinds.Phone.TYPE, DeviceContactFieldCoding.phoneType(phone.label))
                        .withValue(ContactsContract.CommonDataKinds.Phone.LABEL, DeviceContactFieldCoding.phoneCustomLabel(phone.label))
                        .build(),
                )
            }
        }

        plan.addresses?.let { addresses ->
            deleteRows(ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE)
            for (address in addresses) {
                ops.add(
                    insertRow(ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.STREET, address.street)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.CITY, address.city)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.REGION, address.region)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.POSTCODE, address.postalCode)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.COUNTRY, address.country)
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.TYPE, DeviceContactFieldCoding.postalType(address.label))
                        .withValue(ContactsContract.CommonDataKinds.StructuredPostal.LABEL, DeviceContactFieldCoding.postalCustomLabel(address.label))
                        .build(),
                )
            }
        }

        plan.ims?.let {
            deleteRows(ContactsContract.CommonDataKinds.Im.CONTENT_ITEM_TYPE)
            ops += imRows(it, ::insertRow, kept = currentSnapshot.keptRows)
        }
        plan.websites?.let {
            deleteRows(ContactsContract.CommonDataKinds.Website.CONTENT_ITEM_TYPE)
            ops += websiteRows(it, ::insertRow, kept = currentSnapshot.keptRows)
        }
        plan.relations?.let {
            deleteRows(ContactsContract.CommonDataKinds.Relation.CONTENT_ITEM_TYPE)
            ops += relationRows(it, ::insertRow, kept = currentSnapshot.keptRows)
        }
        plan.events?.let {
            // Every Event row but the birthday, which has its own plan field.
            deleteRows(
                ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE,
                " AND (${ContactsContract.CommonDataKinds.Event.TYPE} IS NULL OR " +
                    "${ContactsContract.CommonDataKinds.Event.TYPE} != ${ContactsContract.CommonDataKinds.Event.TYPE_BIRTHDAY})",
            )
            ops += eventRows(it, ::insertRow, kept = currentSnapshot.keptRows)
        }

        val applied = runCatching {
            write { contentResolver.applyBatch(ContactsContract.AUTHORITY, ops) }
        }.onFailure {
            android.util.Log.e("DeviceContactSync", "Could not update raw contact ${link.rawContactId}", it)
        }.isSuccess

        // The link timestamp is read back as "when the device row last changed"; stamping it for a
        // batch that never landed makes the next merge believe the device is already current.
        if (applied) {
            db.deviceContactLinkDao().upsert(
                link.copy(
                    deviceUpdatedAtEpochMs = System.currentTimeMillis(),
                    syncedJson = synced,
                ),
            )
        }
    }

    // Shared by create and update so the two cannot encode a field differently. Im is deprecated
    // with no replacement mimetype, and its rows are still the ones present on device.
    @Suppress("DEPRECATION")
    // [kept] (DeviceRawContactSnapshot.keptRows) holds, per row the phone already has, the columns
    // Room has no slot for. Each row is written in Room's encoding, then a row Room still names the
    // same way takes the phone's columns back, in row order for duplicates, so a rebuild does not
    // turn Home/Work, a built-in IM protocol, Brother or Other into a custom value.
    private class KeptRows(kept: Map<String, List<Map<String, String?>>>) {
        private val remaining = kept.mapValues { ArrayDeque(it.value) }

        fun restore(row: android.content.ContentProviderOperation.Builder, mimeType: String, qualifier: String?, value: String) =
            row.apply { remaining[keptRowKey(mimeType, qualifier, value)]?.removeFirstOrNull()?.forEach { (c, v) -> withValue(c, v) } }
    }

    private fun imRows(
        ims: List<ContactImDto>,
        newRow: (String) -> android.content.ContentProviderOperation.Builder,
        kept: Map<String, List<Map<String, String?>>> = emptyMap(),
    ): List<android.content.ContentProviderOperation> = KeptRows(kept).let { k ->
        ims.map { im ->
            val protocol = DeviceContactFieldCoding.imCustomProtocolLabel(im.service, im.label)
            val row = newRow(IM.CONTENT_ITEM_TYPE)
                .withValue(IM.DATA, im.value)
                .withValue(IM.PROTOCOL, IM.PROTOCOL_CUSTOM)
                .withValue(IM.CUSTOM_PROTOCOL, protocol)
            k.restore(row, IM.CONTENT_ITEM_TYPE, protocol, im.value).build()
        }
    }

    private fun websiteRows(
        websites: List<ContactUrlDto>,
        newRow: (String) -> android.content.ContentProviderOperation.Builder,
        kept: Map<String, List<Map<String, String?>>> = emptyMap(),
    ): List<android.content.ContentProviderOperation> = KeptRows(kept).let { k ->
        websites.map { website ->
            val row = newRow(WEB.CONTENT_ITEM_TYPE)
                .withValue(WEB.URL, website.value)
                .withValue(WEB.TYPE, WEB.TYPE_CUSTOM)
                .withValue(WEB.LABEL, website.label)
            k.restore(row, WEB.CONTENT_ITEM_TYPE, website.label, website.value).build()
        }
    }

    private fun relationRows(
        relations: List<ContactRelationDto>,
        newRow: (String) -> android.content.ContentProviderOperation.Builder,
        kept: Map<String, List<Map<String, String?>>> = emptyMap(),
    ): List<android.content.ContentProviderOperation> = KeptRows(kept).let { k ->
        relations.map { relation ->
            val row = newRow(REL.CONTENT_ITEM_TYPE)
                .withValue(REL.NAME, relation.name)
                .withValue(REL.TYPE, DeviceContactFieldCoding.relationType(relation.label))
                .withValue(REL.LABEL, DeviceContactFieldCoding.relationCustomLabel(relation.label))
            // Keyed by the readback, as the snapshot keys it: Room's null reads back as "other".
            k.restore(row, REL.CONTENT_ITEM_TYPE, DeviceContactFieldCoding.relationReadBack(relation.label), relation.name).build()
        }
    }

    private fun eventRows(
        events: List<ContactEventDto>,
        newRow: (String) -> android.content.ContentProviderOperation.Builder,
        kept: Map<String, List<Map<String, String?>>> = emptyMap(),
    ): List<android.content.ContentProviderOperation> = KeptRows(kept).let { k ->
        events.map { event ->
            val row = newRow(EVT.CONTENT_ITEM_TYPE)
                .withValue(EVT.START_DATE, event.date)
                .withValue(EVT.TYPE, DeviceContactFieldCoding.eventType(event.label))
                .withValue(EVT.LABEL, DeviceContactFieldCoding.eventCustomLabel(event.label))
            k.restore(row, EVT.CONTENT_ITEM_TYPE, event.label, event.date).build()
        }
    }

    /** The device group row of each Room group, created if missing; shared by create and update. */
    private suspend fun androidGroupRowIdsOf(groupIDs: List<String>): List<Long> = groupIDs.mapNotNull { groupId ->
        db.groupDao().getById(groupId)?.let { group -> groupLinker.ensureAndroidGroupRowId(groupId, group.name) }
    }

    /** The group row ids of every GroupMembership row the raw contact has, in any account's groups. */
    private fun groupRowIdsOf(rawContactId: Long): List<Long> {
        val ids = mutableListOf<Long>()
        contentResolver.query(
            ContactsContract.Data.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.GroupMembership.GROUP_ROW_ID),
            "${ContactsContract.Data.RAW_CONTACT_ID} = ? AND ${ContactsContract.Data.MIMETYPE} = ?",
            arrayOf(rawContactId.toString(), ContactsContract.CommonDataKinds.GroupMembership.CONTENT_ITEM_TYPE),
            null,
        )?.use { cursor -> while (cursor.moveToNext()) if (!cursor.isNull(0)) ids += cursor.getLong(0) }
        return ids
    }

    private fun syncedJsonOf(dto: ContactDto): String = json.encodeToString(ContactDto.serializer(), dto)

    private fun baseOf(link: org.kysecurity.mail.data.DeviceContactLinkEntity): ContactDto? =
        link.syncedJson.takeIf { it.isNotEmpty() }
            ?.let { runCatching { json.decodeFromString(ContactDto.serializer(), it) }.getOrNull() }

    suspend fun deleteDeviceRawContact(uid: String) = withContext(Dispatchers.IO) {
        val link = db.deviceContactLinkDao().getByUid(uid) ?: return@withContext

        // With CALLER_IS_SYNCADAPTER this is a hard delete with no tombstone: check ownership.
        if (!ownsRawContact(link.rawContactId)) {
            db.deviceContactLinkDao().deleteByUid(uid)
            return@withContext
        }

        val uri = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()
        val deleteOps = arrayListOf(
            android.content.ContentProviderOperation.newDelete(uri)
                .withSelection(
                    "${ContactsContract.RawContacts._ID} = ?",
                    arrayOf(link.rawContactId.toString()),
                ).build(),
        )

        // On failure the link stays, so removeRowsOfDeletedContacts retries next sync.
        runCatching { PhoneBook.clear { contentResolver.applyBatch(ContactsContract.AUTHORITY, deleteOps) } }
            .onSuccess { db.deviceContactLinkDao().deleteByUid(uid) }
            .onFailure { android.util.Log.e("DeviceContactSync", "Could not delete raw contact ${link.rawContactId}", it) }
        Unit
    }

    /** Room is the truth: a link whose contact is gone (server tombstone, snapshot prune, local
     *  delete) takes its raw contact with it. */
    private suspend fun removeRowsOfDeletedContacts() {
        val live = db.contactDao().allUids().toHashSet()
        for (link in db.deviceContactLinkDao().getAll()) {
            if (!syncPermitted()) return
            if (link.uid !in live) deleteDeviceRawContact(link.uid)
        }
    }

    /** These rows sit outside the app sandbox, so neither the wipe nor in-memory Room reaches them. */
    suspend fun deleteAllSyncedDeviceContacts() = syncRepository.syncMutex.withLock {
        withContext(Dispatchers.IO) {
            deleteAllSyncedDeviceContactsLocked()
        }
    }

    /** Takes [ContactSyncRepository.syncMutex]: interleaving leaves rows behind with no link row. */
    private suspend fun deleteAllSyncedDeviceContactsLocked() = withContext(Dispatchers.IO) {
        val uri = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .appendQueryParameter(ContactsContract.RawContacts.ACCOUNT_NAME, DeviceContactAccount.ACCOUNT_NAME)
            .appendQueryParameter(ContactsContract.RawContacts.ACCOUNT_TYPE, DeviceContactAccount.ACCOUNT_TYPE)
            .build()
        runCatching {
            PhoneBook.clear {
                contentResolver.delete(
                    uri,
                    "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?",
                    arrayOf(DeviceContactAccount.ACCOUNT_TYPE),
                )
            }
        }.onFailure { android.util.Log.e("DeviceContactSync", "Failed to delete synced raw contacts", it) }

        runCatching { db.deviceContactLinkDao().deleteAll() }
            .onFailure { android.util.Log.e("DeviceContactSync", "Failed to clear device contact links", it) }
    }

    /** CALLER_IS_SYNCADAPTER removes CP2's guards, so ownership is checked, never assumed. */
    private suspend fun ownsRawContact(rawContactId: Long): Boolean = withContext(Dispatchers.IO) {
        contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            arrayOf(ContactsContract.RawContacts.ACCOUNT_TYPE),
            "${ContactsContract.RawContacts._ID} = ?",
            arrayOf(rawContactId.toString()),
            null,
        )?.use { cursor ->
            cursor.moveToFirst() &&
                cursor.getString(0) == DeviceContactAccount.ACCOUNT_TYPE
        } ?: false
    }

    /** Our raw contacts keyed by SOURCE_ID (the contact uid): live ones, plus tombstones with
     *  [includeDeleted], a live row winning over a tombstone of the same uid. Linked rows written
     *  before SOURCE_ID existed get it backfilled, so they can be adopted after a lost link too. */
    private suspend fun ownRawContactsBySourceId(
        links: Collection<org.kysecurity.mail.data.DeviceContactLinkEntity>,
        includeDeleted: Boolean = false,
    ): Map<String, Long> = withContext(Dispatchers.IO) {
        val bySourceId = mutableMapOf<String, Long>()
        val unstamped = mutableSetOf<Long>()
        contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            arrayOf(ContactsContract.RawContacts._ID, ContactsContract.RawContacts.SOURCE_ID, ContactsContract.RawContacts.DELETED),
            "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?" +
                if (includeDeleted) "" else " AND ${ContactsContract.RawContacts.DELETED} = 0",
            arrayOf(DeviceContactAccount.ACCOUNT_TYPE),
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val sourceId = cursor.getString(1)
                val live = cursor.getInt(2) == 0
                when {
                    sourceId.isNullOrEmpty() -> if (live) unstamped += cursor.getLong(0)
                    live || sourceId !in bySourceId -> bySourceId[sourceId] = cursor.getLong(0)
                }
            }
        }
        val uri = ContactsContract.RawContacts.CONTENT_URI.buildUpon()
            .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
            .build()
        val backfill = links.filter { it.rawContactId in unstamped }.map { link ->
            android.content.ContentProviderOperation.newUpdate(uri)
                .withSelection("${ContactsContract.RawContacts._ID} = ?", arrayOf(link.rawContactId.toString()))
                .withValue(ContactsContract.RawContacts.SOURCE_ID, link.uid)
                .build()
        }
        if (backfill.isNotEmpty()) {
            runCatching { write { contentResolver.applyBatch(ContactsContract.AUTHORITY, ArrayList(backfill)) } }
                .onFailure { android.util.Log.e("DeviceContactSync", "Could not backfill SOURCE_ID", it) }
        }
        bySourceId
    }

    /** Relinks every row of ours whose link was lost (death before the link write, cleared data)
     *  before the pull: a phone edit is then merged rather than overwritten, a phone delete
     *  (tombstone) is queued rather than replaced, and a row whose contact left Room is removed.
     *  The pull takes the device's timestamp from the row itself; an unedited row holds what we
     *  last wrote, so the zero timestamp lets Room win there. */
    private suspend fun adoptLostLinks() {
        val links = db.deviceContactLinkDao().getAll()
        val linkedUids = links.mapTo(HashSet()) { it.uid }
        val linkedRows = links.mapTo(HashSet()) { it.rawContactId }
        for ((uid, rawContactId) in ownRawContactsBySourceId(links, includeDeleted = true)) {
            if (uid in linkedUids || rawContactId in linkedRows) continue
            db.deviceContactLinkDao().upsert(org.kysecurity.mail.data.DeviceContactLinkEntity(uid, rawContactId, 0L))
        }
    }

    /** A row of ours with no SOURCE_ID and no link was created by another Contacts app: it is a
     *  create, or teardown deletes it unsynced. The link lands with the queued create, so a death
     *  before the SOURCE_ID backfill leaves a linked row to stamp, never a second create. Each write
     *  holds the account purge's lock and needs the pass's [session], its pairing, and sync still on
     *  (the purge turns it off under that lock), so an outgoing account's contact never lands in the
     *  outbox the next pairing inherits. */
    private suspend fun queueRowsCreatedElsewhere(session: Long) {
        val destination = syncRepository.destination() ?: return
        val linkedRows = db.deviceContactLinkDao().getAll().mapTo(HashSet()) { it.rawContactId }
        val unlinked = withContext(Dispatchers.IO) {
            contentResolver.query(
                ContactsContract.RawContacts.CONTENT_URI,
                arrayOf(ContactsContract.RawContacts._ID),
                "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ? AND ${ContactsContract.RawContacts.DELETED} = 0 AND " +
                    "(${ContactsContract.RawContacts.SOURCE_ID} IS NULL OR ${ContactsContract.RawContacts.SOURCE_ID} = '')",
                arrayOf(DeviceContactAccount.ACCOUNT_TYPE),
                null,
            )?.use { c -> buildList { while (c.moveToNext()) add(c.getLong(0)) } }.orEmpty()
        }.filterNot { it in linkedRows }
        if (unlinked.isEmpty()) return
        val settings = DeviceContactSyncSettings(context)
        for (rawContactId in unlinked) {
            val snapshot = readRawContactSnapshot(rawContactId) ?: continue
            val dto = snapshot.toContactDto("", 0)
            beforeImport()
            val current = settings.withPurgeLock {
                val stillCurrent = org.kysecurity.mail.ProcessState.isCurrent(session) &&
                    syncRepository.destination() == destination && settings.isEnabled()
                if (stillCurrent) {
                    db.withTransaction {
                        val uid = syncRepository.queueCreate(dto)
                        db.deviceContactLinkDao().upsert(
                            org.kysecurity.mail.data.DeviceContactLinkEntity(
                                uid, rawContactId, snapshot.lastUpdatedEpochMs, syncedJsonOf(dto.copy(uid = uid)),
                            ),
                        )
                    }
                }
                stillCurrent
            }
            if (!current) return
        }
        ownRawContactsBySourceId(db.deviceContactLinkDao().getAll())
    }

    /** Sweeps legacy link rows pointing at another account's raw contacts, before the first sync. */
    private suspend fun pruneForeignLinks() = withContext(Dispatchers.IO) {
        val stale = db.deviceContactLinkDao().getAll()
            .filter { !ownsRawContact(it.rawContactId) }
            .map { it.rawContactId }
        if (stale.isNotEmpty()) {
            db.deviceContactLinkDao().deleteByRawContactIds(stale)
        }
    }

    private suspend fun queryContactLastUpdated(contactId: Long): Long = withContext(Dispatchers.IO) {
        val projection = arrayOf(ContactsContract.Contacts.CONTACT_LAST_UPDATED_TIMESTAMP)
        contentResolver.query(
            ContactsContract.Contacts.CONTENT_URI,
            projection,
            "${ContactsContract.Contacts._ID} = ?",
            arrayOf(contactId.toString()),
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndexOrThrow(ContactsContract.Contacts.CONTACT_LAST_UPDATED_TIMESTAMP)
                return@withContext cursor.getLong(idx)
            }
        }
        return@withContext 0L
    }

    // See createRawContactForDto: reads back the same deprecated Im rows it writes.
    @Suppress("DEPRECATION")
    @androidx.annotation.VisibleForTesting(otherwise = androidx.annotation.VisibleForTesting.PRIVATE)
    internal suspend fun readRawContactSnapshot(rawContactId: Long): DeviceRawContactSnapshot? =
        withContext(Dispatchers.IO) {
            val rawContactProjection = arrayOf(
                ContactsContract.RawContacts._ID,
                ContactsContract.RawContacts.CONTACT_ID,
                ContactsContract.RawContacts.ACCOUNT_TYPE,
                ContactsContract.RawContacts.ACCOUNT_NAME,
            )

            val rawContactData = contentResolver.query(
                ContactsContract.RawContacts.CONTENT_URI,
                rawContactProjection,
                "${ContactsContract.RawContacts._ID} = ?",
                arrayOf(rawContactId.toString()),
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    RawContactRow(
                        cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts._ID)),
                        cursor.getLong(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.CONTACT_ID)),
                        DeviceAccount(
                            cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.ACCOUNT_TYPE)),
                            cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.RawContacts.ACCOUNT_NAME)),
                        ),
                    )
                } else {
                    null
                }
            } ?: return@withContext null

            val (actualRawContactId, contactId, account) = rawContactData
            val lastUpdated = queryContactLastUpdated(contactId)

            val dataProjection = arrayOf(
                ContactsContract.Data.MIMETYPE,
                ContactsContract.Data.DATA1,
                ContactsContract.Data.DATA2,
                ContactsContract.Data.DATA3,
                ContactsContract.Data.DATA4,
                ContactsContract.Data.DATA5,
                ContactsContract.Data.DATA6,
                ContactsContract.Data.DATA7,
                ContactsContract.Data.DATA8,
                ContactsContract.Data.DATA9,
                ContactsContract.Data.DATA10,
            )

            var fn = ""
            var org: String? = null
            var notes: String? = null
            var birthday: String? = null
            var department: String? = null
            var title: String? = null
            var given: String? = null
            var family: String? = null
            var middle: String? = null
            var prefix: String? = null
            var suffix: String? = null
            var phoneticGivenName: String? = null
            var phoneticFamilyName: String? = null
            val emails = mutableListOf<ContactFieldDto>()
            val phones = mutableListOf<ContactFieldDto>()
            val addresses = mutableListOf<ContactAddressDto>()
            val ims = mutableListOf<ContactImDto>()
            val keptRows = mutableMapOf<String, MutableList<Map<String, String?>>>()
            fun keep(mimeType: String, qualifier: String?, value: String, vararg columns: Pair<String, String?>) {
                keptRows.getOrPut(keptRowKey(mimeType, qualifier, value)) { mutableListOf() } += columns.toMap()
            }
            val websites = mutableListOf<ContactUrlDto>()
            val relations = mutableListOf<ContactRelationDto>()
            val events = mutableListOf<ContactEventDto>()

            contentResolver.query(
                ContactsContract.Data.CONTENT_URI,
                dataProjection,
                "${ContactsContract.Data.RAW_CONTACT_ID} = ?",
                arrayOf(rawContactId.toString()),
                null,
            )?.use { cursor ->
                while (cursor.moveToNext()) {
                    val mimeType = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.MIMETYPE))
                    val data1 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA1)) ?: ""
                    val data2 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA2))
                    val data3 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA3))
                    val data4 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA4))
                    val data5 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA5))
                    val data6 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA6))
                    val data7 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA7))
                    val data8 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA8))
                    val data9 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA9))
                    val data10 = cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.Data.DATA10))

                    when (mimeType) {
                        ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE -> {
                            given = data2?.takeIf { it.isNotBlank() }
                            family = data3?.takeIf { it.isNotBlank() }
                            // StructuredName.PREFIX is DATA4 and MIDDLE_NAME is DATA5.
                            prefix = data4?.takeIf { it.isNotBlank() }
                            middle = data5?.takeIf { it.isNotBlank() }
                            suffix = data6?.takeIf { it.isNotBlank() }
                            fn = listOfNotNull(prefix, given, middle, family, suffix).joinToString(" ")
                            if (fn.isBlank()) fn = data1
                            phoneticGivenName = data7?.takeIf { it.isNotBlank() }
                            phoneticFamilyName = data9?.takeIf { it.isNotBlank() }
                        }

                        ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE -> {
                            if (data1.isNotBlank()) {
                                // DATA2 is the integer TYPE, DATA3 the free-text LABEL: a standard
                                // type decodes to its canonical label, never to its digits.
                                val label = DeviceContactFieldCoding.emailLabelFromType(data2?.toIntOrNull())
                                    ?: DeviceContactFieldCoding.customLabelOf(data2, data3)
                                emails.add(ContactFieldDto(label = label, value = data1))
                            }
                        }

                        ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE -> {
                            if (data1.isNotBlank()) {
                                val label = DeviceContactFieldCoding.phoneLabelFromType(data2?.toIntOrNull())
                                    ?: DeviceContactFieldCoding.customLabelOf(data2, data3)
                                phones.add(ContactFieldDto(label = label, value = data1))
                            }
                        }

                        ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE -> {
                            org = data1.takeIf { it.isNotBlank() }
                            title = data4?.takeIf { it.isNotBlank() }
                            department = data5?.takeIf { it.isNotBlank() }
                        }

                        ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE -> {
                            notes = data1.takeIf { it.isNotBlank() }
                        }

                        ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE -> {
                            val typeInt = data2?.toIntOrNull()
                            if (typeInt == ContactsContract.CommonDataKinds.Event.TYPE_BIRTHDAY) {
                                birthday = data1
                            } else {
                                val label = DeviceContactFieldCoding.eventLabelFromType(typeInt)
                                    ?: data3?.takeIf { it.isNotBlank() }
                                events.add(ContactEventDto(label = label, date = data1))
                                keep(EVT.CONTENT_ITEM_TYPE, label, data1, EVT.TYPE to data2, EVT.LABEL to data3)
                            }
                        }

                        ContactsContract.CommonDataKinds.Im.CONTENT_ITEM_TYPE -> {
                            if (data1.isNotBlank()) {
                                // Mapped back through the inverse catalog so a recognized
                                // service round-trips intact.
                                val customProtocol = data6?.takeIf { it.isNotBlank() }
                                val service = DeviceContactFieldCoding.imServiceFromCustomProtocolLabel(customProtocol)
                                val label = if (service.isEmpty()) customProtocol else null
                                ims.add(ContactImDto(service = service, label = label, value = data1))
                                // Keyed as imRows writes it back: no custom protocol is "Other".
                                val written = DeviceContactFieldCoding.imCustomProtocolLabel(service, label)
                                keep(IM.CONTENT_ITEM_TYPE, written, data1, IM.TYPE to data2, IM.LABEL to data3, IM.PROTOCOL to data5, IM.CUSTOM_PROTOCOL to data6)
                            }
                        }

                        ContactsContract.CommonDataKinds.Website.CONTENT_ITEM_TYPE -> {
                            if (data1.isNotBlank()) {
                                val label = data3?.takeIf { it.isNotBlank() }
                                websites.add(ContactUrlDto(label = label, value = data1))
                                keep(WEB.CONTENT_ITEM_TYPE, label, data1, WEB.TYPE to data2, WEB.LABEL to data3)
                            }
                        }

                        ContactsContract.CommonDataKinds.Relation.CONTENT_ITEM_TYPE -> {
                            if (data1.isNotBlank()) {
                                val label = DeviceContactFieldCoding.relationLabelFromType(data2?.toIntOrNull(), data3)
                                relations.add(ContactRelationDto(label = label, name = data1))
                                keep(REL.CONTENT_ITEM_TYPE, label, data1, REL.TYPE to data2, REL.LABEL to data3)
                            }
                        }

                        ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE -> {
                            // STREET/CITY/REGION/POSTCODE/COUNTRY are DATA4/7/8/9/10; DATA1 is the
                            // provider-composed FORMATTED_ADDRESS, and DATA3 is the LABEL.
                            val street = data4?.takeIf { it.isNotBlank() }
                            val city = data7?.takeIf { it.isNotBlank() }
                            val region = data8?.takeIf { it.isNotBlank() }
                            val postalCode = data9?.takeIf { it.isNotBlank() }
                            val country = data10?.takeIf { it.isNotBlank() }
                            val label = DeviceContactFieldCoding.postalLabelFromType(data2?.toIntOrNull())
                                ?: DeviceContactFieldCoding.customLabelOf(data2, data3)
                            if (street != null || city != null || region != null || postalCode != null || country != null) {
                                addresses.add(
                                    ContactAddressDto(
                                        label = label,
                                        street = street,
                                        city = city,
                                        region = region,
                                        postalCode = postalCode,
                                        country = country,
                                    ),
                                )
                            }
                        }
                    }
                }
            }

            if (fn.isBlank()) {
                return@withContext null
            }

            return@withContext DeviceRawContactSnapshot(
                rawContactId = actualRawContactId,
                contactId = contactId,
                // Both halves: import consent is per account, type and name.
                accountType = account.type,
                accountName = account.name,
                lastUpdatedEpochMs = lastUpdated,
                dirty = false,
                fn = fn,
                org = org,
                notes = notes,
                birthday = birthday,
                emails = emails,
                phones = phones,
                addresses = addresses,
                ims = ims,
                websites = websites,
                relations = relations,
                events = events,
                phoneticGivenName = phoneticGivenName,
                phoneticFamilyName = phoneticFamilyName,
                department = department,
                title = title,
                keptRows = keptRows,
                givenName = given,
                familyName = family,
                middleName = middle,
                prefix = prefix,
                suffix = suffix,
            )
        }
}

/** Which foreign raw contact an import took. Its account's SOURCE_ID is that account's server id,
 *  which survives the account being resynced or re-added (raw contact ids do not); accounts with
 *  no sync adapter (phone storage, SIM) have none, but are never resynced, so their row id holds. */
internal fun importSourceKey(account: DeviceAccount, sourceId: String?, rawContactId: Long): String =
    account.key + "\n" + (sourceId?.takeIf { it.isNotEmpty() }?.let { "s:$it" } ?: "r:$rawContactId")

/** Live raw contacts of every account but ours, including the account-less local store. */
private const val FOREIGN_LIVE_ROWS =
    "(${ContactsContract.RawContacts.ACCOUNT_TYPE} IS NULL OR ${ContactsContract.RawContacts.ACCOUNT_TYPE} != ?) AND " +
        "${ContactsContract.RawContacts.DELETED} = 0"

private data class RawContactRow(val id: Long, val contactId: Long, val account: DeviceAccount)
