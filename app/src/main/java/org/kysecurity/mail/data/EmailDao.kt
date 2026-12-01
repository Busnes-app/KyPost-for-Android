package org.kysecurity.mail.data

import androidx.room.Dao
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Upsert

/** Every per-message statement takes the folder as well as the id: the pair is the primary key
 *  (see [EmailEntity]), and an id-only `WHERE` would reach a same-UID row in another mailbox. */
data class FolderUnread(val folder: String, val unread: Int)

@Dao
interface EmailDao {
    /** A woken snooze sorts as if it arrived when it woke. Both are RFC 3339 UTC, so text order is time order.
     *  `hasBody` blanks match Kotlin's `isNullOrBlank` for ASCII whitespace. */
    @Query(
        "SELECT messageId, folder, sender, sentTo, cc, bcc, subject, preview, " +
            "(body IS NOT NULL AND TRIM(body, ' ' || char(9, 10, 11, 12, 13)) != '') AS hasBody, " +
            "bodyMode, label, keywordsJson, status, atUtc, wokenAt, hasAttachments, sourceMode, " +
            "pgpEncrypted, pgpSigned, pgpVerified, pgpSignerFingerprint, pgpDecryptError " +
            "FROM emails WHERE folder = :folder ORDER BY COALESCE(wokenAt, atUtc) DESC",
    )
    fun getByFolder(folder: String): List<EmailListRow>

    @Upsert
    fun upsertAll(emails: List<EmailEntity>)

    @Query("UPDATE emails SET status = :status WHERE messageId = :id AND folder = :folder")
    fun updateStatus(id: String, folder: String, status: String)

    /** Used when the pairing changes: cached bodies belong to the account that delivered them, and
     *  nothing else in this table is subscriber-scoped. */
    @Query("DELETE FROM emails")
    fun clearAll()

    @Query("DELETE FROM emails WHERE messageId = :id AND folder = :folder")
    fun deleteById(id: String, folder: String)

    @Query("SELECT * FROM emails WHERE messageId = :id AND folder = :folder")
    fun getById(id: String, folder: String): EmailEntity?

    @Query("SELECT messageId FROM emails WHERE folder = :folder")
    fun getIds(folder: String): List<String>

    @Query("SELECT folder, COUNT(*) AS unread FROM emails WHERE status = 'unread' GROUP BY folder")
    fun unreadCounts(): List<FolderUnread>

    /** Window rows only: a snapshot cannot speak for mail older than the window. */
    @Query("DELETE FROM emails WHERE folder = :folder AND inWindow = 1 AND messageId NOT IN (:keepIds)")
    fun pruneStaleInFolder(folder: String, keepIds: List<String>)

    @Query("UPDATE emails SET inWindow = 0 WHERE folder = :folder AND messageId IN (:ids)")
    fun markAgedOut(folder: String, ids: List<String>)

    /** Rows below the window: no delta or snapshot speaks for these. */
    @Query("SELECT messageId FROM emails WHERE folder = :folder AND inWindow = 0")
    fun getOlderIds(folder: String): List<String>

    /** Below-window rows only: a window row is the window's to reconcile, and a woken snooze can
     *  return to it under the same id. */
    @Query("DELETE FROM emails WHERE folder = :folder AND inWindow = 0 AND messageId IN (:ids)")
    fun deleteOlder(folder: String, ids: List<String>)

    /** `atUtc` is RFC 3339 UTC from the relay, so text order is time order. */
    @Query("UPDATE emails SET inWindow = 0 WHERE folder = :folder AND atUtc < :oldest AND messageId NOT IN (:keepIds)")
    fun markAgedOutBefore(folder: String, oldest: String, keepIds: List<String>)

    /** Fills in a body fetched on open. Scoped to the columns the fetch actually answers for, not
     *  an `@Upsert` of the whole row: the metadata already there came from the inbox window and is
     *  fresher than anything this call knows. */
    @Query("UPDATE emails SET body = :body, bodyMode = :bodyMode WHERE messageId = :id AND folder = :folder")
    fun updateBody(id: String, folder: String, body: String, bodyMode: String)

    /** Drops cached plaintext of mail the server decrypted. Subject is deliberately left alone.
     *  The preview is cleared even without a body: with bodies=0 most rows have none cached. */
    // `body IS NOT NULL` is not redundant: `body != ''` is NULL, not false, for a null body.
    @Query(
        "UPDATE emails SET body = '', preview = '' WHERE pgpEncrypted = 1 AND " +
            "((body IS NOT NULL AND body != '') OR preview != '')",
    )
    fun clearServerDecryptedBodies(): Int

    @Transaction
    fun inTransaction(block: () -> Unit) = block()

    @Transaction
    fun replaceFolderSnapshot(folder: String, emails: List<EmailEntity>) {
        upsertAll(emails)
        pruneStaleInFolder(folder, emails.map { it.messageId })
    }

    /** The whole delta applied as one transaction, so a mid-apply failure cannot leave the folder
     *  half-updated. [pruneKeepIds] is null for a partial delta: only a full window can say what
     *  is absent. */
    @Transaction
    fun applyFolderDelta(
        folder: String,
        upserts: List<EmailEntity>,
        removedIds: List<String>,
        pruneKeepIds: List<String>?,
        agedOutIds: List<String>,
    ) {
        upsertAll(upserts)
        removedIds.forEach { deleteById(it, folder) }
        if (agedOutIds.isNotEmpty()) markAgedOut(folder, agedOutIds)
        if (pruneKeepIds != null) pruneStaleInFolder(folder, pruneKeepIds)
    }
}
