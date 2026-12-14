package org.kysecurity.mail.data

import androidx.room.*

/** SQLCipher protects account metadata. The key also requires a fresh device unlock. */
@Entity(tableName = "hosted_book")
class HostedBook(
    @PrimaryKey val id: Int = 1,
    val subscriber: String,
    val device: String,
    val scope: String,
    val iv: ByteArray,
    val wrapped: ByteArray,
    val revision: Long = -1,
) {
    fun copy(iv: ByteArray = this.iv, wrapped: ByteArray = this.wrapped, revision: Long = this.revision) =
        HostedBook(id, subscriber, device, scope, iv, wrapped, revision)

    override fun toString() = "HostedBook(redacted)"
}

// Each chunk stays below the Android CursorWindow limit even for a full 32 MiB wire book.
@Entity(tableName = "hosted_snapshot")
class BookChunk(@PrimaryKey val position: Int, val bytes: ByteArray)

@Dao
interface HostedBookDao {
    @Query("SELECT * FROM hosted_book WHERE id=1") suspend fun read(): HostedBook?
    @Upsert suspend fun save(book: HostedBook)
    @Query("DELETE FROM hosted_book") suspend fun forget()
    @Query("SELECT * FROM hosted_snapshot ORDER BY position") suspend fun snapshot(): List<BookChunk>
    @Insert suspend fun insert(chunk: BookChunk)
    @Query("DELETE FROM hosted_snapshot") suspend fun clearSnapshot()
}
