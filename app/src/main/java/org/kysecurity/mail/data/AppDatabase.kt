package org.kysecurity.mail.data

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        HostedBook::class,
        BookChunk::class,
        EmailEntity::class,
        FolderEntity::class,
        ContactEntity::class,
        PendingContactChangeEntity::class,
        DeviceContactLinkEntity::class,
        GroupEntity::class,
        GroupLinkEntity::class,
        ContactSyncStateEntity::class,
        RecipientPinEntity::class,
        ImportedDeviceContactEntity::class,
    ],
    version = 19,
    exportSchema = true,
)
@TypeConverters(Converters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun hostedBookDao(): HostedBookDao
    abstract fun emailDao(): EmailDao
    abstract fun folderDao(): FolderDao
    abstract fun contactDao(): ContactDao
    abstract fun pendingContactChangeDao(): PendingContactChangeDao
    abstract fun deviceContactLinkDao(): DeviceContactLinkDao
    abstract fun groupDao(): GroupDao
    abstract fun groupLinkDao(): GroupLinkDao
    abstract fun contactSyncStateDao(): ContactSyncStateDao
    abstract fun recipientPinDao(): RecipientPinDao
    abstract fun importedDeviceContactDao(): ImportedDeviceContactDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `device_contact_links` (" +
                        "`uid` TEXT NOT NULL, `rawContactId` INTEGER NOT NULL, " +
                        "`deviceUpdatedAtEpochMs` INTEGER NOT NULL, PRIMARY KEY(`uid`))",
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE `emails` ADD COLUMN `hasAttachments` INTEGER NOT NULL DEFAULT 0",
                )
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `groupIDsJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `photoRef` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `pgpKey` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `imsJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `websitesJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `relationsJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `eventsJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `phoneticGivenName` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `phoneticFamilyName` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `department` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `customFieldsJson` TEXT NOT NULL DEFAULT '[]'")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `pronouns` TEXT")
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `groups` (" +
                        "`id` TEXT NOT NULL, `name` TEXT NOT NULL, `rev` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`id`))",
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `group_links` (" +
                        "`groupId` TEXT NOT NULL, `androidGroupRowId` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`groupId`))",
                )
            }
        }

        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `isSelf` INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `pgpKeyFingerprint` TEXT")
                db.execSQL("ALTER TABLE `contacts` ADD COLUMN `pgpKeyNeedsReverification` INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_7_8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `pgpEncrypted` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `pgpSigned` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `pgpVerified` INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `pgpSignerFingerprint` TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `pgpDecryptError` TEXT NOT NULL DEFAULT ''")
            }
        }

        val MIGRATION_8_9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `contact_sync_state` (" +
                        "`subscriberId` TEXT NOT NULL, `cursor` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`subscriberId`))",
                )
            }
        }

        // Not backfilled from pgpKeyNeedsReverification: the next sync re-raises a real alarm.
        val MIGRATION_9_10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE `contacts` ADD COLUMN `identityNeedsReview` INTEGER NOT NULL DEFAULT 0",
                )
            }
        }

        val MIGRATION_10_11 = object : Migration(10, 11) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `bodyMode` TEXT NOT NULL DEFAULT ''")
            }
        }

        /** `emails` re-keyed on (folder, messageId) — see [EmailEntity]. SQLite cannot alter a
         *  primary key, so the table is rebuilt. Copying is safe without a dedup pass: the old key
         *  was `messageId` alone, so every (folder, messageId) pair is already unique. Cached rows
         *  are carried over rather than dropped — a wipe would cost the user their offline mail to
         *  fix a collision most mailboxes never hit. */
        val MIGRATION_11_12 = object : Migration(11, 12) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `emails_new` (" +
                        "`messageId` TEXT NOT NULL, `folder` TEXT NOT NULL, `sender` TEXT NOT NULL, " +
                        "`sentTo` TEXT NOT NULL, `cc` TEXT NOT NULL, `bcc` TEXT NOT NULL, " +
                        "`subject` TEXT NOT NULL, `preview` TEXT NOT NULL, `body` TEXT, " +
                        "`bodyMode` TEXT NOT NULL, `label` TEXT NOT NULL, `keywordsJson` TEXT NOT NULL, " +
                        "`status` TEXT NOT NULL, `atUtc` TEXT, `hasAttachments` INTEGER NOT NULL, " +
                        "`sourceMode` TEXT NOT NULL, `pgpEncrypted` INTEGER NOT NULL, " +
                        "`pgpSigned` INTEGER NOT NULL, `pgpVerified` INTEGER NOT NULL, " +
                        "`pgpSignerFingerprint` TEXT NOT NULL, `pgpDecryptError` TEXT NOT NULL, " +
                        "PRIMARY KEY(`folder`, `messageId`))",
                )
                db.execSQL(
                    "INSERT INTO `emails_new` SELECT `messageId`, `folder`, `sender`, `sentTo`, " +
                        "`cc`, `bcc`, `subject`, `preview`, `body`, `bodyMode`, `label`, " +
                        "`keywordsJson`, `status`, `atUtc`, `hasAttachments`, `sourceMode`, " +
                        "`pgpEncrypted`, `pgpSigned`, `pgpVerified`, `pgpSignerFingerprint`, " +
                        "`pgpDecryptError` FROM `emails`",
                )
                db.execSQL("DROP TABLE `emails`")
                db.execSQL("ALTER TABLE `emails_new` RENAME TO `emails`")
            }
        }

        /** Recipient pins, seeded with exactly what the lookup before them trusted: every contact
         *  key, per address, with its confirmation. An upgrade must not turn a trusted key into an
         *  untrusted one, and from here on only this device's verification adds to the table. */
        val MIGRATION_12_13 = object : Migration(12, 13) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `recipient_pins` (`address` TEXT NOT NULL, " +
                        "`fingerprint` TEXT NOT NULL, `publicKey` TEXT NOT NULL, `confirmed` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`address`, `fingerprint`))",
                )
                db.query(
                    "SELECT emailsJson, pgpKey, pgpKeyFingerprint, pgpKeyNeedsReverification, identityNeedsReview " +
                        "FROM contacts",
                ).use { row ->
                    while (row.moveToNext()) {
                        legacyPins(
                            emailsJson = row.getString(0),
                            publicKey = row.getString(1),
                            fingerprint = row.getString(2),
                            confirmed = row.getInt(3) == 0 && row.getInt(4) == 0,
                        ).forEach { pin ->
                            // The old lookup confirmed a signer if ANY matching key was confirmed.
                            db.execSQL(
                                "INSERT INTO recipient_pins (address, fingerprint, publicKey, confirmed) " +
                                    "VALUES (?, ?, ?, ?) ON CONFLICT(address, fingerprint) " +
                                    // A confirmation brings its own key bytes with it.
                                    "DO UPDATE SET publicKey = CASE WHEN excluded.confirmed > confirmed " +
                                    "THEN excluded.publicKey ELSE publicKey END, " +
                                    "confirmed = max(confirmed, excluded.confirmed)",
                                arrayOf<Any>(pin.address, pin.fingerprint, pin.publicKey, if (pin.confirmed) 1 else 0),
                            )
                        }
                    }
                }
            }
        }

        /** Device sync looks links up by raw contact id on every pass. */
        val MIGRATION_13_14 = object : Migration(13, 14) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_device_contact_links_rawContactId` " +
                        "ON `device_contact_links` (`rawContactId`)",
                )
            }
        }

        /** Every row cached so far came from the window. */
        val MIGRATION_14_15 = object : Migration(14, 15) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `inWindow` INTEGER NOT NULL DEFAULT 1")
            }
        }

        /** The device-merge base; empty means "unknown" and keeps the two-way rule. */
        val MIGRATION_15_16 = object : Migration(15, 16) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `device_contact_links` ADD COLUMN `syncedJson` TEXT NOT NULL DEFAULT ''")
            }
        }

        /** Woken-snooze pin; null until the relay sends one. */
        val MIGRATION_16_17 = object : Migration(16, 17) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `emails` ADD COLUMN `wokenAt` TEXT")
            }
        }

        /** Foreign raw contacts already imported. Starts empty: earlier imports were not recorded. */
        val MIGRATION_17_18 = object : Migration(17, 18) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `imported_device_contacts` (`sourceKey` TEXT NOT NULL, PRIMARY KEY(`sourceKey`))",
                )
            }
        }

        val MIGRATION_18_19 = object : Migration(18, 19) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS hosted_book (id INTEGER NOT NULL PRIMARY KEY, subscriber TEXT NOT NULL, device TEXT NOT NULL, scope TEXT NOT NULL, iv BLOB NOT NULL, wrapped BLOB NOT NULL, revision INTEGER NOT NULL)")
                db.execSQL("CREATE TABLE IF NOT EXISTS hosted_snapshot (position INTEGER NOT NULL PRIMARY KEY, bytes BLOB NOT NULL)")
            }
        }
    }
}
