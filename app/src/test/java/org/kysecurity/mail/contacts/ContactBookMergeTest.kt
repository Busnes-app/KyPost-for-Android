package org.kysecurity.mail.contacts

import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlinx.serialization.json.Json
import org.junit.Test

class ContactBookMergeTest {
    private val alice = """{"uid":"a","fn":"Zoë","pgpKeyV6":"cert","pgpKeyV6Fingerprint":"f","pgpKeyV6Verified":true,"pgpKeySource":"manual","mergedFrom":["old"],"future":{"extra":1}}"""
    private val updated = alice.replace("Zoë", "Zoë A")
    private val group = """{"id":"g","name":"Work","future":true}"""
    private fun book(rows: String, groups: String = group) =
        """{"rows":[$rows],"groups":[$groups],"future":[42]}""".encodeToByteArray()

    @Test fun preservesUnknownFieldsAndRemoteEditsThroughResealingAndRetry() {
        val remote = """,{"uid":"b","groupIDs":["g"],"photoRef":"opaque"}"""
        val renamed = group.replace("Work", "Office")
        val expected = book(updated + remote, renamed)
        val crypto = ContactBookCrypto("org", "user", 3)
        val key = ByteArray(32)
        for (latest in listOf(book(alice + remote, renamed), expected)) {
            val ready = assertIs<ContactBookMerge.Ready>(mergeContactBook(book(alice), book(updated), latest))
            val reopened = crypto.open(key, 8, crypto.seal(key, 8, ready.plaintext))
            assertEquals(Json.parseToJsonElement(expected.decodeToString()), Json.parseToJsonElement(reopened.decodeToString()))
        }
    }

    @Test fun sameRowAndDeleteVersusEditBlockPublication() {
        for (latest in listOf(book(""), book(alice.replace("Zoë", "Web")))) {
            val conflict = assertIs<ContactBookMerge.Conflict>(mergeContactBook(book(alice), book(updated), latest))
            assertEquals(setOf("a"), conflict.contactIds)
        }
        assertIs<ContactBookMerge.Conflict>(mergeContactBook(book(alice), book(""), book(updated)))
    }

    @Test fun decisionsApplyOnlyToTheReviewedVersionsIncludingDeletion() {
        val web = alice.replace("Zoë", "Web")
        for ((phone, remote) in listOf(updated to web, "" to web, updated to "")) {
            val base = book(alice)
            val local = book(phone)
            val latest = book(remote)
            val pending = assertIs<ContactBookMerge.Conflict>(mergeContactBook(base, local, latest))
            val reviewed = pending.versions.getValue("a")
            fun choose(choice: ContactChoice, server: ByteArray = latest) =
                mergeContactBook(base, local, server, mapOf(reviewed to choice))
            assertIs<ContactBookMerge.Conflict>(choose(ContactChoice.DECIDE_LATER))
            for ((action, expected) in listOf(ContactChoice.KEEP_PHONE to local, ContactChoice.KEEP_WEB to latest)) {
                val ready = assertIs<ContactBookMerge.Ready>(choose(action))
                assertEquals(Json.parseToJsonElement(expected.decodeToString()), Json.parseToJsonElement(ready.plaintext.decodeToString()))
                assertIs<ContactBookMerge.Conflict>(choose(action, book(alice.replace("Zoë", "Later"))))
            }
        }
    }

    @Test fun groupDeletionCannotOrphanNewMembership() {
        val member = """{"uid":"b","groupIDs":["g"]}"""
        val result = assertIs<ContactBookMerge.Conflict>(mergeContactBook(book(""), book("", ""), book(member)))
        assertEquals(setOf("g"), result.groupIds)
        assertEquals(setOf("b"), result.contactIds)
    }

    @Test fun keepingPhoneRetainsOnlySurvivingMemberships() {
        val groups = group + """,{"id":"other","name":"Other"}"""
        val base = book("""{"uid":"a","fn":"Old","groupIDs":["g","other"]}""", groups)
        val phone = book("""{"uid":"a","fn":"Phone","groupIDs":["g","other"]}""", groups)
        val remaining = """{"id":"other","name":"Other"}"""
        val web = book("""{"uid":"a","fn":"Web","groupIDs":["other"]}""", remaining)
        val conflict = assertIs<ContactBookMerge.Conflict>(mergeContactBook(base, phone, web))
        val versions = conflict.versions.getValue("a")
        assertEquals(setOf("g"), versions.deletedGroups)
        val decision = mapOf(versions to ContactChoice.KEEP_PHONE)
        val result = assertIs<ContactBookMerge.Ready>(mergeContactBook(base, phone, web, decision))
        assertEquals(web.decodeToString().replace("Web", "Phone"), result.plaintext.decodeToString())
        val restored = book("""{"uid":"a","fn":"Web","groupIDs":["other"]}""", groups)
        assertIs<ContactBookMerge.Conflict>(mergeContactBook(base, phone, restored, decision))
    }

    @Test fun onlySuccessfulSyncOfTheSameDeviceCanSkipABriefReturn() {
        val freshness = BookFreshness()
        assertEquals(false, freshness.isFresh("a", 1))
        freshness.synced("a", 100)
        assertEquals(true, freshness.isFresh("a", 30_099))
        assertEquals(false, freshness.isFresh("b", 101))
        assertEquals(false, freshness.isFresh("a", 30_100))
    }

    @Test fun invalidBooksCannotBecomeEmptyWrites() {
        for (bad in listOf(book("$alice,$alice"), book("{}"), book("", "$group,$group"), byteArrayOf(-1))) {
            assertFails { mergeContactBook(book(""), book(""), bad) }
        }
    }
}
