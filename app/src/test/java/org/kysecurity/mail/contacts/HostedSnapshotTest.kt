package org.kysecurity.mail.contacts

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import org.kysecurity.mail.data.PendingContactChangeEntity
import org.kysecurity.mail.hosted.MailScope

class HostedSnapshotTest {
    private val scope = MailScope("https://mail.krotri.app", "https://id.krotri.app", "mail", "org", "user", "generation", 1)
    private val key = ByteArray(32) { it.toByte() }

    @Test fun droppingAnAddressPreservesTheOtherAddressAndClearsVerification() {
        val source = HostedSnapshot(5, """{"rows":[{"uid":"u","fn":"Old","emails":[{"value":"x"},{"value":"y","extra":42}],"pgpKeyVerified":true,"pgpKeyV6Verified":true,"other":"keep"}],"groups":[]}""".toByteArray())
        val edit = PendingContactChangeEntity(localUid = "u", changeType = "update",
            payloadJson = """{"emails":[{"value":"y"}]}""", createdAtEpochMs = 1000)
        val payload = HostedSnapshot(5, source.edited(listOf(edit))).payload(scope, key)
        val result = HostedSnapshot.open(scope, key, JsonObject(payload + ("revision" to JsonPrimitive(6))))
        val row = result.rows.single()
        assertEquals(JsonPrimitive(""), row["fn"])
        assertEquals(JsonPrimitive("keep"), row["other"])
        assertEquals(JsonPrimitive(42), row.getValue("emails").jsonArray.single().jsonObject["extra"])
        assertEquals(JsonPrimitive(false), row["pgpKeyVerified"])
        assertEquals(JsonPrimitive(false), row["pgpKeyV6Verified"])
        assertEquals(1, payload.getValue("book").jsonObject.getValue("index").jsonArray.size)
    }

    @Test fun onlyAnExplicitlyEmptyMatchingBookCanStartFresh() {
        val empty = Json.parseToJsonElement("""{"org":"org","subject":"user","revision":0,"book":null}""").jsonObject
        assertTrue(HostedSnapshot.open(scope, key, empty).rows.isEmpty())
        for (bad in listOf(empty - "book", empty + ("legacy" to JsonArray(emptyList())),
            empty + ("subject" to JsonPrimitive("other")), empty + ("org" to JsonPrimitive("other")))) {
            assertThrows(Exception::class.java) { HostedSnapshot.open(scope, key, JsonObject(bad)) }
        }
    }

    @Test fun aMissingBookNeverOutranksContactsAlreadySynced() {
        val none = Json.parseToJsonElement("""{"revision":0,"book":null}""").jsonObject
        val some = Json.parseToJsonElement("""{"revision":1,"book":{}}""").jsonObject
        assertTrue(emptyBookContradicts(none, syncedContacts = true))
        assertFalse(emptyBookContradicts(none, syncedContacts = false))
        assertFalse(emptyBookContradicts(some, syncedContacts = true))
    }
}
