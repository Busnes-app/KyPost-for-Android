package org.kysecurity.mail.pgp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/** A keyring that also carries the secret of the account's private addresses. */
class AddressSecretRingTest {
    @After fun clear() = EnrollmentSession.clear()

    @Test fun theSecretIsHeldButNeverActive() {
        val ring = requireNotNull(parsePgpKeyring(grown().toString().toByteArray(), PgpKeyringV2Test.v4Fingerprint))
        assertEquals(3, ring.members.size)
        assertEquals(PgpKeyringV2Test.v4Fingerprint, ring.activeFingerprint)
        assertNotNull(reopenPgpKeyring(ring.original))
        assertEquals(setOf(secretFingerprint), ring.addressKeys.secrets.keys)
        // Named as the active key, the whole ring is refused.
        val active = JsonObject(grown() + ("active" to buildJsonObject {
            put("v4", JsonPrimitive(PgpKeyringV2Test.v4Fingerprint))
            put("v6", JsonPrimitive(secretFingerprint))
        }))
        assertNull(reopenPgpKeyring(active.toString().toByteArray()))
    }

    @Test fun aRingThatGainedTheSecretReplacesTheHeldOne() {
        EnrollmentSession.putKeyring(requireNotNull(reopenPgpKeyring(PgpKeyringV2Test.ringV2().toString().toByteArray())))
        val newer = JsonObject(grown() + ("materialGeneration" to JsonPrimitive(4)))
        assertTrue(replacesHeldKeys(requireNotNull(reopenPgpKeyring(newer.toString().toByteArray())), VaultRecordKind.KEYRING))
        EnrollmentSession.putKeyring(requireNotNull(reopenPgpKeyring(grown().toString().toByteArray())))
        val without = JsonObject(PgpKeyringV2Test.ringV2() + ("materialGeneration" to JsonPrimitive(4)))
        assertFalse(replacesHeldKeys(requireNotNull(reopenPgpKeyring(without.toString().toByteArray())), VaultRecordKind.KEYRING))
    }

    companion object {
        val vectors: JsonObject = Json.parseToJsonElement(String(SharedFixtures.bytes("address-key-v1.json"))).jsonObject
        private val member = vectors.getValue("member").jsonObject
        val secretFingerprint = member.getValue("fingerprint").jsonPrimitive.content.uppercase()

        fun unhex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        fun armored(packets: ByteArray): String = ByteArrayOutputStream().also { out ->
            ArmoredOutputStream(out).use { it.write(packets) }
        }.toString()

        /** [PgpKeyringV2Test.ringV2] with the secret of the shared vectors as one more member. */
        fun grown(): JsonObject {
            val ring = PgpKeyringV2Test.ringV2()
            return JsonObject(ring + mapOf(
                "keyFingerprints" to JsonArray(ring.getValue("keyFingerprints").jsonArray + JsonPrimitive(secretFingerprint)),
                "keys" to JsonArray(ring.getValue("keys").jsonArray + buildJsonObject {
                    put("fingerprint", JsonPrimitive(secretFingerprint))
                    put("privateKey", JsonPrimitive(armored(unhex(member.getValue("private").jsonPrimitive.content))))
                }),
            ))
        }
    }
}
