package org.kysecurity.mail.pgp

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.unhex
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.vectors

/** The calculation against the vectors every client shares. */
class AddressKeyV1Test {
    private val secret = unhex(vectors.text("secret"))
    private val addresses = vectors.getValue("addresses").jsonArray.map { it.jsonObject }

    @Test fun everyKeyIsTheOneInTheVectorsToTheLastByte() {
        assertEquals(4, addresses.size)
        for (entry in addresses) for (version in listOf("v4", "v6")) {
            val name = "$version ${entry.text("address")}"
            val expected = entry.getValue(version).jsonObject
            val key = if (version == "v4") AddressKeyV1.v4(secret, entry.text("address")) else AddressKeyV1.v6(secret, entry.text("address"))
            assertEquals(name, expected.text("fingerprint").uppercase(), key.fingerprint)
            assertEquals(name, expected.text("subkeyFingerprint").uppercase(), key.subkey)
            assertArrayEquals(name, secretPackets(unhex(expected.text("private"))), key.ring.encoded)
        }
    }

    @Test fun oneSpellingPerAddress() {
        for (entry in addresses) assertEquals(entry.text("normalized"), AddressKeyV1.normalize(entry.text("address")))
    }

    @Test fun anythingButOnePlainAddressIsRefused() {
        val refused = vectors.getValue("refused").jsonArray.map { it.jsonPrimitive.content }
        assertEquals(17, refused.size)
        for (address in refused) {
            assertNull(address, AddressKeyV1.normalize(address))
            assertThrows(address, IllegalArgumentException::class.java) { AddressKeyV1.v4(secret, address) }
            assertThrows(address, IllegalArgumentException::class.java) { AddressKeyV1.v6(secret, address) }
        }
        assertThrows(IllegalArgumentException::class.java) { AddressKeyV1.v4(secret.copyOf(31), "a@example.test") }
    }

    /** The two secret-key packets of a whole private key, without its user ID and signatures. */
    private fun secretPackets(key: ByteArray): ByteArray {
        var at = 0
        var kept = ByteArray(0)
        while (at < key.size) {
            val first = key[at + 1].toInt() and 0xff
            val (header, length) = when {
                first < 192 -> 2 to first
                first < 224 -> 3 to ((first - 192 shl 8) + (key[at + 2].toInt() and 0xff) + 192)
                else -> throw AssertionError("a length this test does not read")
            }
            val end = at + header + length
            if (key[at].toInt() and 0x3f in setOf(5, 7)) kept += key.copyOfRange(at, end)
            at = end
        }
        return kept
    }

    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.content

    @Test fun whatHoldsAPrivateKeyIsClearedAlsoWhenTheCalculationFails() {
        for (fails in listOf(false, true)) {
            val held = ByteArray(32) { 7 }
            val result = runCatching { wiping { own(held).also { if (fails) error("failed") } } }
            assertEquals(fails, result.isFailure)
            assertArrayEquals(ByteArray(32), held)
        }
    }
}
