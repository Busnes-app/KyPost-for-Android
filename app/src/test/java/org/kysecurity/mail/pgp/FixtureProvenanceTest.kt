package org.kysecurity.mail.pgp

import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.MessageDigest

/** The shared fixtures are copied, never edited: these are the checksums recorded in
 *  `src/test/resources/kypost-server/PROVENANCE.md`. */
class FixtureProvenanceTest {

    @Test
    fun sharedFixturesAreTheServersBytes() {
        assertEquals(
            "0ce8d5ac20ec94bcc35facff6e76fcf78ec0d66f666aabc2dcef1965408e9c3a",
            sha256(SharedFixtures.bytes("device-envelope-v3.json")),
        )
        assertEquals(
            "bba7d8fde4206be91e57a4953b3b56ff915ecb24f9a0f581b7098bdc6dfcb7cc",
            sha256(SharedFixtures.bytes("pgp-keyring-v1.json")),
        )
        assertEquals(
            "a9d0c155b22d18e647f790594a9494e62ac8999f3b0b0f219f0e31f6085b865a",
            sha256(SharedFixtures.bytes("hpke-cfrg-p256-aes256.json")),
        )
        val addresses = "11996ed26589e18932f6a525cb7dc63b87591700465a639f1cf3c21a75b0925c"
        assertEquals(addresses, sha256(SharedFixtures.bytes("recipient-addresses.json")))
        assertEquals(addresses, sha256(java.io.File("src/androidTest/resources/kypost-server/recipient-addresses.json").readBytes()))
    }

    @Test
    fun pqcFixturesAreTheServersPinnedBytes() {
        val lines = String(SharedFixtures.bytes("PQC-SHA256SUMS")).trim().lines()
        assertEquals(15, lines.size)
        for (line in lines) {
            val (expected, name) = line.split("  ", limit = 2)
            assertEquals(name, expected, sha256(SharedFixtures.bytes(name)))
            val deviceCopy = java.io.File("src/androidTest/resources/kypost-server/pqc/" + name.substringAfterLast('/'))
            if (deviceCopy.exists()) assertEquals("Android copy $name", expected, sha256(deviceCopy.readBytes()))
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
