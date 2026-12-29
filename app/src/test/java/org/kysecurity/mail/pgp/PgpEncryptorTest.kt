package org.kysecurity.mail.pgp

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** [PgpDecryptor] is the oracle for every test here: a round trip, not self-agreement. */
class PgpEncryptorTest {

    @Test
    fun encryptedMessageRoundTripsThroughPgpDecryptor() {
        val plaintext = "Hello from an on-device encrypted send.\n".toByteArray(Charsets.UTF_8)

        val result = PgpEncryptor.encrypt(
            plaintext = plaintext,
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
            armoredSigningKey = null,
        )

        val armored = (result as EncryptResult.Ok).armored
        assertTrue(
            "output must be ASCII-armored so it can sit in a PGP/MIME part",
            armored.startsWith("-----BEGIN PGP MESSAGE-----"),
        )

        val decrypted = PgpDecryptor.decrypt(
            armoredPrivateKey = TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray(),
            armoredMessage = armored,
            signerPublicKeys = emptyList(),
        )
        assertEquals(
            String(plaintext, Charsets.UTF_8),
            String((decrypted as DecryptResult.Ok).plaintext, Charsets.UTF_8),
        )
    }

    /** Only a verified signature proves the one-pass/literal/signature packet nesting is right. */
    @Test
    fun signedMessageVerifiesAgainstTheSignersPublicKey() {
        val plaintext = "Signed and encrypted on the device.\n".toByteArray(Charsets.UTF_8)

        val result = PgpEncryptor.encrypt(
            plaintext = plaintext,
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
            armoredSigningKey = TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray(),
        )

        val decrypted = PgpDecryptor.decrypt(
            armoredPrivateKey = TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray(),
            armoredMessage = (result as EncryptResult.Ok).armored,
            signerPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
        ) as DecryptResult.Ok

        assertEquals(String(plaintext, Charsets.UTF_8), String(decrypted.plaintext, Charsets.UTF_8))
        assertTrue("a signed message must report a signature", decrypted.signature.present)
        assertTrue("the signature must verify against the signer's key", decrypted.signature.valid)
    }

    @Test
    fun unsignedMessageReportsNoSignature() {
        val result = PgpEncryptor.encrypt(
            plaintext = "No signature here.\n".toByteArray(Charsets.UTF_8),
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
            armoredSigningKey = null,
        )

        val decrypted = PgpDecryptor.decrypt(
            armoredPrivateKey = TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray(),
            armoredMessage = (result as EncryptResult.Ok).armored,
            signerPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
        ) as DecryptResult.Ok

        assertFalse(
            "an unsigned message must not claim a signature — a false 'signed' badge is worse than none",
            decrypted.signature.present,
        )
    }

    /** Encrypting to nobody would produce a message no one — not even the sender — can open, and
     *  returning it as success would send it. */
    @Test
    fun refusesAnEmptyRecipientList() {
        val result = PgpEncryptor.encrypt(
            plaintext = "Nobody to read this.\n".toByteArray(Charsets.UTF_8),
            recipientPublicKeys = emptyList(),
            armoredSigningKey = null,
        )

        assertTrue("an empty recipient list must fail, not encrypt to nobody", result is EncryptResult.Failed)
    }

    @Test
    fun failsRatherThanSkippingAnUnusableRecipientKey() {
        val result = PgpEncryptor.encrypt(
            plaintext = "One good key, one broken one.\n".toByteArray(Charsets.UTF_8),
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC, "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnot a key\n-----END PGP PUBLIC KEY BLOCK-----"),
            armoredSigningKey = null,
        )

        assertTrue(
            "an unusable recipient key must fail the send rather than silently drop that recipient",
            result is EncryptResult.Failed,
        )
    }

    @Test
    fun encryptsToEveryRecipientKey() {
        val plaintext = "Two recipients.\n"
        val result = PgpEncryptor.encrypt(
            plaintext = plaintext.toByteArray(Charsets.UTF_8),
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC, TestPgpSecondKey.ARMORED_PUBLIC),
            armoredSigningKey = null,
        )
        val armored = (result as EncryptResult.Ok).armored

        val factory = JcaPGPObjectFactory(
            PGPUtil.getDecoderStream(armored.byteInputStream(Charsets.UTF_8)),
        )
        val encryptedList = generateSequence { factory.nextObject() }
            .filterIsInstance<PGPEncryptedDataList>()
            .first()
        assertEquals(
            "one public-key packet per recipient",
            2,
            encryptedList.encryptedDataObjects.asSequence().count(),
        )

        listOf(TestPgpPrivateKey.ARMORED_PRIVATE, TestPgpSecondKey.ARMORED_PRIVATE).forEach { key ->
            val decrypted = PgpDecryptor.decrypt(
                armoredPrivateKey = key.toCharArray(),
                armoredMessage = armored,
                signerPublicKeys = emptyList(),
            )
            assertEquals(
                "every recipient must be able to open the message",
                plaintext,
                String((decrypted as DecryptResult.Ok).plaintext, Charsets.UTF_8),
            )
        }
    }

    @Test
    fun ownPublicKeyRoundTripsBackIntoAnEncryptionKey() {
        val own = PgpEncryptor.ownPublicKey(TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray())

        val result = PgpEncryptor.encrypt(
            plaintext = "A copy for the Sent folder.\n".toByteArray(Charsets.UTF_8),
            recipientPublicKeys = listOf(requireNotNull(own)),
            armoredSigningKey = null,
        )

        val decrypted = PgpDecryptor.decrypt(
            armoredPrivateKey = TestPgpPrivateKey.ARMORED_PRIVATE.toCharArray(),
            armoredMessage = (result as EncryptResult.Ok).armored,
            signerPublicKeys = emptyList(),
        )
        assertEquals(
            "A copy for the Sent folder.\n",
            String((decrypted as DecryptResult.Ok).plaintext, Charsets.UTF_8),
        )
    }

    @Test
    fun refusesPlaintextOverTheCap() {
        val result = PgpEncryptor.encrypt(
            plaintext = ByteArray(MAX_DECRYPTED_PLAINTEXT_BYTES + 1),
            recipientPublicKeys = listOf(TestPgpPrivateKey.ARMORED_PUBLIC),
            armoredSigningKey = null,
        )

        assertTrue("oversized plaintext must be refused", result is EncryptResult.Failed)
    }

    private fun key(name: String) = PgpKeyringV2Test.fixture("$name.asc")

    private fun packetsOf(armored: String): List<PGPPublicKeyEncryptedData> {
        val factory = JcaPGPObjectFactory(PGPUtil.getDecoderStream(armored.byteInputStream(Charsets.UTF_8)))
        return generateSequence { factory.nextObject() }.filterIsInstance<PGPEncryptedDataList>().first()
            .encryptedDataObjects.asSequence().map { it as PGPPublicKeyEncryptedData }.toList()
    }

    @Test
    fun aKeysProfileIsItsVersionAndWhatEncryptsToIt() {
        assertEquals(KeyProfile(4, postQuantum = false), PgpEncryptor.profileOf(key("v4.pub")))
        assertEquals("subkeys of one age: the post-quantum one", KeyProfile(4, postQuantum = true), PgpEncryptor.profileOf(key("v4-pqc.pub")))
        assertEquals(KeyProfile(6, postQuantum = false), PgpEncryptor.profileOf(key("v6.pub")))
        assertEquals(KeyProfile(6, postQuantum = true), PgpEncryptor.profileOf(key("v6-pqc.pub")))
        assertNull(PgpEncryptor.profileOf("not a key"))
    }

    /** Each kind of key gets the packets its version takes, read back strictly and verified. */
    @Test
    fun everyKindOfKeyIsWrittenAndSignedInItsOwnVersion() {
        for (name in listOf("v4", "v4-pqc", "v6", "v6-pqc")) {
            val result = PgpEncryptor.encrypt("To $name.\n".toByteArray(), listOf(key("$name.pub")), key("$name.sec").toCharArray())
            val armored = (result as? EncryptResult.Ok ?: error("$name: $result")).armored

            val packet = packetsOf(armored).single()
            assertEquals("$name: AEAD only with v6", name.startsWith("v6"), packet.isAEAD)
            assertEquals("$name: post-quantum", name.endsWith("pqc"), packet.algorithm == PublicKeyAlgorithmTags.MLKEM768_X25519)
            assertTrue("$name: integrity protected", packet.isIntegrityProtected)

            val opened = PgpDecryptor.decrypt(key("$name.sec").toCharArray(), armored, listOf(key("$name.pub")), refuseLegacy = true)
            assertEquals("To $name.\n", String((opened as? DecryptResult.Ok ?: error("$name: $opened")).plaintext))
            assertTrue("$name: the signature must verify", opened.signature.valid)
        }
    }

    @Test
    fun oneV6MessageOpensForEveryRecipient() {
        val names = listOf("v6", "v6-pqc")
        val result = PgpEncryptor.encrypt("Both.\n".toByteArray(), names.map { key("$it.pub") }, key("v6-pqc.sec").toCharArray())
        val armored = (result as EncryptResult.Ok).armored

        assertEquals(2, packetsOf(armored).size)
        for (name in names) {
            val opened = PgpDecryptor.decrypt(key("$name.sec").toCharArray(), armored, listOf(key("v6-pqc.pub")), refuseLegacy = true)
            assertEquals(name, "Both.\n", String((opened as DecryptResult.Ok).plaintext))
            assertTrue("$name: named as an intended recipient", opened.signature.valid)
        }
    }

    /** The caller sorts recipients by kind of key first; a key that is of another kind by now is refused. */
    @Test
    fun aKeyOfAnotherKindThanTheCallerTookItForIsRefused() {
        val plain = "x".toByteArray()
        val kinds = listOf("v4", "v4-pqc", "v6", "v6-pqc").associateWith { PgpEncryptor.profileOf(key("$it.pub"))!! }
        for ((name, own) in kinds) for (expected in kinds.values) {
            val result = PgpEncryptor.encrypt(plain, listOf(key("$name.pub")), null as org.bouncycastle.openpgp.PGPSecretKeyRing?, expected)
            if (expected == own) assertTrue(name, result is EncryptResult.Ok)
            else assertEquals(name, EncryptResult.Failed("a recipient key expired just now; try again"), result)
        }
    }

    @Test
    fun aMessageNeverMixesKeyVersions() {
        val plain = "x".toByteArray()
        assertEquals(
            EncryptResult.Failed("the recipient keys are of different versions"),
            PgpEncryptor.encrypt(plain, listOf(key("v4.pub"), key("v6.pub")), null as CharArray?),
        )
        for ((to, by) in listOf("v4" to "v6", "v6" to "v4")) {
            assertEquals(
                EncryptResult.Failed("the signing key is of another version than the recipient keys"),
                PgpEncryptor.encrypt(plain, listOf(key("$to.pub")), key("$by.sec").toCharArray()),
            )
        }
    }
}
