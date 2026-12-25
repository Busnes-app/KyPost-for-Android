package org.kysecurity.mail.pgp

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SecretSubkeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/** When a newer ring may take the place of the keys the phone has: only if it keeps all of them. */
class KeyringSuccessionTest {

    private class Member(val ring: PGPSecretKeyRing, val certificate: String? = null)

    private val members = SharedFixtures.keyring()["ring"]!!.jsonObject["keys"]!!.jsonArray.map { entry ->
        val armor = entry.jsonObject["privateKey"]!!.jsonPrimitive.content
        Member(requireNotNull(orderedSecretKeyRings(armor.byteInputStream())).single())
    }
    private val first = members[0]
    private val second = members[1]
    private val active = hex(first.ring.publicKey)

    private val sealer = FakeVaultSealer()

    @After fun cleanup() = EnrollmentSession.clear()

    private fun hold(vararg held: Member, generation: Long = 2) =
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringOf(generation, *held), active)))

    private fun holdLegacy(vararg rings: PGPSecretKeyRing) = EnrollmentSession.putUtf8(armor(*rings).toByteArray())

    private fun import(bytes: ByteArray, sealed: VaultRecordKind? = VaultRecordKind.KEYRING): KeyringImportOutcome = runBlocking {
        importKeyring(bytes, active, ENVELOPE_VERSION_KEYRING, FakeVaultOpener(OpenOutcome.Opened), { sealed }, sealer, EnrollmentTurn(), {})
    }

    private fun assertReplaced(bytes: ByteArray, sealed: VaultRecordKind? = VaultRecordKind.KEYRING) {
        assertEquals(KeyringImportOutcome.Imported, import(bytes, sealed))
        assertArrayEquals(bytes, sealer.received.last())
        assertArrayEquals(bytes, EnrollmentSession.withKeyring { it.original })
        EnrollmentSession.clear()
        sealer.received.clear()
    }

    private fun assertKept(why: String, bytes: ByteArray, sealed: VaultRecordKind? = VaultRecordKind.KEYRING) {
        val held = EnrollmentSession.withKeyring { it.original.copyOf() }
        val armor = EnrollmentSession.peekForTest()
        assertEquals(why, KeyringImportOutcome.RefusedIncomparable, import(bytes, sealed))
        assertTrue(why, sealer.received.isEmpty())
        assertArrayEquals(why, held, EnrollmentSession.withKeyring { it.original })
        assertEquals(why, armor, EnrollmentSession.peekForTest())
    }

    @Test
    fun aHigherGenerationWithEveryKeyReplacesAndOnlyAfterItIsStored() {
        hold(first, second)
        var heldWhileSealing: Long? = null
        sealer.onSeal = { heldWhileSealing = EnrollmentSession.withKeyring { it.materialGeneration } }

        assertReplaced(ringOf(3, first, second))

        assertEquals(2L, heldWhileSealing)
    }

    @Test
    fun aNewKeyMayBeAdded() {
        hold(first)
        assertReplaced(ringOf(3, first, second))
    }

    /** The browser's step to the second key type: the same v4 key, a new v6 one. */
    @Test
    fun aSecondKeyTypeMayBeAdded() {
        val both = PgpKeyringV2Test.ringV2()
        val v4 = PgpKeyringV2Test.fixture("v4-pqc.sec.asc")
        EnrollmentSession.putUtf8(v4.toByteArray())
        val outcome = runBlocking {
            importKeyring(both.toString().toByteArray(), PgpKeyringV2Test.v4Fingerprint, ENVELOPE_VERSION_XWING,
                FakeVaultOpener(OpenOutcome.Opened), { VaultRecordKind.LEGACY_ARMOR }, sealer, EnrollmentTurn(), {})
        }
        assertEquals(KeyringImportOutcome.Imported, outcome)
    }

    @Test
    fun theSameOrAnOlderGenerationIsRefused() {
        hold(first, generation = 3)
        assertKept("same", ringOf(3, first, second))
        assertKept("older", ringOf(2, first, second))
    }

    @Test
    fun aMissingKeyIsRefused() {
        hold(first, second)
        assertKept("primary", ringOf(3, first))

        val subkey = second.ring.secretKeys.asSequence().first { !it.isMasterKey }
        assertKept("subkey", ringOf(3, first, Member(PGPSecretKeyRing.removeSecretKey(second.ring, subkey))))
    }

    /** The parser refuses it before anything held is looked at. */
    @Test
    fun aKeyWithoutItsSecretPartIsRefused() {
        hold(first, second)
        val emptied = Member(second.ring.emptied())
        assertEquals(KeyringImportOutcome.InvalidRing, import(ringOf(3, first, emptied)))
        assertTrue(sealer.received.isEmpty())
        assertEquals(2L, EnrollmentSession.withKeyring { it.materialGeneration })
    }

    @Test
    fun anotherSecretUnderTheSameKeyIsRefused() {
        hold(first, second)
        val foreign = first.ring.secretKey.extractPrivateKey(null).privateKeyDataPacket
        val swapped = second.ring.withSecret {
            if (!it.isMasterKey) it else PGPSecretKey(
                PGPPrivateKey(it.keyID, it.publicKey.publicKeyPacket, foreign), it.publicKey,
                BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1), true, null,
            )
        }
        val outcome = import(ringOf(3, first, Member(swapped)))
        assertTrue("$outcome", outcome == KeyringImportOutcome.RefusedIncomparable)
        assertTrue(sealer.received.isEmpty())
    }

    @Test
    fun everyRevocationThePhoneHasMustStay() {
        val revoked = mapOf(
            "key" to second.revoked(PGPSignature.KEY_REVOCATION),
            "subkey" to second.revoked(PGPSignature.SUBKEY_REVOCATION),
            "user ID" to second.revoked(PGPSignature.CERTIFICATION_REVOCATION),
        )
        for ((what, member) in revoked) {
            hold(first, member)
            assertKept(what, ringOf(3, first, second))
            assertReplaced(ringOf(3, first, member))
        }
        hold(first, second)
        assertReplaced(ringOf(3, first, revoked.getValue("key")))
    }

    @Test
    fun aRevocationCertificateMustStayTheSame() {
        val with = Member(second.ring, "certificate\none")
        hold(first, with)
        assertKept("gone", ringOf(3, first, second))
        assertKept("another", ringOf(3, first, Member(second.ring, "certificate two")))
        assertReplaced(ringOf(3, first, Member(second.ring, "certificate\r\none\n")))

        hold(first, second)
        assertReplaced(ringOf(3, first, with))
    }

    @Test
    fun theOlderOneKeyRecordIsReplacedByARingThatKeepsAllOfIt() {
        holdLegacy(first.ring, second.ring)
        assertKept("history missing", ringOf(1, first), VaultRecordKind.LEGACY_ARMOR)
        assertReplaced(ringOf(1, first, second), VaultRecordKind.LEGACY_ARMOR)

        holdLegacy(first.ring, second.revoked(PGPSignature.KEY_REVOCATION).ring)
        assertKept("revocation missing", ringOf(1, first, second), VaultRecordKind.LEGACY_ARMOR)
    }

    @Test
    fun anOlderKeyUnderAPassphraseIsRefusedAndOneWithoutASecretPartOnlyHasToBeThere() {
        val locked = second.ring.withSecret {
            val encryptor = BcPBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).build("pass".toCharArray())
            PGPSecretKey.copyWithNewPassword(it, null, encryptor)
        }
        holdLegacy(first.ring, locked)
        assertKept("locked", ringOf(1, first, second), VaultRecordKind.LEGACY_ARMOR)

        holdLegacy(first.ring, second.ring.emptied())
        assertKept("no secret part, key missing", ringOf(1, first), VaultRecordKind.LEGACY_ARMOR)
        assertReplaced(ringOf(1, first, second), VaultRecordKind.LEGACY_ARMOR)
    }

    @Test
    fun anOlderRecordWithNoSecretPartAtAllIsKept() {
        holdLegacy(first.ring.emptied(subkeysToo = true), second.ring.emptied(subkeysToo = true))
        assertKept("nothing to compare", ringOf(1, first, second), VaultRecordKind.LEGACY_ARMOR)
    }

    /** What the session holds then says nothing about the record that would be replaced. */
    @Test
    fun aRecordOfAnotherKindThanTheSessionIsKept() {
        hold(first)
        assertKept("legacy on disk", ringOf(3, first, second), VaultRecordKind.LEGACY_ARMOR)
        holdLegacy(first.ring)
        assertKept("keyring on disk", ringOf(3, first, second), VaultRecordKind.KEYRING)
    }

    @Test
    fun aSealThatFailsLeavesTheOlderKeysHeld() {
        hold(first)
        for (failure in listOf(SealOutcome.Failed("disk full"), SealOutcome.Cancelled)) {
            sealer.outcome = failure
            assertEquals(failure::class.simpleName, import(ringOf(3, first, second))::class.simpleName)
            assertEquals(2L, EnrollmentSession.withKeyring { it.materialGeneration })
        }
    }

    private fun ringOf(generation: Long, vararg keys: Member): ByteArray = buildJsonObject {
        put("format", PGP_KEYRING_FORMAT)
        put("materialGeneration", generation)
        put("activeFingerprint", active)
        put("keyFingerprints", JsonArray(keys.flatMap { m -> m.ring.publicKeys.asSequence().map { JsonPrimitive(hex(it)) } }))
        put("keys", JsonArray(keys.map { m ->
            JsonObject(buildMap {
                put("fingerprint", JsonPrimitive(hex(m.ring.publicKey)))
                put("privateKey", JsonPrimitive(armor(m.ring)))
                m.certificate?.let { put("revocationCertificate", JsonPrimitive(it)) }
            })
        }))
    }.toString().toByteArray()

    private fun armor(vararg rings: PGPSecretKeyRing): String = ByteArrayOutputStream().also { out ->
        ArmoredOutputStream.builder().build(out).use { armored -> rings.forEach { it.encode(armored) } }
    }.toString(Charsets.US_ASCII.name())

    private fun hex(key: PGPPublicKey) = key.fingerprint.joinToString("") { "%02X".format(it) }

    private fun PGPSecretKeyRing.withSecret(change: (PGPSecretKey) -> PGPSecretKey) =
        PGPSecretKeyRing(secretKeys.asSequence().map(change).toList())

    /** The primary keeps its place but has no secret part ("gnu-dummy"). */
    private fun PGPSecretKeyRing.emptied(subkeysToo: Boolean = false): PGPSecretKeyRing = withSecret { key ->
        val public = key.publicKey.publicKeyPacket
        val none = S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey())
        val aes = SymmetricKeyAlgorithmTags.AES_256
        when {
            key.isMasterKey -> PGPSecretKey(SecretKeyPacket(public, aes, SecretKeyPacket.USAGE_SHA1, none, null, ByteArray(0)), key.publicKey)
            subkeysToo -> PGPSecretKey(SecretSubkeyPacket(public, aes, SecretKeyPacket.USAGE_SHA1, none, null, ByteArray(0)), key.publicKey)
            else -> key
        }
    }

    private fun Member.revoked(type: Int): Member {
        val primary = ring.secretKey
        val generator = PGPSignatureGenerator(BcPGPContentSignerBuilder(primary.publicKey.algorithm, HashAlgorithmTags.SHA256), primary.publicKey)
        generator.init(type, primary.extractPrivateKey(null))
        val changed = ring.withSecret { key ->
            val public = key.publicKey
            val revoked = when {
                type == PGPSignature.KEY_REVOCATION && key.isMasterKey ->
                    PGPPublicKey.addCertification(public, generator.generateCertification(public))
                type == PGPSignature.SUBKEY_REVOCATION && !key.isMasterKey ->
                    PGPPublicKey.addCertification(public, generator.generateCertification(primary.publicKey, public))
                type == PGPSignature.CERTIFICATION_REVOCATION && key.isMasterKey -> {
                    val id = public.userIDs.next()
                    PGPPublicKey.addCertification(public, id, generator.generateCertification(id, public))
                }
                else -> public
            }
            PGPSecretKey.replacePublicKey(key, revoked)
        }
        return Member(changed)
    }
}
