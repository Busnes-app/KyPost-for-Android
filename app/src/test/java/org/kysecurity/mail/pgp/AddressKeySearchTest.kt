package org.kysecurity.mail.pgp

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.grown
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.secretFingerprint
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.unhex
import org.kysecurity.mail.pgp.AddressSecretRingTest.Companion.vectors
import java.io.ByteArrayOutputStream
import java.util.Date

/** Reading mail to a private address: through the reader, with real messages and real keys. */
class AddressKeySearchTest {
    private val secret = unhex(vectors.getValue("secret").jsonPrimitive.content)

    private class FakeList(
        var answer: List<AddressRecordDto>? = emptyList(),
        var stored: String? = null,
        val during: () -> Unit = {},
    ) : AddressKeyList {
        var fetched = 0
        override suspend fun fetch(): List<AddressRecordDto>? {
            fetched++
            during()
            return answer
        }
        override fun kept() = stored
        override fun keep(records: String) { stored = records }
    }

    private var clock = 0L

    @Before fun hold() = EnrollmentSession.putKeyring(requireNotNull(reopenPgpKeyring(grown().toString().toByteArray())))
    @After fun clear() = EnrollmentSession.clear()

    private fun address(n: Int) = "private.$n@example.test"
    private fun record(address: String): AddressRecordDto = dto(recordJson(address))
    private fun dto(json: JsonObject) = Json.decodeFromJsonElement(AddressRecordDto.serializer(), json)

    private fun recordJson(address: String, secretName: String = secretFingerprint): JsonObject {
        fun prints(key: AddressKey) = buildJsonObject {
            put("fingerprint", JsonPrimitive(key.fingerprint))
            put("subkey", JsonPrimitive(key.subkey))
        }
        return buildJsonObject {
            put("address", JsonPrimitive(address))
            put("version", JsonPrimitive("v1"))
            put("secret", JsonPrimitive(secretName))
            put("v4", prints(AddressKeyV1.v4(secret, address)))
            put("v6", prints(AddressKeyV1.v6(secret, address)))
        }
    }

    private fun messageTo(address: String, version: Int = 4, hidden: Boolean = false): String {
        val key = if (version == 4) AddressKeyV1.v4(secret, address) else AddressKeyV1.v6(secret, address)
        return messageTo(key.ring, version, hidden)
    }

    private fun messageTo(ring: PGPSecretKeyRing, version: Int, hidden: Boolean): String {
        val encryptor = BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true)
        if (version == 6) encryptor.setWithAEAD(AEADAlgorithmTags.OCB, 6).setUseV6AEAD()
        val generator = PGPEncryptedDataGenerator(encryptor)
        val subkey = ring.publicKeys.asSequence().last()
        generator.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(subkey).setUseWildcardRecipient(hidden))
        val body = "Content-Type: text/plain; charset=utf-8\r\n\r\n$TEXT\r\n".toByteArray()
        return ByteArrayOutputStream().also { out ->
            ArmoredOutputStream(out).use { armor ->
                generator.open(armor, ByteArray(1024)).use { encrypted ->
                    PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY, "", body.size.toLong(), Date()).use { it.write(body) }
                }
            }
        }.toString()
    }

    private fun read(
        message: String,
        list: AddressKeyList,
        writtenTo: List<String> = emptyList(),
        from: Int = 0,
        search: AddressKeySearch = AddressKeySearch(list) { clock },
    ) = runBlocking {
        EncryptedMessageReader(FakeVaultOpener(), FakePayloadSource(successPayload(encrypted = message)), addressKeys = search)
            .read("INBOX", "42", "bob@example.com", unlockIfNeeded = false, writtenTo = writtenTo, addressesFrom = from)
    }

    private fun assertOpened(outcome: ReadOutcome) {
        assertTrue("$outcome ${(outcome as? ReadOutcome.DecryptFailed)?.message}", outcome is ReadOutcome.Decrypted)
        assertEquals(TEXT, (outcome as ReadOutcome.Decrypted).body.plain?.trim())
    }

    private fun failure(outcome: ReadOutcome) = outcome as? ReadOutcome.DecryptFailed ?: throw AssertionError("$outcome")

    @Test fun mailToAPrivateAddressOpensInBothKeyVersions() {
        for (version in listOf(4, 6)) for (hidden in listOf(false, true)) {
            hold()
            val list = FakeList(listOf(record(address(1)), record(address(2))))
            assertOpened(read(messageTo(address(1), version, hidden), list, listOf(address(1))))
            assertEquals(1, list.fetched)
        }
    }

    /** The certificate in the vectors is what a sender uses, and the calculated key opens its mail. */
    @Test fun mailToThePublishedKeyOpens() {
        val entry = vectors.getValue("addresses").let { it as JsonArray }.first().jsonObject
        val name = entry.getValue("address").jsonPrimitive.content
        for ((label, version) in listOf("v4" to 4, "v6" to 6)) {
            val whole = PGPSecretKeyRing(unhex(entry.getValue(label).jsonObject.getValue("private").jsonPrimitive.content), BcKeyFingerprintCalculator())
            assertOpened(read(messageTo(whole, version, hidden = false), FakeList(listOf(record(name)))))
        }
    }

    @Test fun theOwnRingComesFirstAndNeedsNoList() {
        val own = requireNotNull(EnrollmentSession.withKeyring { ring -> ring.active.ring })
        val list = FakeList(answer = null)
        assertOpened(read(messageTo(own, 4, hidden = false), list))
        assertEquals(0, list.fetched)
    }

    /** The secret can calculate keys; it is never tried on a message itself. */
    @Test fun theSecretIsNotAmongTheKeysThatDecrypt() {
        val held = requireNotNull(EnrollmentSession.withDecryptionKeys { PgpDecryptor.heldKeyFingerprints(it()) })
        assertTrue(held.isNotEmpty())
        assertFalse(held.any { hexUpper(it) == secretFingerprint })
    }

    @Test fun aRingWithoutTheSecretAsksNobody() {
        EnrollmentSession.putKeyring(requireNotNull(reopenPgpKeyring(PgpKeyringV2Test.ringV2().toString().toByteArray())))
        val list = FakeList(listOf(record(address(1))))
        assertTrue(failure(read(messageTo(address(1)), list)).noKey)
        assertEquals(0, list.fetched)
    }

    @Test fun aKeptRecordOpensOldMailWithoutTheServer() {
        val list = FakeList(listOf(record(address(1))))
        assertOpened(read(messageTo(address(1)), list))
        hold() // A new unlock: only the stored list is left.
        val offline = FakeList(answer = null, stored = list.stored)
        assertOpened(read(messageTo(address(1)), offline))
        assertEquals("a named, kept record needs no server", 0, offline.fetched)
        hold()
        assertOpened(read(messageTo(address(1), hidden = true), offline))
    }

    @Test fun withoutAListTheMessageSaysSoAndCanBeTriedAgain() {
        val list = FakeList(answer = null)
        assertTrue(failure(read(messageTo(address(1)), list)).tryAgain)
        clock += 10_000
        list.answer = listOf(record(address(1)))
        assertOpened(read(messageTo(address(1)), list))
    }

    @Test fun afterAFailedRequestTheNextOneWaitsTenSeconds() {
        val list = FakeList(listOf(record(address(1))))
        assertOpened(read(messageTo(address(1)), list))
        clock += 60_000
        // No answer, then one that is refused because it is too long.
        for (failed in listOf(null, List(2 * ADDRESS_RECORD_LIMIT + 1) { AddressRecordDto() })) {
            list.answer = failed
            list.fetched = 0
            assertTrue(failure(read(messageTo(address(2)), list)).tryAgain)
            clock += 9_999
            assertTrue(failure(read(messageTo(address(2)), list)).tryAgain)
            // A record that is already here is still tried, also when the message names no key.
            assertOpened(read(messageTo(address(1), hidden = true), list))
            assertEquals(1, list.fetched)
            clock += 1
        }
        list.answer = listOf(record(address(2)))
        assertOpened(read(messageTo(address(2)), list))
        assertEquals(2, list.fetched)
        // The answer ends the short wait, and the minute begins.
        clock += 59_999
        assertFalse(failure(read(messageTo(address(3)), list)).tryAgain)
        assertEquals(2, list.fetched)
    }

    /** What is known about the message stays, whether or not the list could be loaded. */
    @Test fun withoutAListAnOwnReasonStays() = runBlocking<Unit> {
        val refused = DecryptResult.Failed(PgpDecryptor.REFUSED_KEY)
        val search = AddressKeySearch(FakeList(answer = null)) { clock }
        assertEquals(AddressSearch.NoKey, search.open(messageTo(address(1)), emptyList(), 0, refusedKey = true) { refused })
        // With a hidden recipient the refused key was only a candidate.
        val hidden = search.open(messageTo(address(1), hidden = true), emptyList(), 0, refusedKey = true) { refused }
        assertTrue(failure((hidden as AddressSearch.Ended).outcome).tryAgain)
        // Newer keys of the account may be the reason too, so the app still asks about them.
        assertEquals(ReadOutcome.KeysChanged, read(messageTo(address(1)), FakeList(answer = null)).orKeysChanged { true })
    }

    @Test fun anEmptyOrShorterAnswerTakesNothingAway() {
        val list = FakeList(listOf(record(address(1)), record(address(2))))
        assertOpened(read(messageTo(address(1), hidden = true), list))
        clock += 60_000
        list.answer = emptyList()
        assertOpened(read(messageTo(address(2), hidden = true), list))
        assertEquals(2, list.fetched)
        assertTrue(requireNotNull(list.stored).contains(address(2)))
    }

    @Test fun theListIsAskedForOnceAMinute() {
        val list = FakeList(emptyList())
        repeat(3) { assertTrue(failure(read(messageTo(address(1)), list)).noKey) }
        assertEquals(1, list.fetched)
        clock += 60_000
        list.answer = listOf(record(address(1)))
        assertOpened(read(messageTo(address(1)), list))
        assertEquals(2, list.fetched)
    }

    @Test fun aBlindCopyIsFoundAmongTheOthersInSteps() {
        val list = FakeList((1..45).map { record(address(it)) })
        // Newest first, so the oldest is in the third step.
        val message = messageTo(address(1), hidden = true)
        assertEquals(20, (read(message, list) as ReadOutcome.MoreAddresses).next)
        assertEquals(40, (read(message, list, from = 20) as ReadOutcome.MoreAddresses).next)
        assertOpened(read(message, list, from = 40))
        // Written to it: tried first.
        hold()
        assertOpened(read(message, list, writtenTo = listOf(" Private.1@Example.TEST ")))
        // Nobody's: the last step ends it.
        val strange = messageTo("other@example.test", hidden = true)
        assertTrue(failure(read(strange, list, from = 40)).noKey)
    }

    @Test fun twoRecordsOfOneAddressAreBothTried() {
        val other = requireNotNull(EnrollmentSession.withKeyring { it.active.fingerprint })
        val wrong = JsonObject(recordJson(address(1)) + ("secret" to JsonPrimitive(other.padStart(64, '0'))) + ("v4" to recordJson(address(2)).getValue("v4")))
        val list = FakeList(listOf(record(address(1)), dto(wrong)))
        assertOpened(read(messageTo(address(1), hidden = true), list, listOf(address(1))))
    }

    @Test fun aRecordThatNamesAnotherSecretIsNotCalculated() {
        val missing = dto(recordJson(address(1), secretName = "0".repeat(64)))
        val outcome = failure(read(messageTo(address(1)), FakeList(listOf(missing))))
        assertTrue("this may be a ring that changed", outcome.noKey)
        assertTrue(outcome.message, outcome.message.contains(address(1)))
    }

    @Test fun aKeyThatDoesNotMatchItsRecordIsNotUsed() {
        val mine = recordJson(address(1))
        val v4 = mine.getValue("v4").jsonObject
        for (field in listOf("fingerprint", "subkey")) {
            hold()
            val changed = JsonObject(v4 + (field to JsonPrimitive("0".repeat(40))))
            val outcome = failure(read(messageTo(address(1), hidden = true), FakeList(listOf(dto(JsonObject(mine + ("v4" to changed)))))))
            assertFalse(outcome.noKey)
            assertTrue(outcome.message, outcome.message.contains("does not match"))
        }
    }

    @Test fun theServerIsAskedAgainWhenNoKeptRecordIsRight() {
        val wrong = dto(JsonObject(recordJson(address(1)) + ("address" to JsonPrimitive(address(2)))))
        val list = FakeList(listOf(wrong))
        val message = messageTo(address(1))
        assertTrue(failure(read(message, list)).message.contains("does not match"))
        hold() // A new unlock: the wrong record is still kept.
        list.answer = listOf(record(address(1)))
        assertOpened(read(message, list))
        assertEquals(2, list.fetched)
        hold()
        assertOpened(read(message, FakeList(answer = null, stored = list.stored)))
    }

    @Test fun aRecordIsCheckedAlsoWhenItsKeyWasCalculatedBefore() {
        val mine = recordJson(address(1))
        val claimed = JsonObject(mine.getValue("v4").jsonObject + ("subkey" to recordJson(address(2)).getValue("v4").jsonObject.getValue("subkey")))
        for ((change, why) in listOf(
            mapOf("v4" to claimed) to "does not match",
            mapOf("v4" to claimed, "secret" to JsonPrimitive("0".repeat(64))) to "is not among the keys",
        )) {
            hold()
            val list = FakeList(listOf(record(address(1))))
            assertOpened(read(messageTo(address(1)), list))
            clock += 60_000
            list.answer = listOf(dto(JsonObject(mine + change)))
            val outcome = failure(read(messageTo(address(2)), list))
            assertTrue(outcome.message, outcome.message.contains(why))
        }
    }

    @Test fun namedKeysAreCalculatedInSteps() {
        val mine = recordJson(address(1))
        // The right record is the oldest, so it comes last.
        val list = FakeList(listOf(dto(mine)) + (2..24).map { dto(JsonObject(mine + ("address" to JsonPrimitive(address(it))))) })
        val message = messageTo(address(1))
        assertEquals(0, (read(message, list) as ReadOutcome.MoreAddresses).next)
        assertEquals(ADDRESS_KEY_LIMIT, requireNotNull(EnrollmentSession.withKeyring { it.addressKeys }).calculated.size)
        assertOpened(read(message, list))
    }

    /** The work for a list and a message is their sum, not their product. */
    @Test fun theRecipientsOfAMessageAreReadOnce() {
        val v4 = "A".repeat(24) + "00000000000000B1"
        val v6 = "00000000000000B2" + "A".repeat(48)
        val whole = "C".repeat(64)
        val packets = listOf(MessageKey(0xB1, null, 18), MessageKey(0xB2, null, 35), MessageKey(1, whole, 35), MessageKey(0, null, 18))
        var reads = 0
        val keys = MessageKeys(Iterable { reads++; packets.iterator() })
        repeat(1_000) { assertFalse(keys.names(4, "D".repeat(36) + "%04d".format(it))) }
        assertTrue(keys.names(4, v4) && keys.names(6, v6) && keys.names(6, whole))
        assertFalse("the other version takes the other end", keys.names(6, v4) || keys.names(4, v6))
        assertFalse("a whole fingerprint is not matched by its ID", keys.names(6, whole.dropLast(1) + "D"))
        assertFalse("no key ID", keys.names(4, "0".repeat(40)))
        assertTrue(keys.hides(18))
        assertFalse(keys.hides(35))
        assertEquals(1, reads)
    }

    @Test fun recordsWithoutTheirSecretDoNotEndTheSearch() {
        val mine = recordJson(address(1))
        val others = (1..ADDRESS_KEY_LIMIT + 3).map { dto(JsonObject(mine + ("secret" to JsonPrimitive(it.toString(16).padStart(64, '0'))))) }
        assertOpened(read(messageTo(address(1)), FakeList(listOf(dto(mine)) + others)))
    }

    @Test fun theKeptListIsLimitedAndNoAnswerPushesAKeptRecordOut() {
        val mine = recordJson(address(1))
        val list = FakeList(listOf(record(address(2))))
        assertOpened(read(messageTo(address(2)), list))
        clock += 60_000
        // Full with others, the right one is last: it opens mail now, but isn't kept.
        list.answer = (1..ADDRESS_RECORD_LIMIT).map { n ->
            val print = JsonPrimitive(n.toString(16).padStart(40, '0'))
            dto(JsonObject(mine + ("address" to JsonPrimitive("box.$n@example.test")) + ("v4" to JsonObject(mapOf("fingerprint" to print, "subkey" to print)))))
        } + dto(mine)
        assertOpened(read(messageTo(address(1)), list))
        assertEquals(ADDRESS_RECORD_LIMIT, requireNotNull(EnrollmentSession.withKeyring { it.addressKeys }).records.size)
        hold()
        list.answer = null
        assertOpened(read(messageTo(address(2)), list))
        assertTrue(failure(read(messageTo(address(1)), list)).message.contains("could not be loaded"))
    }

    @Test fun aRecordOfALaterVersionIsNeverReadAsOurs() {
        val later = JsonObject(recordJson(address(1)) + ("version" to JsonPrimitive("v2")))
        for ((message, to) in listOf(messageTo(address(1)) to listOf(address(1)), messageTo(address(1), hidden = true) to emptyList())) {
            hold()
            val outcome = failure(read(message, FakeList(listOf(dto(later))), to))
            assertFalse(outcome.noKey)
            assertTrue(outcome.message, outcome.message.contains("newer version"))
        }
        // A blind copy is written to someone else, but names the key.
        for (version in listOf(4, 6)) {
            hold()
            val outcome = failure(read(messageTo(address(1), version), FakeList(listOf(dto(later))), listOf("other@example.test")))
            assertTrue(outcome.message, outcome.message.contains("newer version"))
        }
        // Mail to another address is not affected by it.
        hold()
        assertTrue(failure(read(messageTo("other@example.test"), FakeList(listOf(dto(later))), listOf("other@example.test"))).noKey)
    }

    @Test fun recordsThatMakeNoSenseAreLeftOut() {
        val good = recordJson(address(1))
        assertEquals(address(1), readAddressRecord(dto(good))?.address)
        for (field in listOf("address", "version", "secret", "v4", "v6")) {
            assertNull(field, readAddressRecord(dto(JsonObject(good - field))))
            assertNull(field, readAddressRecord(dto(JsonObject(good + (field to JsonPrimitive(7))))))
        }
        assertNull(readAddressRecord(dto(JsonObject(good + ("secret" to JsonPrimitive("xyz"))))))
        assertNull(readAddressRecord(dto(JsonObject(good + ("address" to JsonPrimitive("a".repeat(255)))))))
        assertNull(readAddressRecord(dto(JsonObject(good + ("version" to JsonPrimitive("v".repeat(33)))))))
        assertEquals(
            AddressRecord("v2", address(1), v6 = readAddressRecord(dto(good))?.v6),
            readAddressRecord(dto(JsonObject(good + ("version" to JsonPrimitive("v2")) + ("v4" to JsonPrimitive(7))))),
        )
    }

    @Test fun aKeptListThatCanNotBeReadIsLikeNone() {
        assertOpened(read(messageTo(address(1)), FakeList(listOf(record(address(1))), stored = "{not json")))
    }

    /** The app locks, or the phone is removed, while the server answers. */
    @Test fun nothingIsReadOrKeptOnceTheKeysAreGone() {
        val list = FakeList(listOf(record(address(1))), during = { EnrollmentSession.clear() })
        assertEquals(ReadOutcome.NeedsUnlock, read(messageTo(address(1)), list))
        assertNull(list.stored)
    }

    @Test fun aMessageOpenedWhileTheKeysGoIsWipedAndNotShown() = runBlocking<Unit> {
        val plaintext = TEXT.toByteArray()
        val search = AddressKeySearch(FakeList(listOf(record(address(1))))) { clock }
        val ended = search.open(messageTo(address(1)), emptyList(), 0, refusedKey = false) {
            EnrollmentSession.clear()
            DecryptResult.Ok(plaintext, RawSignature.Absent)
        }
        assertEquals(ReadOutcome.NeedsUnlock, (ended as AddressSearch.Ended).outcome)
        assertTrue(plaintext.all { it == 0.toByte() })
    }

    @Test fun anAnswerWithMoreRecordsThanCanBeHeldIsRefusedWhole() {
        val others = List(2 * ADDRESS_RECORD_LIMIT) { AddressRecordDto() }
        val list = FakeList(others + record(address(1)))
        assertTrue(failure(read(messageTo(address(1)), list)).message.contains("could not be loaded"))
        clock += 10_000
        list.answer = others.drop(1) + record(address(1))
        assertOpened(read(messageTo(address(1)), list))
    }

    @Test fun aKeyThatDoesNotMatchIsNotHeldAndStillServesARecordItMatches() {
        val mine = recordJson(address(1))
        val wrong = JsonObject(mine.getValue("v4").jsonObject + ("fingerprint" to JsonPrimitive("0".repeat(40))))
        val list = FakeList(listOf(dto(JsonObject(mine + ("v4" to wrong)))))
        assertTrue(failure(read(messageTo(address(1)), list)).message.contains("does not match"))
        val calculated = requireNotNull(EnrollmentSession.withKeyring { it.addressKeys }).calculated
        assertTrue(calculated.size == 1 && calculated.values.all { it.key == null })
        clock += 60_000
        list.answer = listOf(dto(mine))
        assertOpened(read(messageTo(address(1)), list))
    }

    @Test fun whatWasCalculatedGoesWithTheRing() {
        assertOpened(read(messageTo(address(1)), FakeList(listOf(record(address(1))))))
        val keys = requireNotNull(EnrollmentSession.withKeyring { it.addressKeys })
        assertTrue(keys.calculated.isNotEmpty() && keys.records.isNotEmpty())
        EnrollmentSession.clear()
        assertTrue(keys.calculated.isEmpty() && keys.records.isEmpty() && !keys.readKept && keys.loadedAt == null && keys.failedAt == null)
    }

    private companion object {
        const val TEXT = "Written to a private address."
    }
}
