package org.kysecurity.mail.contacts

import java.util.Base64
import javax.crypto.AEADBadTagException
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import org.junit.Test

class ContactBookCryptoTest {
    private val book = ContactBookCrypto("org", "user", 3)
    private val key = ByteArray(32) { it.toByte() }
    private val plain = """{"rows":[{"uid":"u","fn":"Zoë"}],"groups":[]}""".toByteArray()
    // KyPost-Server 4712c471 frontend/src/ky-ui/keyring.js sealEnvelope with WebCrypto.
    private val web = Base64.getDecoder().decode(
        "AQAAAAP1pqH2lXh7Jo559JYqXQewIIG0Wuedc4OKrxXD/MCoCgBzhjxMstLG4hXJ+4Dlpxz4yRAoAOM9ZIgEj/lB3GNnn4uJ0Yw70yGCOA==",
    )

    @Test fun opensWebmailAndMatchesWebCryptoIndex() {
        assertContentEquals(plain, book.open(key, 7, web))
        assertEquals(
            listOf("2OizFt10XG2pZ8r4GPHXk8cZ0Ork6UibLiaWE72ONpA=", "GwEeLiVkgsG/gr8Xuw4mKjr9EiPvMwBFbs6PUOodCLE="),
            book.addressTags(key, sequenceOf("\uFEFFİSÄ@EXAMPLE.ORG\u00a0", "\u001cTest@EXAMPLE.ORG")),
        )
        val tag = "XGUrELXBDpLLTrTacsvX29jV3j0uCvLtL5psm0EEfg0="
        assertEquals(listOf(tag, tag), book.addressTags(key, sequenceOf(" Test@Example.Org ", "", "test@example.org")))
    }

    @Test fun independentSealsAndAccountBinding() {
        val packet = book.seal(key, 8, plain)
        assertFalse(packet.contentEquals(book.seal(key, 8, plain)))
        assertContentEquals(plain, book.open(key, 8, packet))
        assertFailsWith<AEADBadTagException> { book.open(key, 7, packet) }
        assertFailsWith<AEADBadTagException> { ContactBookCrypto("other", "user", 3).open(key, 8, packet) }
        assertFailsWith<AEADBadTagException> { ContactBookCrypto("org", "other", 3).open(key, 8, packet) }
        assertFailsWith<AEADBadTagException> { book.open(ByteArray(32), 8, packet) }
        for (pos in listOf(5, 17, packet.lastIndex)) {
            val damaged = packet.copyOf()
            damaged[pos] = (damaged[pos].toInt() xor 1).toByte()
            assertFailsWith<AEADBadTagException> { book.open(key, 8, damaged) }
        }
    }

    @Test fun rejectsInvalidScopeAndFraming() {
        assertFailsWith<IllegalArgumentException> { ContactBookCrypto("org\u0000x", "user", 3) }
        assertFailsWith<IllegalArgumentException> { ContactBookCrypto("org", "user", 4).open(key, 7, web) }
        assertFailsWith<IllegalArgumentException> { book.open(key, 7, web.copyOf(32)) }
        assertFailsWith<IllegalArgumentException> { book.open(key, 7, web.copyOf().apply { this[0] = 2 }) }
        assertFailsWith<IllegalArgumentException> { book.seal(key, 0, plain) }
        assertFailsWith<IllegalArgumentException> { book.seal(key, 1L shl 53, plain) }
        assertFailsWith<IllegalArgumentException> { book.seal(ByteArray(16), 7, plain) }
    }
}
