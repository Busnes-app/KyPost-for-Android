package org.kysecurity.mail.push

import org.junit.Assert.assertEquals
import org.junit.Test

/** What a new pin keeps of the one before. */
class PinToStoreTest {
    private val stored = TlsPin("mail.example", setOf("sha256/a"), relayIdentityKey = "key", statementIssuedAt = 50)

    @Test
    fun aPinWithoutAKeyKeepsTheKeyAndItsTimeForTheSameHost() {
        val fresh = TlsPin("mail.example", setOf("sha256/b"))
        assertEquals(TlsPin("mail.example", setOf("sha256/b"), "key", 50), pinToStore(stored, fresh))
    }

    @Test
    fun anotherHostTakesNothingOver() {
        val fresh = TlsPin("other.example", setOf("sha256/b"))
        assertEquals(fresh, pinToStore(stored, fresh))
        assertEquals(fresh, pinToStore(null, fresh))
    }

    /** The time belongs to the key: another key starts with its own. */
    @Test
    fun anotherKeyBringsItsOwnTime() {
        val fresh = TlsPin("mail.example", setOf("sha256/b"), relayIdentityKey = "new", statementIssuedAt = 7)
        assertEquals(fresh, pinToStore(stored, fresh))
    }

    @Test
    fun theTimeOfTheSameKeyNeverGoesBack() {
        val fresh = stored.copy(statementIssuedAt = 7)
        assertEquals(stored, pinToStore(stored, fresh))
        assertEquals(60, pinToStore(stored, stored.copy(statementIssuedAt = 60)).statementIssuedAt)
    }
}
