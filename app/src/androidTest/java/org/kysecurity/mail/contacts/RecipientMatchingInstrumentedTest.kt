package org.kysecurity.mail.contacts

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Patterns.EMAIL_ADDRESS is unusable in JVM unit tests, so this coverage lives here. */
@RunWith(AndroidJUnit4::class)
class RecipientMatchingInstrumentedTest {

    @Test
    fun aTypedRecipientIsKeptWheneverMailCanGoThere() {
        for (typed in listOf("ada@example.com", "o'brien@example.com", "ada@${"l".repeat(63)}.example")) assertEquals(typed, typedRecipient(typed))
        assertEquals("ada@xn--bcher-kva.example", typedRecipient("ada@b\u00fccher.example"))
        assertEquals("bob@example.com", typedRecipient("\"Smith, Bob\" <bob@example.com>"))
    }

    @Test
    fun whatIsNoAddressIsRefused() {
        for (typed in listOf("not-an-email", "ada@", "", "<a@example.com> b@example.com")) assertNull(typed, typedRecipient(typed))
    }

    /** Each prefix as it is typed: only the end of a whole recipient makes a chip or an error. */
    @Test
    fun aQuotedNameCanBeTypedToItsEnd() {
        for (entry in listOf("\"Smith, Bob\" <bob@example.com>", "\"Bob \\\"B, C\\\"\" <bob@example.com>")) {
            for (end in 1..entry.length) assertFalse(entry.take(end), endsRecipient(entry.take(end)))
            assertTrue(endsRecipient("$entry,"))
            assertTrue(endsRecipient("$entry "))
        }
        assertTrue(endsRecipient("bob@example.com "))
        assertFalse(endsRecipient("bob@example.com"))
    }
}
