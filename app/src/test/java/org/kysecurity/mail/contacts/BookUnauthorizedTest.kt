package org.kysecurity.mail.contacts

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.R

class BookUnauthorizedTest {
    private val done = mutableListOf<String>()

    private fun handle(reason: String?, confirmed: Boolean = false): Int = runBlocking {
        BookUnauthorized(
            eraseIfRevoked = { done += "ask the others"; confirmed },
            endSession = { done += "end session" },
            askForSignIn = { done += "ask for sign-in" },
        ).handle(reason)
    }

    @Test
    fun aPlainRefusalKeepsTheKeyAndAsksForASignIn() {
        for (reason in listOf(null, "", "unauthorized", "account_revoked", "org_not_active")) {
            done.clear()
            assertEquals(reason, R.string.contacts_book_sign_in_needed, handle(reason))
            assertEquals(reason, listOf("ask for sign-in"), done)
        }
    }

    @Test
    fun aRemovedPhoneIsOnlyBelievedOnceTheOtherEndpointsConfirm() {
        assertEquals(R.string.book_failed, handle("device_revoked"))
        assertEquals(R.string.account_removed_title, handle("device_revoked", confirmed = true))
        assertEquals(listOf("ask the others", "ask the others"), done)
    }

    @Test
    fun anExpiredSessionAsksForPairingAgain() {
        assertEquals(R.string.contacts_sync_unauthorized, handle("session_expired"))
        assertEquals(listOf("end session"), done)
    }

    /** Also when the first refresh after the new sign-in fails for another reason, and so clears nothing. */
    @Test
    fun aNewSignInIsNotTheRefusedOne() {
        val refused = RefusedSignIn()
        assertFalse(refused.covers(byteArrayOf(1, 2)))

        refused.note(byteArrayOf(1, 2))

        assertTrue(refused.covers(byteArrayOf(1, 2)))
        assertFalse(refused.covers(byteArrayOf(3, 4)))
    }
}
