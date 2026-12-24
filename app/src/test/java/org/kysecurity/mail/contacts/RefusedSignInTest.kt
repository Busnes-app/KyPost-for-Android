package org.kysecurity.mail.contacts

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RefusedSignInTest {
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
