package org.kysecurity.mail.contacts

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.mail.R

class ContactBookAccessTest {

    @Test
    fun unpairedPhoneIsClassifiedSeparatelyFromHostedOrigin() {
        assertEquals(ContactBookAccess.UNPAIRED, contactBookAccessOf(demoActive = false, origin = null))
        assertEquals(ContactBookAccess.UNPAIRED, contactBookAccessOf(demoActive = false, origin = "   "))
    }

    @Test
    fun hostedAndMalformedOriginsRequireEncryptedBook() {
        assertEquals(ContactBookAccess.HOSTED, contactBookAccessOf(demoActive = false, origin = "https://mail.krotri.app"))
        assertEquals(ContactBookAccess.HOSTED, contactBookAccessOf(demoActive = false, origin = "https://mail.staging.krotri.app"))
        assertEquals(ContactBookAccess.HOSTED, contactBookAccessOf(demoActive = false, origin = "not-a-url"))
    }

    @Test
    fun selfHostedOriginAndDemoModeUseLegacyAccess() {
        assertEquals(ContactBookAccess.LEGACY, contactBookAccessOf(demoActive = false, origin = "https://mail.example.com"))
        assertEquals(ContactBookAccess.LEGACY, contactBookAccessOf(demoActive = true, origin = null))
        assertEquals(ContactBookAccess.LEGACY, contactBookAccessOf(demoActive = true, origin = "https://mail.krotri.app"))
    }

    @Test
    fun refusalMessageDistinguishesUnpairedFromLockedHostedBook() {
        assertEquals(R.string.connection_mode_relay_not_paired, contactRefusalMessageRes(ContactBookAccess.UNPAIRED))
        assertEquals(R.string.contacts_encrypted_book_pending, contactRefusalMessageRes(ContactBookAccess.HOSTED))
    }
}
