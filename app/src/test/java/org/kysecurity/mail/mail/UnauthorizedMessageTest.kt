package org.kysecurity.mail.mail

import org.junit.Assert.assertEquals
import org.junit.Test

class UnauthorizedMessageTest {

    @Test
    fun aRequestCutOffLocallyDoesNotBlameThePairing() {
        assertEquals(
            "Interrupted because this device's session changed — try again",
            MailOutcome.Unauthorized(SESSION_ENDED).userFacingMessage(),
        )
    }

    @Test
    fun aServerRefusalStillPointsAtRePairing() {
        assertEquals(
            "Device pairing expired or invalid — re-pair this device in Settings",
            MailOutcome.Unauthorized("unauthorized").userFacingMessage(),
        )
    }
}
