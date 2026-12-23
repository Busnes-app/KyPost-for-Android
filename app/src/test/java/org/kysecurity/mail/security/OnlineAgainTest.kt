package org.kysecurity.mail.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** When the paused screen asks the server by itself: once per network that arrives. */
class OnlineAgainTest {
    @Test
    fun aNetworkThatArrivesCountsOnceAndAgainWhenItReachesTheInternet() {
        val online = OnlineAgain(null)
        assertTrue(online.changed("wifi", false))
        assertFalse("a change of signal", online.changed("wifi", false))
        assertTrue(online.changed("wifi", true))
        assertFalse(online.changed("wifi", true))
        assertFalse(online.changed("wifi", false))
        assertTrue("another network", online.changed("mobile", true))
        online.lost()
        assertTrue("the same one back", online.changed("mobile", true))
    }

    @Test
    fun theNetworkThatWasThereWhenTheScreenOpenedIsNoNews() {
        assertFalse(OnlineAgain("wifi" to true).changed("wifi", true))
    }
}
