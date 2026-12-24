package org.kysecurity.mail.hosted

import kotlin.test.*
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Test

/** The browser's answer when it comes back to a locked app. */
class PendingSignInTest {
    private var now = 1_000L
    private val pending = PendingSignIn { now }

    private fun flow(state: String) = MailHandoff("https://mail.staging.krotri.app", "https://id.staging.krotri.app", "mail", 0).also {
        val start = it.start()
        it.authorize(buildJsonObject {
            put("state", state)
            put("authorize_url", "https://id.staging.krotri.app/authorize?state=$state&client_id=mail" +
                "&redirect_uri=https://mail.staging.krotri.app/auth/android/callback&keyring_pk=${it.pk}" +
                "&code_challenge=${start.string("code_challenge")}&code_challenge_method=S256&nonce=n1")
        })
    }

    private fun answer(state: String) = "https://mail.staging.krotri.app/auth/android/callback?state=$state&code=c1#kh=x"

    @Test fun aKeptAnswerIsUsedOnceAfterTheUnlock() {
        val flow = flow("s1")
        pending.begin(flow)
        assertTrue(pending.keep(answer("s1")))
        assertTrue(pending.hasAnswer())
        assertEquals(flow to answer("s1"), pending.take(""))
        assertFalse(pending.hasAnswer())
        assertNull(pending.take(""))
        assertNull(pending.take(answer("s1")))
    }

    @Test fun anUnlockedAppUsesTheAnswerItIsGiven() {
        val flow = flow("s1")
        pending.begin(flow)
        assertEquals(flow to answer("s1"), pending.take(answer("s1")))
    }

    /** Any app can send one to the exported screen. */
    @Test fun aForeignAnswerIsNeitherKeptNorDoesItEndTheSignIn() {
        assertFalse(pending.keep(answer("s1")))
        pending.begin(flow("s1"))
        assertFalse(pending.keep(answer("other")))
        assertFalse(pending.keep(""))
        assertTrue(pending.keep(answer("s1")))
        assertNull(pending.take(answer("other")))
        assertNotNull(pending.take(""))
    }

    @Test fun theAnswerGoesWithItsSignIn() {
        val flow = flow("s1")
        pending.begin(flow)
        pending.keep(answer("s1"))
        pending.end()
        assertFalse(pending.hasAnswer())
        assertNull(pending.take(""))
        assertFalse(flow.matches(answer("s1")), "its secrets are gone")

        pending.begin(flow("s1"))
        pending.keep(answer("s1"))
        pending.begin(flow("s2"))
        assertFalse(pending.hasAnswer(), "a new sign-in starts without the old answer")
    }

    /** By the clock that goes on while the phone sleeps, not only by the timer. */
    @Test fun aSignInEndsAfterEighteenMinutesAlsoWithoutATimer() {
        val flow = flow("s1")
        pending.begin(flow)
        now += PendingSignIn.LASTS_MS - 1
        assertTrue(pending.keep(answer("s1")))
        now += 1
        assertFalse(pending.hasAnswer())
        assertFalse(pending.handOver())
        assertNull(pending.take(""))
        assertFalse(flow.matches(answer("s1")), "its secrets are gone")

        pending.begin(flow("s2"))
        now += PendingSignIn.LASTS_MS
        assertFalse(pending.keep(answer("s2")))
        assertNull(pending.take(answer("s2")))
    }

    @Test fun theScreenIsOpenedForAWaitingAnswerOnlyByTheUnlock() {
        pending.begin(flow("s1"))
        assertFalse(pending.handOver(), "nothing to go on with")
        pending.keep(answer("s1"))
        assertFalse(pending.takeHandOver(), "nobody handed over")
        assertTrue(pending.handOver())
        assertTrue(pending.takeHandOver())
        assertFalse(pending.takeHandOver(), "once")

        assertTrue(pending.handOver())
        pending.end()
        assertFalse(pending.takeHandOver(), "it goes with the sign-in")
    }
}
