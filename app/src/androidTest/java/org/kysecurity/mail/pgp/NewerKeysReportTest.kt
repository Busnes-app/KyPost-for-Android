package org.kysecurity.mail.pgp

import android.content.Context
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.action.ViewActions.scrollTo
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withEffectiveVisibility
import androidx.test.espresso.matcher.ViewMatchers.Visibility
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.hamcrest.Matchers.allOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.R
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.security.SecuritySettingsActivity
import org.kysecurity.mail.security.SecurityWipe

/** What the server's answer to a state report leaves on the device: a note that its keys are newer. */
@RunWith(AndroidJUnit4::class)
class NewerKeysReportTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val vault = EnrollmentVault(context)
    private val held = EnrollmentReport.Keyring(materialGeneration = 2L, fingerprint = "A".repeat(40), envelopeVersion = 5)
    private val newer = EnrollmentCallResult.Conflict(materialGeneration = 3L)

    @Before
    fun enrolled() {
        runBlocking { withTimeout(30_000) { SecurityWipe.startupVerdict.await() } }
        PushRuntime.invalidate()
        lastReportAnswer.forget()
        val pairing = PairingData(
            subscriberId = "sub", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
            pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
        )
        runBlocking { PushRuntime.graph(context).securePairingStore.savePairing(pairing, gateEnabled = false) }
        store()
    }

    @After
    fun clean() {
        lastReportAnswer.forget()
        vault.destroy()
        vault.clearTeardownReport()
        runBlocking { PushRuntime.graph(context).securePairingStore.clearPairing() }
        PushRuntime.invalidate()
    }

    private fun store(ack: EnrollmentReport.Keyring = held) {
        assertTrue("the emulator needs a secure lock screen", vault.ensureKey())
        assertTrue(vault.store(ByteArray(12) { 7 }, ByteArray(48) { 9 }, VaultRecordKind.KEYRING))
        assertTrue(vault.storeKeyringAck(ack))
    }

    private fun report(answer: () -> EnrollmentCallResult): EnrollmentReport? = runBlocking {
        var sent: EnrollmentReport? = null
        reportEnrollmentState(context) { _, report -> sent = report; answer() }
        sent
    }

    @Test
    fun aNewerGenerationIsNotedUntilTheServerConfirmsWhatIsHere() {
        assertEquals(held, report { newer })
        assertTrue(EnrollmentVault(context).keysChanged())
        assertTrue("known already: the server is not asked again", runBlocking { accountKeysChanged(context) })

        report { EnrollmentCallResult.Failed("timeout") }
        assertTrue("no answer changes nothing", vault.keysChanged())

        report { EnrollmentCallResult.Ok }
        assertFalse(vault.keysChanged())
    }

    @Test
    fun oneMessageAfterAnotherAsksTheServerOnce() = runBlocking {
        var asked = 0
        repeat(3) { assertFalse(accountKeysChanged(context) { _, _ -> asked++; EnrollmentCallResult.Ok }) }
        assertEquals(1, asked)

        reportEnrollmentState(context) { _, _ -> asked++; EnrollmentCallResult.Ok }
        assertEquals("the unlock's own report still goes out", 2, asked)
    }

    @Test
    fun noReportGoesOutBeforeTheServerWantsOne() = runBlocking {
        reportEnrollmentState(context) { _, _ -> EnrollmentCallResult.RateLimited(1_800L) }
        var asked = 0
        val result = reportEnrollmentState(context) { _, _ -> asked++; EnrollmentCallResult.Ok }.result
        assertTrue("$result", result is EnrollmentCallResult.RateLimited)
        assertFalse(accountKeysChanged(context) { _, _ -> asked++; EnrollmentCallResult.Ok })
        assertEquals(0, asked)
    }

    @Test
    fun removingTheKeysSaysWhatIsLostWhenTheyChanged() {
        for ((changed, body) in listOf(
            true to R.string.security_encryption_remove_body_keys_changed,
            false to R.string.security_encryption_remove_body,
        )) {
            if (changed) vault.markKeysChanged(3L) else vault.clearKeysChanged()
            ActivityScenario.launch(SecuritySettingsActivity::class.java).afterSplash().use {
                eventually { onView(allOf(withText(R.string.security_encryption_remove), withEffectiveVisibility(Visibility.VISIBLE))).perform(scrollTo(), click()) }
                eventually { onView(withText(body)).inRoot(isDialog()).check(matches(isDisplayed())) }
                onView(withText(android.R.string.cancel)).inRoot(isDialog()).perform(click())
            }
        }
        assertEquals("asking removed nothing", VaultRecordKind.KEYRING, vault.stored()?.kind)
    }

    private fun eventually(check: () -> Unit) {
        val deadline = SystemClock.uptimeMillis() + 10_000
        while (true) {
            try {
                return check()
            } catch (e: Throwable) {
                if (SystemClock.uptimeMillis() > deadline) throw e
                SystemClock.sleep(50)
            }
        }
    }

    @Test
    fun anAnswerThatComesAfterTheAccountWasLeftIsNotKept() {
        report { runBlocking { EnrollmentTurn.whileLeaving { } }; newer }
        assertFalse(vault.keysChanged())
    }

    @Test
    fun anAnswerAboutARecordReplacedMeanwhileIsNotKept() {
        report { store(held.copy(materialGeneration = 3L, fingerprint = "B".repeat(40))); EnrollmentCallResult.Conflict(4L) }
        assertFalse(vault.keysChanged())
    }
}
