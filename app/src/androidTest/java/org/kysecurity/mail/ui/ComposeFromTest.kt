package org.kysecurity.mail.ui

import android.content.Intent
import android.os.SystemClock
import android.view.View
import androidx.core.view.isVisible
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.CachedDraft
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ComposeSend
import org.kysecurity.mail.MailSignature
import org.kysecurity.mail.R
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.mail.OwnAddresses
import org.kysecurity.mail.pgp.PgpComposeState

/** The composer keeps the right From or asks; it never falls back to the account's main address. */
@RunWith(AndroidJUnit4::class)
class ComposeFromTest {

    private val source = FakeMailSource().apply { own = OwnAddresses(listOf(ME, SHOP), masked = listOf(SHOP)) }
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun installRelay() {
        cleanUp()
        MailRuntime.sourceForTest = source
        ComposeActivity.pgpControllerForTest = selfHostedPgpController()
    }

    @After
    fun cleanUp() {
        context.deleteSharedPreferences(MailSignature.PREFS_NAME)
        ComposeDraftCache.clear()
        ComposeSend.resetForNewSession()
        MailRuntime.sourceForTest = null
        ComposeActivity.pgpControllerForTest = null
        org.kysecurity.mail.ComposePgpController.resetSessionCache()
        MailRuntime.invalidate()
    }

    private fun message(from: String): Intent = ComposeActivity.internalIntent(context)
        .putExtra(ComposeActivity.EXTRA_TO, "bob@example.com")
        .putExtra(ComposeActivity.EXTRA_SUBJECT, "Plans")
        .putExtra(ComposeActivity.EXTRA_FROM, from)

    private fun ActivityScenario<ComposeActivity>.waitFor(what: String, condition: (ComposeActivity) -> Boolean) {
        val deadline = System.nanoTime() + 10_000_000_000L
        var met = false
        while (!met) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            onActivity { met = condition(it) }
            if (!met) Thread.sleep(50)
        }
    }

    private fun ActivityScenario<ComposeActivity>.settle(canSign: Boolean = false) {
        waitFor("the account's rules") { it.custodySettledForTest() }
        onActivity {
            it.applyPgpComposeStateForTest(PgpComposeState(canEncrypt = false, canSign = canSign, handoffToWebmail = false))
        }
    }

    private fun ActivityScenario<ComposeActivity>.choose(address: String) {
        onActivity { it.findViewById<View>(R.id.composeFromValue).performClick() }
        waitFor("the address picker") { it.activeDialogForTest()?.isShowing == true }
        onActivity {
            val list = it.activeDialogForTest()!!.listView
            val at = (0 until list.count).first { i -> list.getItemAtPosition(i) == address }
            list.performItemClick(null, at, list.getItemIdAtPosition(at))
        }
        waitFor("$address as the From") { it.fromShown() == address }
    }

    private fun ComposeActivity.fromShown() = findViewById<android.widget.TextView>(R.id.composeFromValue).text.toString()
    private fun ComposeActivity.signShown() = findViewById<View>(R.id.composeSignChip).isVisible

    @Test
    fun aFromTheMailboxNoLongerHasIsAskedAgainAndNothingIsSent() {
        val body = message("gone@example.com").putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>draft</p>")
        ActivityScenario.launch<ComposeActivity>(body).use { scenario ->
            scenario.settle()
            scenario.waitFor("the editor to hold the body") { it.bodyReadyForTest() }
            scenario.waitFor("the From to be asked again") { it.fromShown() == it.getString(R.string.compose_from_choose) }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the address picker") { it.activeDialogForTest()?.isShowing == true }
            Thread.sleep(500)
            assertEquals("sent without a From", 0, source.sends.size)
        }
    }

    @Test
    fun aMaskedFromIsKeptAndSentUnsigned() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val body = message(SHOP).putExtra(ComposeActivity.EXTRA_FROM_MASKED, true)
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>hi</p>")
        ActivityScenario.launch<ComposeActivity>(body).use { scenario ->
            scenario.settle(canSign = true)
            scenario.onActivity {
                it.findViewById<com.google.android.material.chip.Chip>(R.id.composeSignChip).isChecked = true
                assertFalse("Sign is offered for a masked From", it.signShown())
            }
            scenario.waitFor("the editor to hold the body") { it.bodyReadyForTest() }
            scenario.onActivity { it.sendForTest() }
            // Not through the activity: it closes once the message is sent.
            val deadline = SystemClock.uptimeMillis() + 15_000
            while (source.sends.isEmpty() && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(50)
            assertEquals(SHOP, source.sends.single().from)
            assertFalse("signed from a masked address", source.sends.single().sign)
        }
    }

    @Test
    fun signFollowsTheChosenFrom() {
        ActivityScenario.launch<ComposeActivity>(message(ME)).use { scenario ->
            scenario.settle(canSign = true)
            scenario.onActivity { assertTrue(it.signShown()) }
            scenario.choose(SHOP)
            scenario.onActivity { assertFalse("Sign is offered for a masked From", it.signShown()) }
            scenario.choose(ME)
            scenario.onActivity { assertTrue("Sign did not come back", it.signShown()) }
        }
    }

    @Test
    fun switchingToAMaskedFromTakesTheSignatureOut() {
        MailSignature.save(context, MailSignature(enabled = true, text = "Ada"))
        ActivityScenario.launch<ComposeActivity>(message(ME)).use { scenario ->
            scenario.settle()
            scenario.waitFor("the signature in the editor") { it.bodyReadyForTest() && it.mirroredBodyHtmlForTest().contains("Ada") }
            scenario.choose(SHOP)
            scenario.waitFor("the signature to go") { !it.mirroredBodyHtmlForTest().contains("Ada") }
        }
    }

    @Test
    fun aSignatureChangedInTheSettingsMeanwhileStillGoes() {
        MailSignature.save(context, MailSignature(enabled = true, text = "Ada"))
        ActivityScenario.launch<ComposeActivity>(message(ME)).use { scenario ->
            scenario.settle()
            scenario.waitFor("the signature in the editor") { it.bodyReadyForTest() && it.mirroredBodyHtmlForTest().contains("Ada") }
            MailSignature.save(context, MailSignature(enabled = true, text = "Bob"))
            scenario.choose(SHOP)
            scenario.waitFor("the signature to go") { !it.mirroredBodyHtmlForTest().contains("Ada") }
        }
    }

    @Test
    fun theFromStaysWhileASendIsUnderWay() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val body = message(ME).putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>hi</p>")
        ActivityScenario.launch<ComposeActivity>(body).use { scenario ->
            scenario.settle()
            scenario.waitFor("the editor to hold the body") { it.bodyReadyForTest() }
            scenario.onActivity { it.findViewById<View>(R.id.composeFromValue).performClick() }
            scenario.waitFor("the address picker") { it.activeDialogForTest()?.isShowing == true }
            scenario.onActivity {
                it.sendForTest()
                val list = it.activeDialogForTest()!!.listView
                val at = (0 until list.count).first { i -> list.getItemAtPosition(i) == SHOP }
                list.performItemClick(null, at, list.getItemIdAtPosition(at))
                assertEquals("the From changed under the send", ME, it.fromShown())
            }
            waitForSends()
            assertEquals(ME, source.sends.single().from)
        }
    }

    @Test
    fun anEditedSignatureIsCheckedBeforeAMaskedFromSends() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        cacheDraft(draft(from = ME, toGo = false, body = "Hello<br><br>Ada L."))
        ActivityScenario.launch<ComposeActivity>(message(ME)).use { scenario ->
            scenario.settle()
            scenario.waitFor("the editor to hold the body") { it.bodyReadyForTest() }
            scenario.choose(SHOP)
            scenario.waitForCheckText()
            scenario.onActivity {
                it.activeDialogForTest()!!.dismiss()
                it.sendForTest()
            }
            scenario.waitForCheckText()
            assertEquals("sent before the text was checked", 0, source.sends.size)
            scenario.onActivity { it.activeDialogForTest()!!.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick() }
            // The button's own message to the main thread comes first.
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { it.sendForTest() }
            waitForSends()
            assertEquals(SHOP, source.sends.single().from)
        }
    }

    /** One written elsewhere may hold a signature nobody here knows. */
    @Test
    fun aDraftFromAMaskedAddressIsCheckedOnceBeforeItSends() {
        source.own = OwnAddresses(listOf(ME, SHOP, SHOP2), masked = listOf(SHOP, SHOP2))
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val saved = message(SHOP).putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>Hello</p><p>Ada L.</p>")
            .putExtra(ComposeActivity.EXTRA_SOURCE_DRAFT_ID, "7").putExtra(ComposeActivity.EXTRA_SOURCE_DRAFT_FOLDER, "Drafts")
        ActivityScenario.launch<ComposeActivity>(saved).use { scenario ->
            scenario.settle()
            scenario.waitFor("the editor to hold the body") { it.bodyReadyForTest() }
            // Opening asks if the editor already held the text; else this tap does.
            scenario.onActivity { it.sendForTest() }
            scenario.waitForCheckText()
            assertEquals("sent before the text was checked", 0, source.sends.size)
            scenario.onActivity { it.activeDialogForTest()!!.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick() }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.choose(SHOP2)
            // Another masked address changes nothing about the text: no second question.
            scenario.onActivity { it.sendForTest() }
            waitForSends()
            assertEquals(SHOP2, source.sends.single().from)
        }
    }

    /** The screen was replaced between the choice and the editor's answer. */
    @Test
    fun aRestoredMessageStillLosesTheSignature() {
        cacheDraft(draft(from = SHOP, toGo = true, body = "Hello<br><br>Ada"))
        ActivityScenario.launch<ComposeActivity>(message(ME)).use { scenario ->
            scenario.settle()
            scenario.waitFor("the signature to go") { it.bodyReadyForTest() && it.mirroredBodyHtmlForTest().let { html -> "Hello" in html && "Ada" !in html } }
        }
    }

    private fun cacheDraft(draft: CachedDraft) {
        ComposeDraftCache.take() // Unseals what cleanUp() sealed: a sealed cache refuses the save.
        ComposeDraftCache.save(draft)
    }

    private fun draft(from: String, toGo: Boolean, body: String) =
        CachedDraft("bob@example.com", "", "", "Plans", body, emptyList(), from = from, signature = "Ada", signatureToGo = toGo)

    private fun ActivityScenario<ComposeActivity>.waitForCheckText() = waitFor("the question about the text") {
        val dialog = it.activeDialogForTest()
        dialog?.isShowing == true &&
            dialog.findViewById<android.widget.TextView>(android.R.id.message)?.text == it.getString(R.string.compose_from_check_text)
    }

    /** Not through the activity: it closes once the message is sent. */
    private fun waitForSends() {
        val deadline = SystemClock.uptimeMillis() + 15_000
        while (source.sends.isEmpty() && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(50)
    }

    private companion object {
        const val ME = "me@example.com"
        const val SHOP = "shop@example.com"
        const val SHOP2 = "shop2@example.com"
    }
}
