package org.kysecurity.mail.ui

import android.content.DialogInterface
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onData
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.android.material.chip.Chip
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.hamcrest.CoreMatchers.anything
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ComposePgpController
import org.kysecurity.mail.ComposeSend
import org.kysecurity.mail.R
import org.kysecurity.mail.RecipientInputView
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.push.PairingData

/** Compose against a hosted server: who gets an encrypted copy, a readable one, or nothing. The
 *  rule itself is unit-tested (HostedSendRuleTest); this is the screen that applies it. */
@RunWith(AndroidJUnit4::class)
class ComposeHostedRuleTest {

    private val source = FakeMailSource()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Volatile
    private var answer = 200

    /** While set, lookups that ask for `out@` wait for it, also after it was taken away again. */
    @Volatile
    private var hold: CountDownLatch? = null

    /** A lookup for `out@` alone is waiting. */
    @Volatile
    private var waiting = false

    /** While set, every hosted check after the next one waits for it before it asks. */
    private val laterChecks = AtomicReference<CountDownLatch?>()
    private val checks = AtomicInteger()

    /** What a server says that calls its own people outsiders. */
    @Volatile
    private var lies = false

    /** The hosted lookup: `key@` has a key and `none@` doesn't, both on the server; others are outside. */
    private val server = OkHttpClient.Builder().addInterceptor { chain ->
        val sent = okio.Buffer().also { chain.request().body?.writeTo(it) }.readUtf8()
        hold?.takeIf { "out@" in sent }?.let {
            if ("key@" !in sent) waiting = true
            it.await(20, TimeUnit.SECONDS)
        }
        val results = Regex("[a-z]+@[a-z.]+").findAll(sent).map { it.value }.joinToString(",") {
            """{"address":"$it","hasKey":${it.startsWith("key@")},"hosted":${!lies && it.endsWith("@krotri.example")}}"""
        }
        val body = if (chain.request().url.encodedPath.endsWith("/recipients/check")) {
            """{"encryptedOnly":${!lies},"results":[$results]}"""
        } else {
            """{"accountAddresses":["me@krotri.example"]}"""
        }
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(answer).message("")
            .body(body.toResponseBody("application/json".toMediaType())).build()
    }.build()

    @Before
    fun install() {
        ComposeDraftCache.clear()
        ComposeSend.resetForNewSession()
        MailRuntime.invalidate()
        MailRuntime.sourceForTest = source
        ComposeActivity.pgpControllerForTest = ComposePgpController(
            pairingProvider = {
                laterChecks.get()?.let { if (checks.incrementAndGet() > 1) it.await(20, TimeUnit.SECONDS) }
                PairingData(
                    subscriberId = "sub-1", serverUrl = "https://mail.krotri.app", registrationUrl = "",
                    pairingToken = "", deviceId = "d", deviceSecret = "s", pairedAtEpochMs = 0L,
                )
            },
            bootstrapClient = PgpBootstrapClient(callFactory = server),
            recipientKeyClient = RecipientKeyClient(callFactory = server),
        )
    }

    @After
    fun release() {
        ComposeDraftCache.clear()
        ComposeSend.resetForNewSession()
        MailRuntime.sourceForTest = null
        MailRuntime.invalidate()
        ComposeActivity.pgpControllerForTest = null
        ComposePgpController.resetSessionCache()
    }

    private fun compose(to: String, subject: String = "hi", test: (ActivityScenario<ComposeActivity>) -> Unit) {
        // A screen the test closes leaves its draft for the next one, as after the app lock.
        ComposeDraftCache.clear()
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, to)
            .putExtra(ComposeActivity.EXTRA_SUBJECT, subject)
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>hello</p>")
        ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
            scenario.waitFor("the editor and custody") { it.bodyReadyForTest() && it.custodySettledForTest() }
            scenario.onActivity {
                it.applyPgpComposeStateForTest(
                    PgpComposeState(canEncrypt = true, canSign = true, handoffToWebmail = false, clientSide = true),
                )
            }
            test(scenario)
        }
    }

    private fun ActivityScenario<ComposeActivity>.waitFor(what: String, condition: (ComposeActivity) -> Boolean) {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (true) {
            var met = false
            onActivity { met = condition(it) }
            if (met) return
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(50)
        }
    }

    private fun ComposeActivity.notice(): String = findViewById<TextView>(R.id.composeKeylessWarning)
        .let { if (it.visibility == View.VISIBLE) it.text.toString() else "" }

    private fun ComposeActivity.encrypt() = findViewById<Chip>(R.id.composeEncryptChip)

    @Test
    fun someoneWithAKeyTurnsEncryptOnForGood() = compose("key@krotri.example") { scenario ->
        scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked }
        scenario.onActivity {
            assertFalse("Encrypt can be switched off", it.encrypt().isEnabled)
            assertEquals("", it.notice())
        }
    }

    @Test
    fun anAddressHereWithoutAKeyGetsNothing() = compose("none@krotri.example") { scenario ->
        scenario.waitFor("the notice") { "none@krotri.example" in it.notice() }
        // Pressing Send again is no way round it.
        repeat(2) {
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
            scenario.onActivity { it.activeDialogForTest()!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick() }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
        }
        assertEquals(0, source.sends.size)
        scenario.onActivity { assertFalse("the composition is gone", it.isFinishing) }
    }

    @Test
    fun aMixedMessageNamesWhoCannotGetItAndSendsNothingReadable() =
        compose("key@krotri.example, out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.encrypt().isChecked && "out@far.example" in it.notice() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the send to end") { it.sendEnabledForTest() == true }
            assertEquals("a copy left without encryption", 0, source.sends.size)
        }

    @Test
    fun aReadableCopyLeavesOnlyAfterItWasNamed() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { "out@far.example" in it.notice() }
            scenario.onActivity {
                assertFalse(it.encrypt().isChecked)
                it.sendForTest()
            }
            scenario.waitForSends(1)
            assertFalse(source.sends.single().encrypt)
        }
    }

    /** What was looked up is what the message goes to, however the address was written. */
    @Test
    fun theMessageGoesToTheAddressThatWasLookedUp() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        compose("out@FAR.example (Out)") { scenario ->
            scenario.waitFor("the notice") { "out@far.example" in it.notice() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitForSends(1)
            assertEquals("out@far.example", source.sends.single().to)
        }
    }

    @Test
    fun anEntryThatIsNoAddressIsNamedAndNothingLeaves() = compose("out@far.example, b\u00f6b@far.example") { scenario ->
        scenario.waitFor("the notice") { "b\u00f6b@far.example" in it.notice() }
        scenario.onActivity { it.sendForTest() }
        scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
        assertEquals(0, source.sends.size)
    }

    /** Send can hear from the server before the check that ran for the new recipient does. */
    @Test
    fun aRecipientChangedJustBeforeSendIsNamedBeforeAReadableCopyLeaves() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val slow = CountDownLatch(1)
        compose("key@krotri.example") { scenario ->
            try {
                scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked && !it.encrypt().isEnabled }
                hold = slow
                scenario.onActivity {
                    val to = it.findViewById<RecipientInputView>(R.id.composeToInput)
                    // In this order: with nobody left in between, Encrypt would be off before Send.
                    to.addRecipient("out@far.example")
                    chips(to).first().performCloseIconClick()
                }
                scenario.waitFor("the check to be on its way") { waiting }
                hold = null
                scenario.onActivity {
                    assertTrue("Encrypt is off already: this would prove nothing", it.encrypt().isChecked)
                    it.sendForTest()
                }
                scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
                scenario.onActivity {
                    assertFalse(it.encrypt().isChecked)
                    assertTrue("nobody was named", "out@far.example" in it.notice())
                }
                assertEquals("a readable copy left before it was named", 0, source.sends.size)
            } finally {
                slow.countDown()
            }
            // Turning Encrypt off started one more check; it has to name the recipient again.
            scenario.waitFor("the notice") { "out@far.example" in it.notice() && it.readableNamedForTest() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitForSends(1)
            assertFalse(source.sends.single().encrypt)
        }
    }

    /** An address still being typed is added by Send itself. The check that starts for it can answer
     *  before the one Send waits for, and must not count as having told anyone. */
    @Test
    fun anAddressAddedBySendIsNamedBeforeAReadableCopyLeaves() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val slow = CountDownLatch(1)
        compose("") { scenario ->
            try {
                scenario.onActivity {
                    it.findViewById<RecipientInputView>(R.id.composeToInput)
                        .findViewById<EditText>(R.id.recipientInputField).setText("out@far.example")
                    laterChecks.set(slow)
                    it.sendForTest()
                }
                scenario.waitFor("the first check to name the recipient") { it.readableNamedForTest() }
            } finally {
                laterChecks.set(null)
                slow.countDown()
            }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals("a readable copy left with the tap that added the recipient", 0, source.sends.size)
            scenario.onActivity {
                assertTrue("nobody was named", "out@far.example" in it.notice())
                it.sendForTest()
            }
            scenario.waitForSends(1)
            assertFalse(source.sends.single().encrypt)
        }
    }

    /** Types an address and presses Send; the check that starts for it answers inside that tap. */
    private fun ComposeActivity.typeAndSendWithAnInstantAnswer() {
        val to = findViewById<RecipientInputView>(R.id.composeToInput)
        val check = to.onRecipientsChanged
        to.onRecipientsChanged = {
            check?.invoke()
            applyHostedCheckForTest(HostedCheck.Known(emptyList(), emptyList(), readable = listOf("out@far.example")))
        }
        to.findViewById<EditText>(R.id.recipientInputField).setText("out@far.example")
        sendForTest()
        to.onRecipientsChanged = check
    }

    @Test
    fun aCheckThatAnswersInsideTheTapHasToldNobody() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        compose("") { scenario ->
            scenario.onActivity { it.typeAndSendWithAnInstantAnswer() }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals("a readable copy left with the tap that added the recipient", 0, source.sends.size)
            scenario.waitFor("the notice") { "out@far.example" in it.notice() && it.readableNamedForTest() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitForSends(1)
            assertFalse(source.sends.single().encrypt)
        }
    }

    /** The question about the subject belongs to the same tap. */
    @Test
    fun sendingWithoutASubjectIsNoSecondTap() = compose("", subject = "") { scenario ->
        scenario.onActivity { it.typeAndSendWithAnInstantAnswer() }
        onView(withText(R.string.compose_empty_subject_send)).inRoot(isDialog()).perform(click())
        scenario.waitFor("the send to end") { it.sendEnabledForTest() == true }
        assertEquals("a readable copy left with the tap that added the recipient", 0, source.sends.size)
        scenario.onActivity { assertTrue("nobody was named", "out@far.example" in it.notice()) }
    }

    /** The time is asked for after the tap on Schedule; whoever is named behind that question was not
     *  named before the tap. */
    @Test
    fun choosingATimeIsNoSecondTap() {
        source.scheduled = { MailOutcome.Success(emptyList()) }
        val slow = CountDownLatch(1)
        hold = slow
        compose("out@far.example") { scenario ->
            fun chooseATime() = onData(anything()).inRoot(isDialog()).atPosition(0).perform(click())
            try {
                scenario.onActivity {
                    assertFalse("named already: this would prove nothing", it.readableNamedForTest())
                    it.scheduleForTest()
                }
                onView(withText(R.string.compose_schedule_title)).inRoot(isDialog()).check(matches(isDisplayed()))
            } finally {
                hold = null
                slow.countDown()
            }
            scenario.waitFor("the check to name the recipient") { it.readableNamedForTest() }
            chooseATime()
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            scenario.onActivity {
                assertNull("a readable copy was let through with the tap before it was named", it.sentDraftForTest())
                assertTrue("nobody was named", "out@far.example" in it.notice())
                it.scheduleForTest()
            }
            chooseATime()
            scenario.waitFor("the message to be let through") { it.sentDraftForTest()?.sendAt != null }
        }
    }

    /** The account's own domain is known without the server. */
    @Test
    fun aServerThatCallsItsPeopleOutsidersGetsNothingReadable() {
        lies = true
        compose("none@krotri.example") { scenario ->
            scenario.waitFor("the notice") { "none@krotri.example" in it.notice() }
            repeat(2) {
                scenario.onActivity { it.sendForTest() }
                scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
                scenario.onActivity { it.activeDialogForTest()!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick() }
                scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            }
            assertEquals(0, source.sends.size)
        }
        compose("key@krotri.example") { scenario ->
            scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked && !it.encrypt().isEnabled }
        }
    }

    private fun chips(view: ViewGroup): List<Chip> = (0 until view.childCount).map(view::getChildAt)
        .flatMap { if (it is Chip) listOf(it) else if (it is ViewGroup) chips(it) else emptyList() }

    @Test
    fun aFailedLookupSendsNothing() {
        answer = 503
        compose("out@far.example") { scenario ->
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals(0, source.sends.size)
        }
    }

    private fun ActivityScenario<ComposeActivity>.waitForSends(count: Int) {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (source.sends.size < count) {
            assertTrue("timed out waiting for the send", System.nanoTime() < deadline)
            Thread.sleep(50)
        }
    }
}
