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
import org.kysecurity.mail.mail.ClientEncryptedMessage
import org.kysecurity.mail.mail.KEY_LOOKUP_LIMIT_MESSAGE
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.pgp.ClientEncryptedSender
import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.pgp.ResolvedRecipientKey
import org.kysecurity.mail.pgp.ResolveResult
import org.kysecurity.mail.pgp.VaultOpener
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

    /** While set, every lookup after the next one waits for it. */
    private val laterChecks = AtomicReference<CountDownLatch?>()
    private val checks = AtomicInteger()

    /** What a server says that calls its own people outsiders. */
    @Volatile
    private var lies = false

    @Volatile
    private var paired = true

    @Volatile
    private var everybodyIsHere = false

    /** Too many new addresses were looked up today. */
    @Volatile
    private var limited = false

    private val lookups = AtomicInteger()
    private val scheduleAsked = AtomicInteger()

    /** The hosted lookup: `key@` has a key and `none@` doesn't, both on the server; others are outside. */
    private val server = OkHttpClient.Builder().addInterceptor { chain ->
        val sent = okio.Buffer().also { chain.request().body?.writeTo(it) }.readUtf8()
        hold?.takeIf { "out@" in sent }?.let {
            if ("key@" !in sent) waiting = true
            it.await(20, TimeUnit.SECONDS)
        }
        val results = Regex("[a-z]+@[a-z.]+").findAll(sent).map { it.value }.joinToString(",") {
            """{"address":"$it","hasKey":${everybodyIsHere || it.startsWith("key@")},"hosted":${everybodyIsHere || !lies && it.endsWith("@krotri.example")}}"""
        }
        val check = chain.request().url.encodedPath.endsWith("/recipients/check")
        if (check) lookups.incrementAndGet()
        if (check) laterChecks.get()?.let { if (checks.incrementAndGet() > 1) it.await(20, TimeUnit.SECONDS) }
        val body = if (check && limited) {
            """{"code":"key_lookup_limit"}"""
        } else if (check) {
            """{"encryptedOnly":${!lies},"results":[$results]}"""
        } else {
            """{"accountAddresses":["me@krotri.example"]}"""
        }
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(if (check && limited) 429 else answer).message("")
            .body(body.toResponseBody("application/json".toMediaType())).build()
    }.build()

    @Before
    fun install() {
        ComposeDraftCache.clear()
        ComposeSend.resetForNewSession()
        MailRuntime.invalidate()
        MailRuntime.sourceForTest = source
        ComposeActivity.pairingForTest = { PAIRING }
        ComposeActivity.pgpControllerForTest = ComposePgpController(
            pairingProvider = { PAIRING.takeIf { paired } },
            mailboxAddresses = { listOf("me@krotri.example") },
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
        ComposeActivity.clientSenderForTest = null
        ComposeActivity.pairingForTest = null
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
                it.applyPgpComposeStateForTest(CLIENT_CUSTODY)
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

    /** All the way to the sender that encrypts, which finds the one without a key. */
    @Test
    fun aMixedMessageNamesWhoCannotGetItAndSendsNothingReadable() {
        val resolved = AtomicReference<List<String>?>()
        ComposeActivity.clientSenderForTest = { transport ->
            ClientEncryptedSender(
                opener = object : VaultOpener {
                    override suspend fun open() = error("the vault opens for nobody without a key")
                    override fun sealedKind() = null
                },
                resolver = { (addresses) ->
                    resolved.set(addresses)
                    ResolveResult.Success(addresses.map { ResolvedRecipientKey(it, "KEY", "AA", "none", usable = it.startsWith("key@")) })
                },
                transport = transport,
                localKeys = { emptyList() },
                accountAddress = "me@krotri.example",
                accountKeys = { org.kysecurity.mail.pgp.AccountKeys(setOf("AA")) },
            )
        }
        compose("key@krotri.example, out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.encrypt().isChecked && "out@far.example" in it.notice() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
            assertEquals(listOf("key@krotri.example", "out@far.example"), resolved.get())
            scenario.onActivity {
                val text = it.activeDialogForTest()!!.findViewById<TextView>(android.R.id.message)!!.text.toString()
                assertEquals(it.getString(R.string.compose_hosted_nothing_sent, it.getString(R.string.compose_hosted_mixed, "out@far.example")), text)
            }
            assertEquals("a copy left without encryption", 0, source.sends.size + source.encryptedSends.size)
        }
    }

    @Test
    fun aReadableCopyLeavesOnlyAfterItWasNamed() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        val slow = CountDownLatch(1)
        hold = slow
        compose("out@far.example") { scenario ->
            try {
                scenario.onActivity {
                    assertFalse("named already: this would prove nothing", it.readableNamedForTest())
                    it.sendForTest()
                }
            } finally {
                hold = null
                slow.countDown()
            }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals("a readable copy left before it was named", 0, source.sends.size)
            scenario.waitFor("the notice") { "out@far.example" in it.notice() && it.readableNamedForTest() }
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
            scenario.waitFor("the notice") { "out@far.example" in it.notice() && it.readableNamedForTest() }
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

    private companion object {
        val PAIRING = PairingData(
            subscriberId = "sub-1", serverUrl = "https://mail.krotri.app", registrationUrl = "",
            pairingToken = "", deviceId = "d", deviceSecret = "s", pairedAtEpochMs = 0L,
        )
        val SERVER_HELD = PgpComposeState(canEncrypt = true, canSign = true, handoffToWebmail = false, readableDrafts = false)
        val CLIENT_CUSTODY = PgpComposeState(canEncrypt = true, canSign = true, handoffToWebmail = false, clientSide = true)
    }

    private fun ActivityScenario<ComposeActivity>.waitForSends(count: Int) {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (source.sends.size < count) {
            assertTrue("timed out waiting for the send", System.nanoTime() < deadline)
            Thread.sleep(50)
        }
    }

    /** Whoever answers for another account than the one that was asked gets nothing: the relay's own
     *  check needs to know which one that was. */
    @Test
    fun aMessageIsBoundToTheAccountThatWasAsked() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.readableNamedForTest() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitForSends(1)
            assertEquals(listOf<MailAccount?>(MailAccount("sub-1", "https://mail.krotri.app")), source.sentAs.toList())
        }
    }

    /** "Reconnect to server" drops the pairing under an open composition. */
    @Test
    fun nothingLeavesWhileThereIsNoPairing() = compose("out@far.example") { scenario ->
        scenario.waitFor("the notice") { it.readableNamedForTest() }
        paired = false
        scenario.onActivity { it.sendForTest() }
        scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
        assertEquals(0, source.sends.size)
        scenario.onActivity { assertNull(it.sentDraftForTest()) }
    }

    /** Sending as a new message asks again: by now the person is on this server, with a key. */
    @Test
    fun sendingUnthreadedAsksAgain() {
        source.sendOutcomes.add(MailOutcome.ReplyThreadingRefused("the message being replied to was not found"))
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.readableNamedForTest() }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the question") { it.activeDialogForTest()?.isShowing == true }
            assertEquals(1, source.sends.size)
            everybodyIsHere = true
            scenario.onActivity { it.activeDialogForTest()!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick() }
            scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked && !it.encrypt().isEnabled }
            scenario.waitFor("the send to end") { it.sendEnabledForTest() == true }
            assertEquals("a readable copy left without a new check", 1, source.sends.size)
        }
    }

    /** The answer Send waited for is about people who are gone: it changes nothing on screen. */
    @Test
    fun anAnswerAboutOthersChangesNothing() {
        val slow = CountDownLatch(1)
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.readableNamedForTest() }
            hold = slow
            try {
                scenario.onActivity { it.sendForTest() }
                scenario.waitFor("the check to be on its way") { waiting }
                hold = null
                scenario.onActivity {
                    val to = it.findViewById<RecipientInputView>(R.id.composeToInput)
                    to.addRecipient("key@krotri.example")
                    chips(to).first().performCloseIconClick()
                }
                scenario.waitFor("Encrypt to be locked") { it.encrypt().isChecked && !it.encrypt().isEnabled }
            } finally {
                slow.countDown()
            }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            scenario.onActivity {
                assertFalse("an old answer unlocked Encrypt", it.encrypt().isEnabled)
                assertFalse("an old answer named somebody", it.readableNamedForTest() || "out@far.example" in it.notice())
            }
            assertEquals(0, source.sends.size)
        }
    }

    /** From the tap until the message is on its way nothing else starts: not Send, not Send later. */
    @Test
    fun oneTapIsOneSend() {
        source.sendOutcomes.add(MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "")))
        source.scheduled = { scheduleAsked.incrementAndGet(); MailOutcome.Success(emptyList()) }
        val slow = CountDownLatch(1)
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.readableNamedForTest() }
            hold = slow
            try {
                scenario.onActivity {
                    it.sendForTest()
                    assertFalse(it.sendEnabledForTest()!!)
                    // What a custody answer or a theme change does while the lookup runs.
                    it.applyPgpComposeStateForTest(CLIENT_CUSTODY)
                    assertFalse("Send is offered while a send is starting", it.sendEnabledForTest()!!)
                    it.sendForTest()
                    it.scheduleForTest()
                }
            } finally {
                hold = null
                slow.countDown()
            }
            scenario.waitForSends(1)
            Thread.sleep(1_000)
            assertEquals(1, source.sends.size)
            assertEquals(0, scheduleAsked.get())
        }
    }

    /** A tap on Send later asks the relay first; until the time is asked for, no second one counts. */
    @Test
    fun sendLaterIsOneTapToo() {
        val slow = CountDownLatch(1)
        source.scheduled = { scheduleAsked.incrementAndGet(); slow.await(20, TimeUnit.SECONDS); MailOutcome.UpstreamFailure("test relay") }
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.readableNamedForTest() }
            try {
                scenario.onActivity {
                    it.scheduleForTest()
                    it.scheduleForTest()
                    it.sendForTest()
                    assertFalse(it.sendEnabledForTest()!!)
                }
                scenario.waitFor("the relay to be asked") { scheduleAsked.get() > 0 }
            } finally {
                slow.countDown()
            }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals(1, scheduleAsked.get())
            assertEquals(0, source.sends.size)
        }
    }

    /** The lock moves the chip for an answer that is already on screen: nobody is asked twice. */
    @Test
    fun turningEncryptOnByItselfAsksNobodyAgain() = compose("key@krotri.example") { scenario ->
        scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked && !it.encrypt().isEnabled }
        Thread.sleep(500)
        val before = lookups.get()
        scenario.onActivity {
            it.applyHostedCheckForTest(HostedCheck.Known(emptyList(), emptyList(), readable = listOf("out@far.example")))
            assertFalse(it.encrypt().isChecked)
            assertTrue("the names of this answer were dropped", it.readableNamedForTest())
            it.applyHostedCheckForTest(HostedCheck.Unknown)
            assertFalse("an answer that names nobody left the names of the one before", it.readableNamedForTest())
        }
        Thread.sleep(500)
        assertEquals(before, lookups.get())
    }

    @Test
    fun aFullLookupLimitIsSaidInItsOwnWords() {
        limited = true
        compose("out@far.example") { scenario ->
            scenario.waitFor("the notice") { it.notice() == KEY_LOOKUP_LIMIT_MESSAGE }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
            assertEquals(0, source.sends.size)
        }
    }

    /** With the key on the server, Encrypt can be on and the text would still leave readable. */
    @Test
    fun aKeyOnTheServerSendsAndSavesNothingFromHere() = compose("key@krotri.example") { scenario ->
        scenario.onActivity {
            it.applyPgpComposeStateForTest(SERVER_HELD)
            assertFalse("a readable draft is offered", it.saveDraftOfferedForTest())
            it.encrypt().isChecked = true
            it.sendForTest()
        }
        scenario.waitFor("the explanation") { it.activeDialogForTest()?.isShowing == true }
        scenario.onActivity {
            assertEquals(it.getString(R.string.compose_hosted_needs_webmail), it.activeDialogForTest()!!.findViewById<TextView>(android.R.id.message)!!.text.toString())
            it.activeDialogForTest()!!.dismiss()
            it.encrypt().isChecked = false
            it.saveDraftForTest()
        }
        Thread.sleep(1_000)
        assertEquals(0, source.sends.size + source.encryptedSends.size + source.plainDraftSaves.size)
    }

    /** The encrypted way: another account's pairing builds no sender, and what leaves names its account. */
    @Test
    fun anEncryptedMessageIsBoundToTheAccountThatWasAsked() {
        val built = AtomicInteger()
        ComposeActivity.clientSenderForTest = { transport ->
            built.incrementAndGet()
            ClientEncryptedSender(
                opener = object : VaultOpener {
                    override suspend fun open() = error("unused")
                    override fun sealedKind() = null
                },
                // Hands a message over without a key: this is about whose it is.
                resolver = { (to) ->
                    transport.send(ClientEncryptedMessage(from = "me@krotri.example", to = to, cc = emptyList(), bcc = emptyList(), deliveries = emptyList(), sentCopy = "", signed = false, mode = "html"))
                    ResolveResult.Failed("test relay")
                },
                transport = transport, localKeys = { emptyList() }, accountAddress = "me@krotri.example", accountKeys = { org.kysecurity.mail.pgp.AccountKeys(setOf("AA")) },
            )
        }
        compose("key@krotri.example") { scenario ->
            scenario.waitFor("Encrypt to turn on") { it.encrypt().isChecked && !it.encrypt().isEnabled }
            ComposeActivity.pairingForTest = { PAIRING.copy(subscriberId = "sub-2") }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("Send to be offered again") { it.sendEnabledForTest() == true }
            assertEquals("encrypted for another account", 0, built.get())

            ComposeActivity.pairingForTest = { PAIRING }
            scenario.onActivity { it.sendForTest() }
            scenario.waitFor("the message to leave") { source.encryptedSends.size == 1 }
            assertEquals(MailAccount("sub-1", "https://mail.krotri.app"), source.encryptedSends.single().account)
        }
    }
}
