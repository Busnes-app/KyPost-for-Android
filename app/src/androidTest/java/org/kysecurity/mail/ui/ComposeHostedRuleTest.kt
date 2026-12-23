package org.kysecurity.mail.ui

import android.content.DialogInterface
import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.android.material.chip.Chip
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ComposePgpController
import org.kysecurity.mail.ComposeSend
import org.kysecurity.mail.R
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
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

    /** The hosted lookup: `key@` has a key and `none@` doesn't, both on the server; others are outside. */
    private val server = OkHttpClient.Builder().addInterceptor { chain ->
        val sent = okio.Buffer().also { chain.request().body?.writeTo(it) }.readUtf8()
        val results = Regex("[a-z]+@[a-z.]+").findAll(sent).map { it.value }.joinToString(",") {
            """{"address":"$it","hasKey":${it.startsWith("key@")},"hosted":${it.endsWith("@krotri.example")}}"""
        }
        val body = if (chain.request().url.encodedPath.endsWith("/recipients/check")) {
            """{"encryptedOnly":true,"results":[$results]}"""
        } else {
            "{}"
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

    private fun compose(to: String, test: (ActivityScenario<ComposeActivity>) -> Unit) {
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, to)
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "hi")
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
