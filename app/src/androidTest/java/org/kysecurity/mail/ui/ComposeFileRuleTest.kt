package org.kysecurity.mail.ui

import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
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
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ComposePgpController
import org.kysecurity.mail.ComposeSend
import org.kysecurity.mail.R
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.push.PairingData

/** The server's rule for files stops a message before it is sent, and says why. */
@RunWith(AndroidJUnit4::class)
class ComposeFileRuleTest {

    private val source = FakeMailSource()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun installRelay() {
        reset()
        MailRuntime.sourceForTest = source
    }

    @After
    fun reset() {
        ComposeDraftCache.take()
        ComposeSend.resetForNewSession()
        ComposeActivity.pgpControllerForTest = null
        ComposePgpController.resetSessionCache()
        MailRuntime.sourceForTest = null
        MailRuntime.invalidate()
    }

    @Test
    fun aFileForSomebodyOutsideIsNotSent() {
        compose(allowed = true, to = "ann@example.test, bob@outside.test").use { scenario ->
            scenario.attachAndSend()
            assertEquals(
                context.getString(R.string.compose_files_outside, "bob@outside.test", BuildConfig.BRAND_DRIVE_NAME),
                scenario.dialogText(),
            )
            scenario.onActivity { assertEquals("Send is not offered again", true, it.sendEnabledForTest()) }
        }
        assertTrue("sent anyway", source.sends.isEmpty())
    }

    @Test
    fun beforeAPaymentDriveIsNotSuggested() {
        compose(allowed = true, to = "bob@outside.test", granted = true).use { scenario ->
            scenario.attachAndSend()
            val text = scenario.dialogText()
            assertEquals(context.getString(R.string.compose_files_outside_granted, "bob@outside.test"), text)
            assertFalse("Drive is suggested", BuildConfig.BRAND_DRIVE_NAME in text.orEmpty())
        }
        assertTrue("sent anyway", source.sends.isEmpty())
    }

    @Test
    fun aFileForAColleagueIsSent() {
        compose(allowed = true, to = "ann@example.test").use { scenario ->
            scenario.attachAndSend()
            waitFor("the send") { source.sends.size == 1 }
        }
        assertEquals(1, source.sends.single().attachments.size)
    }

    @Test
    fun attachSaysWhenTheAccountCantSendFilesYet() {
        compose(allowed = false, to = "ann@example.test").use { scenario ->
            scenario.onActivity { it.findViewById<android.view.View>(R.id.composeAttachButton).performClick() }
            assertEquals(context.getString(R.string.compose_files_not_yet), scenario.dialogText())
        }
    }

    private fun compose(allowed: Boolean, to: String, granted: Boolean = false): ActivityScenario<ComposeActivity> {
        ComposeActivity.pgpControllerForTest = controllerAnswering(
            """{"hasIdentity":false,"outboundFiles":{"localDomains":["example.test"],"allowed":$allowed,"granted":$granted}}""",
        )
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, to)
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "Plans")
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>hello</p>")
        return ActivityScenario.launch<ComposeActivity>(intent).also { scenario ->
            waitFor("Send to be offered") {
                var ready = false
                scenario.onActivity { ready = it.bodyReadyForTest() && it.sendEnabledForTest() == true }
                ready
            }
        }
    }

    private fun ActivityScenario<ComposeActivity>.attachAndSend() {
        val file = TestForeignAttachmentProvider.zeroesUri(
            InstrumentationRegistry.getInstrumentation().context, "kypost-file-rule.bin", 16,
        )
        onActivity { it.addAttachmentsForTest(listOf(file)) }
        waitFor("the attachment") {
            var held = 0L
            onActivity { held = it.attachmentBytesForTest() }
            held == 16L
        }
        onActivity { it.sendForTest() }
    }

    private fun ActivityScenario<ComposeActivity>.dialogText(): String {
        var text = ""
        waitFor("the dialog") {
            onActivity { activity ->
                val dialog = activity.activeDialogForTest()?.takeIf { it.isShowing }
                text = dialog?.findViewById<TextView>(android.R.id.message)?.text?.toString().orEmpty()
            }
            text.isNotEmpty()
        }
        return text
    }

    private fun controllerAnswering(body: String): ComposePgpController {
        val server = OkHttpClient.Builder().addInterceptor { chain ->
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .body(body.toResponseBody("application/json".toMediaType())).build()
        }.build()
        return ComposePgpController(
            pairingProvider = {
                PairingData(
                    subscriberId = "sub-1", serverUrl = "https://relay.example.com", registrationUrl = "",
                    pairingToken = "", deviceId = "d", deviceSecret = "s", pairedAtEpochMs = 0L,
                )
            },
            bootstrapClient = PgpBootstrapClient(callFactory = server),
            recipientKeyClient = RecipientKeyClient(callFactory = server),
        )
    }

    private fun waitFor(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(50)
        }
    }
}
