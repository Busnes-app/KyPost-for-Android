package org.kysecurity.mail.ui

import android.view.View
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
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
import org.kysecurity.mail.contacts.RecipientPinRetentionTest
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.OwnAddresses
import org.kysecurity.mail.pgp.DecryptResult
import org.kysecurity.mail.pgp.EnrollmentSession
import org.kysecurity.mail.pgp.PgpBootstrapClient
import org.kysecurity.mail.pgp.PgpDecryptor
import org.kysecurity.mail.pgp.PgpEncryptor
import org.kysecurity.mail.pgp.RawSignature
import org.kysecurity.mail.pgp.RecipientKeyClient
import org.kysecurity.mail.push.PairingData

/** A rotation mid-save must neither drop the relay's answer nor offer Save draft again; a
 *  server-held key saves through the plaintext route. */
@RunWith(AndroidJUnit4::class)
class ComposeDraftSaveRotationTest {

    private val source = FakeMailSource()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /** An enrolled client-custody account; the held key means no unlock prompt. */
    @Before
    fun installClientCustodyAccount() {
        reset()
        MailRuntime.sourceForTest = source
        EnrollmentSession.put(RecipientPinRetentionTest.OWN_SECRET_KEY.toCharArray())
        // The server's key for the account is the one held here, or the save is refused.
        val publicKey = EnrollmentSession.withSigner { it?.let(PgpEncryptor::ownPublicKey) }
        ComposeActivity.pgpControllerForTest = controllerAnswering(
            buildJsonObject {
                put("hasIdentity", true)
                put("protection", "client")
                put("publicKey", publicKey)
                putJsonArray("suggestedUserIDs") { add("me@example.invalid") }
            }.toString(),
        )
    }

    @After
    fun reset() {
        ComposeDraftCache.take()
        ComposeSend.resetForNewSession()
        EnrollmentSession.clear()
        ComposeActivity.pgpControllerForTest = null
        ComposePgpController.resetSessionCache()
        MailRuntime.sourceForTest = null
        MailRuntime.invalidate()
    }

    @Test
    fun aRecreatedComposeAdoptsTheDraftSaveInFlight() {
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, "bob@example.com")
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "Plans")
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>draft</p>")

        ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
            waitFor("Save draft to be offered") {
                var ready = false
                scenario.onActivity { ready = it.saveDraftOfferedForTest() && it.sendEnabledForTest() == true }
                ready
            }
            scenario.onActivity { it.saveDraftForTest() }
            // The relay now holds the save: FakeMailSource waits for an outcome.
            waitFor("the relay to receive the draft") { source.draftSaves.size == 1 }

            scenario.recreate()
            scenario.onActivity {
                assertTrue("the recreated screen lost the save in flight", it.isSendingForTest())
                assertFalse("Save draft was offered again mid-save", it.sendEnabledForTest() == true)
            }

            source.draftSaveOutcomes.add(MailOutcome.Success(Unit))
            waitFor("the saved draft to close the screen") { scenario.state == Lifecycle.State.DESTROYED }
        }
        assertEquals(1, source.draftSaves.size)
        assertNull(ComposeSend.current())
        assertNull(ComposeDraftCache.take())
    }

    /** Picked here, not opened with: after a rotation without a connection only the draft knows. */
    @Test
    fun aPickedMaskedFromStaysUnsignedWhenTheAddressesDoNotLoadAgain() {
        source.own = OwnAddresses(listOf(ME, SHOP), masked = listOf(SHOP))
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, "bob@example.com")
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "Plans")
            .putExtra(ComposeActivity.EXTRA_FROM, ME)
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>draft</p>")

        ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
            fun on(what: String, condition: (ComposeActivity) -> Boolean) = waitFor(what) {
                var met = false
                scenario.onActivity { met = condition(it) }
                met
            }
            on("Sign and the text") { it.signShown() && it.bodyReadyForTest() && it.sendEnabledForTest() == true }
            scenario.onActivity { it.findViewById<View>(R.id.composeFromValue).performClick() }
            on("the address picker") { it.activeDialogForTest()?.isShowing == true }
            scenario.onActivity {
                val list = it.activeDialogForTest()!!.listView
                val at = (0 until list.count).first { i -> list.getItemAtPosition(i) == SHOP }
                list.performItemClick(null, at, list.getItemIdAtPosition(at))
            }
            on("the question about the text") {
                val dialog = it.activeDialogForTest()
                dialog?.isShowing == true &&
                    dialog.findViewById<android.widget.TextView>(android.R.id.message)?.text == it.getString(R.string.compose_from_check_text)
            }
            scenario.onActivity { it.activeDialogForTest()!!.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick() }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            source.ownFails = true
            scenario.recreate()
            on("Save draft to be offered") { it.saveDraftOfferedForTest() && it.sendEnabledForTest() == true }
            scenario.onActivity {
                assertEquals(SHOP, it.findViewById<android.widget.TextView>(R.id.composeFromValue).text.toString())
                assertFalse("Sign is offered for a masked From", it.signShown())
                it.saveDraftForTest()
            }
            waitFor("the relay to receive the draft") { source.draftSaves.size == 1 }
            source.draftSaveOutcomes.add(MailOutcome.Success(Unit))
            waitFor("the saved draft to close the screen") { scenario.state == Lifecycle.State.DESTROYED }
        }
        val saved = source.draftSaves.single().pgpDraft
        val armor = saved.substring(saved.indexOf("-----BEGIN PGP MESSAGE-----"), saved.indexOf("-----END PGP MESSAGE-----")) + "-----END PGP MESSAGE-----\n"
        val opened = PgpDecryptor.decrypt(RecipientPinRetentionTest.OWN_SECRET_KEY.toCharArray(), armor, emptyList()) as DecryptResult.Ok
        assertEquals("signed with the account key", RawSignature.Absent, opened.signature)
    }

    private fun ComposeActivity.signShown() = findViewById<View>(R.id.composeSignChip).isVisible

    /** Owner Q4 A: a server-held key saves through the plaintext draft route, unflagged. */
    @Test
    fun aServerKeyAccountSavesThePlaintextDraftAndLeaves() {
        ComposeActivity.pgpControllerForTest = controllerAnswering(SERVER_BOOTSTRAP)
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, "bob@example.com")
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "Plans")
            .putExtra(ComposeActivity.EXTRA_BODY_HTML, "<p>draft</p>")

        ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
            waitFor("Save draft to be offered") {
                var ready = false
                scenario.onActivity { ready = it.saveDraftOfferedForTest() && it.sendEnabledForTest() == true }
                ready
            }
            scenario.onActivity { it.saveDraftForTest() }
            waitFor("the saved draft to close the screen") { scenario.state == Lifecycle.State.DESTROYED }
        }
        val saved = source.plainDraftSaves.single()
        assertEquals("bob@example.com", saved.to)
        assertEquals("Plans", saved.subject)
        assertFalse(saved.sign || saved.encrypt)
        assertTrue("the encrypted transport was used", source.draftSaves.isEmpty())
    }

    private fun controllerAnswering(body: String): ComposePgpController {
        val bootstrap = OkHttpClient.Builder().addInterceptor { chain ->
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
            bootstrapClient = PgpBootstrapClient(callFactory = bootstrap),
            recipientKeyClient = RecipientKeyClient(callFactory = bootstrap),
            enrollmentProbe = { true },
        )
    }

    private fun waitFor(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            Thread.sleep(50)
        }
    }

    private companion object {
        const val ME = "me@example.invalid"
        const val SHOP = "shop@example.invalid"
        const val SERVER_BOOTSTRAP =
            """{"hasIdentity":true,"protection":"server","suggestedUserIDs":["me@example.invalid"]}"""
    }
}
