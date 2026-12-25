package org.kysecurity.mail.ui

import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ComposeSend
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.ComposePgpController
import org.kysecurity.mail.pgp.PgpComposeState
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** A send that got no answer may have gone: the screen says so, and asks before it sends once more. */
@RunWith(AndroidJUnit4::class)
class ComposeUnansweredSendTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    @After
    fun reset() {
        ComposeDraftCache.take()
        ComposeSend.resetForNewSession()
        MailRuntime.invalidate()
        ComposePgpController.resetSessionCache()
    }

    @Test
    fun theNextSendAsksFirstAlsoAfterTheScreenWasRebuilt() {
        val intent = ComposeActivity.internalIntent(context)
            .putExtra(ComposeActivity.EXTRA_TO, "alice@example.com")
            .putExtra(ComposeActivity.EXTRA_SUBJECT, "Numbers")
            .putExtra(ComposeActivity.EXTRA_BODY, "hello")
        val release = CountDownLatch(1)
        ActivityScenario.launch<ComposeActivity>(intent).afterSplash().use { scenario ->
            ComposeSend.start<MailSendOutcome>(
                CoroutineScope(Dispatchers.IO), MailDraft(to = "alice@example.com", subject = "Numbers", body = "hello"), ProcessState.generation(),
            ) { _, _ ->
                release.await(10, TimeUnit.SECONDS)
                MailOutcome.SendUnanswered(held = false)
            }
            scenario.recreate() // The new screen takes over the send and its answer.
            release.countDown()
            val told = scenario.dialogOtherThan(null)
            assertEquals(context.getString(R.string.compose_unanswered_body), told.text())

            scenario.recreate()
            val sends = AtomicInteger()
            scenario.onActivity {
                it.bodyEmptyForTest = false
                it.applyPgpComposeStateForTest(PgpComposeState(canEncrypt = false, canSign = false, handoffToWebmail = false))
                it.sendObserverForTest = { sends.incrementAndGet() }
                it.sendForTest()
            }
            val asked = scenario.dialogOtherThan(told)
            assertEquals(context.getString(R.string.compose_unanswered_body), asked.text())
            assertEquals("sent without asking", 0, sends.get())

            scenario.onActivity { asked.getButton(AlertDialog.BUTTON_POSITIVE).performClick() }
            waitUntil { sends.get() == 1 }
        }
    }

    private fun AlertDialog.text() = findViewById<TextView>(android.R.id.message)?.text?.toString()

    private fun ActivityScenario<ComposeActivity>.dialogOtherThan(old: AlertDialog?): AlertDialog {
        var found: AlertDialog? = null
        waitUntil {
            onActivity { found = it.activeDialogForTest()?.takeIf { dialog -> dialog !== old && dialog.isShowing } }
            found != null
        }
        return found!!
    }

    private fun waitUntil(done: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (!done()) {
            check(System.currentTimeMillis() < deadline) { "never happened" }
            Thread.sleep(50)
        }
    }
}
