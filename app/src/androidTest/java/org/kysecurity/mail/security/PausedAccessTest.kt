package org.kysecurity.mail.security

import android.app.Activity
import android.app.AlertDialog
import android.view.View
import android.widget.ListView
import android.widget.TextView
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
import org.kysecurity.mail.R
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.push.AccessState
import org.kysecurity.mail.push.AccountAccess
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PauseReason
import org.kysecurity.mail.push.PhoneTime
import org.kysecurity.mail.push.PushNotificationDispatcher
import org.kysecurity.mail.push.PushPairingActivity
import org.kysecurity.mail.push.PushPayload
import org.kysecurity.mail.push.PushRuntime

/** Pausing hides a screen without ending it, and shows it again as it was. */
@RunWith(AndroidJUnit4::class)
class PausedAccessTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val store get() = PushRuntime.graph(context).securePairingStore

    @Before
    fun ready() {
        runBlocking { withTimeout(30_000) { SecurityWipe.startupVerdict.await() } }
        store.saveAccess(AccessState())
    }

    @After
    fun resume() = runBlocking {
        serverAnswers.countDown()
        if (PushRuntime.callFactoryForTest != null) {
            PushRuntime.callFactoryForTest = null
            AppRestart.invalidateGraphs()
        }
        store.saveAccess(AccessState())
        PushNotificationDispatcher.cancelMail(context)
        store.clearPairing()
        PushRuntime.graph(context).repository.clearStoredHistory()
    }

    /** No secret, so nothing is asked of the real server. */
    private fun pairedWithTheHostedServer(secret: String? = null) = runBlocking {
        store.saveAccess(AccessState(PhoneTime.now(context)))
        store.savePairing(
            PairingData(
                subscriberId = "sub-1",
                serverUrl = "https://mail.krotri.app",
                registrationUrl = "https://mail.krotri.app/api/notifications/native/register",
                pairingToken = "token",
                deviceId = "device-1",
                deviceSecret = secret,
                pairedAtEpochMs = 1L,
            ),
            gateEnabled = false,
        )
    }

    @Test
    fun aHostedAccountUnconfirmedForADayOpensLocked() {
        pairedWithTheHostedServer()
        val now = PhoneTime.now(context)
        store.saveAccess(AccessState(now.copy(elapsedMs = now.elapsedMs - 25 * 60 * 60 * 1000L)))

        ActivityScenario.launch(ComposeActivity::class.java).use {
            waitFor { resumed() is PausedActivity }
            val cover = resumed()!!
            onMain {
                assertEquals(
                    context.getString(R.string.access_paused_outage),
                    cover.findViewById<TextView>(R.id.pausedMessage).text.toString(),
                )
            }
        }
    }

    private val serverAnswers = CountDownLatch(1)

    /** Last confirmed six minutes ago and just opened, with a server that answers once [serverAnswers] is down. */
    private fun returnsAfterSixMinutes(coverMs: Long): AccountAccess {
        PushRuntime.callFactoryForTest = OkHttpClient.Builder().addInterceptor { chain ->
            serverAnswers.await(60, TimeUnit.SECONDS)
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(401).message("no")
                .body("""{"code":"session_expired"}""".toResponseBody("application/json".toMediaType())).build()
        }.build()
        AppRestart.invalidateGraphs()
        pairedWithTheHostedServer(secret = "secret")
        val now = PhoneTime.now(context)
        store.saveAccess(AccessState(now.copy(elapsedMs = now.elapsedMs - 6 * 60 * 1000L)))
        return PushRuntime.graph(context).access.apply {
            returnCoverMs = coverMs
            onLeft()
        }
    }

    private fun Activity.contentVisibility() = findViewById<View>(android.R.id.content).visibility

    @Test
    fun aReturnShowsNoMailBeforeTheServerAnswers() {
        val access = returnsAfterSixMinutes(coverMs = 60_000)
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var screen: Activity
            scenario.onActivity { screen = it }
            val asking = CoroutineScope(Dispatchers.IO).launch { access.recheckOnReturn() }
            waitFor { resumed() === screen }
            onMain { assertEquals(View.INVISIBLE, screen.contentVisibility()) }

            serverAnswers.countDown()
            waitFor { resumed() is PausedActivity }
            onMain { assertEquals("covered before it was uncovered", View.INVISIBLE, screen.window.decorView.visibility) }
            runBlocking { asking.join() }
        }
    }

    @Test
    fun aReturnWithoutAnAnswerShowsTheMailAgain() {
        returnsAfterSixMinutes(coverMs = 500)
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var screen: Activity
            scenario.onActivity { screen = it }
            waitFor { resumed() === screen }
            waitFor {
                var shown = false
                onMain { shown = screen.contentVisibility() == View.VISIBLE }
                shown
            }
            onMain { assertEquals(View.VISIBLE, screen.window.decorView.visibility) }
            assertEquals(null, store.access.value.pause)
        }
    }

    @Test
    fun anOpenDialogIsHiddenWithItsScreenAndComesBack() {
        val access = returnsAfterSixMinutes(coverMs = 100)
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var screen: Activity
            lateinit var dialog: AlertDialog
            scenario.onActivity {
                screen = it
                dialog = AlertDialog.Builder(it).setMessage("jane@example.org").show()
            }
            fun dialogShown(): Boolean {
                var shown = false
                onMain { shown = dialog.window!!.decorView.isShown }
                return shown
            }
            waitFor { dialogShown() }

            scenario.moveToState(Lifecycle.State.CREATED)
            access.returnCoverMs = 5_000
            access.onLeft()
            scenario.moveToState(Lifecycle.State.RESUMED)
            assertFalse("shown before the server answered", dialogShown())
            waitFor { dialogShown() }

            scenario.moveToState(Lifecycle.State.CREATED)
            access.returnCoverMs = 60_000
            access.onLeft()
            val asking = CoroutineScope(Dispatchers.IO).launch { access.recheckOnReturn() }
            scenario.moveToState(Lifecycle.State.RESUMED)
            serverAnswers.countDown()
            waitFor { resumed() is PausedActivity }
            assertFalse("shown behind the paused screen", dialogShown())
            runBlocking { asking.join() }
            onMain { dialog.dismiss() }
        }
    }

    /** Nothing is asked and nothing is touched: the screen itself notices that the day is over. */
    @Test
    fun anOpenScreenIsCoveredWhenTheDayIsOverWithoutAConnection() {
        pairedWithTheHostedServer()
        val left = 6_000L
        val now = PhoneTime.now(context)
        val confirmed = now.copy(elapsedMs = now.elapsedMs - AccountAccess.OUTAGE_LIMIT_MS + left)
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var screen: Activity
            scenario.onActivity { screen = it }
            waitFor { resumed() === screen }
            // Open since before, and confirmed for the last time almost a day ago.
            store.saveAccess(AccessState(confirmed))
            onMain { assertEquals(View.VISIBLE, screen.window.decorView.visibility) }

            waitFor { resumed() is PausedActivity }

            assertTrue("covered too early", PhoneTime.now(context).elapsedMs >= now.elapsedMs + left)
            onMain { assertEquals(View.INVISIBLE, screen.window.decorView.visibility) }
            assertEquals(PauseReason.OUTAGE, store.access.value.pause)
        }
    }

    @Test
    fun thePairingScreenHidesItsMailWhenAPauseBegins() {
        allowNotifications()
        pairedWithTheHostedServer()
        runBlocking { PushRuntime.graph(context).repository.appendPayload(
                PushPayload("m-1", "Jane", "Quarterly numbers", emptyList(), 1L),
            ) }

        ActivityScenario.launch(PushPairingActivity::class.java).afterSplash().use { scenario ->
            fun subjectShown(): Boolean {
                var shown = false
                scenario.onActivity {
                    val latest = it.findViewById<TextView>(R.id.pushPairingLatestSubject).text.contains("Quarterly numbers")
                    val listed = it.findViewById<ListView>(R.id.pushPairingHistoryList).adapter.count > 0
                    assertEquals("preview and list change together", latest, listed)
                    shown = latest
                }
                return shown
            }
            waitFor { subjectShown() }
            store.saveAccess(AccessState(pause = PauseReason.SIGN_IN))
            waitFor { !subjectShown() }
            store.saveAccess(AccessState(PhoneTime.now(context)))
            waitFor { subjectShown() }
        }
    }

    @Test
    fun mailPostedJustBeforeAPauseIsWithdrawn() {
        allowNotifications()
        val manager = context.getSystemService(android.app.NotificationManager::class.java)
        fun shown() = manager.activeNotifications.map { it.notification.extras.getCharSequence("android.title").toString() }
        fun post(id: String) = PushNotificationDispatcher.show(context, PushPayload(id, "Jane", "Quarterly numbers", emptyList(), 1L), org.kysecurity.mail.ProcessState.generation())
        pairedWithTheHostedServer()
        post("m-0")
        waitFor { shown().any { "Jane" in it } }

        repeat(5) { post("m-${it + 1}") }
        val now = PhoneTime.now(context)
        store.saveAccess(AccessState(now.copy(elapsedMs = now.elapsedMs - 25 * 60 * 60 * 1000L)))
        assertTrue(PushRuntime.graph(context).access.isPaused)
        waitFor { shown().isEmpty() }
        // Long enough for a row that was still on its way.
        Thread.sleep(1_000)
        assertEquals(emptyList<String>(), shown())

        post("m-9")
        waitFor { shown().isNotEmpty() }
        assertEquals("only that something came", listOf(context.getString(R.string.app_name)), shown())
    }

    @Test
    fun anOpenScreenIsCoveredThenShownAgain() {
        ActivityScenario.launch(ComposeActivity::class.java).use { scenario ->
            lateinit var original: Activity
            scenario.onActivity { original = it }

            store.saveAccess(AccessState(pause = PauseReason.OUTAGE))
            waitFor { resumed() is PausedActivity }
            onMain {
                assertEquals(View.INVISIBLE, original.window.decorView.visibility)
                assertTrue("the draft must survive", !original.isFinishing)
            }

            // Left without the pause having ended: the cover must come back, not a blank screen.
            val left = resumed()
            onMain { left?.finish() }
            waitFor { resumed().let { it is PausedActivity && it !== left } }

            store.saveAccess(AccessState())
            waitFor { resumed() === original }
            onMain { assertEquals(View.VISIBLE, original.window.decorView.visibility) }
        }
    }

    private fun allowNotifications() {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation
                .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun resumed(): Activity? {
        var found: Activity? = null
        onMain { found = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).firstOrNull() }
        return found
    }

    private fun onMain(block: () -> Unit) = InstrumentationRegistry.getInstrumentation().runOnMainSync(block)

    private fun waitFor(condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 15_000
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "Still showing ${resumed()}" }
            Thread.sleep(100)
        }
    }
}
