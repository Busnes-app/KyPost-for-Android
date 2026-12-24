package org.kysecurity.mail.push

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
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
import org.kysecurity.mail.Email
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.R
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.security.AppRestart
import org.kysecurity.mail.security.PausedActivity
import org.kysecurity.mail.security.RemovedAccountCover
import org.kysecurity.mail.security.SecurityWipe

/** The server removed this phone while its mail is on the screen: every way the app learns it ends the screens. */
@RunWith(AndroidJUnit4::class)
class RemovedAccountScreensTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val notifications = context.getSystemService(NotificationManager::class.java)
    private val asked = CopyOnWriteArrayList<String>()
    /** Until then the app's own questions at the start get no clear answer. */
    @Volatile private var removed = false
    private val graph get() = PushRuntime.graph(context)

    private val pairing = PairingData(
        subscriberId = "sub", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
        pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    @Before
    fun start(): Unit = runBlocking {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        SecurityWipe.startupVerdict.await()
        ChannelTeardown.forTest = { true }
        // Judged by AccountAccess like every real client.
        PushRuntime.callFactoryForTest = OkHttpClient.Builder().addInterceptor { graph.access.intercept(it) }.addInterceptor { chain ->
            asked += chain.request().url.encodedPath
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(if (removed) 401 else 503).message("no")
                .body("""{"code":"device_revoked"}""".toResponseBody("application/json".toMediaType())).build()
        }.build()
        AppRestart.invalidateGraphs() // the pull starts over too
        graph.repository.savePairing(pairing)
    }

    @After
    fun clean(): Unit = runBlocking {
        instrumentation.runOnMainSync { live().forEach { it.finish() } }
        RemovedAccountCover.lift()
        graph.repository.purgeStepObserverForTest = null
        graph.repository.clearPairing(routesDealtWith = true)
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE).edit().clear().commit()
        notifications.cancelAll()
        PushRuntime.callFactoryForTest = null
        ChannelTeardown.forTest = null
        PushRuntime.invalidate()
        ComposeDraftCache.take() // resetAll seals it; later classes need it open.
    }

    @Test
    fun theAppsOwnQuestionEndsThem() = endsTheScreens { askNow() }

    private suspend fun askNow() {
        // Opening the screens may have asked a moment ago, and then this would wait its time.
        AccountAccess::class.java.getDeclaredField("askedAtMs").apply { isAccessible = true }.set(graph.access, null)
        graph.access.recheckOnReturn()
    }

    @Test
    fun aRefusedPullEndsThem() = endsTheScreens { graph.pullCoordinator.pullOnce(evenIfHealthy = true) }

    @Test
    fun aRefusedAddressBookEndsThem() = endsTheScreens {
        val request = okhttp3.Request.Builder().url("https://127.0.0.1:1/api/contacts/book").pairingAuthHeaders("device", "secret").build()
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            requireNotNull(PushRuntime.callFactoryForTest).newCall(request).execute().use { assertEquals(401, it.code) }
        }
    }

    /** The pairing takes its pause with it, so nothing but the cover hides the old mail by then. */
    @Test
    fun anErrorOnceThePairingIsGoneEndsThemToo() = endsTheScreens(failAt = "pairingGone") { askNow() }

    /** Nothing is removed yet: the account stays, paused as before and not stuck, until a later try works. */
    @Test
    fun anErrorBeforeAnythingIsRemovedLeavesTheAccountPausedAndTryAgainEndsIt() {
        open(InboxActivity::class.java)
        val old = screens()
        var failures = 0
        var broken = true
        graph.repository.purgeStepObserverForTest = { step ->
            if (step == "leaving" && broken) {
                failures++
                throw IllegalStateException("the disk is away")
            }
        }
        removed = true
        runBlocking { askNow() }

        assertTrue(failures > 0)
        assertEquals("device", runBlocking { graph.repository.pairingForAuthenticatedCall() }?.deviceId)
        assertEquals(PauseReason.REVOKED, graph.access.state.value.pause)
        waitUntil("the paused screen is open") { screens().any { it is PausedActivity } }
        waitUntil("the cover is lifted") { !RemovedAccountCover.state.value.covering }
        assertTrue("the inbox shows", old.none { it.window.decorView.visibility == android.view.View.VISIBLE })
        assertNull(notice())

        val retry = { screens().filterIsInstance<PausedActivity>().first().findViewById<android.widget.Button>(R.id.btnPausedRetry) }
        // Its own check at the start runs into the same error, and the button works again after it.
        waitUntil("another try is possible") { retry().isEnabled }
        broken = false
        instrumentation.runOnMainSync { live().filterIsInstance<PausedActivity>().first().findViewById<android.widget.Button>(R.id.btnPausedRetry).performClick() }

        waitUntil("the account is gone") { runBlocking { PushRuntime.graph(context).repository.pairingForAuthenticatedCall() } == null }
        waitUntil("every screen of the account has ended") { screens().none { it in old && !it.isFinishing } }
        waitUntil("the notice is there") { notice() != null }
        assertFalse(RemovedAccountCover.state.value.covering)
    }

    @Test
    fun theNoticeEndsBeforeTheNextPairing(): Unit = runBlocking {
        for (allDeleted in listOf(true, false)) {
            PushNotificationDispatcher.showAccountRemoved(context, allDeleted)
            val text = context.getString(if (allDeleted) R.string.account_removed_text else R.string.account_removed_text_incomplete)
            waitUntil("the notice is there") { notice()?.extras?.getCharSequence("android.text")?.toString() == text }
        }
        graph.repository.savePairing(pairing.copy(deviceId = "device-2"))
        waitUntil("the notice is gone") { notice() == null }
    }

    private fun endsTheScreens(failAt: String? = null, route: suspend () -> Unit) {
        open(InboxActivity::class.java)
        val inbox = screens().filterIsInstance<InboxActivity>().single()
        instrumentation.runOnMainSync {
            inbox.setFolderForTest("Test", "All")
            inbox.applyRefreshedEmails("Test", listOf(mail()), isFinal = true, errorMessage = null)
            inbox.startActivity(Intent(inbox, ContactsListActivity::class.java))
        }
        waitUntil("the contacts are open") { screens().any { it is ContactsListActivity } }
        open(ComposeActivity::class.java)

        val old = screens()
        // Covered from before the deletion begins until they close; a pause alone would end with the pairing.
        val uncovered = CopyOnWriteArrayList<String>()
        var deleting = false
        var failed = false
        graph.repository.purgeStepObserverForTest = { step ->
            if (step == "database") {
                if (!RemovedAccountCover.state.value.covering) uncovered += step
                deleting = true
            }
            if (step == failAt && !failed) {
                failed = true
                throw IllegalStateException("on purpose")
            }
        }
        asked.clear()
        removed = true
        runBlocking { route() }

        waitUntil("the account is deleted") { deleting }
        assertEquals("shown while the account is deleted", emptyList<String>(), uncovered)
        waitUntil("every screen of the account has ended") { screens().none { it in old && !it.isFinishing } }
        assertNull(runBlocking { graph.repository.pairingForAuthenticatedCall() })
        waitUntil("the notice is there") { notice() != null }
        assertEquals(failAt != null, failed)
        if (failAt == null) assertFalse(SecurityWipe.wipeInterrupted(context))
        assertFalse(RemovedAccountCover.state.value.covering)
        waitUntil("the start screen is open") { screens().any { it !in old && !it.isFinishing } }
        // An error ends in a full wipe. In a running app Android may put the empty web view folder back; the next start removes it.
        if (SecurityWipe.wipeInterrupted(context)) {
            val atTheNextStart = runBlocking { SecurityWipe.enforceTripwire(context) }
            assertTrue("$atTheNextStart", atTheNextStart is org.kysecurity.mail.security.WipeResult.Complete)
        }
        assertFalse(SecurityWipe.wipeInterrupted(context))
    }

    private fun mail() = Email(id = "1", subject = "Subject", sender = "Sender", preview = "Preview", folder = "Test")

    private fun open(screen: Class<*>) {
        context.startActivity(Intent(context, screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        waitUntil("${screen.simpleName} is open") { screens().any { it.javaClass == screen } }
    }

    private fun notice() = notifications.activeNotifications.firstOrNull { it.id == PushNotificationDispatcher.ACCOUNT_REMOVED_ID }?.notification

    /** On the main thread. */
    private fun live() = Stage.entries.filter { it != Stage.DESTROYED && it != Stage.PRE_ON_CREATE }
        .flatMap { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(it) }

    private fun screens(): List<android.app.Activity> {
        var found = emptyList<android.app.Activity>()
        instrumentation.runOnMainSync { found = live() }
        return found
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(150) {
            if (done()) return
            Thread.sleep(100)
        }
        error("$what: never happened. Open: ${screens()}, asked: $asked")
    }
}
