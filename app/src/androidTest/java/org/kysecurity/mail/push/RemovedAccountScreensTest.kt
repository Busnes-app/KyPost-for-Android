package org.kysecurity.mail.push

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.Email
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.R
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.pairingAuthHeaders
import org.kysecurity.mail.security.AppRestart
import org.kysecurity.mail.security.DownloadedAttachmentLedger
import org.kysecurity.mail.security.EraseActivity
import org.kysecurity.mail.security.EraseScreen
import org.kysecurity.mail.security.PausedActivity
import org.kysecurity.mail.security.PhoneReset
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
    /** Of the account that is removed. An erase drops the graph, but what was asked before still runs on this one. */
    private lateinit var access: AccountAccess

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
        access = graph.access
    }

    /** Waits for whoever holds the private lock [name], and for all who came before. */
    private suspend fun Any.idle(name: String) =
        (javaClass.getDeclaredField(name).apply { isAccessible = true }.get(this) as Mutex).withLock { }

    @After
    fun clean(): Unit = runBlocking {
        removed = false
        instrumentation.runOnMainSync { live().forEach { it.finish() } }
        SecurityWipe.stepObserverForTest = null
        EraseScreen.reset()
        // In the app the process ends with the erase. Here checks that waited behind it go on, and could start another
        // that deletes the next test's data. So all of them end first, and then an erase that a screen went on with.
        withTimeout(90_000) {
            if (::access.isInitialized) access.idle("rechecks")
            SecurityWipe.idle("wipeGate")
        }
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

    /** The erase screen goes on with one that stopped in the middle. */
    @Test
    fun anErrorOnceTheKeyIsGoneEndsThemToo() = endsTheScreens(failAt = "network") { runCatching { askNow() } }

    /** The phone can't write down that the account is ending: it stays, paused as before, until a later try works. */
    @Test
    fun aFullPhoneKeepsTheAccountPausedAndTryAgainEndsIt() {
        open(InboxActivity::class.java)
        val old = screens()
        SecurityWipe.markAccountLeft(context) // The file exists.
        whileNothingCanBeSaved(context, "org.kysecurity.mail.wipe_state") {
            removed = true
            runBlocking { askNow() }

            assertEquals("device", runBlocking { graph.repository.pairingForAuthenticatedCall() }?.deviceId)
            assertEquals(PauseReason.REVOKED, graph.access.state.value.pause)
            assertFalse("an erase is owed for an account that stays", SecurityWipe.wipeOwed(context))
            waitUntil("the paused screen is open") { screens().any { it is PausedActivity } }
            assertTrue("the inbox shows", old.none { it.window.decorView.visibility == View.VISIBLE })
            // Its own check at the start runs into the same error, and the button works again after it.
            // Listed from its creation on, so for a moment without its button.
            waitUntil("another try is possible") { retry()?.isEnabled == true }
        }
        instrumentation.runOnMainSync { live().filterIsInstance<PausedActivity>().first().findViewById<Button>(R.id.btnPausedRetry).performClick() }

        waitUntil("the account is gone") { runBlocking { PushRuntime.graph(context).repository.pairingForAuthenticatedCall() } == null }
        waitUntil("every screen of the account has ended") { screens().none { it in old && !it.isFinishing } }
    }

    private fun retry() = screens().filterIsInstance<PausedActivity>().first().findViewById<Button?>(R.id.btnPausedRetry)

    /** Nothing in the app could say it later: the screen waits until somebody has read it. */
    @Test
    fun theEraseScreenNamesAnAttachmentThatIsLeftAndWaits() {
        DownloadedAttachmentLedger.record(context, android.net.Uri.parse("content://org.kysecurity.mail.no.such.provider/1"))
        open(InboxActivity::class.java)
        val ended = AtomicBoolean()
        val end = PhoneReset.endProcess
        PhoneReset.endProcess = {
            end(it)
            ended.set(true)
        }
        try {
            removed = true
            val erasing = Thread { runBlocking { askNow() } }.apply { start() }
            waitUntil("the screen says it") {
                var said = false
                instrumentation.runOnMainSync {
                    said = live().filterIsInstance<EraseActivity>().any {
                        val files = it.findViewById<TextView>(R.id.eraseFilesLeft)
                        files.isShown && files.text == context.resources.getQuantityString(R.plurals.erase_files_left, 1, 1) &&
                            it.findViewById<TextView>(R.id.eraseText).text == context.getString(R.string.erase_account_removed)
                    }
                }
                said
            }
            Thread.sleep(6_000) // longer than it stands without a file
            assertFalse("nobody has confirmed it", ended.get())
            removed = false // A check that waits behind this one would erase again.
            instrumentation.runOnMainSync { live().filterIsInstance<EraseActivity>().first().findViewById<Button>(R.id.btnEraseOk).performClick() }
            waitUntil("the app ends") { ended.get() }
            erasing.join(30_000)
        } finally {
            PhoneReset.endProcess = end
            SecurityWipe.acknowledgeStrandedDownloads(context)
            context.deleteSharedPreferences(DownloadedAttachmentLedger.PREFS_NAME)
        }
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
        var closed = false
        var failed = false
        // The first step of the erase: until the mark is written nothing is deleted.
        SecurityWipe.stepObserverForTest = { step ->
            if (step == "outside") {
                waitUntil("only the erase shows") { screens().filterNot { it.isFinishing }.let { it.isNotEmpty() && it.all { a -> a is EraseActivity } } }
                closed = true
            }
            if (step == failAt && !failed) {
                failed = true
                throw IllegalStateException("on purpose")
            }
        }
        asked.clear()
        removed = true
        runBlocking { route() }

        waitUntil("the screens close first") { closed }
        waitUntil("the account is deleted") { runBlocking { PushRuntime.graph(context).repository.pairingForAuthenticatedCall() } == null }
        waitUntil("every screen of the account has ended") { screens().none { it in old && !it.isFinishing } }
        assertEquals(failAt != null, failed)
        waitUntil("nothing is owed") { !SecurityWipe.wipeInterrupted(context) }
    }

    private fun mail() = Email(id = "1", subject = "Subject", sender = "Sender", preview = "Preview", folder = "Test")

    private fun open(screen: Class<*>) {
        context.startActivity(Intent(context, screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        waitUntil("${screen.simpleName} is open") { screens().any { it.javaClass == screen } }
    }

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
