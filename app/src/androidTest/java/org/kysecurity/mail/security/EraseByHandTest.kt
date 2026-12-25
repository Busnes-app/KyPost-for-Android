package org.kysecurity.mail.security

import android.Manifest
import android.app.Activity
import android.content.ContentProviderOperation
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.ContactsContract
import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.MailBackgroundExecutor
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.contacts.device.DeviceContactAccountManager
import org.kysecurity.mail.contacts.device.PhoneBook
import org.kysecurity.mail.data.DATABASE_NAME
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.push.PushPairingActivity

/** What happens when Android doesn't reset the app, or something outside it doesn't answer. */
@RunWith(AndroidJUnit4::class)
class EraseByHandTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val state get() = context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE)
    private val end = PhoneReset.endProcess

    @Before
    fun theAppHasStarted() {
        runBlocking { SecurityWipe.startupVerdict.await() }
        nothingIsOwed()
    }

    @After
    fun nothingIsOwed() {
        SecurityWipe.stepObserverForTest = null
        PhoneReset.endProcess = end
        closeEveryScreen()
        context.deleteSharedPreferences(DownloadedAttachmentLedger.PREFS_NAME)
        state.edit().clear().commit()
    }

    /** After Android's reset this app has no permission for them any more. */
    @Test
    fun theContactsGoAlsoWhenTheirAccountStays() {
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.READ_CONTACTS)
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.WRITE_CONTACTS)
        val accounts = DeviceContactAccountManager(context)
        assertTrue(runBlocking { accounts.ensureAccount(ProcessState.generation()) })
        try {
            context.contentResolver.applyBatch(
                ContactsContract.AUTHORITY,
                arrayListOf(
                    ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, DeviceContactAccount.ACCOUNT_TYPE)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, DeviceContactAccount.ACCOUNT_NAME)
                        .withValue(ContactsContract.RawContacts.SOURCE_ID, "u").build(),
                ),
            )
            assertEquals("no contact is there, so this proves nothing", 1, phoneContacts())

            val said = runCatching {
                SecurityWipe.removePhoneContacts(context, mark = { error("on purpose") }, remove = { false })
            }.exceptionOrNull()

            assertTrue("$said", said is IllegalStateException)
            assertTrue(accounts.accountExists())
            assertEquals(0, phoneContacts())
        } finally {
            accounts.removeAccountBlocking()
        }
    }

    private fun phoneContacts(): Int = context.contentResolver.query(
        ContactsContract.RawContacts.CONTENT_URI, arrayOf("_id"),
        "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?", arrayOf(DeviceContactAccount.ACCOUNT_TYPE), null,
    )!!.use { it.count }

    @Test
    fun aCheckThatFailsAtTheStartOpensNoScreen() {
        val said = runBlocking { runCatching { SecurityWipe.enforceTripwire(context) { error("on purpose") } } }
        assertTrue(said.isFailure)
        try {
            ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
                screen.onActivity { assertNull("the screen was built", it.findViewById<View>(R.id.pushPairingRoot)) }
            }
        } finally {
            runBlocking { assertNull(SecurityWipe.enforceTripwire(context)) }
        }
        assertFalse(SecurityWipe.lockStoreUnreadable)
    }

    /** A call into another app that never comes back holds the lock for good. */
    @Test
    fun aCallThatIsStuckOutsideStopsNothing() {
        DataRuntime.graph(context).database.openHelper.writableDatabase
        val held = CountDownLatch(2)
        val release = CountDownLatch(1)
        val stuck = listOf(
            thread { PhoneBook.clear { held.countDown(); release.await() } },
            thread { DownloadedAttachmentLedger.inTurn { held.countDown(); release.await() } },
        )
        try {
            held.await()
            val result = AtomicReference<WipeResult>()
            thread { runBlocking { result.set(SecurityWipe.wipeAndResetApp(context, screensMayBeOpen = false)) } }
            waitUntil("the wipe ends") { result.get() != null }

            assertEquals(listOf("phoneContacts"), (result.get() as? WipeResult.Incomplete)?.failedSteps)
            assertFalse(context.getDatabasePath(DATABASE_NAME).exists())
            assertFalse(masterKeyExists())
            assertTrue("the next start has to try again", SecurityWipe.wipeInterrupted(context))
        } finally {
            release.countDown()
            stuck.forEach { it.join() }
        }
    }

    private fun masterKeyExists() = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        .containsAlias(ENCRYPTED_PREFS_MASTER_KEY_ALIAS)

    /** Erased, read, the mark, the end of the process: nothing else runs in between. */
    @Test
    fun theMarkStaysUntilTheScreenHasBeenRead() {
        DataRuntime.graph(context).database.openHelper.writableDatabase
        DownloadedAttachmentLedger.record(context, Uri.parse("content://org.kysecurity.mail.no.such.provider/1"))
        val markAtTheEnd = AtomicReference<Boolean>()
        PhoneReset.endProcess = {
            markAtTheEnd.set(SecurityWipe.wipeOwed(context))
            end(it)
        }
        val outside = CountDownLatch(1)
        SecurityWipe.stepObserverForTest = {
            when (it) {
                "outside" -> outside.await()
                "reset" -> EraseScreen.confirmed.value = false // It has just been read; the wipe by hand asks again.
            }
        }
        thread { runBlocking { SecurityWipe.wipeAndResetApp(context) } }
        waitUntil("it has begun") { SecurityWipe.wipeOwed(context) }
        EraseScreen.open(context)
        waitUntil("the screen is there") { EraseScreen.inFront.value != null }
        outside.countDown()
        waitUntil("the file is named") { EraseScreen.filesLeft.value == 1 }
        EraseScreen.confirmed.value = true

        waitUntil("everything is erased") { SecurityWipe.strandedDownloadsPending(context) == 1 }
        Thread.sleep(5_000) // The rest of the wipe, and longer than the screen stands without a file.
        assertFalse(context.getDatabasePath(DATABASE_NAME).exists())
        assertNull("nobody has confirmed it", markAtTheEnd.get())
        assertTrue("the mark is gone too early", SecurityWipe.wipeOwed(context))
        val ran = AtomicBoolean()
        MailBackgroundExecutor.submit { ran.set(true) }
        Thread.sleep(500)
        assertFalse("mail work goes on", ran.get())

        EraseScreen.confirmed.value = true
        waitUntil("the process ends") { markAtTheEnd.get() != null }
        assertEquals(false, markAtTheEnd.get())
    }

    /** The one that is replaced closes, and that is not somebody who has read it. */
    @Test
    fun aSecondEraseScreenDoesNotEndTheFirst() {
        val outside = CountDownLatch(1)
        SecurityWipe.stepObserverForTest = { if (it == "outside") outside.await() }
        val erasing = thread { runBlocking { SecurityWipe.wipeAndResetApp(context) } }
        try {
            waitUntil("it has begun") { SecurityWipe.wipeOwed(context) }
            EraseScreen.open(context)
            waitUntil("the first is there") { EraseScreen.inFront.value != null }
            val first = EraseScreen.inFront.value
            EraseScreen.open(context)
            waitUntil("only the second is there") { open().let { it.size == 1 && it.single() !== first } }
            Thread.sleep(1_000) // The first one's onStop.
            val second = open().single()
            assertSame(second, EraseScreen.inFront.value)

            runBlocking { EraseScreen.replaceScreens(context) }
            Thread.sleep(1_000)
            assertEquals("another one was opened", listOf(second), open())

            EraseScreen.say(WipeResult.Incomplete(listOf("database"), willRetry = true))
            waitUntil("it says that it did not finish") {
                var said = false
                instrumentation.runOnMainSync {
                    said = second.findViewById<TextView>(R.id.eraseText).text == context.getString(R.string.erase_incomplete) &&
                        second.findViewById<View>(R.id.btnEraseOk).isShown
                }
                said
            }
        } finally {
            EraseScreen.confirmed.value = true
            outside.countDown()
            erasing.join(60_000)
        }
    }

    private fun live(): List<Activity> = Stage.entries.filter { it != Stage.DESTROYED && it != Stage.PRE_ON_CREATE }
        .flatMap { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(it) }

    private fun open(): List<Activity> {
        var found = emptyList<Activity>()
        instrumentation.runOnMainSync { found = live().filterNot { it.isFinishing } }
        return found
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(300) {
            if (done()) return
            Thread.sleep(100)
        }
        error("$what: never happened. Open: ${open()}")
    }
}
