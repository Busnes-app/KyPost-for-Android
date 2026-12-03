package org.kysecurity.mail.contacts.device

import android.Manifest
import android.accounts.AccountAuthenticatorResponse
import android.accounts.AccountManager
import android.content.Intent
import android.content.DialogInterface
import android.os.Binder
import android.os.Parcel
import android.provider.ContactsContract
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.contacts.ContactsRuntime
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** An "Add account" request, from Settings or any app that asks AccountManager, never turns device
 *  sync on by itself: even with contacts permission already granted, nothing reaches the shared
 *  contacts provider until the user confirms on screen. */
@RunWith(AndroidJUnit4::class)
class AccountSetupConsentTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val settings = DeviceContactSyncSettings(context)
    private val accounts = DeviceContactAccountManager(context)

    @Before
    fun setUp() {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        automation.grantRuntimePermission(context.packageName, Manifest.permission.READ_CONTACTS)
        automation.grantRuntimePermission(context.packageName, Manifest.permission.WRITE_CONTACTS)
        settings.setEnabled(false)
        accounts.removeAccountBlocking()
        pairForSyncTest(context)
    }

    @After
    fun tearDown() {
        PendingAccountSetup.cancel()
        unpairAfterSyncTest(context)
        settings.setEnabled(false)
        DeviceContactSyncScheduler.cancelPeriodic(context)
        DeviceContactPurge.deleteSyncedRows(context)
        accounts.removeAccountBlocking()
        DeviceContactsRuntime.invalidate()
        ContactsRuntime.invalidate()
    }

    private fun ownRawContacts(): Int = context.contentResolver.query(
        ContactsContract.RawContacts.CONTENT_URI,
        arrayOf(ContactsContract.RawContacts._ID),
        "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?",
        arrayOf(DeviceContactAccount.ACCOUNT_TYPE),
        null,
    )?.use { it.count } ?: 0

    @Test
    fun setupWaitsForAnExplicitEnable() {
        val added = CountDownLatch(1)
        val intent = ContactsListActivity.setupIntent(context, PendingAccountSetup.hold(onAdded = { added.countDown() }, onCancelled = {}))

        ActivityScenario.launch<ContactsListActivity>(intent).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            assertFalse("setup must not answer before the user confirms", added.await(3, TimeUnit.SECONDS))
            assertFalse(settings.isEnabled())
            assertFalse(accounts.accountExists())
            assertEquals(0, ownRawContacts())

            scenario.onActivity { activity ->
                val dialog = activity.consentDialog
                assertNotNull("setup must ask before enabling", dialog)
                dialog!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }

            assertTrue("confirming answers the request with the account", added.await(15, TimeUnit.SECONDS))
            assertTrue(settings.isEnabled())
            assertTrue(accounts.accountExists())
        }
    }

    /** Sync switched on but the account removed in Settings: setup must not report an account
     *  that does not exist. */
    @Test
    fun setupAnswersOnlyOnceTheAccountExists() {
        settings.setEnabled(true)
        settings.recordConsent(kotlinx.coroutines.runBlocking { ContactsRuntime.graph(context).repository.destination()!! })
        var existedWhenAnswered: Boolean? = null
        val added = CountDownLatch(1)
        val intent = ContactsListActivity.setupIntent(context, PendingAccountSetup.hold(onAdded = { existedWhenAnswered = accounts.accountExists(); added.countDown() }, onCancelled = {}))

        ActivityScenario.launch<ContactsListActivity>(intent).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { activity -> activity.consentDialog?.getButton(DialogInterface.BUTTON_POSITIVE)?.performClick() }

            assertTrue(added.await(15, TimeUnit.SECONDS))
            assertEquals(true, existedWhenAnswered)
        }
    }

    /** A recreated screen (rotation, or the startup check's recreate) picks setup up again. */
    @Test
    fun setupSurvivesRecreation() {
        val added = CountDownLatch(1)
        val intent = ContactsListActivity.setupIntent(context, PendingAccountSetup.hold(onAdded = { added.countDown() }, onCancelled = {}))

        ActivityScenario.launch<ContactsListActivity>(intent).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.recreate()
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            assertTrue("the request is still waiting", PendingAccountSetup.pendingToken != null)

            scenario.onActivity { activity ->
                val dialog = activity.consentDialog
                assertNotNull("the recreated screen asks again", dialog)
                dialog!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }

            assertTrue(added.await(15, TimeUnit.SECONDS))
        }
    }

    @Test
    fun decliningAnswersTheCallerWithACancel() {
        val cancelled = CountDownLatch(1)
        val intent = ContactsListActivity.setupIntent(context, PendingAccountSetup.hold(onAdded = {}, onCancelled = { cancelled.countDown() }))

        ActivityScenario.launch<ContactsListActivity>(intent).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { activity ->
                activity.consentDialog!!.getButton(DialogInterface.BUTTON_NEGATIVE).performClick()
            }

            assertTrue(cancelled.await(10, TimeUnit.SECONDS))
            assertFalse(settings.isEnabled())
            assertFalse(accounts.accountExists())
        }
    }

    /** The menu toggle shows the disclosure, naming the server, first; Not now enables nothing,
     *  Agree enables. */
    @Test
    fun theMenuToggle_disclosesTheUploadBeforeEnabling() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        ActivityScenario.launch(ContactsListActivity::class.java).use { scenario ->
            instrumentation.waitForIdleSync()
            // The screen's own menu, selected as a tap would; the custom top bar has no panel to drive.
            fun toggle(activity: ContactsListActivity) {
                val menu = android.widget.PopupMenu(activity, activity.window.decorView).menu
                activity.onCreateOptionsMenu(menu)
                activity.onPrepareOptionsMenu(menu)
                activity.onOptionsItemSelected(menu.findItem(ContactsListActivity.MENU_DEVICE_SYNC))
            }

            scenario.onActivity {
                toggle(it)
                val dialog = it.consentDialog
                assertNotNull("the toggle must disclose before enabling", dialog)
                val message = dialog!!.findViewById<android.widget.TextView>(android.R.id.message)!!.text.toString()
                assertTrue(message, "upload them to your ${org.kysecurity.mail.BuildConfig.BRAND_NAME} server at $TEST_SYNC_SERVER" in message)
                dialog.getButton(DialogInterface.BUTTON_NEGATIVE).performClick()
            }
            instrumentation.waitForIdleSync()
            assertFalse("Not now enables nothing", settings.isEnabled())

            scenario.onActivity {
                toggle(it)
                it.consentDialog!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }
            val deadline = System.currentTimeMillis() + 15_000
            while (!settings.isEnabled() && System.currentTimeMillis() < deadline) android.os.SystemClock.sleep(50)
            assertTrue("Agree enables", settings.isEnabled())
        }
    }

    /** Records what the authenticator answers on one AccountManager response. The transaction
     *  codes are IAccountAuthenticatorResponse's, in declaration order: onResult, then
     *  onRequestContinued, then onError. */
    private class RecordingResponse : Binder() {
        val results = AtomicInteger()
        val errors = AtomicInteger()
        val answered = CountDownLatch(1)

        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            when (code) {
                FIRST_CALL_TRANSACTION -> results.incrementAndGet()
                FIRST_CALL_TRANSACTION + 2 -> errors.incrementAndGet()
                else -> return true
            }
            answered.countDown()
            return true
        }

        fun asResponse(): AccountAuthenticatorResponse {
            val parcel = Parcel.obtain()
            try {
                parcel.writeStrongBinder(this)
                parcel.setDataPosition(0)
                return AccountAuthenticatorResponse.CREATOR.createFromParcel(parcel)
            } finally {
                parcel.recycle()
            }
        }
    }

    @Suppress("DEPRECATION") // getParcelable(String, Class) needs API 33.
    private fun requestSetup(authenticator: KyPostContactAuthenticator, response: RecordingResponse): Intent =
        authenticator.addAccount(response.asResponse(), DeviceContactAccount.ACCOUNT_TYPE, null, null, null)!!
            .getParcelable(AccountManager.KEY_INTENT)!!

    /** A screen opened for a request a newer one displaced must not cancel the newer one when it
     *  closes: each caller gets exactly one answer, its own. */
    @Test
    fun closingADisplacedSetupScreen_leavesTheNewRequestWaiting() {
        val authenticator = KyPostContactAuthenticator(context)
        val first = RecordingResponse()
        val second = RecordingResponse()
        val instrumentation = InstrumentationRegistry.getInstrumentation()

        lateinit var secondIntent: Intent
        ActivityScenario.launch<ContactsListActivity>(requestSetup(authenticator, first)).use {
            instrumentation.waitForIdleSync()
            secondIntent = requestSetup(authenticator, second)
        }
        instrumentation.waitForIdleSync()

        ActivityScenario.launch<ContactsListActivity>(secondIntent).use { scenario ->
            instrumentation.waitForIdleSync()
            scenario.onActivity { activity ->
                val dialog = activity.consentDialog
                assertNotNull("the newer request is still waiting", dialog)
                dialog!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }
            assertTrue(second.answered.await(15, TimeUnit.SECONDS))
        }

        assertEquals("the displaced request: one cancel", 1 to 0, first.errors.get() to first.results.get())
        assertEquals("the newer request: one account", 0 to 1, second.errors.get() to second.results.get())
    }

    /** Screen A's confirmation is still open when request B displaces A. Confirming A must not
     *  enable sync or answer B: a screen acts only on its own request. */
    @Test
    fun confirmingADisplacedRequest_enablesNothingAndLeavesTheNewOneWaiting() {
        val authenticator = KyPostContactAuthenticator(context)
        val first = RecordingResponse()
        val second = RecordingResponse()
        val instrumentation = InstrumentationRegistry.getInstrumentation()

        ActivityScenario.launch<ContactsListActivity>(requestSetup(authenticator, first)).use { scenario ->
            instrumentation.waitForIdleSync()
            requestSetup(authenticator, second)
            scenario.onActivity { activity ->
                val dialog = activity.consentDialog
                assertNotNull("A's confirmation is still on screen", dialog)
                dialog!!.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }
            instrumentation.waitForIdleSync()

            assertFalse("B must not be answered", second.answered.await(3, TimeUnit.SECONDS))
            assertTrue("B is still waiting", PendingAccountSetup.pendingToken != null)
            assertFalse("sync stays off", settings.isEnabled())
            assertFalse("no account is created", accounts.accountExists())
        }
    }

    /** A launch while a request is pending, with no lock redirect in between, is an ordinary
     *  launch: it goes where it was going, not to a second setup screen. */
    @Test
    fun anOrdinaryLaunchWhileARequestIsPending_doesNotReopenSetup() {
        PendingAccountSetup.hold(onAdded = {}, onCancelled = {})
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val setupScreen = instrumentation.addMonitor(ContactsListActivity::class.java.name, null, false)
        try {
            ActivityScenario.launch(org.kysecurity.mail.MainActivity::class.java).use {
                val opened = instrumentation.waitForMonitorWithTimeout(setupScreen, 5_000)
                opened?.finish()
                assertEquals("no setup screen for a request nothing interrupted", null, opened)
            }
        } finally {
            instrumentation.removeMonitor(setupScreen)
            // MainActivity routed on to another screen; close it so it does not outlive the test.
            instrumentation.runOnMainSync {
                androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(androidx.test.runner.lifecycle.Stage.RESUMED)
                    .forEach { it.finish() }
            }
            instrumentation.waitForIdleSync()
        }
    }
}
