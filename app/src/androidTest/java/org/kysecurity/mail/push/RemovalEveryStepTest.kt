package org.kysecurity.mail.push

import android.Manifest
import android.content.ContentProviderOperation
import android.content.Context
import android.provider.ContactsContract
import android.provider.MediaStore
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.contacts.device.DeviceContactAccountManager
import org.kysecurity.mail.contacts.device.DeviceContactPurge
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DATABASE_NAME
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.security.AppLockStore
import org.kysecurity.mail.security.RemovedAccountCover
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.WipeResult
import org.kysecurity.mail.security.saveAttachmentToDownloads
import java.io.File

/** The server removed this phone, and the process ends at one step of what follows: for each step, the next start
 *  leaves nothing of the account, and until then no other one comes in. */
@RunWith(AndroidJUnit4::class)
class RemovalEveryStepTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val wipeState get() = context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE)
    private val attachment = "kypost-every-step-${System.nanoTime()}.txt"
    private val pairing = PairingData(
        subscriberId = "sub-1", serverUrl = "https://relay.example.invalid",
        registrationUrl = "https://relay.example.invalid/register", pairingToken = "token",
        deviceId = "device-1", deviceSecret = "secret-1", pairedAtEpochMs = 1L,
    )

    private class Stopped : Error()

    @Before
    fun theAppHasStarted(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        automation.grantRuntimePermission(context.packageName, Manifest.permission.READ_CONTACTS)
        automation.grantRuntimePermission(context.packageName, Manifest.permission.WRITE_CONTACTS)
        ChannelTeardown.forTest = { true }
        wipeState.edit().clear().commit()
        PushRuntime.invalidate()
    }

    @After
    fun leaveNothing(): Unit = runBlocking {
        observe(null)
        ChannelTeardown.forTest = null
        AppLockStore(context).reset()
        wipeState.edit().clear().commit()
        RemovedAccountCover.lift()
        PushRuntime.invalidate()
        PushRuntime.graph(context).repository.clearPairing(routesDealtWith = true)
        DeviceContactPurge.deleteSyncedRows(context)
        DeviceContactAccountManager(context).removeAccountBlocking()
        PushNotificationDispatcher.dismissAccountRemoved(context)
        ComposeDraftCache.take() // The reset seals it; later classes need it open.
    }

    @Test
    fun whateverStepItStopsAtTheNextStartLeavesNothing(): Unit = runBlocking {
        val steps = mutableListOf<String>()
        anAccountWithEverything()
        assertEquals("not all of it is there, so this proves nothing", ALL, left().toSet())
        remove { steps += it }
        assertEquals("without a stop", emptyList<String>(), left())
        assertTrue(
            "$steps",
            steps.first() == "begin" && steps.last() == "wipeMarker" &&
                steps.containsAll(listOf("leaving", "pairingGone", "sharedPrefs", "webViewState", "deviceContactRows", "appLock", "androidxMasterKey")),
        )

        val broken = mutableListOf<String>()
        for ((at, name) in steps.withIndex()) {
            anAccountWithEverything()
            var step = 0
            try {
                remove { if (step++ == at) throw Stopped() }
            } catch (_: Stopped) {
            }
            observe(null)
            RemovedAccountCover.startProcessAgain()
            if (at == 0) {
                // Before anything was written down nothing may be gone.
                if (SecurityWipe.wipeOwed(context) || left().toSet() != ALL) broken += "$at ($name): ${left()}"
                continue
            }
            if (!PushRuntime.graph(context).repository.eraseUnfinished()) broken += "$at ($name): another account could come in"
            val verdict = SecurityWipe.enforceTripwire(context)
            if (verdict !is WipeResult.Complete) broken += "$at ($name): $verdict"
            left().takeIf { it.isNotEmpty() }?.let { broken += "$at ($name): $it" }
            if (!SecurityWipe.accountRemoved(context)) broken += "$at ($name): the sign-in screen would not say why"
        }
        assertEquals(broken.joinToString("\n"), 0, broken.size)
    }

    private fun observe(step: ((String) -> Unit)?) {
        SecurityWipe.stepObserverForTest = step
        PushRuntime.graph(context).repository.purgeStepObserverForTest = step
    }

    private suspend fun remove(step: (String) -> Unit) {
        observe(step)
        PushRuntime.graph(context).endRevokedAccount(pairing)
        observe(null)
    }

    private suspend fun anAccountWithEverything() {
        wipeState.edit().clear().commit()
        PushRuntime.invalidate()
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        assertTrue(repo.appendPayload(PushPayload("m", "Sender", "Subject", emptyList(), 1L)))
        val contacts = DataRuntime.graph(context).database.contactDao()
        contacts.upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
        if (saved() == 0) assertTrue(saveAttachmentToDownloads(context, attachment, "text/plain", "x".toByteArray(), ProcessState.generation()))
        AppLockStore(context).apply {
            setPin("48291374".toCharArray())
            enableLock()
        }
        for (file in listOf(webFile, cacheFile)) {
            file.parentFile!!.mkdirs()
            file.writeText("x")
        }
        check(DeviceContactAccountManager(context).ensureAccount()) { "needs a sync account; is the device unlocked?" }
        if (rows() == 0) {
            context.contentResolver.applyBatch(
                ContactsContract.AUTHORITY,
                arrayListOf(
                    ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, DeviceContactAccount.ACCOUNT_TYPE)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, DeviceContactAccount.ACCOUNT_NAME)
                        .withValue(ContactsContract.RawContacts.SOURCE_ID, "u").build(),
                ),
            )
        }
    }

    private val webFile = File(context.dataDir, "app_webview/Default/every-step")
    private val cacheFile = File(context.cacheDir, "every-step/page")

    private fun saved(): Int = context.contentResolver.query(
        MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf("_id"), "${MediaStore.Downloads.DISPLAY_NAME} = ?", arrayOf(attachment), null,
    )!!.use { it.count }

    private fun rows(): Int = context.contentResolver.query(
        ContactsContract.RawContacts.CONTENT_URI, arrayOf(ContactsContract.RawContacts._ID),
        "${ContactsContract.RawContacts.ACCOUNT_TYPE} = ?", arrayOf(DeviceContactAccount.ACCOUNT_TYPE), null,
    )!!.use { it.count }

    /** What is still on the phone. Files first: asking the stores creates them again. */
    private fun left(): List<String> {
        fun stored(name: String) = File(context.dataDir, "shared_prefs/$name.xml").exists()
        return buildList {
            if (context.getDatabasePath(DATABASE_NAME).exists()) add("database")
            if (stored("db_key_secure")) add("database key")
            if (stored("push_pairing_secure")) add("pairing")
            if (stored("app_lock_secure") || stored("app_lock_tripwire")) add("app lock")
            if (saved() != 0) add("saved attachment")
            if (webFile.exists()) add("web view")
            if (cacheFile.exists()) add("cache")
            if (rows() != 0) add("phone contacts")
            if (DeviceContactAccountManager(context).accountExists()) add("contacts account")
        }
    }

    private companion object {
        val ALL = setOf(
            "database", "database key", "pairing", "app lock", "saved attachment", "web view", "cache",
            "phone contacts", "contacts account",
        )
    }
}
