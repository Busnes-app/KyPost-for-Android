package org.kysecurity.mail.push

import android.Manifest
import android.content.ContentProviderOperation
import android.content.Context
import android.content.Intent
import android.os.Process
import android.provider.ContactsContract
import android.provider.MediaStore
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.KyPostTestRunner
import org.kysecurity.mail.MainActivity
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.contacts.device.DeviceContactAccountManager
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.security.AppLockStore
import org.kysecurity.mail.security.PhoneReset
import org.kysecurity.mail.security.SecurityWipe
import org.kysecurity.mail.security.saveAttachmentToDownloads

/** The two halves of `scripts/ci-erase.sh`, which starts the app in between and looks at its files from outside. The
 *  erase is the real one: it ends this process. */
@RunWith(AndroidJUnit4::class)
class EraseFromOutsideTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val stopsAt = InstrumentationRegistry.getArguments().getString(KyPostTestRunner.OUTSIDE)
    private val pairing = PairingData(
        subscriberId = "sub-1", serverUrl = "https://relay.example.invalid",
        registrationUrl = "https://relay.example.invalid/register", pairingToken = "token",
        deviceId = "device-1", deviceSecret = "secret-1", pairedAtEpochMs = 1L,
    )

    @Before
    fun onlyFromOutside(): Unit = runBlocking {
        assumeTrue("scripts/ci-erase.sh runs this", stopsAt != null)
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        automation.grantRuntimePermission(context.packageName, Manifest.permission.READ_CONTACTS)
        automation.grantRuntimePermission(context.packageName, Manifest.permission.WRITE_CONTACTS)
        SecurityWipe.startupVerdict.await()
    }

    /** The server removed this phone. The process ends at [stopsAt], or with the erase. */
    @Test
    fun erase(): Unit = runBlocking {
        anAccountWithEverything()
        assertEquals("not all of it is there, so this proves nothing", ALL, left().toSet())
        SecurityWipe.stepObserverForTest = { if (it == stopsAt) Process.killProcess(Process.myPid()) }
        when (stopsAt) {
            "refused" -> PhoneReset.clear = { false }
            "screen" -> {
                context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                delay(3_000)
            }
        }
        PushRuntime.graph(context).endRevokedAccount(pairing)
        fail("the process goes on")
    }

    /** At the next start nothing is owed and nothing of the account is there. */
    @Test
    fun look() {
        assertFalse(SecurityWipe.wipeOwed(context))
        assertEquals(emptyList<String>(), left())
        assertFalse(PushRuntime.graph(context).repository.eraseUnfinished())
    }

    private suspend fun anAccountWithEverything() {
        val repo = PushRuntime.graph(context).repository
        repo.savePairing(pairing)
        assertTrue(repo.appendPayload(PushPayload("m", "Sender", "Subject", emptyList(), 1L)))
        DataRuntime.graph(context).database.contactDao().upsertAll(listOf(ContactEntity(uid = "u", rev = 1, fn = "Jane")))
        val session = ProcessState.generation()
        assertTrue(saveAttachmentToDownloads(context, ATTACHMENT, "text/plain", "x".toByteArray(), session))
        AppLockStore(context).apply {
            setPin("48291374".toCharArray())
            enableLock()
        }
        for (file in files) {
            file.parentFile!!.mkdirs()
            file.writeText("x")
        }
        check(DeviceContactAccountManager(context).ensureAccount(session)) { "needs a sync account; is the device unlocked?" }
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

    private val files = listOf(File(context.dataDir, "app_webview/Default/every-step"), File(context.cacheDir, "every-step/page"))

    private fun count(uri: android.net.Uri, where: String, value: String): Int =
        context.contentResolver.query(uri, arrayOf("_id"), "$where = ?", arrayOf(value), null)!!.use { it.count }

    private fun left(): List<String> = buildList {
        files.filter { it.exists() }.forEach { add(it.name) }
        if (PushRuntime.graph(context).securePairingStore.pairing.value != null) add("pairing")
        if (AppLockStore(context).isLockEnabled()) add("app lock")
        if (runBlocking { DataRuntime.graph(context).database.contactDao().allUids() }.isNotEmpty()) add("database")
        if (count(MediaStore.Downloads.EXTERNAL_CONTENT_URI, MediaStore.Downloads.DISPLAY_NAME, ATTACHMENT) != 0) add("saved attachment")
        if (count(ContactsContract.RawContacts.CONTENT_URI, ContactsContract.RawContacts.ACCOUNT_TYPE, DeviceContactAccount.ACCOUNT_TYPE) != 0) {
            add("phone contacts")
        }
        if (DeviceContactAccountManager(context).accountExists()) add("contacts account")
    }

    private companion object {
        const val ATTACHMENT = "kypost-every-step.txt"
        val ALL = setOf("every-step", "page", "pairing", "app lock", "database", "saved attachment", "phone contacts", "contacts account")
    }
}
