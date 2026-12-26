package org.kysecurity.mail.push

import android.Manifest
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.SystemClock
import android.view.View
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.R
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.security.SecurityWipe
import org.unifiedpush.android.connector.UnifiedPush

/** A phone is unpaired and gets a new push address in the same process. */
@RunWith(AndroidJUnit4::class)
class RegisterAfterUnpairTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val repo get() = PushRuntime.graph(context).repository

    @Before
    fun aPairedPhone(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        startWithAnEmptyLibrary()
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        ChannelTeardown.forTest = { true }
        repo.savePairing(
            PairingData(
                subscriberId = "sub", serverUrl = "https://127.0.0.1:1",
                registrationUrl = "https://127.0.0.1:1/register", pairingToken = "token",
                deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
            ),
        )
        repo.updateUnifiedPushRegistration("https://push.example/old", "key", "auth")
    }

    /** Another test in this process may have deleted the file the library still has open. An app that does that ends. */
    private fun startWithAnEmptyLibrary() {
        val open = Class.forName("org.unifiedpush.android.connector.internal.DBStore").getDeclaredField("instance")
            .apply { isAccessible = true }.get(null) as SQLiteOpenHelper?
        open?.close() // it opens again at the next use
        context.deleteDatabase("unifiedpush-connector")
    }

    @After
    fun forget(): Unit = runBlocking {
        UnifiedPushRegistrar.registerForTest = null
        ChannelTeardown.forTest = null
        UnifiedPushRegistrar.unregister(context)
        repo.clearPairing(routesDealtWith = true)
    }

    private suspend fun unpair() = repo.unpairDevice(PushRuntime.graph(context).deregisterClient, keepContacts = true)

    private fun registerWithTheLibrary() {
        UnifiedPush.saveDistributor(context, "org.example.push")
        UnifiedPush.register(context, "default")
    }

    private val store get() = context.getDatabasePath("unifiedpush-connector")

    private fun rows(query: String): List<String> =
        SQLiteDatabase.openDatabase(store.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
            db.rawQuery(query, null).use { c ->
                buildList { while (c.moveToNext()) for (i in 0 until c.columnCount) c.getString(i)?.let(::add) }
            }
        }

    /** The real library, which keeps its database open from the first registration on. */
    @Test
    fun theLibraryRegistersAgainAndNothingOldIsLeft(): Unit = runBlocking {
        registerWithTheLibrary()
        val token = rows("SELECT connectorToken FROM tokens").single()
        val secrets = rows("SELECT auth, privkey FROM keys")
        assertEquals(2, secrets.size)

        assertFalse(unpair().cleanupIncomplete)

        val files = store.parentFile!!.listFiles { f: File -> f.name.startsWith(store.name) }.orEmpty()
        for (file in files) {
            val bytes = file.readBytes().toString(Charsets.ISO_8859_1)
            for (old in secrets + token) assertFalse("left in ${file.name}", old in bytes)
        }

        registerWithTheLibrary()

        assertNotEquals(token, rows("SELECT connectorToken FROM tokens").single())
        assertEquals(1, rows("SELECT instance FROM keys").size)
    }

    @Test
    fun theOpenPairingScreenAsksForANewAddressByItself() {
        assumeFalse("Firebase delivers here", ChannelPush.firebaseAvailable(context))
        val asked = AtomicInteger()
        UnifiedPushRegistrar.registerForTest = { asked.incrementAndGet() }
        ActivityScenario.launch(PushPairingActivity::class.java).afterSplash().use { scenario ->
            assertEquals("the phone has an address", 0, asked.get())
            scenario.onActivity { ViewModelProvider(it)[PushHomeViewModel::class.java].unpairDevice() }
            waitFor("no new address was asked for") { asked.get() > 0 }

            runBlocking { repo.updateUnifiedPushRegistration("https://push.example/new", "key", "auth") }
            waitFor("sign-in stays off") {
                var on = false
                scenario.onActivity {
                    val button = if (BuildConfig.HOSTED_SERVER.isEmpty()) R.id.btnScanQr else R.id.btnAccountSignIn
                    val view = it.findViewById<View>(button)
                    on = view.visibility == View.VISIBLE && view.isEnabled
                }
                on
            }
            assertEquals(1, asked.get())
        }
    }

    private fun waitFor(message: String, met: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 30_000
        while (!met()) {
            assertTrue(message, SystemClock.uptimeMillis() < deadline)
            SystemClock.sleep(50)
        }
    }
}
