package org.kysecurity.mail.security

import android.app.Activity
import android.view.View
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.push.AccessState
import org.kysecurity.mail.push.PauseReason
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
    fun resume() = store.saveAccess(AccessState())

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
