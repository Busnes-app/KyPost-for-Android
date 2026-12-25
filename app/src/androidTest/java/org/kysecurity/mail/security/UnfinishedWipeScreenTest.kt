package org.kysecurity.mail.security

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.R
import org.kysecurity.mail.push.MfaApprovalActivity
import org.kysecurity.mail.push.PushPairingActivity

/** A wipe that is owed or gave up while the app was running: no other screen opens, and it goes on at once. */
@RunWith(AndroidJUnit4::class)
class UnfinishedWipeScreenTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val state get() = context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE)

    @Before
    fun theAppHasStarted() {
        runBlocking { SecurityWipe.startupVerdict.await() }
        nothingIsOwed()
    }

    @After
    fun nothingIsOwed() {
        SecurityWipe.stepObserverForTest = null
        instrumentation.runOnMainSync { live().forEach { it.finish() } }
        state.edit().clear().commit()
    }

    @Test
    fun everyScreenGivesWayToTheErase() {
        for (screen in listOf(PushPairingActivity::class.java, UnlockActivity::class.java, MfaApprovalActivity::class.java)) {
            nothingIsOwed()
            SecurityWipe.markOwed(context)
            context.startActivity(Intent(context, screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            waitUntil("$screen: only the erase shows") { open().let { it.isNotEmpty() && it.all { a -> a is EraseActivity } } }
            waitUntil("$screen: it is through") { !SecurityWipe.wipeOwed(context) }
        }
    }

    /** One that was open before gives way when somebody comes back to it. */
    @Test
    fun aScreenThatWasOpenGivesWayOnReturn() {
        ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
            screen.moveToState(Lifecycle.State.CREATED)
            SecurityWipe.markOwed(context)
            screen.moveToState(Lifecycle.State.STARTED)
            waitUntil("only the erase shows") { open().let { it.isNotEmpty() && it.all { a -> a is EraseActivity } } }
            waitUntil("it is through") { !SecurityWipe.wipeOwed(context) }
        }
    }

    @Test
    fun afterItGaveUpNoScreenIsBuilt() {
        SecurityWipe.markOwed(context)
        state.edit().putBoolean("wipe_abandoned", true).commit()
        ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
            screen.onActivity {
                assertEquals(View.INVISIBLE, it.window.decorView.visibility)
                assertNull("the screen was built", it.findViewById<View>(R.id.pushPairingRoot))
            }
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
