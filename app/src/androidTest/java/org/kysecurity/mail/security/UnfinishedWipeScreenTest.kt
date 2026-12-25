package org.kysecurity.mail.security

import android.content.Context
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.R
import org.kysecurity.mail.push.PushPairingActivity

/** A wipe that stopped or gave up while the app was running: no screen opens before the next start. */
@RunWith(AndroidJUnit4::class)
class UnfinishedWipeScreenTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val state get() = context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE)

    @Before
    @After
    fun nothingIsOwed() {
        runBlocking { SecurityWipe.startupVerdict.await() }
        state.edit().clear().commit()
    }

    @Test
    fun noScreenOpensWhileAWipeIsOwed() {
        SecurityWipe.markOwed(context)
        assertBlocked()
        // The same process, after it gave up.
        state.edit().putBoolean("wipe_abandoned", true).commit()
        assertBlocked()
        state.edit().clear().commit()
        ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
            screen.onActivity { assertNotNull(it.findViewById<View>(R.id.pushPairingAccountRemoved)) }
        }
    }

    /** One that was open before is closed off when somebody comes back to it. */
    @Test
    fun aScreenThatWasOpenIsBlockedOnReturn() {
        ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
            screen.moveToState(Lifecycle.State.CREATED)
            SecurityWipe.markOwed(context)
            screen.moveToState(Lifecycle.State.STARTED)
            screen.onActivity { assertEquals(View.INVISIBLE, it.window.decorView.visibility) }
        }
    }

    private fun assertBlocked() = ActivityScenario.launch(PushPairingActivity::class.java).use { screen ->
        screen.onActivity {
            assertEquals(View.INVISIBLE, it.window.decorView.visibility)
            assertNull("the screen was built", it.findViewById<View>(R.id.pushPairingAccountRemoved))
        }
    }
}
