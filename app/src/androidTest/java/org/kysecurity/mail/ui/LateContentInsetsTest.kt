package org.kysecurity.mail.ui

import android.os.SystemClock
import android.view.View
import android.widget.ScrollView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.FoldersActivity
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.applyTopInsetWithHeader
import org.kysecurity.mail.mail.MailRuntime

/** Security settings reads its settings first, so its views can come when the window is long laid out. */
@RunWith(AndroidJUnit4::class)
class LateContentInsetsTest {
    @After
    fun releaseRuntime() = MailRuntime.invalidate()

    @Test
    fun contentSetOnALaidOutWindowStartsBelowTheTopBar() {
        ActivityScenario.launch(FoldersActivity::class.java).afterSplash().use { scenario ->
            fun await(what: String, check: (FoldersActivity) -> Boolean) {
                val until = SystemClock.elapsedRealtime() + 5_000
                var met = false
                while (!met && SystemClock.elapsedRealtime() < until) {
                    scenario.onActivity { met = check(it) }
                    if (!met) SystemClock.sleep(50)
                }
                assertTrue(what, met)
            }
            await("the window has no insets") { statusBar(it.window.decorView) > 0 }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            lateinit var late: View
            scenario.onActivity {
                late = ScrollView(it)
                applyTopInsetWithHeader(late)
                it.setContentView(late)
            }

            await("the content is behind the top bar") { late.paddingTop > statusBar(it.window.decorView) }
        }
    }

    private fun statusBar(decor: View): Int =
        ViewCompat.getRootWindowInsets(decor)?.getInsets(WindowInsetsCompat.Type.statusBars())?.top ?: 0
}
