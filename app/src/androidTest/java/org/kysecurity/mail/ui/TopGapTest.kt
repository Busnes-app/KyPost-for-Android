package org.kysecurity.mail.ui

import android.app.Activity
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.FoldersActivity
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.KeywordSettingsActivity
import org.kysecurity.mail.ScheduledActivity
import org.kysecurity.mail.SettingsActivity
import org.kysecurity.mail.SignatureSettingsActivity
import org.kysecurity.mail.ThemesActivity
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.pgp.PgpKeyActivity
import org.kysecurity.mail.security.SecuritySettingsActivity
import org.kysecurity.mail.security.SecurityWipe

/** Each screen's content starts right under the top bar: neither behind it nor a bar's height below. */
@RunWith(AndroidJUnit4::class)
class TopGapTest {
    /** Until then the first screen is built empty and once more, which would end the measuring. */
    @Before
    fun startupIsDone() {
        runBlocking { SecurityWipe.startupVerdict.await() }
    }

    @After
    fun releaseRuntime() = MailRuntime.invalidate()

    @Test
    fun contentStartsRightUnderTheTopBar() {
        val wrong = SCREENS.mapNotNull { screen ->
            ActivityScenario.launch(screen).afterSplash().use { scenario ->
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                var gap: Float? = null
                // The window's insets can arrive after the activity is idle.
                val until = SystemClock.elapsedRealtime() + 5_000
                while (gap == null && SystemClock.elapsedRealtime() < until) {
                    scenario.onActivity { gap = gapDp(it) }
                    if (gap == null) SystemClock.sleep(50)
                }
                "${screen.simpleName}: $gap dp".takeIf { gap == null || gap!! !in -0.5f..24f }
            }
        }
        assertTrue(wrong.joinToString(), wrong.isEmpty())
    }

    /** From the top bar's lower edge to where the view that is padded for it lets its content begin. */
    private fun gapDp(activity: Activity): Float? {
        val decor = activity.window.decorView
        val bar = decor.findViewById<View>(androidx.appcompat.R.id.action_bar_container) ?: return null
        val statusBar = ViewCompat.getRootWindowInsets(decor)!!.getInsets(WindowInsetsCompat.Type.statusBars()).top
        val content = views(activity.findViewById(android.R.id.content))
            .filter { it.isShown && it.paddingTop >= statusBar }
            .maxOfOrNull { top(it) + it.paddingTop } ?: return null
        return (content - top(bar) - bar.height) / activity.resources.displayMetrics.density
    }

    private fun top(view: View): Int = IntArray(2).also(view::getLocationInWindow)[1]

    private fun views(view: View): List<View> = listOf(view) +
        ((view as? ViewGroup)?.let { g -> (0 until g.childCount).flatMap { views(g.getChildAt(it)) } }.orEmpty())

    private companion object {
        val SCREENS: List<Class<out Activity>> = listOf(
            InboxActivity::class.java,
            FoldersActivity::class.java,
            ScheduledActivity::class.java,
            ContactsListActivity::class.java,
            SettingsActivity::class.java,
            ThemesActivity::class.java,
            KeywordSettingsActivity::class.java,
            SignatureSettingsActivity::class.java,
            SecuritySettingsActivity::class.java,
            PgpKeyActivity::class.java,
        )
    }
}
