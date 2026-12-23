package org.kysecurity.mail.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import androidx.appcompat.widget.Toolbar
import androidx.core.graphics.ColorUtils
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.matcher.ViewMatchers.withContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.THEME_PAIRS
import org.kysecurity.mail.ThemeChoice
import org.kysecurity.mail.ThemeMode
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.getStoredThemeChoice
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.saveThemeChoice
import org.kysecurity.mail.themePaletteFor

/** What stands in the top bar can be told from the bar, on a light palette as on a dark one. */
@RunWith(AndroidJUnit4::class)
class TopBarContrastTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val previous = getStoredThemeChoice(context)

    @After
    fun restore() {
        saveThemeChoice(context, previous)
        MailRuntime.invalidate()
    }

    @Test
    fun theLogoAndTheSearchArrowShowOnBothPalettes() {
        for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK)) {
            val choice = ThemeChoice(THEME_PAIRS.first(), mode)
            saveThemeChoice(context, choice)
            val bar = Color.parseColor(themePaletteFor(choice, systemDark = false).bg)
            ActivityScenario.launch(InboxActivity::class.java).afterSplash().use { scenario ->
                scenario.onActivity { activity ->
                    val logo = activity.supportActionBar!!.customView.let { (it as ViewGroup).getChildAt(0) as ImageView }
                    assertTrue("$mode logo ${contrast(logo, bar)}", contrast(logo, bar) >= 3.0)
                }
                onView(withContentDescription("Search mail")).perform(click())
                scenario.onActivity { activity ->
                    val toolbar = activity.window.decorView.findViewById<Toolbar>(androidx.appcompat.R.id.action_bar)
                    val arrow = (0 until toolbar.childCount).map(toolbar::getChildAt)
                        .filterIsInstance<ImageView>().single { it.drawable === toolbar.collapseIcon }
                    assertTrue("$mode arrow ${contrast(arrow, bar)}", contrast(arrow, bar) >= 3.0)
                }
            }
        }
    }

    /** The strongest contrast any pixel of [view] has against [bar] when drawn on it. */
    private fun contrast(view: View, bar: Int): Double {
        val drawn = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        drawn.eraseColor(bar)
        view.draw(Canvas(drawn))
        val pixels = IntArray(drawn.width * drawn.height)
        drawn.getPixels(pixels, 0, drawn.width, 0, 0, drawn.width, drawn.height)
        return pixels.distinct().maxOf { ColorUtils.calculateContrast(it or (0xFF shl 24), bar) }
    }
}
