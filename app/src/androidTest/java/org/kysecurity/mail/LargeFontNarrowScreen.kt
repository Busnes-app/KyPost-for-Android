package org.kysecurity.mail

import android.os.ParcelFileDescriptor
import android.view.View
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

/**
 * Test-only: the device as a narrow phone (360dp wide at most) at the largest system font
 * (font_scale 2.0, Android 14's maximum) until [close] puts both settings back.
 */
class LargeFontNarrowScreen : AutoCloseable {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val oldScale = shell("settings get system font_scale").trim()
    private val oldSize = Regex("Override size: (\\d+x\\d+)").find(shell("wm size"))?.groupValues?.get(1)

    init {
        val (width, height) = Regex("Physical size: (\\d+)x(\\d+)").find(shell("wm size"))!!.destructured
        val narrow = 360 * instrumentation.targetContext.resources.displayMetrics.densityDpi / 160
        if (width.toInt() > narrow) shell("wm size ${narrow}x$height")
        shell("settings put system font_scale 2.0")
        awaitConfig { it.fontScale == 2f && it.screenWidthDp <= 360 }
    }

    override fun close() {
        shell(if (oldScale == "null") "settings delete system font_scale" else "settings put system font_scale $oldScale")
        shell("wm size ${oldSize ?: "reset"}")
        awaitConfig { it.fontScale.toString() == oldScale || (oldScale == "null" && it.fontScale == 1f) }
    }

    private fun awaitConfig(ready: (android.content.res.Configuration) -> Boolean) {
        repeat(100) {
            if (ready(instrumentation.targetContext.applicationContext.resources.configuration)) return
            Thread.sleep(100)
        }
        error("display settings did not apply")
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }
}

/** Every character of the operator line is drawn: none cut off, ellipsized or outside the view. */
fun assertWholeOperatorLine(line: TextView) {
    val layout = checkNotNull(line.layout)
    val lines = layout.lineCount
    assertEquals("operator line is cut short", line.text.length, layout.getLineEnd(lines - 1))
    for (i in 0 until lines) assertEquals("operator line is ellipsized", 0, layout.getEllipsisCount(i))
    val room = line.height - line.compoundPaddingTop - line.compoundPaddingBottom
    assertTrue("operator line is clipped: ${layout.height}px of text in ${room}px, $lines rows at ${line.textSize}px", layout.height <= room)
}

/** [phrase] (held together by a no-break space) sits on one row of the operator line. */
fun assertOnOneRow(line: TextView, phrase: String) {
    val start = line.text.indexOf(phrase)
    assertTrue("\"$phrase\" is not in the operator line", start >= 0)
    val layout = checkNotNull(line.layout)
    assertEquals("\"$phrase\" splits across rows", layout.getLineForOffset(start), layout.getLineForOffset(start + phrase.length - 1))
}

/** [view] sits wholly above the system navigation bar. */
fun assertAboveNavigationBar(view: View) {
    val nav = checkNotNull(ViewCompat.getRootWindowInsets(view)).getInsets(WindowInsetsCompat.Type.navigationBars()).bottom
    val top = IntArray(2).also { view.getLocationInWindow(it) }[1]
    assertTrue("$view is under the navigation bar", view.height > 0 && top + view.height <= view.rootView.height - nav)
}
