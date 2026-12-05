package org.kysecurity.mail

import android.util.TypedValue
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Both brand faces load from the APK, so no screen waits on, or dies with, Play services. */
@RunWith(AndroidJUnit4::class)
class BundledFontsTest {

    @Test
    fun theBrandFontsLoadFromTheApk() {
        val res = InstrumentationRegistry.getInstrumentation().targetContext.resources
        for (id in listOf(R.font.space_grotesk, R.font.ibm_plex_mono)) {
            val value = TypedValue().also { res.getValue(id, it, true) }
            assertTrue("${value.string}", value.string.endsWith(".ttf"))
            assertNotNull(res.getFont(id))
        }
    }
}
