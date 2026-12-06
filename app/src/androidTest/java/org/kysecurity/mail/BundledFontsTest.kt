package org.kysecurity.mail

import android.content.ComponentName
import android.content.pm.PackageManager
import android.util.TypedValue
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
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

    /** emoji2 would load its font from the Play services provider (CI run 47601868610). */
    @Test
    fun emojiCompatDoesNotStartWithTheApp() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        @Suppress("DEPRECATION")
        val startup = ctx.packageManager.getProviderInfo(
            ComponentName(ctx, "androidx.startup.InitializationProvider"),
            PackageManager.GET_META_DATA,
        )
        assertTrue(startup.metaData.containsKey("org.kysecurity.mail.ui.SplitInitializer"))
        assertFalse(startup.metaData.containsKey("androidx.emoji2.text.EmojiCompatInitializer"))
    }
}
