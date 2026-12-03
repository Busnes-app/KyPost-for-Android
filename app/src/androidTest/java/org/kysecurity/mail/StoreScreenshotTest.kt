package org.kysecurity.mail

import android.content.Context
import android.graphics.Bitmap
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.push.PushPairingActivity
import org.kysecurity.mail.signon.KyIdentitySignOnActivity
import java.io.File
import java.io.FileOutputStream

/**
 * Opt-in store-screenshot capture driven by `scripts/ci-screenshots.sh`.
 *
 * Runs inside the app's own instrumentation process so unexported internal activities
 * (`ThemesActivity`, `KyIdentitySignOnActivity`, `SettingsActivity`) stay `android:exported="false"`.
 * Skipped during normal connected test runs unless both `-PallowScreenshots=true` and
 * `-e captureStoreScreenshots true` are supplied.
 */
@RunWith(AndroidJUnit4::class)
class StoreScreenshotTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun captureBrandScreens() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(
            "opt-in via scripts/ci-screenshots.sh",
            BuildConfig.ALLOW_SCREENSHOTS && args.getString("captureStoreScreenshots") == "true",
        )
        val mode = args.getString("screenshotMode") ?: "light"
        val outDir = checkNotNull(context.getExternalFilesDir("screenshots")) {
            "External files directory unavailable for screenshots"
        }.apply { mkdirs() }

        if (mode == "light") {
            captureActivity(PushPairingActivity::class.java, outDir, "01-pairing-light")
            captureActivity(ThemesActivity::class.java, outDir, "02-themes-light")
            captureActivity(KyIdentitySignOnActivity::class.java, outDir, "03-signon-light")
            ActivityScenario.launch(SettingsActivity::class.java).afterSplash().use { scenario ->
                scenario.onActivity { activity -> showAboutDialog(activity) }
                saveScreenshot(outDir, "04-about-light")
                instrumentation.uiAutomation.executeShellCommand("input keyevent 4").close()
                instrumentation.waitForIdleSync()
            }
        } else {
            captureActivity(PushPairingActivity::class.java, outDir, "05-pairing-dark")
            captureActivity(ThemesActivity::class.java, outDir, "06-themes-dark")
        }
    }

    private fun <A : android.app.Activity> captureActivity(
        activityClass: Class<A>,
        outDir: File,
        name: String,
    ) {
        ActivityScenario.launch(activityClass).afterSplash().use {
            saveScreenshot(outDir, name)
        }
    }

    private fun saveScreenshot(outDir: File, name: String) {
        instrumentation.waitForIdleSync()
        SystemClock.sleep(600)
        val bitmap = checkNotNull(instrumentation.uiAutomation.takeScreenshot()) {
            "uiAutomation.takeScreenshot() returned null for $name"
        }
        val target = File(outDir, "$name.png")
        try {
            FileOutputStream(target).use { out ->
                assertTrue("PNG compression failed for $name", bitmap.compress(Bitmap.CompressFormat.PNG, 100, out))
            }
        } finally {
            bitmap.recycle()
        }
        assertTrue("Screenshot file empty: ${target.absolutePath}", target.length() > 0L)
    }
}
