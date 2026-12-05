package org.kysecurity.mail

import android.content.Context
import android.content.Intent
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
import org.kysecurity.mail.contacts.ContactsListActivity
import org.kysecurity.mail.demo.DemoMode
import org.kysecurity.mail.push.PushPairingActivity
import org.kysecurity.mail.signon.KyIdentitySignOnActivity
import java.io.File
import java.io.FileOutputStream

/**
 * Opt-in screen-gallery capture driven by `scripts/ci-screenshots.sh` across phone/tablet and
 * light/dark for both Krotri (Play) and Ky (F-Droid) flavors.
 *
 * Runs inside the app's own instrumentation process so unexported internal activities stay
 * `android:exported="false"`. Skipped during normal connected test runs unless both
 * `-PallowScreenshots=true` and `-e captureStoreScreenshots true` are supplied.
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
        val profile = args.getString("screenshotProfile") ?: "phone-light"
        val outDir = File(
            checkNotNull(context.getExternalFilesDir("screenshots")) {
                "External files directory unavailable for screenshots"
            },
            profile,
        ).apply { mkdirs() }

        // Unpaired sign-in screens first (legal footer + EULA/Privacy on Krotri, operator line on both).
        DemoMode.exit(context)
        captureActivity(PushPairingActivity::class.java, outDir, "01-signin")
        captureActivity(KyIdentitySignOnActivity::class.java, outDir, "02-signon")

        // Enter offline demo mode so every in-app screen renders with realistic sample data.
        assertTrue("DemoMode.enter must succeed on unpaired install", DemoMode.enter(context))
        try {
            captureActivity(InboxActivity::class.java, outDir, "03-inbox", settleMs = 1_000)

            val first = DemoMode.sampleEmails().first()
            val detailIntent = Intent(context, EmailDetailActivity::class.java).apply {
                putExtra("email_id", first.id)
                putExtra("email_folder", first.folder)
                putExtra("email_subject", first.subject)
                putExtra("email_sender", first.sender)
                putExtra("email_preview", first.preview)
                putExtra("email_body_mode", first.bodyMode)
                putExtra("email_sent_to", first.sentTo)
                putExtra("email_cc", first.cc)
                putExtra("email_has_attachments", first.hasAttachments)
                putExtra("email_pgp_encrypted", first.pgpEncrypted)
                putExtra("email_pgp_signed", first.pgpSigned)
                putExtra("email_pgp_verified", first.pgpVerified)
                putExtra("email_pgp_signer_fingerprint", first.pgpSignerFingerprint)
            }
            captureIntent<EmailDetailActivity>(detailIntent, outDir, "04-detail", settleMs = 1_000)

            val composeIntent = ComposeActivity.internalIntent(context).apply {
                putExtra("compose_to", "alex.rivera@example.invalid")
                putExtra("compose_subject", "Quick update on Friday release")
                putExtra("compose_body_html", "<p>Hi Alex, everything is ready for review.</p>")
            }
            captureIntent<ComposeActivity>(composeIntent, outDir, "05-compose", settleMs = 900)

            captureActivity(ContactsListActivity::class.java, outDir, "06-contacts", settleMs = 900)
            captureActivity(FoldersActivity::class.java, outDir, "07-folders", settleMs = 900)
            captureActivity(ScheduledActivity::class.java, outDir, "08-scheduled", settleMs = 900)
            captureActivity(SettingsActivity::class.java, outDir, "09-settings", settleMs = 800)
            captureActivity(ThemesActivity::class.java, outDir, "10-themes", settleMs = 800)

            ActivityScenario.launch(SettingsActivity::class.java).afterSplash().use { scenario ->
                scenario.onActivity { activity -> showAboutDialog(activity) }
                saveScreenshot(outDir, "11-about", settleMs = 800)
                instrumentation.uiAutomation.executeShellCommand("input keyevent 4").close()
                instrumentation.waitForIdleSync()
            }
        } finally {
            DemoMode.exit(context)
        }
    }

    private fun <A : android.app.Activity> captureActivity(
        activityClass: Class<A>,
        outDir: File,
        name: String,
        settleMs: Long = 600,
    ) {
        ActivityScenario.launch(activityClass).afterSplash().use {
            saveScreenshot(outDir, name, settleMs)
        }
    }

    private fun <A : android.app.Activity> captureIntent(
        intent: Intent,
        outDir: File,
        name: String,
        settleMs: Long = 600,
    ) {
        ActivityScenario.launch<A>(intent).afterSplash().use {
            saveScreenshot(outDir, name, settleMs)
        }
    }

    private fun saveScreenshot(outDir: File, name: String, settleMs: Long = 600) {
        instrumentation.waitForIdleSync()
        SystemClock.sleep(settleMs)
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
