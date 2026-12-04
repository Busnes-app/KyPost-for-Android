package org.kysecurity.mail

import android.Manifest
import android.app.Activity
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.push.PushPairingActivity
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.signon.KyIdentitySignOnActivity
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assume.assumeTrue

/**
 * The first-run pairing screen and the Krotri Account sign-on screen as drawn: the operator line
 * on one uncut line at the bottom, EULA and Privacy Policy above it on Krotri builds only, and a
 * server address only on Ky builds.
 */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

    @Before
    fun noPermissionPrompt() {
        // The pairing screen asks for notifications on open; a system dialog would cover it.
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(instrumentation.targetContext.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    @Test
    fun firstRunPairingScreen() {
        val paired = runBlocking { PushRuntime.graph(instrumentation.targetContext).repository.state.first().pairing != null }
        assumeTrue("needs an unpaired install", !paired)
        ActivityScenario.launch(PushPairingActivity::class.java).afterSplash().use { scenario ->
            instrumentation.waitForIdleSync()
            scenario.onActivity { a ->
                assertFooter(a)
                val server = a.findViewById<View>(R.id.pushPairingServerUrl)
                assertEquals("server row", if (krotri) View.GONE else View.VISIBLE, server.visibility)
            }
        }
    }

    @Test
    fun signOnScreen() {
        ActivityScenario.launch(KyIdentitySignOnActivity::class.java).afterSplash().use { scenario ->
            instrumentation.waitForIdleSync()
            scenario.onActivity { a ->
                assertFooter(a)
                val address = a.findViewById<View>(R.id.kyIdentitySignOnServer)
                assertEquals("server address field", if (krotri) View.GONE else View.VISIBLE, address.visibility)
            }
        }
    }

    private fun assertFooter(a: Activity) {
        val footer = a.findViewById<View>(R.id.legal_footer)
        val screen = footer.parent as ViewGroup
        val line = a.findViewById<TextView>(R.id.legal_operator_line)
        val links = a.findViewById<View>(R.id.legal_links)
        assertEquals(View.VISIBLE, footer.visibility)
        assertEquals(BuildConfig.OPERATOR_LINE, line.text.toString())
        assertEquals(1, line.lineCount)
        assertTrue("operator line is cut off", line.paint.measureText(BuildConfig.OPERATOR_LINE) <= line.width - line.totalPaddingLeft - line.totalPaddingRight)
        assertEquals("footer is not at the bottom", screen.height - screen.paddingBottom, footer.bottom)
        assertEquals(if (krotri) View.VISIBLE else View.GONE, links.visibility)
        if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
    }
}
