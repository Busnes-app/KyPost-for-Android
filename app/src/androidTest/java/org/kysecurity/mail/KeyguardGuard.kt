package org.kysecurity.mail

import android.app.KeyguardManager
import android.content.res.Resources
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.runner.Description
import org.junit.runner.notification.RunListener

/**
 * Holds the device state UI tests need for the whole run, not only at its start. Registered for
 * every connected run in app/build.gradle.kts. Before each test class it wakes the device and
 * checks the keyguard; on the CI emulator it also keeps the screen on. An Activity cannot reach
 * RESUMED behind a keyguard, so a re-armed one used to surface as dozens of app-looking lifecycle
 * failures (run 47117393060: 48).
 *
 * With `ciDevicePin` (the disposable CI emulator's PIN, passed by ci.yml) it re-enters the PIN.
 * If the keyguard is still up after that, it throws an Error naming the keyguard state, which
 * ends the instrumentation run there. It must be an Error: JUnit's RunNotifier catches a listener's
 * Exception, drops the listener and lets the suite run on behind the keyguard until the job timeout
 * (mutation run 47165519013, API 34 Fdroid).
 */
class KeyguardGuard : RunListener() {
    override fun testSuiteStarted(description: Description) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        val pin = InstrumentationRegistry.getArguments().getString(PIN_ARGUMENT)
        check(pin == null || pin.matches(DIGITS)) { "$PIN_ARGUMENT must be digits" }
        // Settings only on the CI emulator: a developer's own phone keeps its screen timeout.
        if (pin != null) {
            shell("svc power stayon true")
            shell("settings put system screen_off_timeout $SCREEN_OFF_TIMEOUT_MS")
        }
        shell("input keyevent KEYCODE_WAKEUP")
        if (!keyguard.isKeyguardLocked) return

        if (pin != null) {
            for (attempt in 1..PIN_ATTEMPTS) {
                Log.w(TAG, "keyguard up before ${description.displayName}; entering the PIN ($attempt)")
                enterPin(pin)
                if (!keyguard.isKeyguardLocked) return
            }
        }

        val power = context.getSystemService(PowerManager::class.java)
        val state = "isKeyguardLocked=${keyguard.isKeyguardLocked} isDeviceLocked=${keyguard.isDeviceLocked} " +
            "isDeviceSecure=${keyguard.isDeviceSecure} isInteractive=${power.isInteractive} " +
            "pinGiven=${pin != null}"
        Log.e(TAG, "keyguard up before ${description.displayName}: $state")
        throw AssertionError(
            "THE KEYGUARD IS UP before ${description.displayName} ($state). No Activity can reach " +
                "RESUMED behind it, so UI failures from here on are the device, not the app.",
        )
    }

    // Same steps as scripts/ci-keyguard.sh: raise the bouncer with a swipe sized to the display,
    // clear stray digits, then type the PIN.
    private fun enterPin(pin: String) {
        val metrics = Resources.getSystem().displayMetrics
        val x = metrics.widthPixels / 2
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
        shell("input swipe $x ${metrics.heightPixels * 4 / 5} $x ${metrics.heightPixels / 5} 300")
        SystemClock.sleep(SETTLE_MS)
        shell("input keyevent 67 67 67 67 67 67 67 67")
        shell("input text $pin")
        shell("input keyevent 66")
        SystemClock.sleep(SETTLE_MS * 2)
    }

    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(
            InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command),
        ).use { it.readBytes() }
    }

    private companion object {
        const val TAG = "KeyguardGuard"
        const val PIN_ARGUMENT = "ciDevicePin"
        const val PIN_ATTEMPTS = 3
        const val SETTLE_MS = 1_000L
        const val SCREEN_OFF_TIMEOUT_MS = 1_800_000
        val DIGITS = Regex("[0-9]{4,16}")
    }
}
