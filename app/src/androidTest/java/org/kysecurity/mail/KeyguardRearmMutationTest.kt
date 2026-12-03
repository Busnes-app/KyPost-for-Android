package org.kysecurity.mail

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

/** MUTATION ONLY (never merge): locks the device mid-suite, as the API 34 re-arm did. */
class KeyguardRearmMutationTest {
    @Test
    fun lockTheDevice() {
        ParcelFileDescriptor.AutoCloseInputStream(
            InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand("input keyevent 223"),
        ).use { it.readBytes() }
        SystemClock.sleep(2_000)
    }
}
