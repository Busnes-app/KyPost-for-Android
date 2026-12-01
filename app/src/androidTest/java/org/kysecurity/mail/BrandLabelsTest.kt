package org.kysecurity.mail

import android.content.ComponentName
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** The labels the installed package really carries, per channel: the full name for the app,
 *  "Mail" under the launcher icon, both with the channel's suffix. */
@RunWith(AndroidJUnit4::class)
class BrandLabelsTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val suffix = mapOf("play" to "", "github" to " (GitHub)", "fdroid" to " (F-Droid)").getValue(BuildConfig.FLAVOR)

    @Test
    fun applicationAndLauncherLabels() {
        val pm = context.packageManager
        assertEquals("Zentri.me Mail$suffix", context.applicationInfo.loadLabel(pm).toString())
        val launcher = pm.getActivityInfo(ComponentName(context, MainActivity::class.java), 0)
        assertEquals("Mail$suffix", launcher.loadLabel(pm).toString())
        assertEquals("Zentri.me Mail", context.getString(R.string.brand_name))
    }
}
