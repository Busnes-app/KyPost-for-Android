package org.kysecurity.mail.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.R

/** An install from before the rename already has `kypost_push` named "KyPost"; the next
 *  notification must rename that channel in place, keeping its id. */
@RunWith(AndroidJUnit4::class)
class NotificationChannelRenameTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val manager = context.getSystemService(NotificationManager::class.java)

    @Test
    fun anExistingChannelTakesTheBrandName() {
        manager.deleteNotificationChannel("kypost_push")
        manager.createNotificationChannel(NotificationChannel("kypost_push", "KyPost", NotificationManager.IMPORTANCE_DEFAULT))

        PushNotificationDispatcher.ensureChannel(context)

        val channel = manager.getNotificationChannel("kypost_push")
        assertEquals(context.getString(R.string.brand_name), channel.name.toString())
        assertEquals(org.kysecurity.mail.BuildConfig.BRAND_NAME, channel.name.toString())
    }
}
