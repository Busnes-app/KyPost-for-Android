package org.kysecurity.mail

import android.annotation.SuppressLint
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.WorkManager
import androidx.work.impl.WorkManagerImpl
import androidx.work.testing.WorkManagerTestInitHelper
import org.junit.rules.ExternalResource

/**
 * A WorkManager that never runs anything, for tests about what is enqueued: the real worker would make a live,
 * credentialed network call. The app's own is put back afterwards. The suite runs in one process, and the fake
 * would otherwise stay for every test after this one, where queued work then never starts.
 */
@SuppressLint("RestrictedApi") // Nothing public puts the real one back.
class FakeWorkManager : ExternalResource() {
    private lateinit var real: WorkManagerImpl

    override fun before() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        real = WorkManager.getInstance(context) as WorkManagerImpl
        WorkManagerTestInitHelper.initializeTestWorkManager(context, Configuration.Builder().setExecutor { }.build())
    }

    override fun after() = WorkManagerImpl.setDelegate(real)
}
