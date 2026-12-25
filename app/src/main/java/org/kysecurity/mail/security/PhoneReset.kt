package org.kysecurity.mail.security

import android.app.ActivityManager
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** The two ways a wipe ends this process. The device tests run inside it, so their runner replaces both. */
internal object PhoneReset {
    private const val CLOSE_MS = 500L

    /** The same as "Clear storage" in Android's settings: the app's files, Keystore keys, jobs, notifications and
     *  permissions, for this user or work profile only. False when Android refuses. */
    @Volatile
    var clear: (Context) -> Boolean = { context ->
        context.getSystemService(ActivityManager::class.java).clearApplicationUserData()
    }

    /** After a wipe by hand: what this process still holds is of the erased account. */
    @Volatile
    var endProcess: suspend (Context) -> Unit = { context ->
        runCatching {
            withContext(Dispatchers.Main) {
                context.getSystemService(ActivityManager::class.java).appTasks.forEach { it.finishAndRemoveTask() }
            }
        }.onFailure { android.util.Log.e("PhoneReset", "Could not close the screens", it) }
        // After the tasks are closed, or Android would open the screen again.
        delay(CLOSE_MS)
        android.os.Process.killProcess(android.os.Process.myPid())
    }
}
