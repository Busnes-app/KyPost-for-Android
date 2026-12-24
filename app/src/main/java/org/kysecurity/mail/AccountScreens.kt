package org.kysecurity.mail

import android.app.Activity
import android.app.ActivityManager
import android.app.Application
import android.content.Context
import android.os.Bundle
import java.util.concurrent.CopyOnWriteArraySet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Closes every screen when the account ends: an open inbox, message or draft keeps what it shows. */
object AccountScreens : Application.ActivityLifecycleCallbacks {
    private val open = CopyOnWriteArraySet<Activity>()

    /** Also ends the tasks, for screens Android has put away and would rebuild; that takes them out of Recents too. */
    suspend fun closeAll(context: Context) = withContext(Dispatchers.Main.immediate) {
        // First: a screen another app opened, such as a share, is in a task of that app.
        open.forEach { it.finish() }
        context.getSystemService(ActivityManager::class.java)?.appTasks?.forEach { task ->
            runCatching { task.finishAndRemoveTask() }
                .onFailure { android.util.Log.w("AccountScreens", "Could not end a task", it) }
        }
        Unit
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) { open += activity }
    override fun onActivityDestroyed(activity: Activity) { open -= activity }
    override fun onActivityStarted(activity: Activity) = Unit
    override fun onActivityResumed(activity: Activity) = Unit
    override fun onActivityPaused(activity: Activity) = Unit
    override fun onActivityStopped(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
}
