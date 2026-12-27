package org.kysecurity.mail.security

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage

/** Closes what an earlier test left open and waits until the app counts as closed. Otherwise a wipe opens its screen,
 *  waits for somebody to read it, and that screen begins an unfinished wipe again: here the process goes on. */
internal fun closeEveryScreen() {
    val instrumentation = InstrumentationRegistry.getInstrumentation()
    repeat(150) {
        var closed = false
        instrumentation.runOnMainSync {
            val live = Stage.entries.filter { it != Stage.DESTROYED && it != Stage.PRE_ON_CREATE }
                .flatMap { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(it) }
            live.forEach { it.finish() }
            closed = live.isEmpty() && !ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        }
        if (closed) return EraseScreen.reset()
        Thread.sleep(100)
    }
    error("a screen stays open")
}
