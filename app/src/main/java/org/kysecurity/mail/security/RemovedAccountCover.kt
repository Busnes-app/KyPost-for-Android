package org.kysecurity.mail.security

import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import android.os.Bundle
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** Closes the screens of an account that has left this phone, also those Android restores after a restart. */
internal object RemovedAccountCover {
    /** Screens are numbered in the order they open. Those up to [closedUpTo] are never shown again. */
    data class State(val closedUpTo: Int = -1) {
        fun hasClosed(number: Int) = number <= closedUpTo
    }

    private const val KEY_NUMBER = "org.kysecurity.mail.screen_number"
    private const val KEY_PROCESS = "org.kysecurity.mail.screen_process"

    /** The number of every screen restored from an earlier process. */
    private const val RESTORED = 0

    private var process = newProcess()
    private var lastNumber = RESTORED
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()

    private fun newProcess() = java.util.UUID.randomUUID().toString()

    /** On the main thread, as [numberOf]: every screen open now closes, and only new ones are shown. */
    fun close() = _state.update { State(closedUpTo = lastNumber) }

    /** At the start of the process, when the account the earlier one showed is gone. */
    fun closeRestored() = _state.update { it.copy(closedUpTo = maxOf(it.closedUpTo, RESTORED)) }

    /** [keepRestored]: a screen that shows no mail may go on where it was. */
    fun numberOf(saved: Bundle?, keepRestored: Boolean): Int = when {
        saved?.getString(KEY_PROCESS) == process -> saved.getInt(KEY_NUMBER)
        saved == null || keepRestored -> ++lastNumber
        else -> RESTORED
    }

    /** For a screen that is no [LockedActivity]. */
    fun finishWhenClosed(activity: androidx.activity.ComponentActivity) {
        val number = numberOf(null, keepRestored = false)
        activity.lifecycleScope.launch { state.collect { if (it.hasClosed(number)) activity.finish() } }
    }

    fun save(outState: Bundle, number: Int) {
        outState.putString(KEY_PROCESS, process)
        outState.putInt(KEY_NUMBER, number)
    }

    @androidx.annotation.VisibleForTesting
    fun startProcessAgain() {
        process = newProcess()
        _state.value = State()
    }
}
