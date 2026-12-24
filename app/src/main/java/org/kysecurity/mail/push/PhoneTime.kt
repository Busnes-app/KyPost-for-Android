package org.kysecurity.mail.push

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import kotlin.random.Random

/** The phone's clocks, read together. */
data class PhoneTime(
    /** The wall clock, which the person can set. */
    val wallMs: Long,
    /** Since the phone started, asleep or not; nobody can set it. */
    val elapsedMs: Long,
    /** Which start of the phone [elapsedMs] counts from. Below zero when the phone doesn't say: a
     *  number of this process only, so [elapsedMs] counts until the app stops. */
    val boot: Int,
) {
    companion object {
        private val unknownBoot = -Random.nextInt(1, Int.MAX_VALUE)

        fun now(context: Context) = PhoneTime(
            System.currentTimeMillis(),
            SystemClock.elapsedRealtime(),
            runCatching { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) }.getOrDefault(unknownBoot),
        )
    }
}
