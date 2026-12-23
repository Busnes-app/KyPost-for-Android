package org.kysecurity.mail.pgp

import org.kysecurity.mail.ProcessState

/**
 * One enrollment's permission to write, taken when it starts. What it puts in the vault or in
 * [EnrollmentSession] goes through [take], and [EnrollmentTeardown.destroy] runs inside [erase]: the
 * two take turns, and an enrollment writes nothing once its account was left. Every way to leave an
 * account ends the process session or destroys the vault, so those two are what is compared. While an
 * account is being left ([whileLeaving]) none can begin: its pairing is still readable then.
 */
internal class EnrollmentTurn private constructor(
    private val erased: Long,
    private val session: Long,
    private val epoch: Long?,
) {
    constructor() : this(begin(), ProcessState.generation(), null)

    fun isCurrent(): Boolean = erased == erasures && ProcessState.isCurrent(session)

    /** For the last step: a lock from here on counts as too late as well. */
    fun lastStep() = EnrollmentTurn(erased, session, EnrollmentSession.epoch)

    /** Runs [write], or returns null having written nothing. Never prompt inside it. */
    fun <T : Any> take(write: () -> T): T? = synchronized(LOCK) {
        if (isCurrent() && (epoch == null || epoch == EnrollmentSession.epoch)) write() else null
    }

    /** Runs [write] if the account is still the paired one, though its key may be gone. */
    fun <T : Any> ifAccountStays(write: () -> T): T? = synchronized(LOCK) {
        if (leaving == 0 && ProcessState.isCurrent(session)) write() else null
    }

    fun hold(install: () -> Unit): Boolean =
        take { EnrollmentSession.installIfCurrent(epoch ?: EnrollmentSession.epoch, install) } == true

    companion object {
        private val LOCK = Any()

        @Volatile
        private var erasures = 0L

        @Volatile
        private var leaving = 0

        /** [erasures] before [leaving]: [whileLeaving] changes them so that a turn taken at any moment
         *  of it is over, also after it returned. */
        private fun begin(): Long = erasures.let { if (leaving == 0) it else NEVER }

        private const val NEVER = -1L

        /** Every way to leave an account runs inside this, until its pairing is gone. It opens again
         *  whatever happens in [leave]. In memory only: a restart finds the old pairing only if
         *  nothing of it was destroyed yet, and otherwise none, and without one no enrollment starts. */
        suspend fun <T> whileLeaving(leave: suspend () -> T): T {
            synchronized(LOCK) { leaving++; erasures++ }
            try {
                return leave()
            } finally {
                synchronized(LOCK) { erasures++; leaving-- }
            }
        }

        fun <T> erase(destroy: () -> T): T = synchronized(LOCK) {
            erasures++
            destroy()
        }
    }
}
