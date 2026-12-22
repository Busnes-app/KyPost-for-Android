package org.kysecurity.mail.pgp

import org.kysecurity.mail.ProcessState

/**
 * One enrollment's permission to write, taken when it starts. What it puts in the vault or in
 * [EnrollmentSession] goes through [take], and [EnrollmentTeardown.destroy] runs inside [erase]: the
 * two take turns, and an enrollment writes nothing once its account was left. Every way to leave an
 * account ends the process session or destroys the vault, so those two are what is compared.
 */
internal class EnrollmentTurn private constructor(
    private val erased: Long,
    private val session: Long,
    private val epoch: Long?,
) {
    constructor() : this(erasures, ProcessState.generation(), null)

    fun isCurrent(): Boolean = erased == erasures && ProcessState.isCurrent(session)

    /** For the last step: a lock from here on counts as too late as well. */
    fun lastStep() = EnrollmentTurn(erased, session, EnrollmentSession.epoch)

    /** Runs [write], or returns null having written nothing. Never prompt inside it. */
    fun <T : Any> take(write: () -> T): T? = synchronized(LOCK) {
        if (isCurrent() && (epoch == null || epoch == EnrollmentSession.epoch)) write() else null
    }

    fun hold(install: () -> Unit): Boolean =
        take { EnrollmentSession.installIfCurrent(epoch ?: EnrollmentSession.epoch, install) } == true

    companion object {
        private val LOCK = Any()

        @Volatile
        private var erasures = 0L

        fun <T> erase(destroy: () -> T): T = synchronized(LOCK) {
            erasures++
            destroy()
        }
    }
}
