package org.kysecurity.mail.contacts.device

import android.content.Context
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.security.SecurityWipe

/** The phone's address book is outside the app's own storage, and what is written there after an erase nobody
 *  finds again. So each write checks its session under the lock that [clear] takes: it is either deleted with
 *  the rest or not made at all. Whoever erases ends the session first. */
internal object PhoneBook {
    private val lock = Any()

    fun isOpen(context: Context, session: Long): Boolean =
        ProcessState.isCurrent(session) && !SecurityWipe.wipeInterrupted(context)

    /** Throws when the account of [session] has left. */
    fun <T> write(context: Context, session: Long, block: () -> T): T = synchronized(lock) {
        check(isOpen(context, session)) { "The account these contacts belong to has left this phone" }
        block()
    }

    fun <T> clear(block: () -> T): T = synchronized(lock, block)
}
