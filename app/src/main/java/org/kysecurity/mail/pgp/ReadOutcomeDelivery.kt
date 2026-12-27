package org.kysecurity.mail.pgp

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Owns attachment arrays until rendering accepts them. Record ownership INSIDE the worker:
 *  withContext may discard its return value when delivery to the cancelled caller resumes. */
internal suspend fun deliverReadOutcome(
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
    accountStays: () -> Boolean = { true },
    read: suspend () -> ReadOutcome,
    render: (ReadOutcome) -> Boolean,
) {
    var pending: ReadOutcome? = null
    try {
        val outcome = withContext(dispatcher) { read().also { pending = it } }
        // The account was left while the message was being opened: it is dropped, not shown.
        if (!accountStays()) render(ReadOutcome.NotEnrolled) else if (render(outcome)) pending = null
    } finally {
        (pending as? ReadOutcome.Decrypted)?.body?.attachments?.forEach { it.bytes.fill(0) }
    }
}

/** Only a message no key here opens asks about newer keys; every other failure keeps its own reason. */
internal suspend fun ReadOutcome.orKeysChanged(keysChanged: suspend () -> Boolean): ReadOutcome =
    if (this is ReadOutcome.DecryptFailed && noKey && keysChanged()) ReadOutcome.KeysChanged else this
