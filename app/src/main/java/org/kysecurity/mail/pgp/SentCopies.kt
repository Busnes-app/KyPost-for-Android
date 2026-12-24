package org.kysecurity.mail.pgp

import org.kysecurity.mail.mail.entryAddresses

/** Who got one kind of copy, from inside a Sent copy. [any] follows from the header alone: whoever
 *  can't be shown still got that copy. Only what looks like an address is ever in [shown]. */
data class CopyRecipients(val any: Boolean, val shown: List<String>, val hidden: Boolean)

/** How a sent message went out, as webmail records it for a message with both kinds of copies. It
 *  can only take back that a message is encrypted, never claim it. */
data class SentCopies(val encrypted: CopyRecipients, val readable: CopyRecipients)

/** Null unless the message records a readable copy: then nothing about its label changes. */
fun sentCopiesOf(encryptedHeader: String?, readableHeader: String?): SentCopies? =
    SentCopies(copyRecipients(encryptedHeader), copyRecipients(readableHeader)).takeIf { it.readable.any }

private fun copyRecipients(header: String?): CopyRecipients {
    val entries = entryAddresses(header.orEmpty())
    val shown = entries.filter(SHOWN_ADDRESS::matches).distinct()
    return CopyRecipients(!header.isNullOrBlank(), shown, shown.isEmpty() || entries.any { it !in shown })
}

private val SHOWN_ADDRESS = Regex("""[^\s@<>\p{C}]+@[^\s@<>\p{C}]+""")
