package org.kysecurity.mail.pgp

import org.kysecurity.mail.mail.mailDomain

/** What a hosted server's key lookup means for one composition. */
internal sealed class HostedCheck {
    /** A self-hosted server: the Encrypt chip alone decides, as ever. */
    object NotHosted : HostedCheck()

    /** The lookup failed or left someone out. Never read as "nobody has a key". */
    object Unknown : HostedCheck()

    /** Nothing can be sent to these entries, so nobody was looked up. */
    data class NotAddresses(val entries: List<String>) : HostedCheck()

    /** [mustEncrypt] have a key on the server, [refused] have none and get no readable copy there;
     *  [readable] are the others without a key. [withKey] are outside and have one, so they get a
     *  readable copy only while Encrypt is off. */
    data class Known(
        val mustEncrypt: List<String>,
        val refused: List<String>,
        val readable: List<String>,
        val withKey: List<String> = emptyList(),
    ) : HostedCheck() {
        /** Who gets a readable copy of a message that isn't encrypted. */
        val readableIfPlain: List<String> get() = readable + withKey
    }
}

/** [answer] with what the app knows without asking: whoever is on one of [ownDomains] is on this server,
 *  whatever it says, so they get an encrypted copy or none. Domains match exactly. */
internal fun hostedCheckOf(answer: RecipientKeyResult.Success, ownDomains: Set<String>): HostedCheck.Known {
    fun own(address: String) = mailDomain(address) in ownDomains
    val refused = answer.refused + answer.keyless.filter { it !in answer.refused && own(it) }
    return HostedCheck.Known(
        mustEncrypt = answer.mustEncrypt + answer.outsideWithKey.filter(::own),
        refused = refused,
        readable = answer.keyless - refused.toSet(),
        withKey = answer.outsideWithKey.filterNot(::own),
    )
}

internal enum class HostedSendStep {
    GO,

    /** Turn Encrypt on, then send. */
    ENCRYPT,

    /** Someone must get an encrypted copy, and this app can't encrypt for this account. */
    WEBMAIL,

    /** Someone on the server has no key: nothing can go to them. */
    NO_KEY,

    /** Say who gets a readable copy; the next Send goes out. */
    NAME_READABLE,

    STOP_UNKNOWN,

    /** An entry is no address that mail can go to: say what is wrong with it. */
    BAD_ADDRESS,
}

/** The rule at Send. [named] is who the screen has already said gets a readable copy, in lower case.
 *  With [encrypting] on, a recipient without a key stops the send later (`KeysMissing`): one message
 *  never carries encrypted and readable copies from here. */
internal fun hostedSendStep(
    check: HostedCheck,
    encrypting: Boolean,
    canEncrypt: Boolean,
    named: Set<String>,
): HostedSendStep = when (check) {
    HostedCheck.NotHosted -> HostedSendStep.GO
    HostedCheck.Unknown -> HostedSendStep.STOP_UNKNOWN
    is HostedCheck.NotAddresses -> HostedSendStep.BAD_ADDRESS
    is HostedCheck.Known -> when {
        check.refused.isNotEmpty() -> HostedSendStep.NO_KEY
        encrypting -> HostedSendStep.GO
        check.mustEncrypt.isNotEmpty() -> if (canEncrypt) HostedSendStep.ENCRYPT else HostedSendStep.WEBMAIL
        check.readableIfPlain.any { it.lowercase() !in named } -> HostedSendStep.NAME_READABLE
        else -> HostedSendStep.GO
    }
}
