package org.kysecurity.mail.pgp

import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.mailDomain

/** What a hosted server's key lookup means for one composition. */
internal sealed class HostedCheck {
    /** A self-hosted server: the Encrypt chip alone decides, as ever. */
    object NotHosted : HostedCheck()

    /** The lookup failed or left someone out. Never read as "nobody has a key". */
    object Unknown : HostedCheck()

    /** [Unknown], and why: too many new addresses were looked up today. */
    object LookupLimit : HostedCheck()

    /** [Unknown], and why: more recipients than one message can have. */
    object TooMany : HostedCheck()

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

/** A [check] and the account that was asked, which is the only one it holds for; null when none was. */
internal data class CheckedRecipients(val check: HostedCheck, val account: MailAccount? = null)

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

/** The rule at Send. [canEncrypt]: on this phone, not by the server. [named] is who the screen has already said gets a readable copy, in lower case.
 *  With [encrypting] on, a recipient without a key stops the send later (`KeysMissing`): one message
 *  never carries encrypted and readable copies from here. */
internal fun hostedSendStep(
    check: HostedCheck,
    encrypting: Boolean,
    canEncrypt: Boolean,
    named: Set<String>,
): HostedSendStep = when (check) {
    HostedCheck.NotHosted -> HostedSendStep.GO
    HostedCheck.Unknown, HostedCheck.LookupLimit, HostedCheck.TooMany -> HostedSendStep.STOP_UNKNOWN
    is HostedCheck.NotAddresses -> HostedSendStep.BAD_ADDRESS
    is HostedCheck.Known -> when {
        check.refused.isNotEmpty() -> HostedSendStep.NO_KEY
        // Before [encrypting]: on a server-held key Encrypt is on too, and the server gets the text.
        check.mustEncrypt.isNotEmpty() && !canEncrypt -> HostedSendStep.WEBMAIL
        encrypting -> HostedSendStep.GO
        check.mustEncrypt.isNotEmpty() -> HostedSendStep.ENCRYPT
        check.readableIfPlain.any { it.lowercase() !in named } -> HostedSendStep.NAME_READABLE
        else -> HostedSendStep.GO
    }
}

/** A calendar answer by mail can only be readable: whether it may go to an organizer with this [check]. */
internal enum class ReadableReply { ALLOWED, ON_THIS_SERVER, NO_ADDRESS, UNKNOWN }

internal fun readableReply(check: HostedCheck): ReadableReply = when (check) {
    HostedCheck.NotHosted -> ReadableReply.ALLOWED
    is HostedCheck.NotAddresses -> ReadableReply.NO_ADDRESS
    is HostedCheck.Known ->
        if (check.mustEncrypt.isEmpty() && check.refused.isEmpty()) ReadableReply.ALLOWED else ReadableReply.ON_THIS_SERVER
    HostedCheck.Unknown, HostedCheck.LookupLimit, HostedCheck.TooMany -> ReadableReply.UNKNOWN
}
