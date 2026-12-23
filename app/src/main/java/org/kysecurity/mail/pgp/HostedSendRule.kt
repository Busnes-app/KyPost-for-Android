package org.kysecurity.mail.pgp

/** What a hosted server's key lookup means for one composition. */
internal sealed class HostedCheck {
    /** A self-hosted server: the Encrypt chip alone decides, as ever. */
    object NotHosted : HostedCheck()

    /** The lookup failed or left someone out. Never read as "nobody has a key". */
    object Unknown : HostedCheck()

    /** [mustEncrypt] have a key on the server, [refused] have none and get no readable copy there;
     *  [readable] are the others without a key. */
    data class Known(
        val mustEncrypt: List<String>,
        val refused: List<String>,
        val readable: List<String>,
    ) : HostedCheck()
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
    is HostedCheck.Known -> when {
        check.refused.isNotEmpty() -> HostedSendStep.NO_KEY
        encrypting -> HostedSendStep.GO
        check.mustEncrypt.isNotEmpty() -> if (canEncrypt) HostedSendStep.ENCRYPT else HostedSendStep.WEBMAIL
        check.readable.any { it.lowercase() !in named } -> HostedSendStep.NAME_READABLE
        else -> HostedSendStep.GO
    }
}
