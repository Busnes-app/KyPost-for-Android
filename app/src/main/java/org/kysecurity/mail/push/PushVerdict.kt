package org.kysecurity.mail.push

/** What is done with a push that arrived. */
internal enum class PushVerdict {
    /** It is the paired account's: kept and shown. */
    TAKE,

    /** It may be the paired account's or one's that is gone. Nothing in it is used. The paired account's server
     *  is asked instead: it queues every notification before it sends it, sign-in requests too. */
    PULL,

    /** It is not the paired account's. */
    DROP,
}

/** The one place that decides whose a push is. `PushVerdictTest` has the table.
 *
 *  A pull isn't in it: its answer comes from the paired account's own server, for this pairing's credentials,
 *  and [PullSyncCoordinator] drops an answer whose session has ended. */
internal fun pushVerdict(
    /** [CHANNEL_TRANSPORT] or [UNIFIED_PUSH_TRANSPORT]. */
    route: String,
    /** [DEVICE_FIELD] of the push. Null or blank from a server that is older, and by UnifiedPush. */
    named: String?,
    /** The device ID of this phone's pairing. Null from a very old server. */
    ours: String?,
    /** An account is paired, and neither being removed nor being replaced. */
    paired: Boolean,
    /** The route is in [org.kysecurity.mail.security.SecurityWipe.transportsOwed]: an account that is gone may
     *  still come by it. */
    routeOwed: Boolean,
    /** Another pairing has been on this phone: [org.kysecurity.mail.security.SecurityWipe.accountLeft]. */
    accountLeft: Boolean,
): PushVerdict {
    val names = named?.takeIf { it.isNotBlank() }
    val own = ours?.takeIf { it.isNotBlank() }
    return when {
        !paired -> PushVerdict.DROP
        names != null && own != null && names != own -> PushVerdict.DROP
        routeOwed -> PushVerdict.PULL
        names != null && own != null -> PushVerdict.TAKE
        // It could be decrypted, so it came to the registration this phone has now: the keys of one that is
        // gone went with it.
        route == UNIFIED_PUSH_TRANSPORT -> PushVerdict.TAKE
        // Google can hold a push for weeks, also one for a token that is deleted by now.
        accountLeft -> PushVerdict.PULL
        else -> PushVerdict.TAKE
    }
}
