package org.kysecurity.mail

import org.kysecurity.mail.mail.OutgoingAttachment

/** Survives [LockedActivity] finishing a compose screen. In-memory only, never on disk. */
object ComposeDraftCache : ProcessScopedState {
    @Volatile
    private var draft: CachedDraft? = null

    /** Sealed on [clear] so a late async `onStop` callback cannot resurrect a wiped draft. */
    @Volatile
    private var sealed: Boolean = false

    /** The compose screen that saved [draft], and every compose screen not yet destroyed. A draft
     *  whose screen is still alive (stopped behind the Inbox tab) is that screen's, not a lost one:
     *  restoring it into a new Reply replaced the reply, and left two screens able to send it. */
    @Volatile
    private var owner: Int = 0
    private val liveScreens = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()

    /** Screens whose composition is over (sent, saved or discarded): their late saves are refused. */
    private val doneScreens = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()

    fun opened(screen: Int) { liveScreens += screen }

    fun closed(screen: Int) {
        liveScreens -= screen
        doneScreens -= screen
    }

    init {
        ProcessState.register(this)
    }

    fun save(draft: CachedDraft, screen: Int = 0) {
        if (sealed || screen in doneScreens) return
        this.draft = draft.takeIf { it.hasContent() }
        owner = screen
    }

    /** Returns and clears, and unseals: a screen asking for the draft is a live session. */
    fun take(): CachedDraft? {
        val current = draft
        draft = null
        sealed = false
        return current
    }

    /** What a compose screen opens with. A new public mailto/share request starts clean: restoring
     *  an unrelated draft would replace what the sending app asked the user to send. Recreating
     *  that screen (a rotation) is the same composition and takes its own draft back. */
    fun takeOnOpen(newExternalRequest: Boolean): CachedDraft? {
        if (!newExternalRequest) {
            if (owner == 0 || owner !in liveScreens) return take()
            // Not ours to restore, but this is still a live session: unseal so this screen's own
            // saves count, as take() would.
            sealed = false
            return null
        }
        // Drop, never zero: the attachment arrays are shared with a compose screen that may still
        // be alive or a send still in flight. Only a session boundary (resetForNewSession) wipes.
        clear()
        take() // Unseals, so this new composition can survive a lock teardown.
        return null
    }

    fun clear() {
        draft = null
        owner = 0
        sealed = true
    }

    /** [screen]'s composition is over: drops the draft only if it is [screen]'s, and refuses that
     *  screen's late saves. Sealing the whole cache here lost a composer still alive behind it:
     *  its rotation snapshot was refused and the recreated screen came back without its edits. */
    fun clear(screen: Int) {
        doneScreens += screen
        if (owner == screen) {
            draft = null
            owner = 0
        }
    }

    /** Zeroes rather than merely dropping — see [ForwardAttachmentHandoff.resetForNewSession].
     *  [clear] deliberately does NOT: an ordinary "draft consumed" drop shares these instances with
     *  a compose screen that may still be alive, and only a session boundary owns them outright. */
    override fun resetForNewSession() {
        draft?.attachments?.forEach { it.wipe() }
        clear()
    }
}

data class CachedDraft(
    val to: String,
    val cc: String,
    val bcc: String,
    val subject: String,
    val bodyHtml: String,
    val attachments: List<OutgoingAttachment>,
    /** Cached so a fold cannot reset Encrypt and send in the clear. Not part of [hasContent]. */
    val encrypt: Boolean = false,
    val sign: Boolean = false,
    /** Kept so a reply restored after the app lock still threads. Not part of [hasContent]. */
    val replyTo: ReplyRef? = null,
    /** The draft this edits, so its old copy is still deleted after a lock teardown. */
    val sourceDraft: ReplyRef? = null,
    /** From, and whether it must still be chosen: a restore never turns "choose" into the primary. */
    val from: String = "",
    val fromRequired: Boolean = false,
    /** [from] was known to be masked: the restored screen may not get the addresses again. */
    val fromMasked: Boolean = false,
    /** The signature it was given, and whether that still has to go for a masked From. */
    val signature: String = "",
    val signatureToGo: Boolean = false,
    /** A saved draft whose From is not known yet to be masked or not. */
    val draftUnchecked: Boolean = false,
    /** An earlier send of it got no answer, so the next one asks first. */
    val unanswered: org.kysecurity.mail.mail.MailOutcome.SendUnanswered? = null,
) {
    /** An untouched compose screen is not worth restoring, and caching it would silently
     *  resurrect an empty draft over a later Reply's prefilled fields. */
    fun hasContent(): Boolean =
        to.isNotBlank() || cc.isNotBlank() || bcc.isNotBlank() ||
            subject.isNotBlank() || attachments.isNotEmpty() ||
            bodyHtml.isNotBlank()
}
