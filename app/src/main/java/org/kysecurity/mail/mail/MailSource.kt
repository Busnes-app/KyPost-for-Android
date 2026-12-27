package org.kysecurity.mail.mail

import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.Email

sealed class MailOutcome<out T> {
    data class Success<T>(val value: T) : MailOutcome<T>()

    /** Relay 400 "imap configuration is required*" — direct the user to the web app, never a form. */
    data class NotConfigured(val message: String) : MailOutcome<Nothing>()

    /** Relay/pairing 401 — re-pair the device. */
    data class Unauthorized(val message: String) : MailOutcome<Nothing>()

    /** Relay 503 (either flavor: no PAIRING_SECRET, or IMAP client unavailable). */
    data class ServiceUnavailable(val message: String) : MailOutcome<Nothing>()

    /** Relay 502 upstream IMAP/SMTP failure — safe to retry with backoff. */
    data class UpstreamFailure(val message: String) : MailOutcome<Nothing>()

    /** Any other 400, or a local validation failure. */
    data class BadRequest(val message: String) : MailOutcome<Nothing>()

    /** TLS certificate didn't match the pin captured at pairing time — could be a legitimate
     *  cert rotation on the user's own server, or an active MITM; either way, do not silently
     *  fall back to trusting it. */
    data class CertificateMismatch(val message: String) : MailOutcome<Nothing>()

    /** Relay 409 `clientSideNeeded` — the account's PGP key is client-held; this app has none. */
    data class ClientSideNeeded(val message: String) : MailOutcome<Nothing>()

    /** Relay 409 `encryption_required`: a hosted server takes mail to [recipients] only encrypted to
     *  their key, and kept copies only encrypted. Nothing was sent or saved. [noKey] are those of
     *  them without a key, whom nobody on the server can write to. [message] is the server's own
     *  wording for the route that was called. */
    data class EncryptionRequired(val recipients: List<String>, val noKey: List<String>, val message: String) : MailOutcome<Nothing>()

    /** Relay 409 `keylessRecipients`. Nothing was delivered; re-sending with the opt-in is safe. */
    data class PickupFallbackNeeded(
        val keylessRecipients: List<String>,
        val message: String,
    ) : MailOutcome<Nothing>()

    /** The relay accepted the request and answered 200, but named this message in `failed[]` (or
     *  processed nothing at all) — the mailbox is read-only, the UID is gone, IMAP refused. The
     *  request reached the server, so this must never be worded as a connectivity problem. */
    data class ActionRejected(val messageId: String, val message: String) : MailOutcome<Nothing>()

    /** The relay refused to thread a reply (400/404/502 naming the answered message) and sent
     *  nothing. Re-sending without the reply fields is safe, but only when the user asks. */
    data class ReplyThreadingRefused(val message: String) : MailOutcome<Nothing>()

    /** The whole message went out and no answer came back, so it may have been sent. The user looks in Sent
     *  before sending it again. [held] when it was to wait on the server: then it may be in Scheduled. */
    data class SendUnanswered(val held: Boolean) : MailOutcome<Nothing>()

    /** Relay 429 with Retry-After — the server's per-device lockout after repeated bad
     *  credentials. [retryAfterSeconds] is null when the header was absent or unparseable;
     *  callers should still back off rather than retrying immediately. */
    data class RateLimited(val message: String, val retryAfterSeconds: Long?) : MailOutcome<Nothing>()

    /** Relay 403 `encryption_setup_required` (KyPost-Server #666): the account owes encryption
     *  setup on the web, so every mailbox route is withheld. Not a sign-out and not retryable;
     *  [message] is the server's own wording, null when it sent none. */
    data class EncryptionSetupRequired(val message: String?) : MailOutcome<Nothing>()
}

/** Wording tailored per failure kind, per docs/Mobile_Mail_Relay.md's error table — never auto-clears
 *  pairing on 401/503, only points the user at the places that would (Settings/PushPairingActivity). */
fun MailOutcome<*>.userFacingMessage(): String? = when (this) {
    is MailOutcome.Success -> null
    is MailOutcome.NotConfigured -> "Set up your mail account on the web app first"
    // SESSION_ENDED is local: pairing or unlocking changed mid-request; the pairing itself is fine.
    is MailOutcome.Unauthorized -> if (message == SESSION_ENDED) {
        "Interrupted because this device's session changed — try again"
    } else {
        "Device pairing expired or invalid — re-pair this device in Settings"
    }
    is MailOutcome.ServiceUnavailable -> "Mail relay is unavailable: $message"
    is MailOutcome.UpstreamFailure -> "Couldn't reach the mail server: $message"
    is MailOutcome.BadRequest -> message
    // Reconnect, NOT unpair/re-pair. Both end the current pairing, but only one keeps the mailbox:
    // reconnectToServer clears the credential and the pin and destroys nothing, while unpairing runs
    // the account-replacement purge — and a purge that cannot prove itself escalates to erasing the
    // device. Recommending the destructive ceremony for a routine certificate renewal is how a
    // renewed cert became a wiped mailbox.
    is MailOutcome.CertificateMismatch -> "This server's certificate has changed since pairing — if you expect this (e.g. you renewed your server's certificate), scan a fresh pairing code from your server's web page, or use \"Reconnect to server\" on the pairing screen. Both keep your downloaded mail, contacts and keys."
    is MailOutcome.ClientSideNeeded -> "This account's PGP key is end-to-end protected, so signing and encryption aren't available on mobile. Send without them, or use webmail."
    is MailOutcome.EncryptionRequired -> message.ifBlank { "This must be encrypted on your device — nothing was sent or saved. Use webmail." }
    is MailOutcome.PickupFallbackNeeded ->
        "No PGP key on file for ${keylessRecipients.joinToString(", ")} — nothing was sent."
    // The relay's own words for why this one message could not be actioned; the caller already
    // prefixes the action ("Archive failed: ...").
    is MailOutcome.ActionRejected -> message
    is MailOutcome.ReplyThreadingRefused -> message
    is MailOutcome.SendUnanswered -> "This message may already have been sent. Check Sent before you send it again."
    is MailOutcome.RateLimited -> retryAfterSeconds
        ?.let { "Too many failed attempts — try again in ${formatRetryAfter(it)}" }
        ?: "Too many failed attempts — try again later"
    is MailOutcome.EncryptionSetupRequired -> message ?: "Finish email encryption setup in ${BuildConfig.BRAND_NAME} on the web, then come back."
}

/** A hosted server's 429 `key_lookup_limit`, on every route that looks up recipients. */
internal const val KEY_LOOKUP_LIMIT_MESSAGE = "Too many new addresses were looked up today, so it can't be told who gets encrypted mail. " +
    "Nothing was sent. Save this message as a draft and try again later, or take out the newest addresses."

internal fun formatRetryAfter(seconds: Long): String = when {
    seconds < 60 -> "$seconds seconds"
    seconds < 120 -> "a minute"
    else -> "${seconds / 60} minutes"
}

/** Where the next fetch should resume from, carried back as a *fact* rather than written by the
 *  fetch itself. [MailRepository] commits it only after the messages it describes are durable in
 *  Room — advancing it first meant a failed reconcile made the relay skip that mail forever
 *  (until the daily self-heal). [subscriberId] is the one the fetch actually authenticated as, so
 *  a re-pair mid-fetch cannot scope the cursor to the wrong account. */
data class MailCheckpoint(
    val subscriberId: String,
    /** Blank when the relay sent no cursor — nothing to advance. */
    val cursor: String,
    /** True when this fetch asked for since=0, so the daily full-resync stamp is due. */
    val wasFullResync: Boolean,
)

data class MailFetchResult(
    val tabs: List<String>,
    val messages: List<Email>,
    // The rest only matter when isDelta is true (docs/Mobile_Mail_Relay.md Part 5 v2); a false/default
    // value means `messages` is a full snapshot, exactly like the pre-delta response shape.
    val isDelta: Boolean = false,
    val updatedMessageIds: Set<String> = emptySet(),
    val removedMessageIds: List<String> = emptyList(),
    // True when we sent since=0. Older relays label such a response `delta: true`, so trust this.
    val isFullWindow: Boolean = false,
    /** Null only for sources that have no cursor to keep (tests, non-relay sources). */
    val checkpoint: MailCheckpoint? = null,
    /** Pushed below the window, still on the server: keep, never delete. */
    val agedOutMessageIds: List<String> = emptyList(),
    /** More new mail than the window holds; the rest is paged from [nextBefore]. */
    val hasMore: Boolean = false,
    val nextBefore: String? = null,
)

/** One `before=` page, newest first. [hasMore] is null when the server ignored `before=` and
 *  answered with its newest window instead (pre-KyPost-Server #348). */
data class MailPage(val messages: List<Email>, val hasMore: Boolean?, val nextBefore: String?)
data class FolderInfo(val path: String, val deletable: Boolean, val special: String? = null)
data class FolderListResult(val parent: String, val folders: List<FolderInfo>)

enum class MailAction { DELETE, ARCHIVE, SPAM, READ, UNREAD, MOVE, SNOOZE }

data class MailActionOutcome(val processed: Int, val failed: List<Pair<String, String>>)

data class MailDraft(
    val to: String,
    val cc: String = "",
    val bcc: String = "",
    val subject: String,
    val body: String,
    val mode: String = "plain",
    val attachments: List<OutgoingAttachment> = emptyList(),
    /** Server-side PGP signing. Requires the account to have a PGP identity; the relay answers
     *  400 (plain text) if asked to sign without one. */
    val sign: Boolean = false,
    val encrypt: Boolean = false,
    /** Per-message opt-in: the fallback stores this plaintext on the server for up to seven days. */
    val allowPickupFallback: Boolean = false,
    /** A verified send-as alias to send from; blank sends as the account's primary address. */
    val from: String = "",
    /** An iTIP REPLY sent as a text/calendar alternative (KyPost-Server #354). Send only; the relay
     *  refuses it beside [sign] or [encrypt]. */
    val calendarReply: String? = null,
    /** The answered message, for server-side threading (KyPost-Server #352). Send only. */
    val replyToMessageId: String? = null,
    val replyToMailbox: String? = null,
    /** Send only: the relay holds it until then (KyPost-Server #388). */
    val sendAt: java.time.Instant? = null,
    /** Send only, with [sendAt] on a client-custody account: what Drafts gets back if the send
     *  fails, encrypted on this device to the account's own key. */
    val pgpDraft: String? = null,
    /** Send only: hold it for the user's Send delay (KyPost-Server #668). The relay ignores it
     *  with the delay Off; a client-custody account must also carry [pgpDraft]. */
    val sendDelay: Boolean = false,
    /** The account whose server allowed these recipients; the send goes out as it or not at all. */
    val account: MailAccount? = null,
) {
    /** Redacted: the body is the user's outgoing message. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "MailDraft(redacted)"
}

/** Whether [other] says the same to the same people from the same account: what a consent to this
 *  message covers. Recipients in their one form; files by identity, which a rebuilt message keeps. */
internal fun MailDraft.isSameMessageAs(other: MailDraft): Boolean {
    fun people(field: String) = splitRecipients(field).map(::addressKey)
    return people(to) == people(other.to) && people(cc) == people(other.cc) && people(bcc) == people(other.bcc) &&
        subject == other.subject && body == other.body && mode == other.mode &&
        attachments == other.attachments && sign == other.sign && encrypt == other.encrypt &&
        from == other.from && account == other.account
}

/** One attachment on its way out, held as DECODED bytes.
 *
 *  It used to carry base64 in a `String`, which was the wire form, retained for as long as the
 *  compose screen lived. That cost ~2.67x the file — base64 is 4/3, and ART stores `String` as
 *  UTF-16 — and, worse, a `String` cannot be zeroed, so a security wipe could drop the reference
 *  and nothing more. Encoding now happens at the two wire boundaries that need it
 *  (`RelayMailSource.toWireDto` and `buildProtectedContent`) and nowhere else.
 *
 *  Not a `data class`: the generated `equals`/`hashCode` over [bytes] would be identity behind a
 *  structural-looking API, and the generated `toString` would print decrypted mail. Enforced by
 *  `SourceRulesTest`. */
class OutgoingAttachment(
    val name: String,
    val mimeType: String,
    val bytes: ByteArray,
) {
    val size: Int get() = bytes.size

    /** Overwrites the plaintext in place. Only for a session boundary — see [ComposeDraftCache]. */
    fun wipe() = java.util.Arrays.fill(bytes, 0)

    /** Redacted: the bytes are an attachment the user is sending. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "OutgoingAttachment(redacted)"
}

/** Only an already self-encrypted MIME message crosses the draft transport boundary. */
data class ClientEncryptedDraft(val to: String, val pgpDraft: String) {
    override fun toString(): String = "ClientEncryptedDraft(redacted)"
}

data class MailSendOutcome(
    val sentSaved: Boolean,
    val warning: String,
    /** The relay confirmed the iTIP part went out (KyPost-Server #354). An older relay omits it. */
    val calendarReplySent: Boolean = false,
    /** Non-null when the relay accepted it for later instead of sending it (202). */
    val scheduledAt: java.time.Instant? = null,
    /** Non-null when it is held for the Send delay: the id that cancels it, until [scheduledAt]. */
    val heldId: String? = null,
)

/** One `GET /api/inbox/conversations` group (KyPost-Server #667): [messageIds] are its members in
 *  the asked folder, oldest first; [sent] are your replies, left in their Sent folder. */
data class Conversation(val id: String, val messageIds: List<String>, val sent: List<Email> = emptyList())

/** One row of `GET /api/scheduled`. [status] is the server's: scheduled, sending, returning,
 *  returned, sent, queued, uncertain or failed. */
data class ScheduledSend(
    val id: String,
    val status: String,
    val reason: String,
    val sendAt: java.time.Instant?,
    val subject: String,
    val to: List<String>,
)

data class ClientEncryptedDelivery(val recipients: List<String>, val ciphertext: String)

// One delivery per BCC recipient: a shared ciphertext exposes every BCC recipient's key id.
data class ClientEncryptedMessage(
    val from: String,
    val to: List<String>,
    val cc: List<String>,
    val bcc: List<String>,
    val deliveries: List<ClientEncryptedDelivery>,
    /** The same message encrypted to the sender's own key. Never a plaintext body: the server
     *  refuses an unencrypted copy, and storing one would hand back in the clear exactly what the
     *  deliveries were protecting. */
    val sentCopy: String,
    /** Whether [deliveries], [sentCopy] and [draftCopy] are signed. No default: every sender says it. */
    val signed: Boolean,
    val mode: String = "html",
    /** The held keyring's generation; null for legacy armor. A converted account refuses a send
     *  that does not name its current generation (KyPost-Server #210). */
    val materialGeneration: Long? = null,
    /** With [draftCopy]: send at this time, not now. Every delivery's Date must name it. */
    val sendAt: java.time.Instant? = null,
    /** The message encrypted to the account's own key, recipients included, for Drafts if the
     *  scheduled send fails. */
    val draftCopy: String? = null,
    /** Hold it for the Send delay; needs [draftCopy]. */
    val sendDelay: Boolean = false,
    /** The reply reference, as on `/api/mail/send`; null on a new message or an unthreaded resend. */
    val replyToMessageId: String? = null,
    val replyToMailbox: String? = null,
    /** As [MailDraft.account]. */
    val account: MailAccount? = null,
)

data class MailMessageBody(
    val html: String,
    val bodyMode: String = "",
    val toAddresses: List<String>,
    val ccAddresses: List<String>,
    /** Where the server delivered it (`deliveredTo`); null when it cannot tell. See [replyFromAddress]. */
    val deliveredTo: List<String>? = null,
) {
    /** Redacted: the html is message content. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "MailMessageBody(redacted)"
}

/** One received attachment's metadata (no content), from GET /api/mail/attachments.
 *  [calendarMethod] is set only by a relay with KyPost-Server #353, and only on text/calendar. */
data class AttachmentInfo(
    val index: Int,
    val name: String,
    val mimeType: String,
    val size: Int,
    val calendarMethod: String = "",
)

/** Not a `data class`: the generated equals/hashCode would compare [bytes] by identity. */
class DownloadedAttachment(val name: String, val mimeType: String, val bytes: ByteArray)

/** The account a pairing speaks for; the same pair `isAccountReplacement` compares. */
data class MailAccount(val subscriberId: String, val serverUrl: String)

fun org.kysecurity.mail.push.PairingData.mailAccount() = MailAccount(subscriberId, serverUrl)

interface MailSource {
    /** [forceFullResync] requests since=0 (full re-fetch reported in delta shape) regardless of
     *  any persisted cursor — the documented self-heal for a missed removal notification. */
    fun fetchInbox(mailbox: String, limit: Int, forceFullResync: Boolean = false): MailOutcome<MailFetchResult>
    /** Mail older than [before], a list-row id. Metadata only; never moves the cursor. */
    fun fetchOlder(mailbox: String, limit: Int, before: String): MailOutcome<MailPage>

    /** Which of [ids] are still in [mailbox]; null when the server cannot tell (before
     *  KyPost-Server's `present=`). */
    fun presentIn(mailbox: String, ids: List<String>): MailOutcome<Set<String>?> = MailOutcome.Success(null)
    fun listFolders(parent: String?): MailOutcome<FolderListResult>

    /** Server-side search of one [mailbox]; rows carry no body, like the inbox. */
    fun searchMail(query: String, mailbox: String, limit: Int): MailOutcome<List<Email>>
    fun createFolder(parent: String, name: String): MailOutcome<Unit>
    fun renameFolder(folder: String, name: String): MailOutcome<Unit>
    fun deleteFolder(folder: String): MailOutcome<Unit>

    /** A non-null [account] is checked against the pairing the request is built from; on a
     *  mismatch nothing is sent. [wakeAt] is SNOOZE's, and only SNOOZE's. */
    fun performAction(
        action: MailAction,
        messageIds: List<String>,
        mailbox: String,
        targetMailbox: String? = null,
        account: MailAccount? = null,
        wakeAt: java.time.Instant? = null,
    ): MailOutcome<MailActionOutcome>
    /** [onCall] as for [sendMail]. */
    fun saveDraft(draft: MailDraft, onCall: (okhttp3.Call) -> Unit = {}): MailOutcome<Unit>
    /** [onCall] as for [sendMail]. */
    fun saveClientEncryptedDraft(draft: ClientEncryptedDraft, onCall: (okhttp3.Call) -> Unit = {}): MailOutcome<Unit>
    /** Null when unpaired. */
    fun currentAccount(): MailAccount?

    /** A non-null [account] is checked against the pairing the request is built from; on a
     *  mismatch nothing is sent. [onCall] receives the HTTP call before it runs, so its owner can
     *  cancel it. */
    fun sendMail(
        draft: MailDraft,
        account: MailAccount? = null,
        onCall: (okhttp3.Call) -> Unit = {},
    ): MailOutcome<MailSendOutcome>

    fun listScheduled(): MailOutcome<List<ScheduledSend>>

    /** Groups of two or more among [mailbox]'s newest [limit] messages; any other is its own. */
    fun fetchConversations(mailbox: String, limit: Int): MailOutcome<List<Conversation>> =
        MailOutcome.BadRequest("Not supported")

    /** The user's `conversations` switch (`GET /api/settings/mail`); on unless they turned it off. */
    fun conversationsEnabled(): MailOutcome<Boolean> = MailOutcome.BadRequest("Not supported")

    /** `PUT /api/settings/mail`; the success value is the setting as the server now holds it. */
    fun setConversationsEnabled(enabled: Boolean): MailOutcome<Boolean> = MailOutcome.BadRequest("Not supported")

    /** The primary mailbox's active addresses (`GET /api/mailboxes`), masked and aliases included,
     *  its primary address first; empty for an account without a native mailbox. */
    fun ownAddresses(): MailOutcome<OwnAddresses> = MailOutcome.Success(OwnAddresses())

    /** The active addresses of every mailbox [account] has. Fails for another account than the
     *  paired one, and on a server without native mailboxes. */
    fun mailboxAddresses(account: MailAccount): MailOutcome<List<String>> = MailOutcome.BadRequest("Not supported")

    /** The user's Send delay in seconds (`GET /api/mail/send-delay`); 0 is Off. */
    fun sendDelaySeconds(): MailOutcome<Int> = MailOutcome.Success(0)

    /** Returns the message to Drafts; the success value is the server's warning, blank if none. */
    fun cancelScheduled(id: String): MailOutcome<String>

    /** Relays ciphertext this device already built; a different endpoint and failure set. [onCall]
     *  as for [sendMail]. */
    fun sendClientEncrypted(message: ClientEncryptedMessage, onCall: (okhttp3.Call) -> Unit = {}): MailOutcome<MailSendOutcome>
    fun fetchMessageBody(messageId: String, folder: String): MailOutcome<MailMessageBody>
    fun listAttachments(messageId: String, folder: String): MailOutcome<List<AttachmentInfo>>
    fun downloadAttachment(messageId: String, folder: String, index: Int): MailOutcome<DownloadedAttachment>

    /** Answers the invitation in attachment [index] through KyCalendar. A non-null [account] is
     *  checked as for [sendMail]; on a mismatch nothing is sent. */
    fun answerInvite(messageId: String, folder: String, index: Int, answer: Rsvp, account: MailAccount?): CalendarAnswer
}
