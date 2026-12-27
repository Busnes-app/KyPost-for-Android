package org.kysecurity.mail.mail

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/** Some deployments may emit `cursor` as a bare JSON number rather than a quoted string; decode
 *  either shape into a plain string token so callers never need to care which one the server sent. */
private object FlexibleCursorSerializer : KSerializer<String> {
    override val descriptor = PrimitiveSerialDescriptor("Cursor", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: String) = encoder.encodeString(value)

    override fun deserialize(decoder: Decoder): String {
        val element = (decoder as JsonDecoder).decodeJsonElement()
        return (element as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content.orEmpty()
    }
}

/** An unquoted JSON boolean and nothing else. The default decoder also takes `"true"`. */
private object StrictBooleanSerializer : KSerializer<Boolean> {
    override val descriptor = PrimitiveSerialDescriptor("StrictBoolean", PrimitiveKind.BOOLEAN)

    override fun serialize(encoder: Encoder, value: Boolean) = encoder.encodeBoolean(value)

    override fun deserialize(decoder: Decoder): Boolean {
        val element = (decoder as JsonDecoder).decodeJsonElement()
        val primitive = element as? JsonPrimitive
        return primitive?.takeUnless { it.isString }?.booleanOrNull
            ?: throw kotlinx.serialization.SerializationException("expected a JSON boolean")
    }
}

@Serializable
data class RelayEmailDto(
    val messageId: String = "",
    val sender: String = "",
    val sentTo: String = "",
    val cc: String = "",
    val bcc: String = "",
    val subject: String = "",
    // Null (not "") distinguishes an omitted body (delta "updated" entries) from a genuinely
    // empty one, so callers know not to overwrite/clear a locally cached body.
    val body: String? = null,
    val bodyMode: String = "",
    /** One line of plain text from `preview=1` (KyPost-Server #351). Absent where the server holds
     *  no body for the row: delta "updated" entries, `before=` pages, encrypted mail. */
    val preview: String? = null,
    val label: String = "",
    // `omitempty` server-side, so an absent key means the message has no keywords.
    val keywords: List<String> = emptyList(),
    val status: String = "unread",
    val atUtc: String? = null,
    /** When a snoozed message returned to INBOX (KyPost-Server #386). An "updated" row without it
     *  means the pin was removed. */
    val wokenAt: String? = null,
    // Warm-path hint for the inbox paperclip badge; false when the server
    // hasn't warmed the message yet (see backend mailcache.Entry).
    val hasAttachments: Boolean = false,
    // Only present when the parent response has "delta": true — "new" or "updated"
    // (docs/Mobile_Mail_Relay.md Part 5, delta/cursor sync v2).
    val changeType: String? = null,
    // pgpEncrypted with an EMPTY pgpDecryptError means client-protected, not a decrypt failure.
    val pgpEncrypted: Boolean = false,
    val pgpSigned: Boolean = false,
    val pgpVerified: Boolean = false,
    val pgpSignerFingerprint: String = "",
    val pgpDecryptError: String = "",
) {
    /** Redacted: the body is message content. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "RelayEmailDto(redacted)"
}

/** The fields a sync relies on are null when absent, never empty: an answer without them says
 *  nothing about the mailbox, and an "empty" one would delete the mail held here. */
@Serializable
data class RelayInboxResponseDto(
    val tabs: List<String>? = null,
    val byTab: Map<String, List<RelayEmailDto>>? = null,
    @Serializable(with = FlexibleCursorSerializer::class)
    val cursor: String? = null,
    val delta: Boolean? = null,
    val removed: List<String>? = null,
    /** Fell below the window but still exists: keep (KyPost-Server #349). */
    val agedOut: List<String> = emptyList(),
    /** Null when absent: a pre-#348 server, which ignores `before=` entirely. */
    val hasMore: Boolean? = null,
    val nextBefore: String? = null,
)

/** `GET /api/inbox?present=`. Null when absent: an older server answered with its listing instead. */
@Serializable
data class RelayPresentResponseDto(val present: List<String>? = null)

@Serializable
data class RelaySearchResponseDto(val results: List<RelayEmailDto> = emptyList())

@Serializable
data class RelayFolderDto(
    val path: String,
    val deletable: Boolean = true,
    /** RFC 6154 role (`sent`, `drafts`, ...) the server's IMAP published; absent on older servers. */
    val special: String? = null,
)

@Serializable
data class RelayFolderListResponseDto(val parent: String = "", val folders: List<RelayFolderDto> = emptyList())

@Serializable
data class RelayFolderCreateRequestDto(val parent: String, val name: String)

@Serializable
data class RelayFolderRenameRequestDto(val folder: String, val name: String)

@Serializable
data class RelayActionRequestDto(
    val action: String,
    val messageIds: List<String>,
    val mailbox: String,
    val targetMailbox: String? = null,
    /** RFC 3339, whole seconds, UTC. */
    val wakeAt: String? = null,
)

@Serializable
data class RelayActionFailureDto(val messageId: String = "", val error: String = "")

@Serializable
data class RelayActionResponseDto(
    val ok: Boolean = false,
    val action: String = "",
    val processed: Int = 0,
    val failed: List<RelayActionFailureDto> = emptyList(),
    val targetMailbox: String = "",
)

/** `to`/`cc`/`bcc` are comma-separated strings here, not arrays — differs from /api/inbox's
 *  response shape and from contact sync's array-of-objects shape (docs/Mobile_Mail_Relay.md Part 6). */
@Serializable
data class RelayMailRequestDto(
    val to: String,
    val cc: String = "",
    val bcc: String = "",
    val subject: String,
    val body: String,
    val mode: String = "plain",
    val attachments: List<RelayAttachmentDto> = emptyList(),
    /** Only /api/mail/send reads these three; /api/mail/draft ignores them, which is why
     *  [org.kysecurity.mail.mail.MailDraft] maps to this DTO through two different functions. */
    val sign: Boolean = false,
    val encrypt: Boolean = false,
    val allowPickupFallback: Boolean = false,
    /** Send only, like the three above. Omitted when null (encodeDefaults is off). */
    val calendarReply: RelayCalendarReplyDto? = null,
    /** Send only; omitted when blank, which sends as the primary address. */
    val from: String = "",
    /** Send only, and omitted when null, so an older relay sees the request it always did. */
    val replyToMessageId: String? = null,
    val replyToMailbox: String? = null,
    /** Send only; RFC 3339, whole seconds, UTC. */
    val sendAt: String? = null,
    val pgpDraft: String? = null,
    /** Send only: hold it for the user's Send delay. Omitted when false. */
    val sendDelay: Boolean = false,
) {
    /** Redacted: the body is the user's outgoing message. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "RelayMailRequestDto(redacted)"
}

@Serializable
data class RelayCalendarReplyDto(val ics: String)

/** One pre-encrypted delivery for POST /api/mail/send-pgp. */
@Serializable
data class RelayClientEncryptedDeliveryDto(
    val recipients: List<String>,
    val ciphertext: String,
)

/** POST /api/mail/send-pgp. [subject] is a fixed placeholder; the real one is inside the ciphertext. */
@Serializable
data class RelayClientEncryptedRequestDto(
    val from: String,
    val subject: String,
    /** Whether this message is signed. No default, so `false` is written too: from a masked address
     *  the server takes only mail that says so. */
    val signed: Boolean,
    val mode: String = "html",
    val to: List<String> = emptyList(),
    val cc: List<String> = emptyList(),
    val bcc: List<String> = emptyList(),
    val deliveries: List<RelayClientEncryptedDeliveryDto> = emptyList(),
    val sentCopy: String = "",
    val sentCopyEncrypted: Boolean = false,
    /** Omitted when null: a legacy account must not see a made-up generation. */
    val materialGeneration: Long? = null,
    val sendAt: String? = null,
    val draftCopy: String? = null,
    val sendDelay: Boolean = false,
    /** Omitted when null, as on `/api/mail/send`. */
    val replyToMessageId: String? = null,
    val replyToMailbox: String? = null,
)

/** Outgoing attachment wire shape accepted by /api/mail/send and /api/mail/draft. */
@Serializable
data class RelayAttachmentDto(
    val name: String,
    val mimeType: String,
    val dataBase64: String,
)

/** One received attachment's metadata from GET /api/mail/attachments. */
@Serializable
data class RelayAttachmentInfoDto(
    val index: Int = 0,
    val name: String = "",
    val mimeType: String = "",
    val size: Int = 0,
    val calendarMethod: String = "",
)

@Serializable
data class RelayAttachmentListResponseDto(
    val ok: Boolean = false,
    val attachments: List<RelayAttachmentInfoDto> = emptyList(),
)

/** One message's body from GET /api/mail/body, the on-demand counterpart to `bodies=0`.
 *
 *  [bodyMode] is `html`, `plain`, or absent — absent means the server could not tell from the MIME
 *  parse, which is NOT the same as plain, and must never be resolved by sniffing the text: a
 *  plain-text message containing an address literal like `<user@example.com>` parses as an unknown
 *  tag and the address vanishes from what the user is shown.
 *
 *  No recipients here: the endpoint carries body and bodyMode only. Reply All's `to`/`cc` come from
 *  the cached row — see [MailRepository.fetchBody]. */
@Serializable
data class RelayMessageBodyDto(
    val body: String = "",
    val bodyMode: String = "",
    /** Native received mail only (KyPost-Server #665): the addresses receiving delivered it to,
     *  from the receipt, so Bcc included. Absent means the server cannot tell. */
    val deliveredTo: List<String>? = null,
) {
    /** Redacted: [body] is the message the user is reading. Enforced by `SourceRulesTest`. */
    override fun toString(): String = "RelayMessageBodyDto(redacted)"
}

@Serializable
data class RelaySendResponseDto(
    val ok: Boolean = false,
    val sentSaved: Boolean = false,
    val warning: String = "",
    /** Present and true only when a calendarReply part was actually sent. */
    @Serializable(with = StrictBooleanSerializer::class)
    val calendarReply: Boolean = false,
    /** A 202's: the relay holds the message until [sendAt]. */
    @Serializable(with = StrictBooleanSerializer::class)
    val scheduled: Boolean = false,
    val sendAt: String = "",
    /** A 202's: the held message, for `POST /api/scheduled/{id}/cancel`. */
    val id: String = "",
    /** A 202's: held for the Send delay rather than a chosen time. */
    @Serializable(with = StrictBooleanSerializer::class)
    val delayed: Boolean = false,
)

/** `GET /api/mail/send-delay`. */
@Serializable
data class RelaySendDelayDto(val seconds: Int = -1)

@Serializable
data class RelayScheduledSendDto(
    val id: String = "",
    val status: String = "",
    val reason: String = "",
    val sendAt: String = "",
    val subject: String = "",
    val to: List<String> = emptyList(),
)

@Serializable
data class RelayScheduledListDto(val scheduled: List<RelayScheduledSendDto> = emptyList())

@Serializable
data class RelayScheduledCancelDto(val ok: Boolean = false, val warning: String = "")

/** The 409 body of a hosted server's rule: mail to its own addresses only encrypted. */
@Serializable
data class RelayEncryptionRequiredDto(
    val error: String = "",
    val code: String = "",
    val recipients: List<String> = emptyList(),
    val noKey: List<String> = emptyList(),
)

/** The 409 body /api/mail/send returns when recipients have no usable PGP key. Both PGP refusals
 *  are 409 and are told apart by which field is present, never by status or error prose — the
 *  prose is user-facing copy and may be reworded. */
@Serializable
data class RelayPickupFallbackDto(
    val error: String = "",
    val keylessRecipients: List<String> = emptyList(),
    val pickupFallbackAvailable: Boolean = false,
)

/** Closed encrypted-draft wire shape; never serialize a plaintext MailDraft here. */
@Serializable
data class RelayClientEncryptedDraftDto(val to: String, val pgpDraft: String) {
    override fun toString(): String = "RelayClientEncryptedDraftDto(redacted)"
}

/** One `GET /api/inbox/conversations` group. [sent] rows are inbox rows plus their `mailbox`,
 *  decoded one by one so a malformed reply drops only itself. */
@Serializable
data class RelayConversationDto(
    val id: String = "",
    val messageIds: List<String> = emptyList(),
    val sent: List<kotlinx.serialization.json.JsonObject> = emptyList(),
) {
    /** Redacted: [sent] carries your replies' subjects and previews. */
    override fun toString(): String = "RelayConversationDto(redacted)"
}

@Serializable
data class RelayConversationsDto(val conversations: List<RelayConversationDto> = emptyList())

/** `GET|PUT /api/settings/mail`. */
@Serializable
data class RelayMailSettingsDto(
    @Serializable(with = StrictBooleanSerializer::class)
    val conversations: Boolean = true,
)

/** `GET /api/mailboxes`: the caller's native mailboxes, primary first, with their active addresses. */
@Serializable
data class RelayMailboxesDto(val mailboxes: List<RelayMailboxDto> = emptyList())

@Serializable
data class RelayMailboxDto(val id: String = "", val kind: String = "", val addresses: List<RelayMailboxAddressDto> = emptyList())

@Serializable
data class RelayMailboxAddressDto(val address: String = "", val kind: String = "", val masked: Boolean = false)
