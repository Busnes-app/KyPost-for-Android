package org.kysecurity.mail

import android.content.Intent
import android.net.Uri

internal data class ComposePrefill(
    val to: String,
    val subject: String,
    val bodyHtml: String,
    val cc: String = "",
    val bcc: String = "",
    /** The draft being edited, deleted once its replacement is saved or sent. In-app only: an
     *  outside caller must never be able to make this screen delete a message. */
    val sourceDraft: ReplyRef? = null,
    /** How many attachments the draft had; fewer arriving means the old copy must stay. */
    val sourceDraftAttachments: Int = 0,
    /** Reply and Forward come only from in-app launches; everything else is a new message. */
    val kind: ComposeKind = ComposeKind.NEW,
    /** The address to send from; blank is the account default. In-app only. */
    val from: String = "",
    /** A reply whose receiving address is unknown: [from] is blank and the user must pick one,
     *  never the primary by default. In-app only. */
    val fromRequired: Boolean = false,
    /** [from] is a masked address, as far as the message being answered told. In-app only. */
    val fromMasked: Boolean = false,
)

internal fun Intent.isExternalComposeIntent(): Boolean =
    action == Intent.ACTION_SENDTO || action == Intent.ACTION_SEND || action == Intent.ACTION_SEND_MULTIPLE

/** Normalizes compose intents before any value reaches the editor. Only [internal] launches
 *  (the non-exported alias) may carry HTML; every other caller gets public extras as plain text. */
internal fun parseComposeIntent(
    intent: Intent,
    internal: Boolean,
    plainTextToHtml: (String) -> String,
): ComposePrefill {
    if (intent.action == Intent.ACTION_SENDTO && intent.data?.scheme.equals("mailto", ignoreCase = true)) {
        val uri = intent.data!!
        // MailTo.parse decodes the whole query before splitting on older Android releases,
        // so an encoded '=' inside a value is mistaken for another separator.
        val headers = uri.encodedQuery.orEmpty()
            .split('&')
            .mapNotNull { part ->
                val separator = part.indexOf('=')
                if (separator < 0) null else {
                    Uri.decode(part.substring(0, separator)).lowercase() to
                        Uri.decode(part.substring(separator + 1))
                }
            }
            .toMap()
        // RFC 6068: recipients may sit in the path, in a `to` header, or both.
        return ComposePrefill(
            to = joinRecipients(Uri.decode(uri.encodedSchemeSpecificPart.substringBefore('?')), headers["to"]),
            subject = headers["subject"].orEmpty(),
            bodyHtml = plainTextToHtml(headers["body"].orEmpty()),
            cc = headers["cc"].orEmpty(),
            bcc = headers["bcc"].orEmpty(),
        )
    }

    if (internal) {
        val draftId = intent.getStringExtra(ComposeActivity.EXTRA_SOURCE_DRAFT_ID)
        val draftFolder = intent.getStringExtra(ComposeActivity.EXTRA_SOURCE_DRAFT_FOLDER)
        return ComposePrefill(
            to = intent.getStringExtra(ComposeActivity.EXTRA_TO).orEmpty(),
            subject = intent.getStringExtra(ComposeActivity.EXTRA_SUBJECT).orEmpty(),
            bodyHtml = intent.getStringExtra(ComposeActivity.EXTRA_BODY_HTML)
                ?: plainTextToHtml(intent.getStringExtra(ComposeActivity.EXTRA_BODY).orEmpty()),
            cc = intent.getStringExtra(ComposeActivity.EXTRA_CC).orEmpty(),
            bcc = intent.getStringExtra(ComposeActivity.EXTRA_BCC).orEmpty(),
            sourceDraft = if (draftId.isNullOrBlank() || draftFolder.isNullOrBlank()) null else ReplyRef(draftId, draftFolder),
            sourceDraftAttachments = intent.getIntExtra(ComposeActivity.EXTRA_SOURCE_DRAFT_ATTACHMENTS, 0),
            from = intent.getStringExtra(ComposeActivity.EXTRA_FROM).orEmpty().trim(),
            fromRequired = intent.getBooleanExtra(ComposeActivity.EXTRA_FROM_REQUIRED, false),
            fromMasked = intent.getBooleanExtra(ComposeActivity.EXTRA_FROM_MASKED, false),
            kind = ComposeKind.entries.firstOrNull { it.name == intent.getStringExtra(ComposeActivity.EXTRA_KIND) }
                ?: ComposeKind.NEW,
        )
    }
    return ComposePrefill(
        to = intent.getStringArrayExtra(Intent.EXTRA_EMAIL)?.joinToString(", ").orEmpty(),
        subject = intent.getStringExtra(Intent.EXTRA_SUBJECT).orEmpty(),
        bodyHtml = plainTextToHtml(intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()),
        cc = intent.getStringArrayExtra(Intent.EXTRA_CC)?.joinToString(", ").orEmpty(),
        bcc = intent.getStringArrayExtra(Intent.EXTRA_BCC)?.joinToString(", ").orEmpty(),
    )
}

internal fun joinRecipients(vararg parts: String?): String =
    parts.filterNot { it.isNullOrBlank() }.joinToString(", ")
