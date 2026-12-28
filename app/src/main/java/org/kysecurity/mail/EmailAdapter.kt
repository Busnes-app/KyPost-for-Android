package org.kysecurity.mail

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.cardview.widget.CardView
import androidx.core.view.ViewCompat
import androidx.recyclerview.widget.AdapterListUpdateCallback
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListUpdateCallback
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.chip.Chip
import org.kysecurity.mail.pgp.PgpMessageState
import org.kysecurity.mail.pgp.PgpSignatureState
import org.kysecurity.mail.pgp.pgpMessageStateOf
import org.kysecurity.mail.pgp.pgpRowMarker
import org.kysecurity.mail.pgp.pgpSignatureStateOf
import java.time.Instant
import java.time.LocalDate
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Collections
import java.util.Locale
import java.util.WeakHashMap

class EmailAdapter(
    emails: List<Email>,
    private val onEmailLongClick: ((InboxRow) -> Unit)? = null,
    private val onEmailClick: ((InboxRow) -> Unit)? = null,
    /** (label, action): the screen-reader stand-ins for the row's swipes. Not on nested rows. */
    private val rowActions: List<Pair<Int, (InboxRow) -> Unit>> = emptyList(),
    /** What a row displays for its message. Clicks and actions still get the row as it was given. */
    private val shown: (Email) -> Email = { it },
) : RecyclerView.Adapter<EmailAdapter.EmailViewHolder>() {

    private var rows: List<InboxRow> = emails.map(::InboxRow)

    private var selectedIds: Set<String> = emptySet()

    /** Every row view still alive, on screen or kept for reuse. */
    private val holders: MutableSet<EmailViewHolder> = Collections.newSetFromMap(WeakHashMap())

    class EmailViewHolder(
        view: View,
        private val onEmailClick: ((InboxRow) -> Unit)?,
        private val onEmailLongClick: ((InboxRow) -> Unit)?,
        private val rowActions: List<Pair<Int, (InboxRow) -> Unit>>,
        private val shown: (Email) -> Email = { it },
    ) : RecyclerView.ViewHolder(view) {
        private val cardView: CardView = view as CardView
        private val contentLayout: LinearLayout = view.findViewById(R.id.emailItemContent)
        private val unreadDot: View = view.findViewById(R.id.unreadDot)
        private val subjectTextView: TextView = view.findViewById(R.id.textViewSubject)
        private val senderTextView: TextView = view.findViewById(R.id.textViewSender)
        private val dateTextView: TextView = view.findViewById(R.id.textViewDate)
        private val snoozedBadge: Chip = view.findViewById(R.id.snoozedBadge)
        private val previewTextView: TextView = view.findViewById(R.id.textViewPreview)

        /** Removed on rebind: a recycled row must not keep acting on the email it showed before. */
        private var actionIds: List<Int> = emptyList()

        /** What [shown] may have given. The next bind paints the row again. */
        fun forgetShown() {
            subjectTextView.text = ""
            senderTextView.text = ""
            itemView.contentDescription = null
        }

        fun bind(row: InboxRow, palette: ThemePalette, selected: Boolean) {
            val email = shown(row.email)
            // A message this app can't render is worth knowing before tapping it — otherwise the
            // only signal is opening it and finding nothing there.
            val pgpState = pgpMessageStateOf(email.pgpEncrypted, email.pgpDecryptError, email.hasBody)
            val signatureState =
                pgpSignatureStateOf(email.pgpSigned, email.pgpVerified, email.pgpSignerFingerprint)
            val markers = listOfNotNull(
                pgpRowMarker(pgpState, signatureState),
                if (email.hasAttachments) "📎" else null,
            )
            val context = itemView.context
            subjectTextView.text = if (markers.isEmpty()) {
                email.subject
            } else {
                context.getString(R.string.email_row_subject_marked, markers.joinToString(" "), email.subject)
            }
            // Emoji markers are announced inconsistently by screen readers; spell the state out.
            val spokenSubject = when {
                signatureState == PgpSignatureState.INVALID ->
                    context.getString(R.string.email_row_pgp_bad_signature_description, email.subject)
                // Unreachable today: pgpSignatureStateOf cannot produce KEY_CHANGED.
                signatureState == PgpSignatureState.KEY_CHANGED ->
                    context.getString(R.string.email_row_pgp_key_changed_description, email.subject)
                pgpState == PgpMessageState.CLIENT_PROTECTED ->
                    context.getString(R.string.email_row_pgp_locked_description, email.subject)
                pgpState == PgpMessageState.DECRYPT_FAILED ->
                    context.getString(R.string.email_row_pgp_failed_description, email.subject)
                else -> email.subject
            }
            senderTextView.text = if (row.isConversation) {
                context.getString(
                    R.string.conversation_row_senders,
                    conversationSenders(row.copy(members = row.members.map(shown)), context.getString(R.string.conversation_me)),
                    row.count,
                )
            } else {
                email.sender
            }
            // Nested under its conversation: indented, so it reads as one of its messages.
            (itemView.layoutParams as? ViewGroup.MarginLayoutParams)?.let {
                it.marginStart = dpToPx(if (row.nested) NESTED_INDENT_DP else ROW_MARGIN_DP)
                itemView.layoutParams = it
            }
            dateTextView.text = inboxRowDate(email.atUtc, ZonedDateTime.now(), Locale.getDefault())
            val woken = email.wokenAt != null
            snoozedBadge.visibility = if (woken) View.VISIBLE else View.GONE
            if (woken) applyStatusBadgeTheme(context, snoozedBadge, StatusTone.NEUTRAL)
            // Plain text into a TextView: the relay already flattened it, and nothing here parses it.
            previewTextView.text = email.preview
            previewTextView.visibility = if (email.preview.isBlank()) View.GONE else View.VISIBLE
            val isUnread = row.unread
            // The whole row is one focus stop; the unread dot and the 📎 have no voice of their own.
            itemView.contentDescription = listOfNotNull(
                context.getString(R.string.email_row_unread).takeIf { isUnread },
                context.resources.getQuantityString(R.plurals.conversation_row_description, row.count, row.count)
                    .takeIf { row.isConversation },
                spokenSubject,
                context.getString(R.string.email_row_from, senderTextView.text),
                email.preview.takeIf { it.isNotBlank() },
                dateTextView.text.toString().takeIf { it.isNotBlank() },
                context.getString(R.string.email_row_snoozed).takeIf { woken },
                context.getString(R.string.email_row_has_attachments).takeIf { email.hasAttachments },
            ).joinToString(", ")
            actionIds.forEach { ViewCompat.removeAccessibilityAction(itemView, it) }
            actionIds = if (row.nested) emptyList() else rowActions.map { (label, action) ->
                ViewCompat.addAccessibilityAction(itemView, context.getString(label)) { _, _ ->
                    action(row)
                    true
                }
            }

            val panel = Color.parseColor(palette.panel)
            // Selection is accentSoft plus a bar, never an accent wash.
            val background = if (selected) Color.parseColor(palette.accentSoft) else panel
            cardView.setCardBackgroundColor(background)
            applyCardOutline(itemView.context, cardView, selected)
            contentLayout.setBackgroundColor(background)
            itemView.isActivated = selected
            itemView.stateDescription = when {
                selected -> itemView.context.getString(R.string.selection_selected)
                row.isConversation -> itemView.context.getString(
                    if (row.expanded) R.string.conversation_expanded else R.string.conversation_collapsed,
                )
                else -> null
            }

            unreadDot.visibility = if (isUnread) View.VISIBLE else View.GONE
            if (isUnread) {
                unreadDot.background = unreadDotDrawable(itemView.context)
            }
            subjectTextView.setBold(isUnread)
            subjectTextView.setTextColor(Color.parseColor(if (isUnread) palette.inkStrong else palette.ink))
            senderTextView.setTextColor(Color.parseColor(palette.ink))
            dateTextView.setTextColor(Color.parseColor(palette.ink))
            // Muted, so a snippet that starts with a name and address does not read as a sender.
            previewTextView.setTextColor(withAlpha(Color.parseColor(palette.ink), 0.72f))

            itemView.setOnClickListener { onEmailClick?.invoke(row) }
            // A nested row is one message of the conversation; select the conversation instead.
            itemView.setOnLongClickListener {
                if (row.nested) return@setOnLongClickListener false
                onEmailLongClick?.invoke(row)
                onEmailLongClick != null
            }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): EmailViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_email, parent, false)
        return EmailViewHolder(view, onEmailClick, onEmailLongClick, rowActions, shown).also { holders += it }
    }

    override fun onBindViewHolder(holder: EmailViewHolder, position: Int) {
        val palette = getStoredThemePalette(holder.itemView.context)
        val row = rows[position]
        holder.bind(row, palette, !row.nested && row.email.id in selectedIds)
    }

    override fun getItemCount(): Int = rows.size

    fun getRowAt(position: Int): InboxRow = rows[position]

    fun currentEmails(): List<Email> = rows.map { it.email }

    /** Binds again the rows showing a message that [matches]. The payload keeps the holder, so the
     *  row does not fade and a swipe under way goes on. */
    fun rebind(matches: (Email) -> Boolean) = rows.forEachIndexed { i, row ->
        if (matches(row.email) || row.members.any(matches)) notifyItemChanged(i, REBIND)
    }

    /** Takes the displayed text out of every row view now: a stopped screen binds nothing until it
     *  is started again. */
    fun forgetShown() {
        holders.forEach { it.forgetShown() }
        rebind { true }
    }

    fun setSelection(ids: Set<String>) {
        val before = selectedIds
        selectedIds = ids.toSet()
        dispatchSelectionUpdate(currentEmails(), before, selectedIds, AdapterListUpdateCallback(this))
    }

    /** The day the date labels were formatted for: after midnight "today" shows a time it no longer means. */
    private var labelledDay: LocalDate = LocalDate.now()

    fun updateEmails(newEmails: List<Email>) = updateRows(newEmails.map(::InboxRow))

    fun updateRows(newRows: List<InboxRow>) {
        val previous = rows
        rows = newRows
        val today = LocalDate.now()
        val dayChanged = today != labelledDay
        labelledDay = today
        dispatchListUpdate(previous, newRows, InboxRow::key, AdapterListUpdateCallback(this), dayChanged)
    }

    private companion object {
        const val ROW_MARGIN_DP = 8
        val REBIND = Any()
        const val NESTED_INDENT_DP = 32
    }
}

/** "Load older mail" after the last row; no item at all while hidden. */
class LoadOlderAdapter(private val onClick: () -> Unit) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
    var shown = false
        set(value) {
            if (field == value) return
            field = value
            if (value) notifyItemInserted(0) else notifyItemRemoved(0)
        }
    var loading = false
        set(value) {
            field = value
            if (shown) notifyItemChanged(0)
        }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder =
        object : RecyclerView.ViewHolder(
            LayoutInflater.from(parent.context).inflate(R.layout.item_load_older, parent, false),
        ) {}

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        val button = holder.itemView.findViewById<android.widget.Button>(R.id.loadOlderButton)
        applyGhostButtonTheme(button.context, button)
        button.isEnabled = !loading
        button.setOnClickListener { onClick() }
    }

    override fun getItemCount(): Int = if (shown) 1 else 0
}

/** Time for mail from today, date otherwise, in [now]'s zone. Blank when the relay sent no
 *  parseable `atUtc` (RFC 3339). */
internal fun inboxRowDate(atUtc: String?, now: ZonedDateTime, locale: Locale): String {
    val local = runCatching { Instant.parse(atUtc.orEmpty()) }.getOrNull()?.atZone(now.zone) ?: return ""
    val formatter = if (local.toLocalDate() == now.toLocalDate()) {
        DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT)
    } else {
        DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)
    }
    return formatter.withLocale(locale).format(local)
}

/** Only the rows whose selection flipped. A whole-list change per toggle made RecyclerView's
 *  pending-update pass quadratic: 500 toggles before one layout took 80-170s on the CI emulator. */
internal fun dispatchSelectionUpdate(emails: List<Email>, before: Set<String>, after: Set<String>, callback: ListUpdateCallback) {
    emails.forEachIndexed { i, email -> if ((email.id in before) != (email.id in after)) callback.onChanged(i, 1, null) }
}

/** Not notifyDataSetChanged(): NO_POSITION holders strand ItemTouchHelper's swipe animation. */
internal fun dispatchEmailListUpdate(
    old: List<Email>,
    new: List<Email>,
    callback: ListUpdateCallback,
    dayChanged: Boolean = false,
) = dispatchListUpdate(old, new, Email::id, callback, dayChanged)

internal fun <T> dispatchListUpdate(
    old: List<T>,
    new: List<T>,
    key: (T) -> Any,
    callback: ListUpdateCallback,
    dayChanged: Boolean = false,
) {
    DiffUtil.calculateDiff(object : DiffUtil.Callback() {
        override fun getOldListSize(): Int = old.size
        override fun getNewListSize(): Int = new.size
        override fun areItemsTheSame(oldPos: Int, newPos: Int): Boolean = key(old[oldPos]) == key(new[newPos])
        override fun areContentsTheSame(oldPos: Int, newPos: Int): Boolean = old[oldPos] == new[newPos]
    }).dispatchUpdatesTo(callback)
    // Rebinds, not a reload: a range change keeps an in-flight swipe's holder.
    if (dayChanged && new.isNotEmpty()) callback.onChanged(0, new.size, null)
}