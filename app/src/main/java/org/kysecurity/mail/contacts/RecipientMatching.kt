package org.kysecurity.mail.contacts

import android.util.Patterns
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.mail.endsInsideQuotes
import org.kysecurity.mail.mail.mailAddress

enum class RecipientField { TO, CC, BCC }

data class RecipientCandidate(
    val uid: String,
    val name: String,
    val email: String,
    val department: String? = null,
)

/** The primary (first) email; null when there is none, or it carries a recipient separator. */
fun ContactEntity.toRecipientCandidateOrNull(): RecipientCandidate? {
    val dto = toDto()
    val email = dto.emails.firstOrNull()?.value?.takeIf { it.isNotBlank() } ?: return null
    if (email.any { it in RECIPIENT_SEPARATORS }) return null
    return RecipientCandidate(uid = dto.uid, name = dto.fn, email = email, department = dto.department)
}

/** Characters that split one recipient string into several: "," is what this app joins chips with,
 *  and the relay rewrites ";" to "," before it parses the address list. */
private val RECIPIENT_SEPARATORS = charArrayOf(',', ';')

fun isDuplicateRecipient(existingEmails: List<String>, candidateEmail: String): Boolean =
    existingEmails.any { it.equals(candidateEmail, ignoreCase = true) }

/** What a chip holds for [typed], or null when it is no address. The platform's pattern refuses long
 *  labels, apostrophes and some international domains; what it refuses is held in its one form. */
fun typedRecipient(typed: String): String? =
    if (Patterns.EMAIL_ADDRESS.matcher(typed).matches()) typed else mailAddress(typed).ifEmpty { null }

/** Whether the comma or space at the end of [typed] ends a recipient. Inside a quoted name both
 *  belong to it, and after one the address is still to come. */
fun endsRecipient(typed: String): Boolean = !endsInsideQuotes(typed) &&
    (typed.endsWith(",") || typed.endsWith(" ") && ('"' !in typed || typedRecipient(typed.trim(' ', ',')) != null))

/** The suggestions whose name or address contains [query]; none for a blank one. */
fun stillMatching(candidates: List<RecipientCandidate>, query: String): List<RecipientCandidate> =
    candidates.filter { matchRanges(it.name, query).isNotEmpty() || matchRanges(it.email, query).isNotEmpty() }

/** Case-insensitive range of the first match only, for bolding in the autocomplete dropdown. */
fun matchRanges(text: String, query: String): List<IntRange> {
    if (query.isBlank()) return emptyList()
    val index = text.indexOf(query, ignoreCase = true)
    if (index < 0) return emptyList()
    return listOf(index until (index + query.length))
}
