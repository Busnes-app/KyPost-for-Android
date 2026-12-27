package org.kysecurity.mail.mail

/** One header, one line: a display name carrying CR/LF or a bidi override could otherwise forge
 *  a labelled line ("Cc: ceo@...") or reverse the shown address. Controls, format characters,
 *  and the Unicode line and paragraph separators become a single space. */
fun displayHeaderText(raw: String): String = HEADER_CONTROLS.replace(raw, " ").trim()

private val HEADER_CONTROLS = Regex("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]+")

// The LAST angle-addr is the real address (RFC 5322); rule shared verbatim with webmail/Linux.
fun addressFromHeader(raw: String): String {
    val value = raw.trim()
    if (value.isEmpty()) return ""
    val close = value.lastIndexOf('>')
    val open = if (close == -1) -1 else value.lastIndexOf('<', close)
    val candidate = if (open != -1 && close > open) {
        value.substring(open + 1, close).trim()
    } else {
        value
    }
    return if (candidate.contains('@')) candidate else ""
}

/** The entries of a comma-separated address list, trimmed, without empty ones. A comma inside a
 *  quoted name splits nothing; a quote that never closes is an ordinary character. For what somebody
 *  types: in a received header the sender chose the names, see [splitHeaderList]. */
fun splitRecipients(list: String): List<String> = splitOutsideQuotes(list) ?: list.split(',').clean()

/** Whether [typed] ends inside a quoted name, where a comma or a space belongs to it. */
fun endsInsideQuotes(typed: String): Boolean = typed.isNotEmpty() && splitOutsideQuotes(typed) == null

private fun splitOutsideQuotes(list: String): List<String>? {
    val entries = mutableListOf(StringBuilder())
    var quoted = false
    var escaped = false
    for (char in list) {
        if (char == '"' && !escaped) quoted = !quoted
        escaped = char == '\\' && quoted && !escaped
        if (char == ',' && !quoted) entries += StringBuilder() else entries.last().append(char)
    }
    return entries.map { it.toString() }.clean().takeUnless { quoted }
}

/** The entries of received address lists, each once. The server writes `name <address>`, the name in
 *  quotes when it has a comma: a quote counts at the start of an entry only, and one that never
 *  closes keeps the rest together, so no name can hold an entry of its own. Webmail's rule. */
fun splitHeaderList(vararg headers: String): List<String> = headers.flatMap { header ->
    val entries = mutableListOf(StringBuilder())
    var quoted = false
    var escaped = false
    for (char in header) {
        if (char == ',' && !quoted) {
            entries += StringBuilder()
            continue
        }
        if (char == '"' && !escaped) quoted = !quoted && entries.last().isBlank()
        escaped = char == '\\' && quoted && !escaped
        entries.last().append(char)
    }
    entries.map { it.toString() }.clean()
}.distinctBy { it.lowercase() }

private fun List<String>.clean() = map { it.trim() }.filter { it.isNotEmpty() }

/** Sender, To and Cc without the user's [own] addresses, tagged or not, unless nobody else is left. */
fun replyAllRecipients(sender: String, to: List<String>, cc: List<String>, own: List<String>): List<String> {
    val all = (listOf(sender) + to + cc).map(::addressFromHeader)
        .filter { it.isNotBlank() }
        .distinctBy { it.lowercase() }
    val mine = own.mapTo(HashSet()) { plusBase(addressFromHeader(it).lowercase()) }
    return all.filterNot { plusBase(it.lowercase()) in mine }.ifEmpty { all }
}

/** `you+tag@example.org` without its tag; any other address as it is. */
fun plusBase(address: String): String {
    val at = address.lastIndexOf('@')
    val plus = if (at < 0) -1 else address.substring(0, at).indexOf('+')
    return if (plus < 0) address else address.substring(0, plus) + address.substring(at)
}

/** The user's own [addresses], the primary first, and which of them are [masked]. */
class OwnAddresses(val addresses: List<String> = emptyList(), masked: List<String> = emptyList()) {
    private val lowered = addresses.mapTo(HashSet()) { it.lowercase() }
    private val hidden = masked.mapTo(HashSet()) { it.lowercase() }

    val hasMasked: Boolean get() = hidden.isNotEmpty()

    /** [address], or what is left of it without its tag, is one of these. */
    fun has(address: String): Boolean = address.lowercase().let { it in lowered || plusBase(it) in lowered }
    fun isMasked(address: String): Boolean = address.lowercase().let { it in hidden || plusBase(it) in hidden }
}

/** Whose message it is ([own]) and where it was [delivered], null without a receipt. */
class Delivery(val own: OwnAddresses, val delivered: List<String>?)

/** The From a new composition opens with: null must be chosen, blank is the account default.
 *  [own] is null when the user's addresses cannot be told; [unlistedSender] as in [sentFromUnlisted];
 *  [delivered] is where the receipt says the message went, also to an address listed no more. */
class ReplyFrom(
    val address: String?,
    val masked: Boolean = false,
    val own: OwnAddresses? = OwnAddresses(),
    val unlistedSender: Boolean = false,
    val delivered: List<String> = emptyList(),
) {
    /** Every address known as the user's own, for the message from [sender]. */
    fun allOwn(sender: String, account: List<String>): List<String> =
        account + own?.addresses.orEmpty() + delivered + listOfNotNull(sender.takeIf { unlistedSender })
}

/** Whether the [sender] of a message in Sent is an address of the user's that is listed no more: a masked
 *  one since paused or deleted. An account without a list has nothing to compare with. */
fun sentFromUnlisted(sender: String, own: OwnAddresses, account: List<String>): Boolean {
    val address = addressFromHeader(sender)
    return own.addresses.isNotEmpty() && !own.has(address) && !OwnAddresses(account).has(address)
}

/** The sender a reply or forward quotes, or null to leave the line out: for whoever has masked addresses it
 *  never names one of their own or of the [account]'s, nor one of theirs listed no more, and when
 *  their addresses cannot be told none can be ruled out. Of anybody else it is then the bare address,
 *  as is so when the From must be chosen: whoever wrote the message chose the name. The web client's rule. */
fun quotedSender(sender: String, from: ReplyFrom, account: List<String>): String? {
    val own = from.own
    if (own == null || from.unlistedSender) return null
    val address = addressFromHeader(sender)
    if (!own.hasMasked && from.address != null) return sender
    if (own.hasMasked && (own.has(address) || OwnAddresses(account).has(address))) return null
    return address.takeIf(PLAIN_ADDRESS::matches)
}

private val PLAIN_ADDRESS = Regex("[^\\s@\"<>]+@[^\\s@\"<>]+")

/** The From a reply or forward sends from, so an answer to a masked or plus address never shows the
 *  primary. With the receipt's [delivered] addresses (native mail, Bcc included): the To/Cc address
 *  that names one keeps its tag, else the delivered own address; null when none is the user's, so
 *  they must choose. Without a receipt (external IMAP, Sent) the user's own address in To and Cc;
 *  with none, "" keeps the account default, but whoever has masked addresses must choose. [inSent] the
 *  own [sender] comes first. Anywhere else a sender can be forged, so an own one that To and Cc don't
 *  confirm leaves the choice to the user.
 *  The web client's rule (frontend/src/pages/read/compose.ts). */
fun replyFromAddress(
    sender: String, sentTo: String, cc: String, own: OwnAddresses, delivered: List<String>?, inSent: Boolean,
): String? {
    val headers = splitHeaderList(sentTo, cc).map { addressFromHeader(it).lowercase() }.filter { it.isNotBlank() }
    if (delivered == null) {
        val wrote = addressFromHeader(sender).lowercase()
        val to = headers.firstOrNull(own::has)
        if (own.has(wrote)) return wrote.takeIf { inSent || it == to }
        return to ?: if (own.hasMasked) null else ""
    }
    val got = delivered.mapTo(LinkedHashSet()) { it.lowercase() }
    val mine = own.addresses.mapTo(HashSet()) { it.lowercase() }
    return headers.firstOrNull { (it in got || plusBase(it) in got) && own.has(it) } ?: got.firstOrNull { it in mine }
}
