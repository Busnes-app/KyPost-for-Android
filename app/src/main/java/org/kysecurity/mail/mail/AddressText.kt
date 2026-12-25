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

/** Sender, To and Cc without the user's [own] addresses, unless nobody else is left. */
fun replyAllRecipients(sender: String, to: List<String>, cc: List<String>, own: List<String>): List<String> {
    val all = (listOf(sender) + to + cc).map(::addressFromHeader)
        .filter { it.isNotBlank() }
        .distinctBy { it.lowercase() }
    val mine = own.mapTo(HashSet()) { addressFromHeader(it).lowercase() }
    return all.filterNot { it.lowercase() in mine }.ifEmpty { all }
}

/** `you+tag@example.org` without its tag; any other address as it is. */
fun plusBase(address: String): String {
    val at = address.lastIndexOf('@')
    val plus = if (at < 0) -1 else address.substring(0, at).indexOf('+')
    return if (plus < 0) address else address.substring(0, plus) + address.substring(at)
}

/** The From a reply sends from, so a reply to a masked or plus address never shows the primary.
 *  With the receipt's [delivered] addresses (native mail, Bcc included): the To/Cc address that
 *  names one keeps its tag, else the delivered own address; null when none is the user's, so they
 *  must choose. Without a receipt (external IMAP, Sent) the user's own To/Cc address is used, and
 *  "" keeps the account default. The web client's rule (frontend/src/pages/read/compose.ts). */
fun replyFromAddress(sentTo: String, cc: String, own: List<String>, delivered: List<String>?): String? {
    val mine = own.mapTo(HashSet()) { it.lowercase() }
    fun isMine(address: String) = address in mine || plusBase(address) in mine
    val headers = splitHeaderList(sentTo, cc).map { addressFromHeader(it).lowercase() }.filter { it.isNotBlank() }
    if (delivered == null) return headers.firstOrNull(::isMine) ?: ""
    val got = delivered.mapTo(LinkedHashSet()) { it.lowercase() }
    return headers.firstOrNull { (it in got || plusBase(it) in got) && isMine(it) } ?: got.firstOrNull { it in mine }
}
