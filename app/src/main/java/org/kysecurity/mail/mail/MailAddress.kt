package org.kysecurity.mail.mail

import android.icu.text.IDNA

// The one form of a recipient on a hosted server: local@domain without name, comment or quotes,
// the domain lower case and in ASCII. The key lookup, the domain rule and the message all get this
// value. Webmail and the server use the same form; recipient-addresses.json has the shared cases.

/** The address inside [entry] as it is written there, or "" when it can't be told which one is
 *  meant: quotes, comments or a <...> that don't end, a second <...>, or text after it. */
private fun bareEntry(entry: String): String {
    val out = StringBuilder()
    var angle: String? = null
    var open = -1
    var comments = 0
    var quoted = false
    var i = 0
    while (i < entry.length) {
        val c = entry[i]
        when {
            c == '\\' && (quoted || comments > 0) -> {
                if (quoted) out.append(c).append(entry.getOrNull(i + 1) ?: "")
                i++
            }
            quoted -> {
                out.append(c)
                quoted = c != '"'
            }
            c == '(' -> comments++
            comments > 0 -> if (c == ')') comments--
            angle != null -> if (!c.isWhitespace()) return ""
            c == '<' && open >= 0 || c == '>' && open < 0 -> return ""
            c == '>' -> angle = out.substring(open)
            else -> {
                out.append(c)
                if (c == '"') quoted = true
                if (c == '<') open = out.length
            }
        }
        i++
    }
    if (quoted || comments > 0 || open >= 0 && angle == null) return ""
    return (angle ?: out.toString()).trim().replace(QUOTED_WORD, "$1@")
}

private val QUOTED_WORD = Regex("^\"([^\"\\\\\\s@]+)\"@")

// No \w: on Android it takes letters of every script.
private const val ATOM = "[A-Za-z0-9_!#$%&'*+/=?^`{|}~-]+"
private val ADDRESS = Regex("($ATOM(?:\\.$ATOM)*)@([^@]+)")
private val DOMAIN = Regex("(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\\.)+(?!-)(?=[a-z0-9-]{1,63}$)[a-z0-9-]*[a-z][a-z0-9-]*")
private val INTERNATIONAL = Regex("[\\p{L}\\p{M}\\p{N}.\u3002\uFF0E\uFF61-]+")

/** Nontransitional, as browsers and the server do it: "ß" stays a letter of its own. They also take
 *  a label with hyphens in places 3 and 4, which only ICU counts as an error. */
private fun idnaAscii(domain: String): String {
    val info = IDNA.Info()
    val flags = IDNA.NONTRANSITIONAL_TO_ASCII or IDNA.CHECK_BIDI or IDNA.CHECK_CONTEXTJ
    val out = IDNA.getUTS46Instance(flags).nameToASCII(domain, StringBuilder(), info)
    return if ((info.errors - IDNA.Error.HYPHEN_3_4).isEmpty()) out.toString() else ""
}

/** The one form of a recipient, or "" for what isn't a clean local@domain: nothing can go there. */
internal fun mailAddress(entry: String): String {
    val (local, typed) = ADDRESS.matchEntire(bareEntry(entry))?.destructured ?: return ""
    val domain = when {
        typed.all { it in '!'..'~' } -> typed.lowercase()
        INTERNATIONAL.matches(typed) -> idnaAscii(typed)
        else -> ""
    }
    val clean = local.length <= 64 && domain.length <= 253 && DOMAIN.matches(domain) && !domain.endsWith("-")
    return if (clean) "$local@$domain" else ""
}

/** What two ways of writing one address share, to compare them; what is no address only equals itself. */
internal fun addressKey(entry: String): String = mailAddress(entry).ifEmpty { entry.trim() }.lowercase()

/** The domain of a recipient, or "". */
internal fun mailDomain(entry: String): String = mailAddress(entry).substringAfterLast('@', "")

/** What keeps an entry from being an address that mail can go to. */
internal enum class AddressFault { IP_ADDRESS, LETTERS, FORM }

internal fun addressFault(entry: String): AddressFault {
    val bare = bareEntry(entry)
    val domain = bare.substringAfterLast('@', "")
    return when {
        domain.startsWith("[") || domain.isNotEmpty() && domain.all { it in "0123456789." } -> AddressFault.IP_ADDRESS
        bare.substringBeforeLast('@', "").any { it !in ' '..'~' } -> AddressFault.LETTERS
        else -> AddressFault.FORM
    }
}
