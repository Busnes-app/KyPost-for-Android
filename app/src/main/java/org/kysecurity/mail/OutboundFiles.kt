package org.kysecurity.mail

import kotlinx.serialization.Serializable
import org.jsoup.Jsoup

/** The server's rule for files in outgoing mail (`outboundFiles` in `GET /api/pgp/bootstrap`,
 *  KyPost-Server #1063). A server without the rule leaves the field out. An incomplete one allows nothing.
 *  [granted] means outside mail before a payment (#1209): Drive's public links are closed then too. */
@Serializable
data class OutboundFiles(
    val localDomains: List<String> = emptyList(),
    val allowed: Boolean = false,
    val granted: Boolean = false,
)

sealed interface FileRefusal {
    /** The account can't send files to anybody yet. */
    data object NotYet : FileRefusal

    /** Files stay inside the organization; these recipients are outside it. Drive can share them instead,
     *  unless the account is [granted] outside mail before a payment. */
    data class Outside(val addresses: List<String>, val granted: Boolean = false) : FileRefusal
}

/** Why this many files can't go to [recipients], or null when they can. The web app decides the same way
 *  (`outboundFilesRefusal` in its `compose.ts`). */
fun fileRefusal(rule: OutboundFiles?, recipients: List<String>, files: Int): FileRefusal? {
    if (rule == null || files == 0) return null
    if (!rule.allowed) return FileRefusal.NotYet
    val local = rule.localDomains.map { it.lowercase() }.toSet()
    val outside = recipients.filter { it.substringAfterLast('@').lowercase() !in local }
    return if (outside.isEmpty()) null else FileRefusal.Outside(outside, rule.granted)
}

/** Attributes that are words, never an address. */
private val WORDS = setOf("alt", "title", "aria-label", "placeholder", "value")

/** Attributes that hold addresses among other text. */
private val MIXED = setOf("style", "srcset", "imagesrcset", "srcdoc")

/** How many files are inside the text itself: `data:` addresses, as a pasted picture is one. Same rule as the
 *  web app's `filesInText` and the server's own check. */
fun filesInText(html: String): Int {
    if ('<' !in html) return 0
    return Jsoup.parse(html).allElements.count { element ->
        (element.normalName() == "style" && isFile("style", element.data())) ||
            element.attributes().any { isFile(it.key.lowercase(), it.value.orEmpty()) }
    }
}

private fun isFile(attribute: String, value: String): Boolean {
    // Browsers skip these characters in an address.
    val address = value.filterNot { it <= ' ' }.lowercase()
    return if (attribute in MIXED) "data:" in address else attribute !in WORDS && address.startsWith("data:")
}
