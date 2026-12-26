package org.kysecurity.mail.mail

import java.net.URLEncoder
import org.jsoup.Jsoup
import org.jsoup.nodes.Element

/** The page a message with colours of its own is shown on, in every theme: white with dark ink,
 *  or what its `<body>` asks for. The two always change together, so neither meets the theme's.
 *
 *  Both values go into the reader's own `<style>` and are nothing but [SAFE_COLOUR] matches. */
internal class MailPaper(val ground: String, val ink: String)

private const val PAPER = "#ffffff"
private const val INK = "#111111"

/** The paper for [html], or null when it sets no colours and the theme's pair applies.
 *
 *  The rule is the web reader's: a text or background colour anywhere, as an attribute or in CSS.
 *  `<style>` counts here because this reader applies it. Presentation only: a colour this misses
 *  leaves the message on the theme, as does markup that cannot be parsed. */
internal fun mailPaperOf(html: String): MailPaper? {
    // A document, not a fragment: a fragment parse drops the attributes of <body>.
    val document = runCatching { Jsoup.parse(html) }.getOrNull() ?: return null
    val own = document.selectFirst("[color], [bgcolor], [background], body[text]") != null ||
        document.select("[style]").any { setsColour(it.attr("style")) } ||
        document.select("style").any { setsColour(it.data()) }
    if (!own) return null
    val body = document.body()
    val css = declarations(body.attr("style")).toMap()
    val ground = (colourIn(css["background-color"] ?: css["background"]) ?: attributeColour(body.attr("bgcolor")))
        ?.takeIf(::isSolid)
    val ink = colourIn(css["color"]) ?: attributeColour(body.attr("text"))
    // Without a page of its own its ink may be meant for a dark one, and would be lost on ours. A
    // page set in `<style>` is one too: that rule comes after the reader's and takes over.
    val keepsInk = ground != null || document.select("style").any { setsPage(it.data()) }
    return MailPaper(ground ?: PAPER, ink.takeIf { keepsInk } ?: INK)
}

private val IMPORTANT = Regex("""!\s*important""", RegexOption.IGNORE_CASE)

/** Every `property: value` in order, lower case. Reads a `<style>` body too, where the braces
 *  separate just as semicolons do.
 *
 *  ponytail: not a CSS parser. Only colour choice and box size hang on it, never what may load. */
private fun declarations(css: String): List<Pair<String, String>> =
    withoutComments(css).split(';', '{', '}').mapNotNull { part ->
        val colon = part.indexOf(':')
        if (colon < 0) return@mapNotNull null
        part.take(colon).trim().lowercase() to part.drop(colon + 1).replace(IMPORTANT, "").trim().lowercase()
    }

/** A scan, not a regex: a lazy pattern is quadratic on a body full of unclosed comments. */
private fun withoutComments(css: String): String {
    val out = StringBuilder(css.length)
    var from = 0
    while (true) {
        val open = css.indexOf("/*", from)
        if (open < 0) return out.append(css, from, css.length).toString()
        out.append(css, from, open)
        val close = css.indexOf("*/", open + 2)
        if (close < 0) return out.toString()
        from = close + 2
    }
}

private fun setsColour(css: String): Boolean =
    declarations(css).any { (name, value) -> name in COLOUR_PROPERTIES && colourIn(value) != null }

private val PAGE_RULE = Regex("""(?:^|[\s,}])(?:html|body)\s*(?:,[^{}]{0,200})?\{([^{}]*)""", RegexOption.IGNORE_CASE)

private fun setsPage(css: String): Boolean = PAGE_RULE.findAll(withoutComments(css)).any { rule ->
    declarations(rule.groupValues[1]).any { (name, value) -> name.startsWith("background") && colourIn(value)?.let(::isSolid) == true }
}

private val COLOUR_PROPERTIES = setOf("color", "background-color", "background")

/** One bounded class inside the brackets: a repeated group overflows the stack on a long value. */
private val SAFE_COLOUR = Regex("""#(?:[0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})(?![\w-])|(?:rgb|hsl)a?\([\d\s.,%/deg]{1,80}\)|(?<![\w#-])[a-z]+(?![\w(-])""")
private val OTHER_FUNCTION = Regex("""(?<![\w-])(?!(?:rgb|hsl)a?\()[\w-]+\([^)]*\)?""")
private val CLEAR = Regex("""rgba\(\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\)""")

/** Words a `background` or `color` value may hold that pick no colour. */
private val NOT_A_COLOUR = setOf(
    "none", "transparent", "inherit", "initial", "unset", "revert", "currentcolor",
    "repeat", "space", "round", "scroll", "fixed", "local", "top", "right", "bottom", "left", "center",
    "cover", "contain", "auto", "px", "em", "rem", "pt",
)

private fun colourIn(value: String?): String? =
    value?.let { SAFE_COLOUR.findAll(it.replace(OTHER_FUNCTION, " ")) }
        ?.map { it.value }?.firstOrNull { it !in NOT_A_COLOUR && !CLEAR.matches(it) }

/** `bgcolor="101018"` is a colour to a browser, without the `#`. */
private fun attributeColour(value: String): String? {
    val colour = value.trim().lowercase()
    return colourIn(if (colour.matches(Regex("[0-9a-f]{6}"))) "#$colour" else colour)
}

/** A page something shows through is no page: the theme would be behind it. */
private fun isSolid(colour: String): Boolean = when {
    colour.startsWith("#") -> colour.length == 4 || colour.length == 7
    "(" in colour -> '/' !in colour && colour.count { it == ',' } <= 2
    else -> true
}

private val PIXELS = Regex("""\s*(\d{1,6}(?:\.\d+)?)(?:px)?\s*""")

private fun pixels(value: String?): Double? = value?.let { PIXELS.matchEntire(it) }?.groupValues?.get(1)?.toDouble()

/** Turns a blocked `<img>` into a neutral box with its alt text, in the size it declared. The same
 *  picture and measures as the web reader's.
 *
 *  It stays an `<img>` with a generated picture, so the sender's width, height and style lay it out
 *  as they would the real one. Nothing of the sender's but the escaped alt text goes into that
 *  picture. False for an image nobody was meant to see: hidden, or the size of a tracking pixel. */
internal fun standInForBlockedImage(img: Element): Boolean {
    val css = declarations(img.attr("style")).toMap()
    if (img.hasAttr("hidden") || css["display"] == "none" || css["visibility"] == "hidden") return false
    val width = pixels(css["width"]) ?: pixels(img.attr("width"))
    val height = pixels(css["height"]) ?: pixels(img.attr("height"))
    val thin = listOfNotNull(width, height).count { it <= 3 }
    if (thin == 2 || (thin == 1 && (width == null || height == null))) return false
    val alt = img.attr("alt").take(200).replace(Regex("""[\p{Cc}\p{Cs}\p{Cn}]"""), " ").trim()
    // With one side or none declared the box is a line high, and wide enough for its text.
    val fluid = '%' in (css["width"] ?: img.attr("width"))
    val w = (width ?: if (fluid) 600.0 else if (alt.isNotEmpty()) minOf(alt.length * 8 + 16, 300).toDouble() else height ?: 24.0)
        .coerceAtMost(1200.0)
    val h = (height ?: if (fluid || w > 100) 48.0 else 24.0).coerceAtMost(800.0)
    // The picture shrinks with its box on a phone, so a wide one starts with larger text.
    val type = maxOf(13.0, minOf(20.0, w / 30, h * 0.6)).toInt()
    // A one-sided sliver is a spacer: it keeps its room and shows nothing.
    val picture = if (thin > 0) "" else
        """<rect width="100%" height="100%" fill="#dcdcdc"/><text x="8" y="50%" dy=".35em" font-family="sans-serif" font-size="$type" fill="#4a4a4a">${
            alt.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        }</text>"""
    val svg = """<svg xmlns="http://www.w3.org/2000/svg" width="$w" height="$h">$picture</svg>"""
    img.attr("src", "data:image/svg+xml," + URLEncoder.encode(svg, "UTF-8").replace("+", "%20"))
    return true
}
