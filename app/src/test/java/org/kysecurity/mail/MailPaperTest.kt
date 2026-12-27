package org.kysecurity.mail

import java.net.URLDecoder
import org.jsoup.Jsoup
import org.jsoup.nodes.Element
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.mail.mailPaperOf

/** The HTML the reader builds for a message with colours of its own, and for blocked images. */
class MailPaperTest {
    private val dark = DEFAULT_THEME_CHOICE.pair.dark
    private val light = DEFAULT_THEME_CHOICE.pair.light

    private fun page(body: String, isDark: Boolean = true) =
        renderableBody(body, if (isDark) dark else light, monoFontFace = "", isDark = isDark)

    private fun assertPaper(ground: String, ink: String, body: String) {
        val paper = mailPaperOf(body)
        assertNotNull(body, paper)
        assertEquals(body, ground to ink, paper!!.ground to paper.ink)
    }

    @Test
    fun aMessageWithItsOwnColours_isLeftAloneOnWhitePaperInEveryTheme() {
        val body = """<table bgcolor="#eeeeee"><tr><td style="color:#222222 !important">Hi</td></tr></table>"""
        for (isDark in listOf(false, true)) {
            val html = page(body, isDark).stripped
            assertTrue(html, html.contains("background-color: #ffffff;"))
            assertTrue(html, html.contains("color: #111111;"))
            assertTrue("the sender's own CSS is untouched", html.contains("color:#222222 !important"))
            assertFalse("no theme rule may repaint it", html.contains("body * {"))
        }
    }

    @Test
    fun aMessageWithoutColours_staysOnTheTheme() {
        for (body in listOf("<p>Hi</p>", """<p style="font-size:20px;background:none;color:inherit">Hi</p>""")) {
            val html = page(body).stripped
            assertTrue(html, html.contains("background-color: ${dark.bg};"))
            assertTrue(html, html.contains("body * {"))
        }
    }

    @Test
    fun ownColours_areFoundWhereverAMessageSetsThem() {
        for (body in listOf(
            """<font color="red">x</font>""", """<table background="a.png"><tr><td>x</td></tr></table>""", """<body text="#000000">x</body>""",
            """<p style="COLOR : Red">x</p>""", """<p style="background:#fff url(x) no-repeat">x</p>""",
            """<p style="background:url(x) center rgb(1, 2, 3)">x</p>""", """<p style="color:hsl(120deg 50% 50% / 1)">x</p>""",
            """<p style="col/**/or:red;/* c */color:red">x</p>""",
            "<html><head><style>.a{margin:0}\n@media screen{.b{color:#123}}</style></head><body>x</body></html>",
        )) assertNotNull(body, mailPaperOf(body))
    }

    @Test
    fun whatPicksNoColour_doesNotCount() {
        for (value in listOf(
            "transparent", "none", "inherit", "unset", "currentColor", "rgba(0, 0, 0, 0)", "url(https://red.example/red.png) no-repeat",
            "var(--red)", "url(red",
        )) {
            val body = """<p style="background:$value">x</p>"""
            assertNull(body, mailPaperOf(body))
        }
        assertNull(mailPaperOf("""<p style="border-color:red;font:12px serif">color:red</p>"""))
        assertNull(mailPaperOf("<style>/* color:red */ .a{margin:0}</style>"))
    }

    @Test
    fun theBodysOwnSolidColour_fillsThePage() {
        assertPaper("#101018", "#e6e6f0", """<html><body style="background-color:#101018;color:#E6E6F0">x</body></html>""")
        assertPaper("#101018", "#dddddd", """<body bgcolor="101018" text="#dddddd">x</body>""")
        assertPaper("rgb(1, 2, 3)", "#111111", """<body style="background:rgb(1, 2, 3)">x</body>""")
        // Something would show through these.
        assertPaper("#ffffff", "#111111", """<body style="background-color:rgba(1, 2, 3, .5)">x</body>""")
        assertPaper("#ffffff", "#111111", """<body style="background-color:#10101880">x</body>""")
    }

    /** Light ink is meant for the dark page it names; without that page it would be white on white. */
    @Test
    fun theBodysInk_fallsBackTogetherWithItsPage() {
        for (attributes in listOf(
            """text="#ffffff"""", """style="color:#ffffff"""", """style="background-color:rgba(1, 2, 3, .9);color:#ffffff"""",
            """style="background-color:#101018e0;color:white"""", """style="background:url(x);color:#ffffff"""",
        )) {
            assertPaper("#ffffff", "#111111", "<body $attributes>x</body>")
        }
        assertPaper("#ffffff", "#111111", """<style>.body{background:#101018}</style><body text="#ffffff">x</body>""")
        // The sender's rule paints the page here, so the ink still has it.
        for (rule in listOf("body{background:#101018}", "p{margin:0}\nhtml, body { margin:0; background-color: #101018 !important }", "/**/BODY{background:#101018}")) {
            assertPaper("#ffffff", "#eeeeee", """<style>$rule</style><body text="#eeeeee">x</body>""")
        }
    }

    /** Both values are written into the reader's own style sheet. */
    @Test
    fun aPageColour_cannotCarryAnythingElse() {
        for (value in listOf(
            "red</style><b>", "red}*{display:none", "rgb(1,2,3)url(https://t.example/p)", "expression(alert(1))", "\\75 rl(https://t.example/p)",
        )) {
            val body = Element("body").attr("style", "color:#000001;background-color:$value").attr("bgcolor", value).attr("text", value)
            val paper = mailPaperOf(body.outerHtml())!!
            for (colour in listOf(paper.ground, paper.ink)) {
                assertTrue(colour, colour.matches(Regex("""#[0-9a-f]{3,8}|[a-z]+|rgb\([\d,]+\)""")))
            }
        }
    }

    /** The limit leaves room for a busy CI machine. A pattern that goes over the rest of the style
     *  sheet from every place in it takes far longer. */
    @Test
    fun hostileStyles_areReadQuickly() {
        for (css in listOf("/*".repeat(300_000), "}body{".repeat(100_000), " body,".repeat(100_000), " body{" + "a".repeat(600_000), " body" + " ".repeat(600_000), "a(".repeat(300_000), "rgb(".repeat(200_000), "color:" + "a-".repeat(300_000), " !".repeat(300_000), "rgb(" + "1".repeat(300_000) + ")", "hsl(" + "deg".repeat(200_000) + ")")) {
            val elapsed = kotlin.system.measureTimeMillis { mailPaperOf("<style>color:$css</style>") }
            assertTrue("took ${elapsed}ms on ${css.take(6)}", elapsed < 10_000)
        }
    }

    @Test
    fun onlyPlainTextAndCode_areMonospaced() {
        val html = page("<p>Hi</p>").stripped
        assertTrue(html, html.contains("font-family: sans-serif;"))
        assertTrue(html, html.contains("pre, code, kbd, samp, tt, div.kypost-plain-text { font-family: 'IBM Plex Mono', monospace; }"))
    }

    /** The app's own warning keeps a ground of its own, whatever cell of the sender's it lands in. */
    @Test
    fun theLinkWarning_isReadableOnPaper() {
        val html = page("""<p bgcolor="#000000"><a href="https://two.example/">https://one.example/</a></p>""").stripped
        assertTrue(html, html.contains("color:${light.danger};background-color:#ffffff"))
    }

    // Blocked images.

    private fun blocked(img: String): Element? = Jsoup.parseBodyFragment(blockExternalResources(img)).selectFirst("img")

    private fun picture(img: String): String =
        URLDecoder.decode(blocked(img)!!.attr("src").removePrefix("data:image/svg+xml,"), "UTF-8")

    @Test
    fun aBlockedImage_becomesABoxWithItsAltTextInItsOwnSize() {
        val html = """<img src="https://t.example/a.png" srcset="https://t.example/b.png 2x" width="568" height="180" alt="Frost on a hedge" style="border-radius:8px">"""
        val svg = picture(html)
        assertTrue(svg, svg.contains("""width="568.0" height="180.0""""))
        assertTrue(svg, svg.contains(">Frost on a hedge</text>"))
        val img = blocked(html)!!
        assertEquals("568", img.attr("width"))
        assertEquals("border-radius:8px", img.attr("style"))
        assertFalse(img.outerHtml(), img.outerHtml().contains("t.example"))
    }

    @Test
    fun anImageNobodyWasMeantToSee_leavesNothing() {
        for (attrs in listOf(
            "width=1 height=1", "width=0", "style='height:1px'", "style='width:1px;height:1px' width=600 height=200",
            "hidden", "style='display:none !important'", "style='visibility:hidden'",
        )) assertNull(attrs, blocked("<img src=https://t.example/p.gif alt=x $attrs>"))
    }

    @Test
    fun aSpacer_keepsItsRoomAndShowsNothing() {
        assertFalse(picture("<img src=https://t.example/s.gif width=600 height=2 alt=x>").contains("<text"))
    }

    @Test
    fun altText_cannotLeaveThePicture() {
        val svg = picture("""<img src="https://t.example/a.png" alt="&lt;/text&gt;&lt;image href='https://t.example/b'/&gt;&amp;&#1;">""")
        assertTrue(svg, svg.contains("&lt;/text&gt;&lt;image"))
        assertFalse(svg, svg.contains("<image"))
        assertFalse(svg, svg.contains('\u0001'))
    }

    @Test
    fun showImages_bringsTheRealImageBackAndNoBox() {
        for (inline in listOf(false, true)) {
            val rendered = renderableBody("<img src=\"https://p.example/a.png\" alt=x>", dark, "", isDark = true, keepInlineDataImages = inline)
            assertTrue(rendered.hasRemoteImages)
            assertTrue(rendered.withImages.contains("https://p.example/a.png"))
            assertFalse(rendered.withImages.contains("data:image/svg+xml"))
            assertFalse(rendered.stripped.contains("p.example"))
        }
        // The bar still offers a picture that leaves no box, as before.
        assertTrue(page("<p>Hi</p><img src=https://t.example/p.gif width=1 height=1>").hasRemoteImages)
        // And an image without a URL is nothing to offer.
        assertFalse(page("<img alt=x>").hasRemoteImages)
    }

    @Test
    fun thousandsOfImages_doNotGrowThePageWithoutBound() {
        val body = "<img src=a>".repeat(20_000)
        assertTrue(blockExternalResources(body).length < body.length + 300 * 1_000)
    }

    /** The box shows the alt text, so an address in it is checked like any other link text. */
    @Test
    fun altTextNamingAnotherHost_isFlaggedWhileItShows() {
        val html = """<a href="https://two.example/"><img src="https://t.example/a.png" alt="https://one.example/"></a>"""
        assertTrue(blockExternalResources(html).contains("\u26A0 two.example"))
        assertFalse(blockExternalResources(html, keepImages = true).contains("\u26A0"))
        // Still a box after "Show images", so still checked.
        val refused = html.replace("https://t.example/a.png", "cid:missing")
        assertTrue(blockExternalResources(refused, keepImages = true).contains("\u26A0 two.example"))
        assertTrue(blockExternalResources(refused, keepImages = true, keepInlineDataImages = true).contains("\u26A0 two.example"))
        // An inline picture is on screen before "Show images" too, so its description is not.
        val inline = html.replace(Regex("src=\"[^\"]*\""), "src=\"data:image/png;base64,iVBORw==\"")
        assertTrue(inline, inline.contains("data:image/png"))
        for (keepImages in listOf(false, true)) {
            assertFalse(blockExternalResources(inline, keepImages, keepInlineDataImages = true).contains("\u26A0"))
        }
        assertTrue(blockExternalResources(inline).contains("\u26A0 two.example"))
    }
}
