package org.kysecurity.mail

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MailSignatureTest {

    private val on = MailSignature(enabled = true, text = "Ada")

    // --- The server's rules (KyPost-Server config/signatures.go) ---

    @Test
    fun twoThousandCharactersIsTheLimit() {
        assertNull(signatureProblem("a".repeat(2000)))
        assertEquals(SignatureProblem.TOO_LONG, signatureProblem("a".repeat(2001)))
    }

    /** The server counts runes: an emoji is one character, not two UTF-16 units. */
    @Test
    fun theLimitCountsCharactersNotUtf16Units() {
        assertNull(signatureProblem("😀".repeat(2000)))
        assertEquals(SignatureProblem.TOO_LONG, signatureProblem("😀".repeat(2001)))
    }

    @Test
    fun aWindowsLineEndingCountsAsOneCharacter() {
        assertNull(signatureProblem("a".repeat(1998) + "\r\n" + "a"))
    }

    @Test
    fun newlineAndTabAreAllowed() {
        assertNull(signatureProblem("Ada Lovelace\nAnalyst\tLondon\r\n"))
    }

    @Test
    fun controlCharactersAreRefused() {
        listOf("\u0000", "\u0007", "\u001B[31m", "a\rb", "\u007F", "\u0085").forEach {
            assertEquals(it, SignatureProblem.CONTROL_CHARACTER, signatureProblem("Ada$it"))
        }
    }

    @Test
    fun bidiOverrideAndIsolateCharactersAreRefused() {
        (0x202A..0x202E).plus(0x2066..0x2069).forEach {
            assertEquals(Integer.toHexString(it), SignatureProblem.CONTROL_CHARACTER, signatureProblem("Ada${it.toChar()}"))
        }
        // Marks, unlike overrides, do not reorder text and are used in ordinary RTL writing.
        assertNull(signatureProblem("Ada‏"))
    }

    // --- When it goes in ---

    @Test
    fun offByDefault() {
        assertEquals("", MailSignature(text = "Ada").textFor(ComposeKind.NEW))
    }

    @Test
    fun onItGoesOnNewMessagesRepliesAndForwards() {
        ComposeKind.entries.forEach { assertEquals("Ada", on.textFor(it)) }
    }

    @Test
    fun theReplySwitchControlsRepliesOnly() {
        val off = on.copy(onReply = false)
        assertEquals("", off.textFor(ComposeKind.REPLY))
        assertEquals("Ada", off.textFor(ComposeKind.NEW))
        assertEquals("Ada", off.textFor(ComposeKind.FORWARD))
    }

    @Test
    fun theForwardSwitchControlsForwardsOnly() {
        val off = on.copy(onForward = false)
        assertEquals("", off.textFor(ComposeKind.FORWARD))
        assertEquals("Ada", off.textFor(ComposeKind.NEW))
        assertEquals("Ada", off.textFor(ComposeKind.REPLY))
    }

    @Test
    fun turnedOffItGoesNowhere() {
        val off = on.copy(enabled = false)
        ComposeKind.entries.forEach { assertEquals("", off.textFor(it)) }
    }

    /** Whatever ended up in the file, refused text is never inserted. */
    @Test
    fun storedTextTheRulesRefuseIsNotInserted() {
        assertEquals("", on.copy(text = "Ada‮evil").textFor(ComposeKind.NEW))
    }

    // --- Where it goes (KyPost-Server docs/SIGNATURES.md) ---

    @Test
    fun noSignatureLeavesTheBodyAlone() {
        assertEquals("<div>quoted</div>", withSignature("<div>quoted</div>", ""))
        assertEquals("", withSignature("", "  "))
    }

    /** Typing line, blank line, signature. No `-- ` delimiter. */
    @Test
    fun aNewMessageGetsTheSignatureBelowABlankLine() {
        assertEquals("<br><br>Ada<br>Analyst", withSignature("", "Ada\nAnalyst"))
    }

    /** Typing line, blank, signature, blank, quote: the quote opens with its own blank line. */
    @Test
    fun theSignatureGoesAboveTheQuoteWithABlankLineEachSide() {
        val quote = "<br><br><div>bob wrote:</div><blockquote>hi</blockquote>"
        assertEquals("<br><br>Ada$quote", withSignature(quote, "Ada"))
    }

    @Test
    fun prefilledTextKeepsItsPlaceAndTheSignatureFollows() {
        assertEquals("Hello<br><br>Ada", withSignature("Hello", "Ada"))
    }

    /** The editor renders HTML; a signature is typed text and must never become markup. */
    @Test
    fun theSignatureIsEscaped() {
        assertEquals(
            "<br><br>&lt;b&gt;Ada&lt;/b&gt; &amp; &quot;co&#39;<br>&lt;script&gt;",
            withSignature("", "<b>Ada</b> & \"co'\r\n<script>"),
        )
    }

    /** A blank composition holding only its signature is not a draft; any typed word makes it one. */
    @Test
    fun isUntouchedSignatureBody_onlyForTheSignatureAlone() {
        val sig = "Jane & Co\nSent from KyPost"
        val opened = withSignature("", sig)
        assertTrue(isUntouchedSignatureBody(opened, sig))
        assertTrue(isUntouchedSignatureBody("<p><br></p><div>Jane &amp; Co</div><div>Sent from KyPost</div>", sig))
        assertTrue(isUntouchedSignatureBody("", ""))
        assertFalse(isUntouchedSignatureBody("Hi<br>$opened", sig))
        assertFalse(isUntouchedSignatureBody("<img src=x>$opened", sig))
    }

    // --- Taken out again when the From becomes a masked address ---

    private val reply = "<br><br><div>bob wrote:</div><blockquote>hi<br><br>Ada<br>Analyst</blockquote>"
    private val forward = "<br><br><div>$FORWARD_LINE</div><div>From: bob</div><br>hi<br><br>Ada<br>Analyst"

    @Test
    fun anUneditedSignatureIsTakenOut() {
        val sig = "Ada\nAnalyst"
        assertEquals("", withoutSignature(withSignature("", sig), sig))
        assertEquals("Hello", withoutSignature(withSignature("Hello", sig), sig))
        assertEquals("<div>Hello</div>", withoutSignature("<div>Hello</div><br><br>Ada<br>Analyst", sig))
        assertEquals("nothing to take out", "Hello", withoutSignature("Hello", ""))
    }

    /** What the other side wrote stays, even where it holds the same lines. */
    @Test
    fun onlyTheSignatureAboveTheQuoteIsTakenOut() {
        val sig = "Ada\nAnalyst"
        for (quote in listOf(reply, forward)) {
            assertEquals(quote, withoutSignature(withSignature(quote, sig), sig))
            assertEquals(quote, withoutSignature(quote, sig))
        }
    }

    @Test
    fun anEditedSignatureOrAWordInATextStays() {
        for (body in listOf("<br><br>Ada L.<br>Analyst", "<br><br>Dr Ada<br>Analyst", "<br><br>Ada<br>Analyst, London")) {
            assertEquals(body, withoutSignature(body, "Ada\nAnalyst"))
        }
    }

    @Test
    fun aMaskedFromTakesOutTheSignatureTheMessageWasGiven() {
        val given = withSignature("Hello", "Ada\nAnalyst")
        assertEquals("Hello" to true, takeSignatureOut(given, "Ada\nAnalyst", "Bob"))
        assertEquals("only the settings know it", "Hello" to true, takeSignatureOut(given, "", "Ada\nAnalyst"))
        assertEquals("nothing else was there", "" to false, takeSignatureOut(withSignature("", "Ada"), "Ada", "Bob"))
        assertEquals("nothing is left of it", "" to false, takeSignatureOut("", "Ada", "Ada"))
        val quote = "<br><blockquote>Ada</blockquote>"
        assertEquals("outside the quote nothing is left", quote to false, takeSignatureOut(withSignature(quote, "Ada"), "Ada", "Ada"))
    }

    @Test
    fun anyOtherTextOfTheUsersIsTheirsToCheck() {
        val edited = "Hello<br><br>Ada L.<br>Analyst"
        assertEquals("edited", edited to true, takeSignatureOut(edited, "Ada\nAnalyst", "Ada\nAnalyst"))
        assertEquals("a draft from elsewhere", edited to true, takeSignatureOut(edited, "", ""))
        assertEquals("edited, with the newer one beside it", edited to true, takeSignatureOut("$edited<br><br>Bob", "Ada\nAnalyst", "Bob"))
        assertEquals("a line after it", "<br>me@example.com" to true, takeSignatureOut("<br><br>Ada<br>me@example.com", "Ada", "Ada"))
        assertEquals("edited, and the same word elsewhere", "<br><br>Ada L." to true, takeSignatureOut("<br><br>Ada L.<br><br>Ada", "Ada", "Ada"))
        val below = "<blockquote>${FORWARD_LINE}</blockquote>Ada L."
        assertEquals("below the quote", below to true, takeSignatureOut(below, "Ada", "Ada"))
        val forward = "<br><br><div>$FORWARD_LINE</div><br>Hi<br>Ada L."
        assertEquals("below a forwarded message", forward to true, takeSignatureOut(withSignature(forward, "Ada"), "Ada", "Ada"))
    }

    /** The editor writes quotes back unescaped; attributes elsewhere must not change with them. */
    @Test
    fun aSignatureWithQuotesIsFoundInBothForms() {
        val sig = "\"Ada\" O'Neil & <co>"
        val typed = "<div title=\"a &quot;b&quot;\">Hi</div>"
        assertEquals(typed, withoutSignature(withSignature(typed, sig), sig))
        assertEquals(typed, withoutSignature("$typed<br><br>\"Ada\" O'Neil &amp; &lt;co&gt;", sig))
    }
}
