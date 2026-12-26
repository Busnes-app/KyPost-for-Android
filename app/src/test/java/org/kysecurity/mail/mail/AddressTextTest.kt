package org.kysecurity.mail.mail

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

// The real address is the LAST angle-addr; vectors are shared with the webmail and Linux clients.
class AddressTextTest {
    @Test
    fun ordinaryDisplayNameAndAddress() {
        assertEquals("bob@corp.com", addressFromHeader("Bob <bob@corp.com>"))
    }

    @Test
    fun addressPlantedInTheDisplayNameIsIgnored() {
        assertEquals("bob@corp.com", addressFromHeader("\"evil@attacker.tld\" <bob@corp.com>"))
    }

    @Test
    fun realAddressWinsOverAMimickingDisplayName() {
        assertEquals("evil@attacker.tld", addressFromHeader("\"Bob <bob@corp.com>\" <evil@attacker.tld>"))
    }

    @Test
    fun bareAddressPassesThrough() {
        assertEquals("bob@corp.com", addressFromHeader("bob@corp.com"))
    }

    @Test
    fun commaInsideAQuotedDisplayName() {
        assertEquals("bob@corp.com", addressFromHeader("\"a, b\" <bob@corp.com>"))
    }

    @Test
    fun displayTextFlattensLineBreaksThatWouldForgeALabelledLine() {
        assertEquals(
            "\"Alice Cc: ceo@example.com\" <a@example.com>",
            displayHeaderText("\"Alice\r\nCc: ceo@example.com\" <a@example.com>"),
        )
    }

    @Test
    fun displayTextFlattensUnicodeLineAndParagraphSeparators() {
        assertEquals("Alice Cc: ceo@example.com", displayHeaderText("Alice\u2028Cc: ceo@example.com"))
        assertEquals("Alice Cc: ceo@example.com", displayHeaderText("Alice\u2029Cc: ceo@example.com"))
    }

    @Test
    fun displayTextDropsBidiOverrides() {
        assertEquals("moc.elpmaxe@a", displayHeaderText("\u202Emoc.elpmaxe@a\u202C"))
    }

    @Test
    fun replyAllDropsEveryOwnAddressCaseInsensitively() {
        val recipients = replyAllRecipients(
            sender = "Bob <bob@example.com>",
            to = listOf("Me <ME@example.com>", "carol@example.com"),
            cc = listOf("alias@example.com", "Bob <BOB@example.com>"),
            own = listOf("me@example.com", "Alias@Example.com"),
        )

        assertEquals(listOf("bob@example.com", "carol@example.com"), recipients)
    }

    @Test
    fun replyAllDropsOwnAddressesWithTags_andThoseOnlyTheMessageShows() {
        val from = ReplyFrom(null, own = OwnAddresses(listOf("me@example.com", "x7k2@mask.example.com"), listOf("x7k2@mask.example.com")), delivered = listOf("gone@mask.example.com"))
        val to = listOf("me+shop@example.com", "X7K2+a@mask.example.com", "gone@mask.example.com", "login@example.com", "carol@example.com")
        assertEquals(listOf("bob@example.com", "carol@example.com"),
            replyAllRecipients("bob@example.com", to, emptyList(), from.allOwn("bob@example.com", listOf("login@example.com"))))
        val sent = ReplyFrom(null, own = OwnAddresses(listOf("me@example.com")), unlistedSender = true)
        assertEquals(listOf("carol@example.com"),
            replyAllRecipients("gone@mask.example.com", listOf("carol@example.com"), emptyList(), sent.allOwn("gone@mask.example.com", emptyList())))
    }

    /** Reply All on one's own sent mail goes to the people it was sent to. */
    @Test
    fun replyAllToOwnSentMailKeepsTheOtherRecipients() {
        val recipients = replyAllRecipients(
            sender = "me@example.com",
            to = listOf("carol@example.com"),
            cc = emptyList(),
            own = listOf("me@example.com"),
        )

        assertEquals(listOf("carol@example.com"), recipients)
    }

    /** A note to self has nobody else to reply to; an empty To would be worse than self. */
    @Test
    fun replyAllWithOnlyOwnAddressesKeepsThem() {
        val recipients = replyAllRecipients(
            sender = "me@example.com",
            to = listOf("me@example.com"),
            cc = emptyList(),
            own = listOf("me@example.com"),
        )

        assertEquals(listOf("me@example.com"), recipients)
    }

    @Test
    fun valueWithNoAddressYieldsEmpty() {
        assertEquals("", addressFromHeader("Unknown sender"))
        assertEquals("", addressFromHeader(""))
    }

    @Test
    fun plusBase_dropsOnlyTheLocalPartTag() {
        assertEquals("me@example.invalid", plusBase("me+news@example.invalid"))
        assertEquals("me@example.invalid", plusBase("me@example.invalid"))
        assertEquals("me@ex+ample.invalid", plusBase("me@ex+ample.invalid"))
    }

    // The web client's replyFromAddress vectors (frontend/src/pages/read/compose.ts).
    private val own = OwnAddresses(listOf("me@example.invalid", "x7k2@mask.example.invalid"), listOf("x7k2@mask.example.invalid"))
    private val unmasked = OwnAddresses(listOf("me@example.invalid", "team@example.invalid"))

    @Test
    fun replyFrom_keepsThePlusTagTheSenderUsed() {
        assertEquals(
            "me+shop@example.invalid",
            replyFromAddress("s@other.invalid", "Shop <me+shop@example.invalid>", "", own, listOf("me@example.invalid"), inSent = false),
        )
    }

    @Test
    fun replyFrom_usesTheMaskedAddressItWasDeliveredTo_evenAsBcc() {
        assertEquals("x7k2@mask.example.invalid", replyFromAddress("s@other.invalid", "list@other.invalid", "", own, listOf("X7K2@mask.example.invalid"), inSent = false))
    }

    @Test
    fun replyFrom_isNullWhenNoDeliveredAddressIsTheUsers_neverThePrimary() {
        assertEquals(null, replyFromAddress("s@other.invalid", "me@example.invalid", "", own, listOf("someone@else.invalid"), inSent = false))
        assertEquals(null, replyFromAddress("s@other.invalid", "me@example.invalid", "", own, emptyList(), inSent = false))
    }

    @Test
    fun replyFrom_withoutAReceipt_takesTheUsersOwnHeaderAddress_elseTheDefault() {
        assertEquals("me+a@example.invalid", replyFromAddress("s@other.invalid", "a@b.invalid", "Me <me+a@example.invalid>", own, null, inSent = false))
        assertEquals("", replyFromAddress("s@other.invalid", "a@b.invalid", "", unmasked, null, inSent = false))
    }

    /** Nothing in the headers names a masked address it came to, so the default could be wrong. */
    @Test
    fun replyFrom_withoutAReceipt_mustBeChosenByWhoeverHasMaskedAddresses() {
        assertEquals(null, replyFromAddress("s@other.invalid", "a@b.invalid", "", own, null, inSent = false))
    }

    /** An answer to mail in Sent keeps the address that mail went out as. */
    @Test
    fun replyFrom_withoutAReceipt_countsTheSender() {
        assertEquals("x7k2@mask.example.invalid", replyFromAddress("Me <X7K2@mask.example.invalid>", "me@example.invalid", "", own, null, inSent = true))
        // With a receipt it does not: anybody can write the user's address into From.
        assertEquals("me@example.invalid", replyFromAddress("x7k2@mask.example.invalid", "", "", own, listOf("me@example.invalid"), inSent = true))
    }

    /** Outside Sent anybody can write the user's address into From. */
    @Test
    fun replyFrom_withoutAReceipt_trustsAnOwnSenderOnlyInSent_orWhenToNamesItToo() {
        val forged = "Me <me@example.invalid>"
        assertEquals(null, replyFromAddress(forged, "list@other.invalid", "", own, null, inSent = false))
        assertEquals(null, replyFromAddress(forged, "list@other.invalid", "", unmasked, null, inSent = false))
        assertEquals(null, replyFromAddress(forged, "x7k2@mask.example.invalid", "", own, null, inSent = false))
        assertEquals("me@example.invalid", replyFromAddress(forged, "Me@example.invalid", "", own, null, inSent = false))
    }

    @Test
    fun aForwardNeverQuotesAnOwnSenderOfWhoeverHasMaskedAddresses() {
        val account = listOf("login@example.invalid")
        for (mine in listOf("Me <ME@example.invalid>", "me+a@example.invalid", "x7k2@mask.example.invalid", "login@example.invalid")) {
            assertEquals(mine, null, forwardedSender(mine, ReplyFrom(null, own = own), account))
        }
        // A name can hold any address: only the bare one is shown, or nothing.
        val named = "\"me@example.invalid\" <s@other.invalid>"
        assertEquals("s@other.invalid", forwardedSender(named, ReplyFrom("x7k2@mask.example.invalid", own = own), account))
        assertEquals("From to be chosen", "s@other.invalid", forwardedSender(named, ReplyFrom(null, own = unmasked), account))
        assertEquals(named, forwardedSender(named, ReplyFrom("", own = unmasked), account))
        assertEquals("no plain address", null, forwardedSender("Me me@example.invalid s@other.invalid", ReplyFrom(null, own = own), account))
        assertEquals("me@example.invalid", forwardedSender("me@example.invalid", ReplyFrom("", own = unmasked), account))
        assertEquals("addresses unknown", null, forwardedSender("s@other.invalid", ReplyFrom(null, own = null), account))
        assertEquals("its own, listed no more", null, forwardedSender("gone@mask.example.invalid", ReplyFrom(null, own = unmasked, unlistedSender = true), account))
    }

    @Test
    fun aListIsSplitOutsideQuotedNames() {
        for ((list, entries) in mapOf(
            "a@x.test, b@y.test" to listOf("a@x.test", "b@y.test"),
            "\"Smith, Bob\" <bob@x.test>,b@y.test" to listOf("\"Smith, Bob\" <bob@x.test>", "b@y.test"),
            "\"5\\\" pipe, Bob\" <bob@x.test>, b@y.test" to listOf("\"5\\\" pipe, Bob\" <bob@x.test>", "b@y.test"),
            // A quote that never closes is no quote.
            "5\" pipe <bob@x.test>, b@y.test" to listOf("5\" pipe <bob@x.test>", "b@y.test"),
            " , ," to emptyList(),
        )) assertEquals(list, entries, splitRecipients(list))
    }

    /** The server's form of names a sender wrote to look like more entries, now and before. */
    @Test
    fun aSendersNameHoldsNoEntryOfItsOwn() {
        for (entry in listOf(
            """"x, evil@planted.test, \\" <real@x.test>""",
            """"x, evil@planted.test, \\\"" <real@x.test>""",
            """"x\", evil@planted.test, \"y" <real@x.test>""",
            """"x\\\", <evil@planted.test>, \\\\" <real@x.test>""",
            """"x, evil@planted.test, \" <real@x.test>""",
        )) {
            assertEquals("real@x.test", addressFromHeader(entry))
            assertEquals(entry, listOf("carol@x.test", "real@x.test"), splitHeaderList("carol@x.test, $entry").map(::addressFromHeader))
            assertEquals(entry, listOf("real@x.test", "bob@x.test"), replyAllRecipients(entry, splitHeaderList(entry), listOf("bob@x.test"), emptyList()))
        }
        val lone = "5\" pipe <a@x.test>, \"S, evil@planted.test, B\" <b@x.test>, 6\" pipe <c@x.test>"
        assertEquals(listOf("a@x.test", "b@x.test", "c@x.test"), splitHeaderList(lone).map(::addressFromHeader))
        assertEquals(listOf("a@x.test"), splitHeaderList("a@x.test", " A@x.test, "))
    }

    @Test
    fun aQuotedNameEndsAtItsOwnQuote() {
        for (open in listOf("\"Smith,", "\"Bob \\\"B,", "\"Bob \\\"B\\\" ")) assertTrue(open, endsInsideQuotes(open))
        for (closed in listOf("", "bob@x.test,", "\"Smith, Bob\" ", "\"Bob \\\"B\\\"\" ")) assertFalse(closed, endsInsideQuotes(closed))
    }

    @Test
    fun aConsentCoversOneMessageOnly() {
        val file = OutgoingAttachment("a.txt", "text/plain", byteArrayOf(1))
        val message = MailDraft(
            to = "\"Smith, Bob\" <bob@x.test>", cc = "c@x.test", bcc = "d@x.test", subject = "s", body = "b", mode = "html",
            attachments = listOf(file), sign = true, encrypt = true, from = "me@x.test", account = MailAccount("1", "https://x.test"),
        )
        assertTrue(message.isSameMessageAs(message.copy(to = "bob@X.test", allowPickupFallback = true, replyToMessageId = "1", attachments = listOf(file))))
        val changed = listOf(
            message.copy(to = "bob@x.test,eve@x.test"), message.copy(cc = ""), message.copy(bcc = "c@x.test"),
            message.copy(subject = "t"), message.copy(body = "c"), message.copy(attachments = emptyList()),
            message.copy(sign = false), message.copy(encrypt = false), message.copy(from = "you@x.test"),
            message.copy(account = MailAccount("2", "https://x.test")),
        )
        changed.forEachIndexed { i, other -> assertFalse("change $i", message.isSameMessageAs(other)) }
    }
}
