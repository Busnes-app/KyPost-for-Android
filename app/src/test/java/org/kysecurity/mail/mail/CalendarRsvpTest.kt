package org.kysecurity.mail.mail

import org.junit.Test
import java.time.Instant
import java.time.ZoneId
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CalendarRsvpTest {

    private val now = Instant.parse("2026-10-10T08:09:10Z")

    /** The override VEVENT of a series, parsed beside its master: an override-only invite does not parse. */
    private fun override(vararg extra: String) = assertNotNull(
        parseCalendarInvite(
            (listOf("BEGIN:VCALENDAR", "METHOD:REQUEST", "BEGIN:VEVENT") + request + listOf("END:VEVENT", "BEGIN:VEVENT") +
                request + extra + listOf("END:VEVENT", "END:VCALENDAR")).joinToString("\r\n").toByteArray(),
            ZoneId.of("UTC"),
        ),
    ).events.last()

    private fun invite(vararg event: String, method: String = "REQUEST") = assertNotNull(
        parseCalendarInvite(
            (listOf("BEGIN:VCALENDAR", "METHOD:$method", "BEGIN:VEVENT") + event + listOf("END:VEVENT", "END:VCALENDAR"))
                .joinToString("\r\n").toByteArray(),
            ZoneId.of("UTC"),
        ),
    )

    private val request = arrayOf(
        "UID:040000008200E00074C5B7101A82E008@outlook.example",
        "SEQUENCE:4",
        "DTSTART:20261012T100000Z",
        "SUMMARY:Quarterly\\nplanning",
        "ORGANIZER;CN=Boss:mailto:boss@example.com",
        "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@example.com",
        "ATTENDEE;CN=\"Me, Alias\";RSVP=TRUE:MAILTO:Alias@Example.com",
    )

    /** KyPost-Server's `mailmsg.CalendarReply` checks, ported: what the relay refuses with 400. */
    private fun assertRelayAccepts(ics: String) {
        assertTrue(ics.length <= 64 * 1024)
        assertTrue(ics.endsWith("\r\n"))
        val lines = ics.removeSuffix("\r\n").split("\r\n")
        assertEquals("BEGIN:VCALENDAR", lines.first())
        val stack = ArrayList<String>()
        var methods = 0
        var events = 0
        for ((index, line) in lines.withIndex()) {
            assertTrue(line.isNotEmpty(), "empty line")
            assertTrue(line.none { (it < ' ' && it != '\t') || it == '\u007f' }, "control char in $line")
            assertTrue(line.toByteArray().size <= 75, "unfolded line: $line")
            if (line[0] == ' ') continue
            assertTrue(index == 0 || stack.isNotEmpty(), "content after END:VCALENDAR")
            val name = line.substringBefore(':').substringBefore(';').uppercase()
            val value = line.substringAfter(':').trim().uppercase()
            when (name) {
                "BEGIN" -> {
                    stack.add(value)
                    if (value == "VEVENT") events++
                }
                "END" -> assertEquals(stack.removeAt(stack.size - 1), value, "unbalanced END")
                "METHOD" -> {
                    assertEquals(1, stack.size)
                    assertEquals("REPLY", value)
                    methods++
                }
            }
        }
        assertTrue(stack.isEmpty())
        assertEquals(1, methods)
        assertEquals(1, events)
    }

    private fun unfold(ics: String) = ics.replace("\r\n ", "")

    @Test
    fun replyCopiesUidAndSequenceAndAnswersAsTheListedAddress() {
        val event = invite(*request).primary
        val attendee = assertNotNull(rsvpAttendee(event, OwnAddresses(listOf("primary@example.com", "alias@example.com"))))
        assertEquals("alias@example.com", attendee)

        val draft = rsvpDraft(event, attendee, Rsvp.ACCEPTED, now)
        val ics = assertNotNull(draft.calendarReply)
        assertRelayAccepts(ics)
        val lines = unfold(ics).removeSuffix("\r\n").split("\r\n")
        assertTrue("UID:040000008200E00074C5B7101A82E008@outlook.example" in lines)
        assertTrue("SEQUENCE:4" in lines)
        assertTrue("DTSTAMP:20261010T080910Z" in lines)
        assertTrue("ORGANIZER:mailto:boss@example.com" in lines)
        assertTrue("ATTENDEE;PARTSTAT=ACCEPTED:mailto:alias@example.com" in lines)
        assertFalse(lines.any { it.startsWith("RECURRENCE-ID") })

        assertEquals("boss@example.com", draft.to)
        assertEquals("Accepted: Quarterly planning", draft.subject)
        assertFalse(draft.encrypt)
        assertFalse(draft.sign)
        assertFalse(draft.allowPickupFallback)
    }

    @Test
    fun ourOwnParserReadsTheReplyBack() {
        val event = invite(*request).primary
        val reply = rsvpDraft(event, "me@example.com", Rsvp.DECLINED, now).calendarReply!!
        // The card parser insists on DTSTART, which a REPLY need not carry; add one to read it back.
        val withStart = reply.replace("END:VEVENT", "DTSTART:20261012T100000Z\r\nEND:VEVENT")
        val parsed = assertNotNull(parseCalendarInvite(withStart.toByteArray(), ZoneId.of("UTC")))
        assertEquals("REPLY", parsed.method)
        assertEquals(event.uid, parsed.primary.uid)
        assertEquals(listOf("me@example.com"), parsed.primary.attendees)
    }

    @Test
    fun eachAnswerIsItsPartstat() {
        val event = invite(*request).primary
        Rsvp.entries.forEach { answer ->
            val ics = unfold(rsvpDraft(event, "me@example.com", answer, now).calendarReply!!)
            assertTrue("ATTENDEE;PARTSTAT=${answer.name}:mailto:me@example.com" in ics, ics)
        }
    }

    @Test
    fun overrideRecurrenceIdIsRestatedWithoutATzid() {
        // The REPLY carries no VTIMEZONE, so a zoned RECURRENCE-ID must become UTC.
        fun reply(rid: String) = unfold(
            rsvpDraft(override(rid), "me@example.com", Rsvp.TENTATIVE, now).calendarReply!!,
        )
        assertTrue("\r\nRECURRENCE-ID:20261019T080000Z\r\n" in reply("RECURRENCE-ID;TZID=Europe/Berlin:20261019T100000"))
        assertTrue("\r\nRECURRENCE-ID:20261019T100000Z\r\n" in reply("RECURRENCE-ID:20261019T100000Z"))
        assertTrue("\r\nRECURRENCE-ID;VALUE=DATE:20261019\r\n" in reply("RECURRENCE-ID;VALUE=DATE:20261019"))
        assertTrue("\r\nRECURRENCE-ID:20261019T100000\r\n" in reply("RECURRENCE-ID;X-JUNK=1:20261019T100000"))
    }

    @Test
    fun unrestatableRecurrenceIdOrSequenceMeansNoRsvp() {
        assertFalse(override("RECURRENCE-ID;TZID=Narnia:20261019T100000").canReply)
        assertFalse(override("RECURRENCE-ID:garbage").canReply)
        val badSequence = request.map { if (it.startsWith("SEQUENCE")) "SEQUENCE:99999999999" else it }
        assertFalse(invite(*badSequence.toTypedArray()).offersRsvp(AttachmentInfo(1, "i.ics", "text/calendar", 9, "REQUEST")))
    }

    @Test
    fun uidIsCopiedVerbatimIncludingSurroundingSpaces() {
        val event = invite(*request.filterNot { it.startsWith("UID") }.toTypedArray(), "UID: event@example.com ").primary
        assertEquals(" event@example.com ", event.uid)
        val lines = unfold(rsvpDraft(event, "me@example.com", Rsvp.ACCEPTED, now).calendarReply!!).split("\r\n")
        assertTrue("UID: event@example.com " in lines)
        // Blank is no UID at all.
        assertFalse(invite(*request.filterNot { it.startsWith("UID") }.toTypedArray(), "UID:   ").offersRsvp(AttachmentInfo(1, "i.ics", "text/calendar", 9, "REQUEST")))
    }

    @Test
    fun aNewRevisionIsANewRsvp() {
        val seq4 = invite(*request).primary
        val seq5 = invite(*request.map { if (it.startsWith("SEQUENCE")) "SEQUENCE:5" else it }.toTypedArray()).primary
        assertFalse(rsvpKey(seq4) == rsvpKey(seq5))

        val tracker = RsvpTracker()
        assertTrue(tracker.begin(rsvpKey(seq4)))
        tracker.finish(rsvpKey(seq4), RsvpResult.SENT)
        assertFalse(tracker.canAnswer(rsvpKey(seq4)))
        assertTrue(tracker.canAnswer(rsvpKey(seq5)))
    }

    @Test
    fun aRefusalReachesTheScreenThatIsCurrentWhenItLands() {
        val tracker = RsvpTracker()
        val key = rsvpKey(invite(*request).primary)
        assertTrue(tracker.begin(key))
        // Rotation: the replacement screen opens the same invite while the send is blocked.
        tracker.opened(key, freshOpen = false)
        assertFalse(tracker.canAnswer(key))
        assertFalse(tracker.begin(key))

        tracker.finish(key, RsvpResult.REFUSED)

        // Observed state, not a reference to whichever Activity started the send.
        assertTrue(key !in tracker.phases.value)
        assertTrue(tracker.canAnswer(key))
    }

    @Test
    fun anUnsureSendStaysLockedAcrossRotationButAFreshOpenMayRetry() {
        val tracker = RsvpTracker()
        val key = rsvpKey(invite(*request).primary)
        listOf(RsvpResult.MAYBE_SENT, RsvpResult.SENT_AS_PLAIN_MAIL).forEach { result ->
            tracker.begin(key)
            tracker.finish(key, result)
            tracker.opened(key, freshOpen = false)
            assertFalse(tracker.canAnswer(key), "$result")
            tracker.opened(key, freshOpen = true)
            assertTrue(tracker.canAnswer(key), "$result")
        }
        tracker.begin(key)
        tracker.finish(key, RsvpResult.SENT)
        tracker.opened(key, freshOpen = true)
        assertFalse(tracker.canAnswer(key), "a confirmed RSVP stays sent")
        tracker.begin(rsvpKey(override("RECURRENCE-ID:20261019T100000Z")))
        tracker.cancel(key)
        assertFalse(tracker.canAnswer(key), "cancel releases only a pending send")
    }

    @Test
    fun aCompletionFromAnEndedSessionIsDropped() {
        val tracker = RsvpTracker()
        val key = rsvpKey(invite(*request).primary)
        val session = org.kysecurity.mail.ProcessState.generation()
        assertTrue(tracker.begin(key))
        // Unpair or wipe: the generation advances, then the tracker is reset.
        org.kysecurity.mail.ProcessState.advanceGeneration()
        tracker.clear()

        assertFalse(tracker.complete(key, RsvpResult.SENT, session), "no feedback for the old session")
        assertTrue(tracker.phases.value.isEmpty())
        assertTrue(tracker.canAnswer(key))

        val current = org.kysecurity.mail.ProcessState.generation()
        tracker.begin(key)
        assertTrue(tracker.complete(key, RsvpResult.SENT, current))
        assertFalse(tracker.canAnswer(key))
    }

    @Test
    fun anAliasListedPastFiveHundredAttendeesIsStillFound() {
        val others = (1..500).map { "ATTENDEE:mailto:guest$it@example.com" }
        val event = invite(*request, *others.toTypedArray(), "ATTENDEE:mailto:late-alias@example.com").primary
        val attendee = assertNotNull(rsvpAttendee(event, OwnAddresses(listOf("primary@example.com", "late-alias@example.com"))))
        assertEquals("late-alias@example.com", attendee)
        val reply = unfold(rsvpDraft(event, attendee, Rsvp.ACCEPTED, now).calendarReply!!)
        assertTrue("ATTENDEE;PARTSTAT=ACCEPTED:mailto:late-alias@example.com" in reply)
    }

    @Test
    fun aliasAnswerAlsoSendsFromTheAlias() {
        val event = invite(*request).primary
        assertEquals("alias@example.com", rsvpDraft(event, "alias@example.com", Rsvp.ACCEPTED, now, sendAs = "alias@example.com").from)
        assertEquals("", rsvpDraft(event, "me@example.com", Rsvp.ACCEPTED, now).from)
    }

    @Test
    fun aTwoHundredWithoutTheAckIsPlainMailNotAnRsvp() {
        fun ok(ack: Boolean) = MailOutcome.Success(MailSendOutcome(sentSaved = true, warning = "", calendarReplySent = ack))
        assertEquals(RsvpResult.SENT, rsvpResult(ok(true)))
        assertEquals(RsvpResult.SENT_AS_PLAIN_MAIL, rsvpResult(ok(false)))
        assertEquals(RsvpResult.REFUSED, rsvpResult(MailOutcome.BadRequest("invalid calendar reply: x")))
        assertEquals(RsvpResult.MAYBE_SENT, rsvpResult(MailOutcome.UpstreamFailure("timeout")))
    }

    @Test
    fun onlyADefiniteRefusalIsSafeToRetry() {
        assertTrue(MailOutcome.BadRequest("invalid calendar reply: x").refusedBeforeSending())
        assertTrue(MailOutcome.RateLimited("slow down", 10).refusedBeforeSending())
        assertFalse(MailOutcome.UpstreamFailure("timeout").refusedBeforeSending())
        assertFalse(MailOutcome.Success(Unit).refusedBeforeSending())
    }

    @Test
    fun longUidIsFoldedWithoutSplittingUtf8() {
        val uid = "é".repeat(300) + "@example.com"
        val event = invite(*request.filterNot { it.startsWith("UID") }.toTypedArray(), "UID:$uid").primary
        val ics = rsvpDraft(event, "me@example.com", Rsvp.ACCEPTED, now).calendarReply!!
        assertRelayAccepts(ics)
        assertTrue("UID:$uid" in unfold(ics))
        // Every physical line decodes on its own: no fold landed inside a two-byte sequence.
        ics.split("\r\n").forEach { assertFalse('\uFFFD' in String(it.toByteArray(), Charsets.UTF_8)) }
    }

    @Test
    fun unlistedUserFallsBackToThePrimaryAddress() {
        val event = invite(*request).primary
        assertEquals("primary@example.com", rsvpAttendee(event, OwnAddresses(listOf("primary@example.com", "other@example.com"))))
    }

    private val masked = "x7k2@mask.example.com"
    private val withMasked = OwnAddresses(listOf("primary@example.com", "alias@example.com", masked), listOf(masked))

    /** What the invitation came to answers it, whoever else of the user's the list names. Of several, the
     *  one it names, a masked one first: its sender knows the named one already, maybe not the other. */
    @Test
    fun anInvitationToAMaskedAddressIsAnsweredAsThatAddress() {
        val event = invite(*request).primary
        assertEquals(masked, rsvpAttendee(event, withMasked, listOf(masked)))
        assertEquals("alias@example.com", rsvpAttendee(event, withMasked, listOf("alias@example.com", masked.uppercase())))
        val both = invite(*request, "ATTENDEE:mailto:$masked").primary
        assertEquals(masked, rsvpAttendee(both, withMasked, listOf("alias@example.com", masked)))
        assertEquals(masked, rsvpAttendee(event, withMasked, listOf("primary@example.com", masked.uppercase())))
        assertEquals("alias@example.com", rsvpAttendee(event, withMasked, listOf("primary@example.com", "alias@example.com")))
        val tagged = masked.replace("@", "+shop@")
        assertEquals(masked, rsvpAttendee(event, withMasked, listOf("primary@example.com", tagged)))
        assertNull(rsvpAttendee(event, withMasked, listOf("someone@else.example.com")))
        assertNull(rsvpAttendee(event, withMasked, emptyList()))
    }

    @Test
    fun withoutAReceiptAnUnlistedUserWithMaskedAddressesIsNotGuessed() {
        val own = OwnAddresses(listOf("primary@example.com", masked), listOf(masked))
        assertNull(rsvpAttendee(invite(*request).primary, own))
        val listed = invite(*request, "ATTENDEE:mailto:$masked").primary
        assertEquals(masked, rsvpAttendee(listed, own))
    }

    @Test
    fun aListedPlusAddressIsTheUsersAndKeepsItsTag() {
        val event = invite(*request, "ATTENDEE:mailto:primary+team@example.com").primary
        assertEquals("primary+team@example.com", rsvpAttendee(event, OwnAddresses(listOf("primary@example.com"))))
        assertEquals("primary+team@example.com", rsvpAttendee(event, OwnAddresses(listOf("primary@example.com")), listOf("primary@example.com")))
    }

    @Test
    fun noUsableAccountAddressMeansNoReply() {
        val event = invite(*request).primary
        assertNull(rsvpAttendee(event, OwnAddresses(emptyList())))
        // A relay-supplied address carrying CRLF could inject an ics line; it is not an address.
        assertNull(rsvpAttendee(event, OwnAddresses(listOf("me@example.com\r\nATTENDEE:mailto:x@y"))))
        assertFailsWith<IllegalArgumentException> { rsvpDraft(event, "bad address", Rsvp.ACCEPTED, now) }
    }

    @Test
    fun rsvpIsOfferedOnlyForAnAnswerableRequestFromANewEnoughRelay() {
        fun part(method: String) = AttachmentInfo(1, "invite.ics", "text/calendar", 100, method)
        assertTrue(invite(*request).offersRsvp(part("REQUEST")))
        // An older relay lists no calendarMethod and would drop calendarReply.
        assertFalse(invite(*request).offersRsvp(part("")))
        assertFalse(invite(*request, method = "CANCEL").offersRsvp(part("CANCEL")))
        assertFalse(invite(*request, method = "PUBLISH").offersRsvp(part("PUBLISH")))
        val noOrganizer = invite(*request.filterNot { it.startsWith("ORGANIZER") }.toTypedArray())
        assertFalse(noOrganizer.offersRsvp(part("REQUEST")))
        val noUid = invite(*request.filterNot { it.startsWith("UID") }.toTypedArray())
        assertFalse(noUid.offersRsvp(part("REQUEST")))
    }

    @Test
    fun attendeesAreCollectedNotJustTheFirst() {
        assertEquals(listOf("me@example.com", "Alias@Example.com"), invite(*request).primary.attendees)
    }
}
