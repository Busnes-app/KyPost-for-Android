# Answering invitations through KyCalendar

Repo copy of the wire contract this app implements, owned here from now on. Sources, as of
2026-11-14: Ky Suite integrations contract section F (third bullet), KyPost-Server
`docs/NATIVE-RSVP.md` and `docs/KYCALENDAR.md` "Respond". Both sides change together.

> Native KyPost clients (Android, Mac, Linux) answer through `POST /api/calendar/rsvp` first and
> fall back to the mailed reply on `kycalendar_off` / `no_event`, exactly as the web client does.

## Deviation in this client

- A `404` whose body is not JSON (no `code`) is read as `kycalendar_off`: it is a relay that
  predates `/api/calendar/rsvp`, where KyCalendar is not in use. It is mailed only after the same
  confirmation. Every `404` with a JSON body follows the table below.
- On `conflict` the toast asks the user to open the message again, which re-downloads the
  attachment; the card does not reload itself.


For the Android, Mac and Linux clients. This is exactly what the web client
does (`frontend/src/pages/read/invite.ts`, `InviteCard.tsx`). The server
contract is KyPost-Server `docs/KYCALENDAR.md` "Respond" (copied below); the mail
fallback is KyPost-Server `docs/PLATFORM_BASELINE.md` "Calendar invites" and "RSVP".

## When to offer Accept, Maybe and Decline

All of these must hold. Otherwise show the invitation without answer buttons.

- `GET /api/mail/attachments` lists a part with `mimeType` `text/calendar` and
  `calendarMethod` `REQUEST`. Keep its `index`.
- That part (1 byte to 256 KiB) parses with your bounded parser as one
  VCALENDAR whose `METHOD` is `REQUEST`, with a series-master VEVENT that has
  a UID, a `mailto:` ORGANIZER and a readable SEQUENCE.
- A `METHOD:CANCEL` part shows "Cancelled" and never offers answers.

## 1. Answer through KyCalendar first

```
POST /api/calendar/rsvp
X-Kypost-Device-Id: <device id>
X-Kypost-Device-Secret: <device secret>
X-KyPost-Mailbox: <mailbox id>        (omit for the primary)
Content-Type: application/json

{"messageId":"<exact messageId string>","mailbox":"<folder, \"\" = INBOX>","index":<attachment index>,"partstat":"ACCEPTED"}
```

- `partstat` is `ACCEPTED`, `TENTATIVE` or `DECLINED`.
- Always answer for the series master: send no `recurrenceId`.
- Device authentication carries no cookie, so no CSRF token is needed.
- Copy `messageId` exactly as listed, including native `n1:…` references.
- The server reads the invitation from the message itself. Never send ics.

| Answer | Client does |
|---|---|
| 200 `{"outcome":"answered"}` | Done. Send no mail. |
| 200 with any other body | Not confirmed: say so and let the user try again. Send no mail. |
| 409 `kycalendar_off` | Fall back to mail (2), with the confirmation. |
| 404 `no_event` | Fall back to mail (2), with the confirmation. KyCalendar never received this invitation (not DKIM-aligned, encrypted, or older than pairing). |
| 409 `conflict` | "The event changed since this invitation." Reload the attachment and answer again. |
| anything else (400 `bad_request`/`bad_partstat`, 404 `not_found`, 422 `not_invitation`/`not_invited`, 502 `kycalendar_unavailable`, 507 `quota`, network error) | Show the server's `error` text, or "KyCalendar could not be reached; try again." Re-enable the buttons. Send no mail. |

## 2. Mail fallback, after the user confirms

Before sending, ask the user to confirm, saying: "your answer goes to
<organizer> as an unencrypted, unsigned email". On `no_event`, start that
sentence with "KyCalendar has no event for this invitation"; on
`kycalendar_off`, with "KyCalendar is not in use for this mailbox".

```
POST /api/mail/send
{"to":"<organizer>","from":"<attendee>","subject":"Accepted: <title>",
 "body":"<attendee> has accepted this invitation.","mode":"plain",
 "encrypt":false,"sign":false,"calendarReply":{"ics":"<REPLY>"}}
```

- `attendee` is the first of the user's own addresses for this mailbox that
  the invitation lists as an ATTENDEE (case-insensitive; a listed plus address
  keeps its tag). When the server says where the message was delivered
  (`deliveredTo`), only those addresses count, masked ones first, and the first
  of them stands in when none is listed. Otherwise that is the primary address,
  or nobody when the mailbox has a masked address. Without one, do not send.
- Subject verbs are `Accepted`, `Tentative` and `Declined`. The title is the
  SUMMARY with whitespace collapsed, or `Invitation` when there is none.
- Body verbs are `accepted`, `tentatively accepted` and `declined`.
- The REPLY has these CRLF lines, each folded at 75 octets without splitting
  a UTF-8 sequence:
  `BEGIN:VCALENDAR`, `VERSION:2.0`, `PRODID:-//KyPost//<client>//EN`,
  `METHOD:REPLY`, `BEGIN:VEVENT`, `UID:<exact UID text>`,
  `SEQUENCE:<the invitation's>`, `DTSTAMP:<now, UTC, YYYYMMDDTHHMMSSZ>`,
  `ORGANIZER:mailto:<organizer>`,
  `ATTENDEE;PARTSTAT=<partstat>:mailto:<attendee>`, `END:VEVENT`,
  `END:VCALENDAR`. No RECURRENCE-ID.

| Answer | Client does |
|---|---|
| 200 with `"calendarReply": true` | Sent: "Your answer was sent to <organizer>." |
| 200 without it | Delivered as ordinary mail: "their calendar may not update." |
| 4xx, or 503 | Nothing went out: show the reason and re-enable the buttons. |
| other 5xx, or network error | It may have been sent: "Check Sent before answering again." Keep the buttons off until the message is reopened. |

## Updates (optional)

The web client remembers each answered revision locally, as digests only. A
later REQUEST for the same UID, with a higher SEQUENCE or the same SEQUENCE
and a later DTSTAMP, then says which of time, place and title changed, and
asks again. Never store readable invitation text for this.

## Card states (KyPost-Server #606)

- A newer REQUEST for an answered event says which of time, place and title changed, and asks
  again. Only digests of the answered revision are stored, on this device.
- A `METHOD:CANCEL` part shows "Cancelled" and no answer buttons.
- A `CONFERENCE` property whose value is an `https:` URI with a host and no credentials shows
  "Join meeting (<host>)", opened in the system browser after the app's link confirmation.
  Every other scheme is ignored.

## Server side: Respond (KyPost-Server docs/KYCALENDAR.md)


KyPost's clients answer an invitation with `POST /api/calendar/rsvp`
(session or paired device, CSRF as for mail routes; `X-KyPost-Mailbox`
selects the mailbox):

```json
{"messageId":"…","mailbox":"INBOX","index":1,"partstat":"ACCEPTED","recurrenceId":"20261020T100000Z"}
```

`index` is the attachment index from `GET /api/mail/attachments` (the
`invite.ics` entry). KyPost reads that part from the message itself; a
client never supplies the ics. It must be a `text/calendar` METHOD:REQUEST
object passing the `bad_ics` rules. KyPost then posts:

```json
{"sub":"…","issuer":"…","uid":"…","recurrence_id":"…","partstat":"ACCEPTED","ics":"<the invitation as mailed>"}
```

with a fresh event ID (KyPost does not retry it; the user does).

| KyCalendar answer | Client sees |
|---|---|
| 200 `answered` | 200 `{"outcome":"answered"}` |
| 404 `no_event` | 404 `no_event` |
| 422 `not_invited` | 422 `not_invited` |
| 400 `bad_partstat` | 400 `bad_partstat` |
| 409 `conflict` | 409 `conflict` (reload and answer again) |
| 507 `quota` | 507 `quota` |
| anything else, or unreachable | 502 `kycalendar_unavailable` |

The route's own refusals: 400 `bad_request`/`bad_partstat` (partstat must be
`ACCEPTED`, `TENTATIVE` or `DECLINED`), 404 `not_found`, 422
`not_invitation`, 409 `kycalendar_off`. On `kycalendar_off` — KyPost not
paired, the user's switch off, or no SSO link — the client sends the RSVP
the old way: `calendarReply` on `POST /api/mail/send`. The web client does
the same, after the same confirmation, on 404 `no_event`: an invitation
KyCalendar never received (unaligned, encrypted, or older than pairing) can
still be answered.
