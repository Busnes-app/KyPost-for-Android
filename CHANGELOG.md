# Changelog

## Unreleased

- Encrypted mail to people whose keys support it is now also protected against future quantum computers, as in
  webmail. Your Sent copies and drafts follow once all your devices can read the new format. If you verified a
  contact's older key yourself, the app keeps using it until you verify the new one.
- Once your encrypted mail is unlocked, the message list shows the real subject and sender name of encrypted
  messages instead of a placeholder. They are kept in memory only and go when the app locks. Very large
  messages keep the placeholder.
- With a keyboard, Enter and Tab in To, Cc and Bcc add the address that was typed. A suggestion is added when you
  tap it or choose it with the arrow keys, and the list shows only suggestions that match the text.
- Notifications about new mail and sign-in requests now arrive in the builds without Google services. The
  app could not read the server's UnifiedPush messages and dropped them.
- The test notification from your mail server's settings now shows on the phone, as a test and not as mail.
- A forward now goes out from the address the message came to, as a reply does. If the app can't tell which
  of your addresses that is, or a draft's From address is no longer yours, it asks before anything is sent.
- If your mailbox has masked addresses, a reply or forward no longer quotes one of your own addresses as the
  sender, and quotes anybody else's without the name. It never quotes one that you have since paused or deleted.
- Mail from a masked address is never signed, nor is its draft, and it gets no signature text. If you switch to a masked address
  while writing, an unedited signature is taken out. If other text of your own is left, or you open a
  saved draft from a masked address, the app asks you to check the text for your name first.
- Reply all leaves out every address of your mailbox, masked addresses included.
- A calendar answer by mail comes from the address that was invited, masked and tagged addresses included.
- Encrypted mail to one of your private addresses can be opened here, once your server gives such addresses
  a key. The app keeps the list of these addresses encrypted, so mail you could open before also opens
  offline. If a message doesn't say which address it is for, the app tries 20 of them, and a button tries more.
  If the list can't be loaded, the app waits ten seconds before it asks the server again.
- HTML mail that brings its own colours is shown in them, on a white page or the page colour it asks for,
  in light and dark. The dark theme no longer repaints it. Mail without colours follows the theme as
  before. HTML mail uses the system font; plain text and code stay in IBM Plex Mono.
- A blocked image leaves a grey box in its size with its description. Hidden and tracking-size images leave
  nothing.
- "Show images" also shows pictures behind a table or its cells, and is offered when a message has only those.
- A linked picture that is part of an encrypted message no longer gets an address warning for its hidden description.
- After "Unpair device" you can sign in again right away. On a phone that gets its mail notifications
  through a push app, the sign-in buttons stayed off until the pairing screen was opened again, and
  the app could close itself when it then asked the push app for a new address.
- On hosted servers, when you come back to the app after more than five minutes, your mail appears once the
  server has confirmed your access. Without a connection it appears after three seconds at most.
  An open dialog or menu waits with it.
- On hosted servers, Encrypt turns on by itself when a recipient has a key there, and stays on. An
  address on the server without a key can't be sent to yet. Compose names anyone outside who gets a
  readable copy before it is sent. A message to both kinds of people is kept and can be finished in
  webmail. If the keys can't be checked, nothing is sent. Nobody on the service's mail domain or your
  own gets a readable copy, whatever the server says. An address nothing can be sent to is named,
  with what is wrong with it. A Sent copy from webmail says who got a
  readable copy instead of just "encrypted". On hosted servers a calendar reply by mail goes only to
  people outside. With a mail key kept on the server, mail to people there and drafts are written in
  webmail. Self-hosted servers keep their rules for sending.
- Compose takes more kinds of addresses, such as long and international domains, and a comma inside a
  quoted name no longer splits a recipient or stops you while you type it. A key checked in person
  is found however an international domain is written. An account without a mail key opens webmail from Compose
  without saving a draft. A message is called encrypted only after it was opened.
- When your mail keys changed, the app says so in Security settings and on a message it can't open, and
  you can set up encryption again without removing the old keys first. The phone's keys are replaced only
  if the new ones include every key and every revocation it already has; otherwise nothing changes.
- If the phone can't save a new PIN, the app lock or a security setting, the app now says so and shows
  what is really in force.
- When two separate checks confirm that this phone was removed from your account, or after too many wrong PINs,
  Android now resets the app: mail, contacts, keys, drafts that weren't saved, all settings and the app lock
  are gone, and settings are back to their defaults. Attachments you saved from the app and the contacts it
  synced to the phone are deleted too. The app says what happens and then closes; the next start is the sign-in
  page. If an attachment can't be deleted, the app says so before it closes. If erasing is interrupted, the
  next start finishes it. A message with a send time is still sent by the server.
- Sending, saving a draft and loading attachments wait up to 90 seconds for a slow server instead of 10. If no answer
  comes after a message went out, the app says that it may already have been sent and asks before sending it again.
- Screens open faster: the app asks the phone's key store less often and prepares its database in the background.
- Signing in with a Krotri account now sets up notifications right away and opens the inbox. The
  sign-in goes on after you unlock the app or turn the phone. If another account or its contacts are
  in the way, the app says so and offers to remove the contacts. A sign-in that fails leaves no
  device behind on the server, and signing in again removes the phone's earlier one.
- Before a message with files is sent, the app checks whether your organization's server lets files go to
  its recipients. If not, it says so and names them. Pictures inside the text count as files. During free
  months it doesn't suggest sharing the files with Drive, because public links are closed then.
- If you leave the app while your PIN or fingerprint is being checked, it stays locked.
- A draft that is restored twice in a row keeps Encrypt and Sign.
- Mail, contacts, keys and pairing now stay on the phone when the server gives an unexpected
  answer. They are deleted only when you unpair, or when two separate checks confirm the phone
  was removed from your account. Every open screen of the account then closes and a notification
  says whether everything is gone. If something could not be deleted, the next start tries again,
  and no account can be added before that. When your sign-in expires or your organization is not
  active, the app hides them behind an "Access paused" screen until that changes. Krotri accounts
  also need a connection after the phone restarts and at least once every 24 hours; without one,
  the app opens again as soon as the server answers. The phone's date and time settings play no
  part in this. Self-hosted accounts stay open however long their server is away. A
  refresh with missing data no longer clears the inbox, contacts or groups.
- Security settings no longer sometimes starts behind the top bar.
- Removed the empty strip under the top bar on Inbox, message, Contacts and most settings screens.
- The Krotri Mail logo and the search arrow and icon are now visible on light themes.
- Self-hosted KyPost now has a separate GitHub APK. It installs alongside Krotri Mail and requires its own pairing.
- All builds now use ZXing for pairing and OpenPGP key scans. Play users will
  see a camera permission request after confirming the QR notice.
- The Play build no longer offers tips or subscriptions. Removing the purchase
  screen does not cancel an existing subscription. Manage it in Google Play
  under **Payments & subscriptions → Subscriptions**.

- Bundle the Space Grotesk and IBM Plex Mono fonts in the app instead of downloading them
  through Google Play services. While a font download was open, a Play services update could
  make Android close the app, even mid-compose. F-Droid and other devices without
  Play services now get the brand fonts too. The APK grows by about 86 KB.
- Stop AppCompat's emoji support from downloading its emoji font through Google Play services,
  for the same reason: holding that download let a Play services update close the app. Emoji
  now use the phone's own emoji font.
- Krotri (Play) builds show "Krotri, built on Ky Technologies." as the operator line in the
  sign-in footer and About (was "Krotri is operated by busnes.app LLC. Built on Ky Technologies.").
  Krotri is a registered d/b/a; ky-ui 0.19.1. F-Droid and GitHub builds are unchanged.
- Fix Compose occasionally treating a prefilled body (an edited draft, a reply or a forward) as
  empty: the placeholder covered the text and Send was refused with "fill all fields". The
  editor's empty flag could settle on a late "empty" report; the composer now reads the body
  itself.
- Drop mail deleted or moved on another client from the older mail this device holds. Mail below
  the 50-message sync window (loaded by scrolling, or pushed out by newer mail) was never
  rechecked, so it stayed through pull-to-refresh and the daily resync. Both now ask the server
  which of those messages are still there (KyPost-Server `present=`); an older server is left as
  it was. No migration.
- The app is now Krotri Mail: the full name in Settings, About, prompts, notifications and the
  contacts account label, and "Mail" under the launcher icon (the GitHub and F-Droid builds keep
  their "(GitHub)"/"(F-Droid)" suffix on both). Other products appear under their Krotri names
  (Krotri Account, Auth, Calendar). Names are read from the vendored ky-ui brand config in
  `brand/`. The existing notification channel is renamed in place, keeping its settings. New
  client-encrypted mail has the outer subject "[Encrypted] Email sent by Krotri Mail"; mail
  with the old "[Encrypted] Email Sent by KyPost" is still recognised. Package IDs, the contacts
  account, channel IDs, keystore aliases and the `kypost://` link are unchanged, so no data,
  account, key or pairing migration.

- Report this device's OpenPGP v6 support on every enrollment-state write. Earlier builds left
  each Android device marked v4-only, which kept its account from moving to v6. Devices enrolled
  by those builds restate it silently on their first sync after each app start, since an older
  server accepts the report without storing it; no re-enrollment needed.

- Attach verified APKs to an existing GitHub release instead of creating a second draft.
  Preserve its notes and publication status, and refuse to overwrite existing assets.
  No application, account, key or stored-data migration.

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.

- Refresh compatible Android and build-tool dependencies; no account, key or stored-data migration.

### Changed

- The inbox groups replies into conversations, like KyPost on the web, when your Group messages
  into conversations setting is on (the default). Tap a conversation to show its messages, your
  replies included; archive, delete, move and the other list actions on it apply to the whole
  conversation in that folder. Settings → Conversations switches it. Needs KyPost Server with
  conversations; older servers show the list as before.
- Replies come from the address the message was sent to: a plus address (`you+shop@`) or a
  masked address, as your KyPost server reports it, shown in a new From row. When the server
  cannot tell, From says "Choose an address" and the reply cannot be sent or saved until you pick
  one; it never falls back to your main address. A server with no addresses to pick from sends from
  your account's default. Edit it in the From row at any time.
- With a Send delay set in KyPost on the web, Send holds your message for that long and shows
  "Sending in Ns · Cancel sending". Cancel sending keeps it open in Compose, exactly as you wrote
  it, to edit and send again; KyPost also puts a copy in Drafts. If it has already gone out, it
  says "Already sent". With the delay Off (the default), or on an older server, Send works as
  before.
- When your KyPost server needs you to finish email encryption setup first, the inbox says
  "Finish encryption setup" with a button that opens the setup page on the web, instead of a
  sync error. The app stops syncing until then, checks again when you come back to it (or tap
  Check again), and keeps your pairing, keys and unsent mail.
- Remove Pairing keeps the contacts on this phone unless you tick "Also remove this device's
  contacts". It warns when contact changes have not synced yet and offers Sync now. Pairing a
  different account, or pairing after adding contacts while unpaired, asks "Bring your N contacts
  into <server>?" before anything is uploaded; Remove them deletes them from the phone.
- Push keeps working after Firebase rotates its token or you switch between Firebase and
  UnifiedPush: the app refreshes its registration with its own device key instead of the
  one-time pairing code (needs a KyPost server with `native/refresh`; older servers behave as
  before).
- A pairing link that would trust a new certificate for the same server now says "This server's
  certificate changed since you paired" before you continue.
- Encrypted or signed replies stay in their conversation, like plain replies.
- Leaving a message you are writing offers Save draft where this device can save drafts.
- Accounts whose encryption key is held by the server can save drafts too (menu and when leaving
  a message), as on the web. A message marked Sign or Encrypt is not saved this way.
- GitHub releases carry a build-provenance attestation, `kypost-vX.Y.Z.intoto.jsonl`, for both
  APKs and their checksums. See [Verifying releases](docs/VERIFYING-RELEASES.md).

### Fixed

- A new notification address from Firebase is no longer lost when the app isn't open: the app finishes telling the
  server. With a Krotri account it also tries again at the next start or return if it could not.
- Before sending an encrypted message or saving an encrypted draft, the app checks that the PGP key
  on this device is your account's current one, and again after you unlock the key. If it cannot
  check, or the key is a different one, nothing is sent or saved and it says why. No migration.
- Unlocking your PGP key just as the app locks, or as you unpair or remove encrypted mail from this
  device, no longer brings the key back. Setting up encrypted mail saves nothing if that happens
  meanwhile.
- If data is left on this device when its pairing is removed, for example an encryption key that
  cannot be deleted, that is now always remembered: the app finishes erasing at the next start, and
  no account can be paired before that. If the app cannot save that a pairing is being removed,
  nothing is removed and it says so; once saved, a removal that is cut short is finished at the
  next start.
- Removing the pairing or erasing the app while offline no longer lets the old account's
  notifications arrive later. They are not shown, and the app tries to turn them off at each start and
  before pairing. Another account can be paired meanwhile. Switching accounts
  always gives the new account its own push registration, so a notification that was still on its way
  for the old one doesn't arrive. One that arrives while a pairing is being removed isn't kept either.
  A notification that says it is for another pairing than this phone's isn't shown. Once this phone
  has had another account, one that doesn't say whose it is isn't shown either: the app asks your
  own server for it at once.
- An account paired right after the app erased itself, without restarting, is no longer lost at the
  next start. The pairing screen now starts over after such an erase.
- Removing the account or its key while encrypted mail is being set up no longer ends with "set up"
  on the screen or on the server. If the app locks after the key was saved, setup now finishes.
- Setting up encrypted mail right after its keys were removed, or after the screen lock was changed, no
  longer ends with the server refusing encrypted mail from this device. Setup begins only when the
  server has answered the report about the older keys.
- After "Remove from this device" the server is told right away that this device has no mail keys. Before,
  it heard so only at the next setup.
- A draft for webmail is no longer saved to another account when the account changes meanwhile.
- Bringing kept contacts into another account no longer stalls on an unusable PGP
  key when the relay supports `omitUnusableKey`. The relay imports that contact
  without a rejected key; valid keys and ordinary edits keep their behavior.
  Older relays retain their refusal and the contact stays queued until upgraded.
- Sharing a file into KyPost while another message was open no longer blanks that message's
  attachments.
- A contact with a job title but no company keeps its title when edited in the phone's Contacts
  app, and moving a contact between groups on the web now updates the phone.
- After unpairing or switching accounts, mail, notifications and encryption settings still loading
  for the old account no longer appear under the new one, and an old compose screen closes.
- A device approved on the web while KyPost was locked finishes pairing after unlock, and the
  result shows even if the pairing screen was reopened.
- Switching this phone to another account stops the previous account's notifications: its
  device is removed from its server first, when that server can be reached.
- Restarting the phone during a PIN lockout no longer extends it for days.
- Two attachments saved to Downloads at the same moment are both removed by a later wipe.
- A snoozed message that wakes, or a message moved out and back, shows again in the folder.
- Rotating the phone no longer loses a message you are writing after another reply was sent or
  discarded in the meantime, and Reconnect no longer closes it.
- Forward waits until a message's attachments have loaded instead of leaving them out.
- Scanning a PGP code from someone on another KyPost server works.
- An approved switch to another account now says it is paired and asks about contacts.
- A link for a different server than the one this phone is paired with says to unpair first,
  instead of failing after you confirm.
- The Unpair dialog opens even when the local database cannot, and says that contacts' copies in
  the phone's Contacts app are removed.
- A contact form left open across an account switch closes instead of saving into the new
  account.

## 0.6.0 — 2026-11-02

### Added

- New-device approval (KyPost-Server #516). After a pairing QR code or link, the server holds the
  device until you approve it on the web page that showed the code. Pairing shows a "Waiting for
  approval" card with the same 6-digit code and the server's name, so you can check they match,
  and a Cancel button. Approved, it finishes pairing as before. Denied or timed out, it says "Not
  approved: denied or timed out. Scan a new code." KyIdentity sign-on and review pairing still
  pair at once. A code someone else already used is now named as such.
- Before contact sync reads or sends any contacts, KyPost shows Google Play's prominent
  disclosure: what is sent, the address of the KyPost server it goes to, and why, with Agree and
  Not now. Not now leaves sync off and the app working. The choice is stored for that server, and
  Settings has a Contact sync row that shows it and turns it off (#282).

### Changed

- The contact sync disclosure now also says how your KyPost server uses uploaded contacts
  (address book sync, recipient suggestions, signature checks, Primary sorting and encryption-key
  lookups, which send the address to the recipient's mail domain and keys.openpgp.org), that it
  stores them unencrypted, and how long they are kept. It matches KyPost for iPhone, iPad and Mac.

- Contact sync turned on in an earlier version stays off until you agree to the new disclosure.
  Pairing no longer offers contact sync before the server is known; turn it on in Settings or
  Contacts after pairing. Turning sync off also clears the accounts picked under Import from
  other accounts.

- The top bar shows the logo and an ink "KyPost", then the page name as its own title. The
  ALL-CAPS label under the brand is gone, and button labels are sentence case.
- The bottom bar and the rail use outline icons and mark the open screen with a soft accent pill.
  They sit flat with a hairline edge. On wide screens the rail's items start at the top.
- Settings is a list: an icon, the title over its description, and a chevron per row, with
  hairlines between rows, up to 720dp wide.
- One filled button per group. Pairing keeps Scan QR code filled; the other actions are outlined,
  and Unpair stays red. Contact edit's "Add" actions are text buttons.
- Cards are flat with a thin line, and selected chips and rows use a soft accent tint instead of
  a solid accent fill.
- Pairing uses the "KyPost | Pairing" top bar. "Scan QR code" is a flat filled button in the
  pairing card instead of a bar pinned to the bottom, and the other ways to pair sit under it.
- The inbox's keyword chips sit on the page, without a card behind them.
- Pairing's empty notification history is a flat card with a thin line, directly under its
  label and inset like the cards above it, instead of a dashed box across the full width.

## 0.5.1.4 — 2026-10-31

### Added

- Each release also carries `kypost-fdroid-vX.Y.Z.apk`, the `fdroid` build signed with the
  KyPost release key. F-Droid rebuilds it from source and publishes ours only if the rebuild
  matches (#287). APKs no longer include Google's encrypted dependency-info block.
- On Play, tapping "Use Firebase" 10 times on a device that has never paired opens the review
  login, for Play's reviewers (#285).

### Changed

- Themes are now the six Ky suite light/dark pairs: Busnes (default), Matter, Ocean, Forest, Ky
  and Nord. Pick a pair plus System default, Light or Dark. A saved surviving half keeps that half;
  a removed palette resets to Busnes following the system.
- Danger, warning and success use each half's own status colours instead of fixed ones, with a
  dot beside the word. This covers delete buttons, warning callouts, status badges, swipe
  reveals, the unlock error, pairing status and the contact sync banner.
- Foldables: the navigation rail on wide windows (an unfolded book-style foldable, anything at
  least 600dp wide) sits on the right by default, and Themes has a new Rail position setting,
  Right or Left. A half-open book-style foldable splits the inbox and message at the hinge.
  Squarish flip cover screens narrower than 440dp now keep the phone's bottom bar.

### Fixed

- In landscape, a display cutout or a side navigation bar no longer covers the edge of a screen.
- `assembleFdroidRelease` builds an unsigned APK when no signing material is set, as F-Droid
  needs, instead of refusing. Play and GitHub release packaging still refuses without it (#286).
- Store listing title, summary and description in `fastlane/metadata/android/en-US`, which
  F-Droid reads for its listing (#286).

## 0.5.1.3 — 2026-10-30

### Fixed

- With the keyboard up, the bottom bar sits on top of the keyboard instead of leaving a
  keyboard-sized gap above it that squeezed the compose fields (#283). The side rail on wide
  screens and foldables gets the same fix.

## 0.5.1.2 — 2026-10-29

### Dependencies

- Firebase BoM 34.2.0 → 35.1.0, DataStore Preferences 1.1.7 → 1.3.0, kotlinx.serialization
  1.11.0 → 1.12.0, Android Gradle Plugin 9.4.1 → 9.5.0, with their verified checksums.

## 0.5.1.1 — 2026-10-28

### Security

- Device enrollment accepts only RFC 9180 HPKE envelopes (v4/v5). The app advertises
  `envelopeVersions: [4, 5]` and the custom v2/v3 opener is removed. A server that delivers v2/v3
  gets "update your KyPost server" and nothing is saved or acknowledged. KyPost-Server #492 and
  later deliver v4/v5. Devices already enrolled are unaffected: the vault stores the opened key,
  never an envelope.
- Every connection now requires TLS 1.2 or 1.3 with an ECDHE AEAD cipher suite, RSA >= 2048
  or EC >= 256 keys on every certificate of the validated chain (trust anchor included) and
  SHA-2 certificate signatures. A server below that fails to connect.
- Received OpenPGP mail that uses plaintext, single DES, SAFER or an unknown session cipher is
  refused.
- New setting: Security → Encryption strength → **Refuse legacy encryption**. Off by default;
  when on, old mail that needs a key below RSA-2048 / 224-bit EC or a 64-bit cipher (IDEA,
  3DES, CAST5, Blowfish) is not opened. Nothing is deleted. Turning it off asks for the PIN.
- [docs/STRONG-CRYPTO.md](docs/STRONG-CRYPTO.md) lists every algorithm and key size the app
  uses and documents the old-mail exception.
