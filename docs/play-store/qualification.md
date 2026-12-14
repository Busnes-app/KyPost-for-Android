# Qualify Krotri Mail for Google Play

Use synthetic mailboxes, messages and contacts on dedicated devices. Record the tested commit, version, Android version, device, signing certificate fingerprint, server build and outcome. Omit personal information, tokens, pairing links, private keys and review codes from evidence.

## Before uploading

1. Confirm the candidate is `krotriPlayRelease`, package `org.kysecurity.mail`, version 0.6.1.2 (36). Check that 36 exceeds every prior Play upload, including drafts. Confirm the previous Play signing certificate and Firebase client registration.
2. Run the repository CI and release checks. Inspect the signed bundle and permissions. Confirm the normal build blocks screenshots on protected screens. The gallery uses a separate debug build with screenshot capture explicitly enabled.
3. Review [listing copy and app access](listing.md) and [Data safety](data-safety.md). Resolve the Android contact-sync scope, encrypted notification payloads and deletion URL with the policy owner. Verify billing settings for existing subscribers. Copy the release notes into Play Console.
4. Use the approved release process. A tag can create release assets and trigger an internal Play upload. Check the internal track directly. Confirm reviewer access and the checks below before production promotion.

## On an internal-track phone

| Exercise | Expected result |
| --- | --- |
| Fresh install | Launcher shows Mail. Try demo works offline and Exit demo returns to sign-in. No live mail is sent. |
| Pairing | Browser sign-in, pairing link and QR reach the expected host. Cancel leaves the camera closed. Continue requests permission when needed. Denial leaves manual entry available. Test the review code separately on the demo host. |
| Update | Install over the prior Play build. Existing pairing, mail, drafts, folder state and notification preferences remain usable. |
| Everyday mail | Receive, search, star, move, snooze, reply, forward and attach a file. Edit a saved draft and verify receipt at the intended test address. Refresh after another client moves older mail. |
| Scheduled delivery | With an enrolled key, schedule a message, verify it appears in Scheduled, cancel it and check non-delivery. Schedule another and confirm exactly one delivery. |
| OpenPGP | Exchange public keys, verify fingerprints, sign, encrypt and decrypt with test recipients. Check missing-key and unenrolled-device behavior. Confirm a plain external message is distinguishable from encrypted mail. |
| Notifications | Test permission granted and denied, background delivery and locked-screen previews. Verify encrypted alerts omit message text and subject. Test polling where supported. |
| Contacts | Check the hosted account’s supported address book. Test refusal, consent, selected contact import, revocation and retained-contact prompts where available. Verify the encrypted web address book stays separate. |
| Removal | Revoke the phone, check access stops and verify the mailbox is intact on another device. Test local unpair and confirm the documented contact choices. |

Use approved test push delivery. Keep production relays disabled on disposable servers. The screenshot gallery and offline demo do not establish delivery or signed-build readiness.
