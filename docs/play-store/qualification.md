# Qualify Krotri Mail for Google Play

Use synthetic mailboxes, messages and contacts on dedicated devices. Record the tested commit, version, Android version, device, signing certificate fingerprint, server build and outcome. Omit personal information, tokens, pairing links, private keys and review codes from evidence.

**Launch gate, not yet met:** encrypted contact sync is built, but it must pass on hosted staging before testers or production. Android must use the same encrypted address book as hosted webmail. A successful self-hosted sync, local address book or offline demo does not qualify.

For staging sign-in, verify that `https://mail.staging.krotri.app/.well-known/assetlinks.json`
returns HTTP 200 without redirects and binds the installed staging package to its test signing
certificate. Verify Android reports the domain as verified, then complete the browser callback.
Test Play, GitHub and Krotri F-Droid separately. Never register a test certificate in production.

## Prepare the review account

In an isolated reviewer account with a new, unlocked encrypted book, import [the synthetic vCards](reviewer-contacts.vcf) once in webmail. The file contains only fictional data. Confirm three contacts and one Review group after reopening webmail. Never import these into a personal account or upload the vCard as a store listing asset. Keep sign-in details private.

## Before uploading

1. Confirm the candidate is `krotriPlayRelease`, package `org.kysecurity.mail`, version 0.6.1.2 (36). Check that 36 exceeds every prior Play upload, including drafts. Confirm the previous Play signing certificate and Firebase client registration.
2. Run the repository CI and release checks. Inspect the signed bundle and permissions. Confirm the normal build blocks screenshots on protected screens. The gallery uses a separate debug build with screenshot capture explicitly enabled.
3. Review [listing copy and app access](listing.md) and [Data safety](data-safety.md). Verify encrypted address-book interoperability, notification payloads and the deletion URL with the policy owner. Verify billing settings for existing subscribers. Copy the release notes into Play Console.
4. Use the approved release process: dispatch `.github/workflows/release.yml` on `main` with the `version` input (never push release tags by hand). `release.yml` does not re-run unit tests or lint (it checks for a green `ci.yml` push run on `main`); it builds unsigned artifacts in `environment: play-build` (production `GOOGLE_SERVICES_JSON`), inspects all five artifacts in read-only `inspect-unsigned`, and signs/attests/tags/stages a draft release in isolated `environment: release` (pinning the certificate SHA-256 in `gradle/release-signing-cert-sha256.txt`), followed by `publish-play` to the internal track. Check the internal track directly and confirm reviewer access and the checks below before production promotion.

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
| Hosted review | Provision an isolated synthetic encrypted book and test the supplied review access. Verify an edit from each client after reopening the other. Offline demo and code-only pairing do not qualify. |
| Conflicts | Edit the same contact on both clients. Verify Keep phone version, Keep web version and Decide later, including delete versus edit. Deferring retains both versions across restart. A later change invalidates an earlier choice. |
| Contacts | New and encrypted books sync directly. An old book prompts for one-time webmail migration without returning its contents to the phone. Create, edit and delete in both directions with webmail. Verify groups, photos, unknown fields and key fingerprints survive. Race two edits, retry offline changes, lock, change accounts and revoke the device. Confirm no plaintext fallback and no transfer to Android system contacts without separate consent. Repeat legacy sync on a self-hosted test account. |
| Removal | Revoke the phone, check access stops and verify the mailbox is intact on another device. Test local unpair and confirm the documented contact choices. |

Use approved test push delivery. Keep production relays disabled on disposable servers. The screenshot gallery and offline demo do not establish delivery or signed-build readiness.
