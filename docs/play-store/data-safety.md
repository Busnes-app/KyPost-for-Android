# Krotri Mail Android — Play Data safety draft

For `org.kysecurity.mail`, Krotri Play 0.6.1.2 (36). This is a review worksheet. Confirm the answers against the signed bundle, hosted configuration, current Firebase disclosures and actual retention practices before submission.

## Play Console answers to review

- **Collection:** Yes. Using a mailbox sends account, message and device data off the phone. The offline demo uses sample content. Evaluate SDK startup separately, even before sign-in.
- **Sharing:** Distinguish service providers processing data on Krotri’s behalf from independent recipients. Check Play’s user-initiated transfer and service-provider exceptions for each flow. Confirm terms before marking any category as shared or exempt.
- **Transport:** The release client uses HTTPS for its service connections. Verify every SDK and enabled endpoint before answering the encryption-in-transit question. Transport protection does not imply end-to-end protection of every message.
- **Deletion:** Verify the hosted account deletion request path, support URL and retention period. Unpairing removes a device registration and clears local mail. It does not delete the mailbox. Some local contacts can be retained after unpairing.

## Data inventory

| Play category | Data and purpose | Scope to confirm |
| --- | --- | --- |
| Personal info | Account and subscriber IDs, display names and email addresses for authentication, routing and account management | Required for connected mail. Browser sign-in and pairing use Krotri Account. |
| Messages → Emails | Sender, recipients, subject, body, headers, drafts and attachments for sending, fetching, storing and synchronizing mail | Required for mail. Addressing and routing data remain visible. Ordinary external email may be unencrypted. |
| Files and docs, photos, videos or audio | Files selected by the user for attachments | Optional. Check actual file types and Play’s category rules for attachments. |
| Contacts | Address book entries including names, addresses, phone numbers and public keys for contact management and recipient suggestions | Hosted encrypted sync is a launch requirement. Recheck the index, photo references and encrypted data categories before submission. Phone address-book access uses separate Android permissions. |
| App activity | Folder and keyword actions, read and starred state, snooze and scheduling choices | Account synchronization and app functionality. Confirm whether search queries leave the device and how long they are kept. |
| Device or other IDs | Paired device identifier, Firebase installation ID and FCM registration token for authentication, security and delivery | Check startup and token creation before pairing and after notification denial. |
| App info and performance | Firebase messaging and installation service metadata and diagnostics | Compare resolved SDK versions with Google’s current disclosure guidance. No Firebase Analytics SDK is included. |

## Checks that affect the answers

1. **Contacts.** The [published policy](https://krotri.com/privacy.html#mail-contacts) describes an encrypted web address book excluded from mobile sync. [KyPost’s hosted routes](https://github.com/Busnes-app/KyPost-Server/blob/4712c471047cb9668e93b1d13e9456c97569e12c/backend/internal/api/server.go#L984-L1018) omit the legacy Android sync and group endpoints. Android must sync the encrypted book before launch. Update the policy and disclosures before enabling it. Document encrypted snapshots, visible address tags and public primary packets, photo references, and separate consent for system contacts and retained contacts. Never claim the server learns nothing about the book.
2. **Notifications.** The Play build uses Firebase Cloud Messaging. The parser supports sender, subject, keyword and message ID fields. The [server preview rule](https://github.com/Busnes-app/KyPost-Server/blob/4712c471047cb9668e93b1d13e9456c97569e12c/backend/internal/processor/poller.go#L2135-L2185) omits sender, subject and keywords for encrypted messages even when previews are enabled. Check actual delivery separately. The [Mail policy](https://krotri.com/privacy.html#app-mail) excludes subjects and message text from encrypted-mail alerts. Denying Android notifications controls display and does not by itself disable delivery.
3. **Camera and sign-in.** ZXing processes images locally after confirmation. Pairing sends decoded registration data, and OpenPGP import may fetch a public key. Do not describe decoded data as camera images. Review codes go only to the demo identity endpoint. Keep codes and pairing links private.
4. **Storage and SDKs.** Android backup is disabled. Check SQLCipher storage, Android Keystore protection, remote image handling and deletion on unpair. Confirm the merged manifest has no advertising ID or billing permission. No new Play purchases are available in this build. Check existing subscriptions separately in Play Console.
5. **Recipients and encryption.** Users choose recipients and attachments. A scheduled message can be held on the server. Verify managed and client-held keys separately. Review operator access, retention and deletion for queued mail, delivery logs and backups.

## Reference material

- [Play Data safety categories and exceptions](https://support.google.com/googleplay/android-developer/answer/10787469)
- [Firebase Play disclosure guidance](https://firebase.google.com/docs/android/play-data-disclosure)
- [Account deletion requirements](https://support.google.com/googleplay/android-developer/answer/13327111)
- [Krotri privacy policy](https://krotri.com/privacy.html)
