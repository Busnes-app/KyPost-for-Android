# Encrypted address books on Android

Krotri Mail cannot launch until a signed Android build exchanges edits with webmail.
The implementation extends the [Android keyring design](https://github.com/Busnes-app/KyIdentity-server/blob/3fe6c257bf5f01950a2da61e10fbd1a426ad2aa4/docs/superpowers/specs/2026-12-10-keyring-wave3-native-design.md).
The Android editor queues changes in Room. Opening or refreshing Contacts starts foreground
sync after device authentication. A return within 30 seconds of a successful sync skips
the automatic prompt if the same device has no pending changes. Manual refresh bypasses
the interval. Cancellation and failure never advance the last successful sync. Background workers never open hosted books. The server
routes are on KyPost-Server `main`. Android preserves encrypted
photo references without downloading or editing photos. Live staging and signed release
qualification remain outstanding.

Build the staging GitHub APK with `./gradlew -PmailStaging=true assembleKrotriGithubDebug`.
Use `org.kysecurity.mail.github.staging` and verify the signing certificate and App Link on
`mail.staging.krotri.app` before sign-in. Production release variants ignore this property.

## Delivery order

1. Verify Wave 3 prerequisites 0a (canonical handoff vectors), 0b (identity tap to continue),
   0c (staging App Links and trusted browser certificates), and 3a (native Mail exchange).
   Pass production redirect registration only after staging verification.
2. KyPost-Server adds encrypted device routes. A persisted grant must identify a native OIDC
   exchange with delivered keyring, bound to this device credential and account. SSO metadata
   alone also appears on other pairings. Never carry this grant across push-token reassignment.
3. Android completes Wave 3 step 3b, including the authentication-bound key cache, bootstrap,
   staging build, verified browser and callback. A successful pairing is insufficient evidence.
4. Android adds a lossless book store, sync and conflict UI. Run signed interoperability tests
   against the new server routes before enabling the feature. Both contact steps extend Wave 3.

## Access

- Classify the account before network sync. Production and staging Mail origins always require
  the hosted keyring, including on Ky builds. The demo origin cannot use legacy sync either.
  The offline demo keeps its sample contacts in memory without accessing a keyring. Hosted reviewers must synchronize an isolated synthetic encrypted book with webmail.
  A review code alone cannot grant access to a book. Provision a dedicated reviewer identity
  and its own keyring, with no production contacts or cross-account key access.
  For other origins, persist the verified hosted classification with the account. Never downgrade
  on network failure or key loss. Keep the existing single-tenant protocol for self-hosted servers.
- Use the suite native OIDC exchange with verified App Links and the existing Mail client ID.
  Use a foreground biometric or device credential operation to unlock the scoped Mail subkey.
  Bind it to issuer, client, organization, subject, keyring generation and key version.
  Legacy pairing, account credentials and the limited setup token cannot unlock the book.
- The server supports native GET and PUT under `/api/native/contact-book` and native
  encrypted photo read, stage and discard operations, only in hosted mode. Reuse Mail's live
  device checks and write metering. Require a current native OIDC member device bound to its
  current subject and organization. Reject mixed credentials, setup tokens, legacy devices,
  administrators, export-only, expired and revoked accounts. Keep the cookie routes and their
  same-origin, CSRF and confirmation checks unchanged. Never expose plaintext migration rows,
  old photo paths, or the web key-confirmation endpoint to devices.
- Use the web snapshot contract and store. For a legacy book with contacts or groups, require one-time
  migration including referenced photos in webmail. Treat 409 `web_migration_required`
  as a prompt to use webmail, never an empty snapshot. New and encrypted accounts sync directly. Do this on both read and write, atomically
  with the revision check on write. Distinguish a new empty book from failed reads.

- Preserve the web limits across both clients, sharing two active reads per member and four
  total, 429 with Retry-After, no gzip for snapshots, photo staging and storage quotas,
  orphan protection, bounded discard and revision conflicts. Apply the same input limits on PUT.

## Sync

- Follow [webmail's format](https://github.com/Busnes-app/KyPost-Server/blob/4712c471047cb9668e93b1d13e9456c97569e12c/frontend/src/lib/contactBook.ts).
  Pin the HTTPS origin and reject redirects. Bound requests and streamed responses before
  allocation. Recheck the active account, process generation and unlock before writes and
  before applying results. No decrypt in a locked worker. Clear transient key buffers on exit.
- Check subject and org against the unlocked account. Authenticate the revision before decoding
  strict UTF-8 JSON. Reject rollback below the last locally committed revision. Preserve unknown
  fields, groups, both certificate generations and photo references. Do not import a verification
  flag into local trust. Changing addresses or keys must clear stale verification as in webmail.
- Migrate Room atomically and idempotently. Preserve complete JSON records alongside typed
  UI fields. Never reconstruct the book from the legacy ContactDto. Carry stable UIDs,
  merge metadata, source and verification fields, v6 keys and pending edit IDs. Attach edits
  only to a verified matching account. Preserve unowned edits for explicit reconciliation.
  Do not drop a legacy outbox entry before the corresponding encrypted write is acknowledged.
- Keep per-edit baseline and local edit identities in the encrypted database. Rebase disjoint
  edits onto the latest book. Surface concurrent changes to the same row for user resolution,
  including delete versus edit. Never replace unreadable content with a blank book.
- Rebuild the web index locally using normalized address tags and only the canonical primary
  public packet. Verify photo ciphertext digests and use the separate photo context. Enforce
  10,000 contacts, 100,000 index entries and 32 MiB encoded write limit. Seal at revision N+1,
  reopen and compare, then conditionally PUT against N. Reload on conflict or lost response.
  Commit the new revision, rows, groups and exact acknowledged edits together. Keep newer edits.
- Hold system contacts behind separate per-account consent. Do not copy the book into the
  system provider implicitly. Honor unpair, revocation, wipe and hostile-location restrictions.

## Conflicts and review access

- For simultaneous contact edits offer **Keep phone version**, **Keep web version** and
  **Decide later**. Clearly label deletion on either side. Defer publication while unresolved,
  retain both versions and ask again if the reviewed versions change. A choice applies only
  to that account and edit. If webmail deleted a group, warn that keeping the phone
  version removes the deleted membership. Keep remaining memberships and ask again
  if the deleted groups change before the write. Do not duplicate contacts.
- Qualify real sync on a synthetic hosted reviewer book separately from offline demo.
  Require a round trip with webmail using only test data, including after signing back in.
  Android system contacts stay separate pending per-account consent and qualification.

## Evidence required

Use the Wave 3 lifecycle tests with 14-day idle expiry, a 30-day hard cap and 100-day
revocation tombstones. A revocation that two endpoints confirm, or an unlink, wipes the key,
credentials and local data. Every other refusal keeps them. Access pauses for an expired sign-in
until the person signs in again, for an inactive organization until it is active, and after 24
hours without the server's confirmation until the server answers. An unclassified 401 is only a
failed sync. Test setup tokens, legacy devices, mixed
credentials, administrators, export-only identities, mismatched org and subject, expired
and revoked devices and unclassified 401 responses. Exercise interrupted migration, retries,
edits queued before first unlock, and demo isolation.

Run cross-client fixtures for both directions, including Unicode, photos, groups, verification
flags, unsupported fields and concurrent edits. Test device authorization and migration refusal
against the server. Run the [signed-device checklist](play-store/qualification.md) on staging
with synthetic accounts. Update the hosted privacy policy and Play disclosures before launch.
