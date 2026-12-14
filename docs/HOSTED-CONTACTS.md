# Encrypted address books on Android

Krotri Mail cannot launch until a signed Android build exchanges edits with webmail.
This proposal extends the [Android keyring design](https://github.com/Busnes-app/KyIdentity-server/blob/3fe6c257bf5f01950a2da61e10fbd1a426ad2aa4/docs/superpowers/specs/2026-12-10-keyring-wave3-native-design.md).
Only the envelope primitive, index tags and known-host legacy route refusal are implemented here.

## Access

- Classify the account before network sync. Production and staging Mail origins always require
  the hosted keyring, including on Ky builds. The demo origin cannot use legacy sync either.
  For other origins, persist the verified hosted classification with the account. Never downgrade
  on network failure or key loss. Keep the existing single-tenant protocol for self-hosted servers.
- Use the suite native OIDC exchange with verified App Links and the existing Mail client ID.
  Use a foreground biometric or device credential operation to unlock the scoped Mail subkey.
  Bind it to issuer, client, organization, subject, keyring generation and key version.
  Legacy pairing, account credentials and the limited setup token cannot unlock the book.
- Proposed server change: add native GET and PUT under `/api/native/contact-book` and native
  encrypted photo read, stage and discard operations, only in hosted mode. Reuse Mail's live
  device checks and write metering. Require a current native OIDC member device bound to its
  current subject and organization. Reject mixed credentials, setup tokens, legacy devices,
  administrators, export-only, expired and revoked accounts. Keep the cookie routes and their
  same-origin, CSRF and confirmation checks unchanged. Never expose plaintext migration rows,
  old photo paths, or the web key-confirmation endpoint to devices.
- Use the web snapshot contract and store. Refuse a legacy book with pending rows, groups or
  photos and direct the member to migrate in webmail. Do this on both read and write, atomically
  with the revision check on write. Distinguish a new empty book from failed reads.

## Sync

- Follow [webmail's format](https://github.com/Busnes-app/KyPost-Server/blob/4712c471047cb9668e93b1d13e9456c97569e12c/frontend/src/lib/contactBook.ts).
  Pin the HTTPS origin and reject redirects. Bound requests and streamed responses before
  allocation. Recheck the active account, process generation and unlock before writes and
  before applying results. No decrypt in a locked worker. Clear transient key buffers on exit.
- Check subject and org against the unlocked account. Authenticate the revision before decoding
  strict UTF-8 JSON. Reject rollback below the last locally committed revision. Preserve unknown
  fields, groups, both certificate generations and photo references. Do not import a verification
  flag into local trust. Changing addresses or keys must clear stale verification as in webmail.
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

## Evidence required

Run cross-client fixtures for both directions, including Unicode, photos, groups, verification
flags, unsupported fields and concurrent edits. Test device authorization and migration refusal
against the server. Run the [signed-device checklist](play-store/qualification.md) on staging
with synthetic accounts. Update the hosted privacy policy and Play disclosures before launch.
