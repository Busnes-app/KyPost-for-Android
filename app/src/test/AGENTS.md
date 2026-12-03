# Purpose

Owns JVM unit tests for app logic that can run without device/emulator.

# Ownership

- Tests under `app/src/test/java/`

# Local Contracts

- Cover non-trivial logic changes with one focused regression test.
- Keep tests deterministic and fast.
- `PgpStrengthPolicyTest` uses independently generated keys and packets to cover new-use
  key/digest refusal, strong controls, primary/subkey binding, and the reader's UNCHECKED
  handling. Preserve old-mail decryption, exact historical keyring bytes, and key-change and
  revocation precedence; archive fixtures must not be produced through the new-use encryptor.
- `StrongTlsTest` judges real certificate paths from `src/test/resources/tls/` (copies of the
  androidTest fixtures, written together by `scripts/tls-fixtures.sh`) and pins that every app
  client carries the TLS policy. `scripts/strong-crypto-negative-controls.sh` removes each TLS and
  archive-cipher guard and requires `StrongTlsTest`/`PgpStrengthPolicyTest` to fail.
- Encrypted-draft tests decrypt and verify a self-encrypted MIME message, pin the exact two-field
  wire shape, and prove no upload on pre-encryption failure. Custody routing must fail closed and
  re-probe enrollment after cached bootstrap reads.
- Reader data-image tests cover aggregate literal/CID limits in both image modes, including
  malformed-source and srcset bypasses; budget tests retain at least 4 MiB read headroom.
- `src/test/resources/kypost-server/` holds fixtures copied unchanged from KyPost-Server at the
  commit named in its `PROVENANCE.md`; `FixtureProvenanceTest` pins their SHA-256 and every scalar
  in them is public test data. The v2/v3 vectors in `device-envelope-v3.json` are now refusal
  inputs only: `DeviceEnvelopeTest` proves they and v2/v3-labelled HPKE framing do not parse,
  pins `OPENABLE_ENVELOPE_VERSIONS == [4, 5, 6]`, the exact `info` bytes and every v4/v5 framing
  rejection. `EnrollmentCeremonyDeliveryTest` delivers them, and honest HPKE seals under a v2/v3
  binding, and requires `RETIRED_ENVELOPE` with no key agreement, seal, acknowledgement, durable
  report, cache clear or session. `scripts/hpke-only-negative-controls.sh` re-admits v2/v3
  (advertisement, the refusal, both, a quoted tag) and requires those tests to fail. `PgpKeyringTest` parses the shared ring, decrypts
  both historical fixtures (one with a hidden recipient) through an independent Bouncy Castle
  path, and builds each negative member from the fixture keys (protected packet, public-only,
  two rings in one entry, grafted subkey, stripped subkey) rather than from generated keys.
  `KeyringImportTest` drives `importKeyring` against the fake opener and sealer with an event
  transcript, proving the seal precedes the session install and completion, and that invalid
  rings, failed or cancelled seals, unopenable previous vaults, and incomparable previous
  material (a later generation, or legacy armor) touch nothing. `KeyringSessionTest` proves the
  session's scoped accessors: every member decrypts including a hidden recipient, only the active
  member signs and is the self-encryption target, legacy accessors see no keyring, and
  `installOpenedMaterial` installs by declared kind only. `EnrollmentCeremonyKeyringTest` seals the
  shared ring as v5 with the fake ports (`sealEnvelope`: the fake keys' fixed DH output through the
  real HPKE key schedule, the generator as `enc`) and proves the live path: import and a `Keyring` acknowledgement on a
  matching delivery record, `KEYRING_REJECTED` with nothing sealed when generation, members or
  inventory differ, `ENVELOPE_MALFORMED` without a v5 delivery record, no durable retry after 409,
  and the untouched v4 path. `EnrollmentClientsTest` pins the wire bodies: matching per-key
  `envelopeVersions` and the OpenPGP capability on publish, delivery metadata on fetch, and the
  three acknowledgement shapes, each also carrying `openpgp` (the server reads its absence as v4).
  `PullHeartbeatTest` proves the capability refresh runs once per process on a credentialed pull,
  never unpaired, and reaches a server upgraded after an `ok` that dropped `openpgp`; `PgpStrengthPolicyTest.pqcAllowlistIsCategoryThreeOnly` pins category 3 only (no ID 31/36).
- `HpkeRecipientTest` checks `HpkeRecipient.kt` byte for byte against the CFRG vector for mode 0 /
  KEM 0x0010 / KDF 0x0001 / AEAD 0x0002 (`kypost-server/hpke-cfrg-p256-aes256.json`, provenance in
  its `PROVENANCE.md`): shared_secret, key, base_nonce, exporter_secret and encryptions[0], with
  software ECDH standing in for the Keystore. `EnrollmentCeremonyHpkeTest` opens v4/v5 envelopes
  that KyPost-Server's real browser sealer produced (`resources/hpke/`, regenerated with
  `seal-with-kypost-server.mjs` against a server checkout) and drives them through the ceremony's
  delivery checks and acknowledgements. `scripts/hpke-negative-controls.sh` mutates the adapter
  (info, mode, labels, suite ID, kem_context) and requires those tests to fail.
- `CalendarInviteTest` builds invites inline and covers zones (IANA, Mozilla path, Windows
  table, unknown), all-day, DST-nominal durations, RRULE, CANCEL/update, folding, VALARM
  scoping, the size and event caps, and malformed input. `CalendarHandoffTest` pins the
  `ACTION_INSERT` extras by their platform key strings. `CalendarRsvpTest` checks every REPLY
  against a port of KyPost-Server's `mailmsg.CalendarReply` rules (one METHOD:REPLY, one VEVENT,
  no control chars, 75-octet lines); keep that port in step with the server. `KyCalendarRsvpTest`
  covers every row of the KyCalendar "Respond" table (`docs/KYCALENDAR-RSVP.md`), the mail fallback
  through `RsvpTracker`, and the three card states (update, CANCEL, `CONFERENCE` Join);
  `RelayMailSourceTest` pins the `/api/calendar/rsvp` request body.
- `CalendarInviteFuzzTest` (Java, so OpenSSF Scorecard detects it) is a Jazzer `@FuzzTest` over
  `parseCalendarInvite` and the REPLY that `rsvpDraft` builds from its output. Unit tests run on
  the JUnit Platform for it; JUnit 4 tests run on the vintage engine. A normal test run replays
  `src/test/resources/org/kysecurity/mail/mail/CalendarInviteFuzzTestInputs/parse/`. To fuzz
  for 60 s: `JAZZER_FUZZ=1 ./gradlew testPlayDebugUnitTest --tests '*CalendarInviteFuzzTest*' --rerun`.
  A finding is written to that seed directory as `crash-*`: rename it to say what it is and keep it.
- Lifecycle-owned plaintext tests use pure holders such as `OwnedAttachmentSave`; prove admission,
  source cleanup isolation, and wiping without an emulator or timing-dependent threads.
  `ReadOutcomeDeliveryTest` queues the worker and consumer independently to prove completed
  attachments are wiped when cancellation discards dispatcher delivery.
- `BrandTest` and `StaysKyTest` read `brand/` (Ky default + Krotri for `play`), `src/main/brand-strings.xml`,
  the F-Droid store listing and pinned source lines; `PairingChooserIsLegibleTest` reads the channel
  suffixes from `build.gradle.kts`. `PgpMimeWriterTest` proves new mail gets the flavor's outer subject
  and both profile subjects read back. `MessageProtectionTest` covers `classifyMessageProtection`
  (arrival-sealed downgrade vs generic encrypted, never claiming sender-side encryption provenance
  from MIME structure or signature verification).
- `LayoutVariantIdsTest` requires every `@+id` in a `layout/` file to exist in each `layout-*`
  variant of it; a missing one crashes `findViewById` only on that configuration.
- A test that reads source files from disk must declare them as task inputs in
  `app/build.gradle.kts` (`tasks.withType<Test>`), or Gradle reports it UP-TO-DATE after a change
  only to those files. Layout XML is declared for `KeyboardPrivacyTest` and `LayoutVariantIdsTest`,
  and main Kotlin sources for `KeyboardPrivacyTest`'s code rule (a comment-only edit changes no bytecode).
- A hand-rolled DAO fake must key its rows the way the real table does. `FakeEmailDao` is keyed on
  (folder, messageId) for that reason: keyed on the id alone it silently reproduced the
  folder-collision bug it was supposed to catch, and every test still passed. Where the SQL itself
  is the thing under test, the authority is an instrumentation test against real Room
  (`EmailDaoFolderScopeTest`, `EmailDaoClearDecryptedTest`).

# Work Guidance

- Prefer pure function tests for keyword tabbing/filtering behavior.
- Avoid network or Android framework dependencies in JVM unit tests.

# Verification

- Run `testPlayDebugUnitTest` after unit test updates — see root AGENTS.md: use `…PlayDebug`, not `…Debug`.

# Child DOX Index

- No child AGENTS.md files.

## Spec A fixtures

- `PQC-SHA256SUMS` pins the new shared RFC 9980/OpenPGP and Go/WASM X-Wing fixtures at the
  server commit recorded in `PROVENANCE.md`; `FixtureProvenanceTest` checks every copied byte.
- `PqcInteropTest` exercises the production reader and verifier, seed/public-key parity, both
  X-Wing envelopes, tag/context/wrong-seed rejection, and mutations of all 1216 SAS key bytes.
- `PgpKeyringV2Test` covers both active certificate classes, either omitted class, full inventory,
  wrong class/member rejection, exact-byte import and reopening above the old 128 KiB cap.
- `EnrollmentCeremonyXWingTest` requires version/generation/inventory validation, durable sealing
  before acknowledgement, the v6 legacy payload path, and retry after seed-auth cancellation.

- `PqcInteropTest` also verifies a v6 one-pass composite signature and refuses a changed final
  AEAD tag. `PgpReadFailureWipeTest` requires a buffer passed to a failing stream to be zeroed.
