# Purpose

Owns Android instrumentation tests executed on emulator/device.

# Ownership

- Tests under `app/src/androidTest/java/`

# Local Contracts

- Use instrumentation tests for integration checks that require Android runtime.
- Keep assertions focused on user-visible behavior and Android context wiring.
- `ComposeEncryptedDraftHandoffTest` verifies that saves and browser launches retain the composition
  and attachments on both success and failure, and that consent names visible address metadata.
- Activity fixtures must release runtime graphs they initialize after their scenarios close.
  A cached `MailRuntime` repository retains its DAO across later database-wipe tests; invalidate
  that graph in teardown while leaving `DataRuntime` and its open database owned by the suite.
- Prompt lifecycle tests must await the visible system prompt before recreating its Activity,
  then assert the replacement regains window focus. Request registration alone precedes window
  attachment; API 31 SystemUI can strand a window if cancelled during that interval.
  Such tests carry `@SystemPromptLifecycle`: CI runs them in a separate pass after the main suite,
  because a recreate under an open prompt has intermittently left CI emulators with no window
  focus for the rest of the boot, failing every later Espresso test.
- A test that taps into a launched Activity calls `afterSplash()` (`SplashWindow.kt`) on the
  scenario first. The system splash is not focusable, so Espresso taps under it, and
  `LockedActivity`'s overlay protection drops the obscured tap. Debug builds log each obscured
  touch under the `LockedActivity` tag.
- `ActivityScenario.close()` waits 45s whenever androidx.test's EmptyActivity is already on top.
  A test that ends in `CREATED` moves back to `RESUMED` first; a for-result launch whose screen
  finished calls `awaitDestroyed()` (`ScenarioClose.kt`) after its last assertion.
- A test that must not let queued work run uses the `FakeWorkManager` rule. Never call
  `WorkManagerTestInitHelper` directly: the suite shares one process, and the fake would stay for every
  later test, where queued work then never starts.
- `KeyguardGuard` (a JUnit `RunListener`, registered as the `listener` runner argument in
  `app/build.gradle.kts`) runs before every test class. It applies CI stay-awake settings once per
  run, checks `PowerManager.isInteractive` and `KeyguardManager.isKeyguardLocked` in-process first,
  and only shells out to wake the device or re-enter the PIN given as `ciDevicePin` (CI's
  disposable emulator only) when the screen slept or the keyguard is up. If the keyguard
  is still up, it throws an `AssertionError` with the keyguard state, which ends the run. Keep it
  an `Error`: JUnit swallows a listener's `Exception` and the suite would hang on until the timeout. Without `ciDevicePin`
  it changes no settings. Don't remove it or catch its failure: a keyguard that re-arms mid-run
  otherwise shows up as dozens of lifecycle failures in the app (run 47117393060).
  `scripts/ci-keyguard.sh` is the shell half: `unlock` before the suite, `watch` during it.
  Both halves type the PIN only through `scripts/keyguard-pin-device.sh`, which `unlock` pushes
  to `/data/local/tmp`. Its lock directory lets one caller in at a time; two interleaved PIN
  entries corrupt each other. Don't add a second PIN-typing path.
  Before the PIN is set, `scripts/emulator-ready.sh settle` waits until the emulator's first start is
  over. Its `windows` closes "isn't responding" windows of other apps, never one of ours. It and its
  test are the same files in every Android repository: change them in all.
- CI runs `ComposeDraftEditTest` alone before the suite and stops the leg if it fails; it holds
  the regression for the editor's late "empty" report (queue run 47108953212).
- `scripts/ci-repeat.sh` runs a device step of `ci.yml` once more when the emulator was at fault: the
  adb connection was lost during the test run and the device log and result file show no failed test
  and no app crash (#385), or, for the `ComposeDraftEditTest` step only, Android killed the app because
  Play services died (the WebView holds its FontsProvider; #364). One repeat per leg in total, always
  the whole step, announced by a "Device step repeated" warning and in the job summary; the first run's
  logs are in the leg's artifact under `first-run`. Anything unclear fails (`ci_repeat_decision.py`).
  Don't widen those matches. A test that changes a device setting must have it reset there too, because
  a test that was cut off cannot put it back. An emulator that stops answering ends the leg.
- CI scripts call adb through `scripts/ci-adb.sh`, which gives every call a time limit.
- Independent composition launches clear the preceding scenario’s in-memory draft unless the test
  explicitly exercises restoration. `ComposeSharedAttachmentTest` and `ComposeAttachmentBudgetTest`
  serve foreign `content://` fixtures from `TestForeignAttachmentProvider` (plain Java — Android
  hosts it in the standalone `${applicationId}.test` process, whose classpath does not carry the
  app APK's `kotlin-stdlib`; declared in `app/src/androidTest/AndroidManifest.xml`) rather than
  `MediaStore.Downloads`, avoiding emulator `MediaProvider`/`external_primary` outages.
- Inbox tests that seed rows with `setEmailsForTest` use a folder no launch refresh targets, as
  `InboxNewMailTest` and `InboxUndoTest` do; the launch refresh repaints INBOX whenever it lands.

- `SignInFooterTest` checks the drawn first-run pairing screen (unpaired installs only) and the
  Krotri Account sign-on screen: the operator line on one uncut line at the bottom, EULA and
  Privacy Policy above it and no server address on Krotri builds, a server address on Ky builds.
  Each screen also runs narrow at the largest font (`LargeFontNarrowScreen`: 360dp, font scale
  2.0, restored after), where the line wraps once at 8sp, whole, above the navigation bar.

- `StrongTlsDeviceTest` serves `resources/tls/` fixtures (public, throwaway, from
  `scripts/tls-fixtures.sh`) on a loopback `SSLServerSocket` and calls through the production
  `pairingHttpClient` with trust scoped to the fixture anchor. Every weak key case must first pass
  the platform alone; refusals must reach no request handler. Leaf pins and hostname checks are
  re-proved on the guarded path.

- `HpkeEnrollmentKeyStoreTest` opens v4/v5 sealed by Bouncy Castle's HPKE through the real
  Keystore agreement key and the production `hpkeOpenBase`, asserts the key is non-exportable,
  and refuses relabeled versions, other device/fingerprint/info, tampered ciphertext and a
  previous ceremony's key. `EnrollmentEnvelopeRoundTripTest` keeps only the agreement-key rotation
  and vault lifecycle; its v2 Keystore round trips went with the v2 opener.

# Work Guidance

- Add instrumentation coverage only when JVM tests cannot validate the behavior.
- Keep emulator/device setup assumptions minimal and explicit.

# Verification

- Run connected Android tests when instrumentation changes are made.
- `NativeMailboxRoundtripTest` is opt-in through the server's native TLS fixture and requires a
  dedicated disposable emulator with both Play debug APKs installed. The server supplies only
  synthetic pairing material, a loopback HTTPS origin and a temporary test CA via adb reverse;
  the test scopes trust to that CA and retains hostname/leaf-pin checks. It exercises real
  registration, encrypted pairing preferences, native IDs in Room, bodies, labels, attachments,
  read state, wrong credentials/pins, stale references and ordinary send/Sent. Without fixture
  arguments it skips; ordinary CI alone does not qualify this cross-repo roundtrip. It clears
  pairing state and closes its in-memory Room database, so never run it on an operator account.
- `EnrollmentVaultReadFailureTest` injects a recoverable lazy preference failure over a legacy
  preference record, then checks the Android opener, the key guard, and recovery.
  `EnrollmentVaultTest` covers the file record: fault injection makes the pending path a directory
  so a replacement fails before the rename, then proves the previous record and key survive; a
  successful replacement is re-read by a fresh instance in the same process.
  `EnrollmentVaultCrashDurabilityTest` and `EnrollmentKeyringCrashDurabilityTest` are two phases
  each around a real kernel crash, driven only by `scripts/vault-crash-check.sh` (one crash cycle
  per record kind, since both share the vault file) on a rootable emulator with the CI PIN; they
  skip themselves unless the script passes `crashCheck`. The keyring pair seals the shared fixture
  ring under a fixed test-only AES key, then after boot reopens it from storage alone, decrypts
  both historical fixtures and signs with the active member; `src/androidTest/resources/` carries
  that fixture copy. `EnrollmentKeyringRecordTest` pins the record format byte and that a keyring
  record probes as enrolled locally, reports nothing without a stored acknowledgement, and that
  the acknowledgement stored beside a keyring record is dropped when the record is replaced or
  destroyed, and that the teardown marker outlives `destroy` and dies with a new record. `DeviceEnrollmentSealLifecycleTest`
  recreates the Activity while the seal prompt is visible and proves cancellation keeps the
  previous record. `ReadOutcomeActivityTest`
  checks accepted and rejected attachment ownership through the real renderer and confirms that
  unchecked signature notices remain visible without a resolved sender. Both Activity tests
  require an unlocked app; the vault opener also requires a secure device lock screen.

# Child DOX Index

- No child AGENTS.md files.


## Spec A enrollment

- `EnrollmentCipherPromptLifecycleTest` recreates under the seed CryptoObject prompt and requires
  cancellation, focus recovery and no installed material. It runs in the isolated prompt pass.
- `XWingEnrollmentKeysTest` refuses unauthenticated/cancelled seed wrapping (and software-only
  hardware) and proves teardown deletes owned wrap aliases. Positive hardware authentication
  needs a StrongBox/TEE physical device; an emulator does not qualify that path.
- `EnrollmentKeyringRecordTest` also checks the 512 KiB ring-record cap, unchanged legacy bound,
  and durable v6 acknowledgement metadata.

- `PqcInteropDeviceTest` runs the pinned RFC 9980 decrypt/verify and Go X-Wing/SAS vector on
  Android itself. Its public fixture copies are compared to JVM provenance by `FixtureProvenanceTest`.
- `StoreScreenshotTest` is opt-in (`-PallowScreenshots=true` and `-e captureStoreScreenshots true`),
  driven by `scripts/ci-screenshots.sh` so unexported internal activities stay non-exported during
  CI screenshot capture. Ordinary connected test runs skip it.
