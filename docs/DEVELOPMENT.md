# Development

[Product overview](../README.md)

Commands and unlinked file paths below are relative to the repository root.

## Firebase setup

Firebase is required for the `krotriPlay` build variant only:

1. Register `org.kysecurity.mail` in your Firebase project.
2. Download `google-services.json` with the matching client entry and place it at `app/google-services.json` (gitignored).
3. Enable FCM and configure the paired backend’s native push delivery.

Every non-Play variant (`krotriGithub`, `krotriFdroid`, `kyGithub`, `kyFdroid`) contains no Google/Firebase
code and disables its Google Services processing tasks. They need neither a Firebase app entry nor
`google-services.json`; they use UnifiedPush or pull. On `krotriPlay`, a missing matching client
fails `processKrotriPlay*GoogleServices` rather than silently disabling push.

## Build and test

Clone this repository, install Android SDK platform 36.1/build tools as required by the
Gradle configuration, and set `ANDROID_HOME` or a gitignored `local.properties` SDK path.
Use the checked-in wrapper; its daemon criteria select JDK 25. `krotriPlay` builds also
need the matching Firebase configuration above. For a local build without Firebase:

```sh
./gradlew assembleKyFdroidDebug
# With a disposable Android 12+ device connected and USB debugging enabled:
./gradlew installKyFdroidDebug
```

These are development APKs, not signed distribution releases. Use a separate test install
and keep existing release-channel data. The `krotriPlay` checks below need Firebase.

```sh
./gradlew testKrotriPlayDebugUnitTest
```

```sh
./gradlew assembleKrotriPlayDebug
```

Instrumented tests need a connected device or emulator, **with a secure lock screen set**. The Keystore-backed enrollment vault refuses to create a key without one by design, so on a bare emulator the vault suites fail as though the code were broken. CI sets a PIN first; see the `instrumented` job in `.github/workflows/ci.yml`.

The screen must also stay on and unlocked for the whole run: an Activity cannot reach RESUMED behind the keyguard. Every connected run registers the `KeyguardGuard` listener, which checks the keyguard before each test class and fails the run with its state if the keyguard is up. On a disposable emulator with CI's PIN 1234, `scripts/dev-keyguard-down.sh` unlocks it the way CI does. After that script has run (it installs the PIN helper the listener calls), pass `-Pandroid.testInstrumentationRunnerArguments.ciDevicePin=1234` to make the listener re-enter that PIN, keep the screen on and set a 30-minute screen timeout. Never pass it for your own phone.

```sh
./gradlew connectedKrotriPlayDebugAndroidTest
```

The opt-in `NativeMailboxRoundtripTest` requires a dedicated disposable emulator and
KyPost-Server's `TestNativeOutboundAPIActualTLSAndPGP/device-android` fixture. Build and
install both Play debug APKs, then set `KYPOST_NATIVE_ANDROID_TEST_SERIAL` while running
that server case; see [server qualification instructions](https://github.com/Busnes-app/KyPost-Server/blob/main/docs/TURNKEY_MAIL_PHASE1.md#android-native-mail-runtime-qualification).
It verifies real pinned HTTPS registration, encrypted pairing preferences, native mail
IDs through Room, body/label/attachment/read-state sync and ordinary send/Sent. It clears
pairing state on the test install. Ordinary instrumentation skips it without fixture
arguments; use only disposable data. PGP enrollment, UI flows, physical-device testing
and live provider receipt remain separate checks.

### Release builds

Use variant-specific tasks: `bundleKrotriPlayRelease`, `assembleKrotriGithubRelease`,
`assembleKrotriFdroidRelease`, `assembleKyGithubRelease`, or `assembleKyFdroidRelease`. Release packaging **fails without
signing material** by design, except `kyFdroid`: main F-Droid builds that variant from source and
signs the unsigned APK itself.
Keep only the keystore path and alias in a gitignored `keystore.properties`:

```properties
storeFile=/absolute/path/to/your.jks
keyAlias=your-key-alias
```

Supply passwords through `KYPOST_STORE_PASSWORD` and `KYPOST_KEY_PASSWORD`, with
`KYPOST_KEYSTORE`/`KYPOST_KEY_ALIAS` available as environment overrides. Use a private
secret mechanism rather than typing values into history. `checkSigningSecretsAreNotInTheTree`
rejects cleartext signing passwords in `keystore.properties`; see
[keystore.properties.example](../keystore.properties.example). Preserve the release signer
for future updates. Debug keys and CI’s throwaway signer are not distribution keys.

- CI's `release-build` job generates a throwaway key per run, so every PR still verifies the R8 configuration and `lintVitalRelease` without the real key ever being reachable from a `pull_request` trigger.
- Published builds come from `.github/workflows/release.yml` on a `v*` tag. It reads the real key from the protected `release` environment, checks the tag against `versionName`, and refuses to publish unless `apksigner` reports the expected `RELEASE_KEY_SHA256` signer. Never build a release for distribution from a workstation.

### Channels

Five valid `brand` × `channel` variants ship as separate apps on your device:

| Variant | Brand | Channel | Package | Signed by |
| --- | --- | --- | --- | --- |
| `krotriPlay` | Krotri Mail | Google Play | `org.kysecurity.mail` | Google, under Play App Signing |
| `krotriGithub` | Krotri Mail | GitHub Releases (Google-free) | `org.kysecurity.mail.github` | our upload key |
| `krotriFdroid` | Krotri Mail | Krotri F-Droid repo (Google-free) | `org.kysecurity.mail.krotri.fdroid` | our upload key |
| `kyGithub` | KyPost | GitHub Releases (Google-free) | `org.kysecurity.mail.ky.github` | our upload key |
| `kyFdroid` | KyPost | Main F-Droid repo (Google-free) | `org.kysecurity.mail.fdroid` | our upload key: F-Droid rebuilds from source and publishes our APK only if its rebuild matches |

Android identifies an app by its package **and** its signature, so a build from one
channel can never update a build from another. Distinct packages make that explicit
rather than presenting it as a corrupt update: you can run more than one at a time,
and each keeps its own mail, contacts and keys.

With more than one channel installed side by side, a `kypost://native-pair` link opens
Android's app chooser instead of a single app — pick the copy you actually mean to pair,
since pairing the wrong one is silent and does not fail.

**Upgrading a sideloaded install from before this change:** the GitHub APK's package changed
from `org.kysecurity.mail` to `org.kysecurity.mail.github`. Android will not install it
over the old one. Uninstall the old app first — **this erases its local data, so re-pair
with your server afterwards.** This is a one-time break; GitHub-channel updates after
this one install normally.

## Test coverage

- `KeptContactKeyReplayTest` drives Bring, real Room and the contact outbox through
  consent, lost-response retry, coalescing, explicit key replacement/confirmation
  and ordinary-write controls. The relay owns key usability; its
  [contact-sync API contract](https://github.com/Busnes-app/KyPost-Server/blob/main/docs/API.md)
  describes `omitUnusableKey`. Requests queued before this version have no trusted
  replay marker and retain strict behavior. The contact editor cannot remove a
  key. A usable replacement can be scanned on the PGP key screen and saved onto
  the existing contact; that replacement stays strict. Without a usable
  replacement, the upgrade supplies no in-place recovery for an already stuck
  unmarked change and keeps it queued rather than inventing consent.
- OpenPGP new-use policy and archive compatibility (`PgpStrengthPolicyTest`); run with
  `./gradlew testPlayDebugUnitTest --tests '*PgpStrengthPolicyTest'`. Key/digest changes must
  retain historical decryption, exact keyring bytes, revocation processing and local key-change
  alarms. See [strength and migration guidance](../SECURITY.md#openpgp-strength-and-existing-keys).
- Deep-link parser tests (`NativePairingDeepLinkParserTest`)
- Pairing validation tests (`PairingValidatorTest`)
- Native registration endpoint resolution tests (`NativeRegistrationEndpointResolverTest`)
- Payload parser tests (`messageId`, `senderName`, `emailSubject`, `Keywords`)
- Native registration request mapper tests (`NativeRegistrationRequestMapperTest`)
- Secure pairing store round-trip and encryption tests (`SecurePairingStoreTest`, instrumented)
