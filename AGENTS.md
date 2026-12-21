# KyPost for Android

KyPost for Android is an Android email client backed by a self-hosted KyPost relay, with keyword-based inbox tabs and two-way contact sync authenticated through native-push pairing. See [app/AGENTS.md](app/AGENTS.md).

For any UI/theming/visual work, read [STYLE_GUIDE.md](STYLE_GUIDE.md) first — it defines
how this app's look should align with the sibling web app (`../llama labels/frontend`)
while staying native Android, and is binding for colors, shape, typography, and
component patterns.

# Pairing paths

- On Krotri (`krotriPlay`, `krotriGithub`, `krotriFdroid`) builds when unpaired, `PushPairingActivity` offers standalone browser sign-in with Krotri Account (`verified Android App Link, native OIDC with PKCE and a foreground keyring handoff`, no server address field, no other app required), manual pairing-code entry (`ManualPairingRouter` + `ReviewPairingClient` accepting `kypost://native-pair` links or 100+-bit `KR-` review codes routed exclusively to `https://id.demo.krotri.app/review/pair` and origin-locked to `https://mail.demo.krotri.app`), QR scan, and offline **Try demo** (`demo/DemoMode.kt` + `DemoMailSource`, in-memory Room DB, zero network or disk writes). Ky (`kyGithub`, `kyFdroid`) builds keep their existing sign-in flow unchanged.
- Besides QR/deep link and the review-only password path, "Sign in with KyAuth" (`signon/`) pairs through KyAuth's `org.kysecurity.identity` account. The button shows only when `AuthenticatorPin.hasConfiguredAccount` sees exactly one such authenticator, from `org.kysecurity.authenticator`, with a pinned signing certificate AND at least one configured account in `AccountManager`. The flow reads `GET /api/auth/sso-config` (`issuerUrl`, `clientId`), requires the account's `server_url` to match `issuerUrl`, calls `AccountManager.getAuthToken(account, clientId, ...)` (KyAuth prompts and returns a short-lived ID token) and posts it to `POST /api/auth/native/signon`. The reply is the same `kypost://native-pair` deep link the password path gets, so everything after is the normal pairing pipeline. The token is never stored. KyAuth pins only `org.kysecurity.mail`, so the non-Play variants are refused until pinned and hide the button.

# Hosted launch requirement

Krotri Mail requires two-way synchronization with the encrypted web address book before launch. Keep self-hosted contact sync separate. The release checks in [qualification.md](docs/play-store/qualification.md) require signed-device and web interoperability evidence.

# Distribution channels

Two product flavor dimensions (`brand`: `krotri`/`ky` × `channel`: `play`/`github`/`fdroid`) in `app/build.gradle.kts`, filtered by `androidComponents.beforeVariants` to five valid variants (only `kyPlay` is disabled):

| Variant | Brand | `applicationId` | Push / QR | Ships as |
| --- | --- | --- | --- | --- |
| `krotriPlay` | Krotri Mail | `org.kysecurity.mail` | FCM + ZXing | Play bundle, `bundleKrotriPlayRelease` |
| `krotriGithub` | Krotri Mail | `org.kysecurity.mail.github` | UnifiedPush + ZXing (Google-free) | sideload APK, `assembleKrotriGithubRelease` |
| `krotriFdroid` | Krotri Mail | `org.kysecurity.mail.krotri.fdroid` | UnifiedPush + ZXing (Google-free) | Krotri F-Droid repo APK, `assembleKrotriFdroidRelease` |
| `kyGithub` | KyPost | `org.kysecurity.mail.ky.github` | UnifiedPush + ZXing (Google-free) | sideload APK, `assembleKyGithubRelease` |
| `kyFdroid` | KyPost | `org.kysecurity.mail.fdroid` | UnifiedPush + ZXing (Google-free) | main F-Droid APK, `assembleKyFdroidRelease` (reproducible build) |

`krotriPlay` must keep `org.kysecurity.mail`; it is the id in the Play listing, and Play App
Signing is scoped to it. `krotriPlay` is the default variant because both `krotri` and `play` set `isDefault = true`
in `productFlavors` — declaration order does **not** determine this. Without it, AGP picks
alphabetically and bare `./gradlew lint` would analyse another variant instead of `krotriPlayDebug`.

`namespace` stays `org.kysecurity.mail` on every variant — Kotlin packages, `BuildConfig`
and manifest class names are variant-independent, and `allowedExportedComponents` in
`app/build.gradle.kts` lists them by their fixed names (only `krotriPlay` adds `gmsExportedComponents`).

Anything that identifies this app to the *device* must derive from `applicationId`, or
the installs collide. Today that is the two provider authorities (already
`${applicationId}`-interpolated in the manifest) and the contacts `accountType` (the
`contact_account_type` resValue, mirrored by `DeviceContactAccount.ACCOUNT_TYPE`).
Adding another such identifier means adding it to that list.

Variant-named Gradle tasks: use `…KrotriPlayDebug`, `…KrotriGithubDebug`, `…KrotriFdroidDebug`, `…KyGithubDebug`, `…KyFdroidDebug`.

# Ponytail, lazy senior dev mode

Use the smallest correct change.

1. Reuse what already exists.
2. Prefer stdlib and native platform APIs.
3. Add dependencies only when they remove meaningful code.
4. Fix shared root causes, not one caller.
5. If a shortcut has a limit, mark it with `ponytail:` and name the upgrade path.

Non-trivial logic must include one runnable check (unit test or minimal self-check).

# DOX framework

## Core Contract

- AGENTS.md files are binding contracts for their subtree.
- Read from root to nearest AGENTS.md before editing.
- The nearest AGENTS.md controls local details; parent docs keep global rules.

## Update After Editing

- Run a DOX pass for every meaningful change.
- Update nearest owning AGENTS.md when behavior, responsibilities, or verification changes.
- Keep Child DOX Index entries current and delete stale rules.

## User Preferences

- Best-effort 90-second keyword refresh policy (foreground cadence; background catch-up on resume).
- DOX hierarchy scope is app-only.

## Child DOX Index

- `docs/AGENTS.md` — mdBook manual, chapter ownership and documentation checks.

- `app/` — Android application module, runtime code, resources, tests, and app-level verification contracts. See [app/AGENTS.md](app/AGENTS.md).


## README and topic guides

Keep `README.md` as the concise product overview and navigation. Detailed procedures live in `docs/CONNECTIONS.md`, `docs/DEVELOPMENT.md`, `docs/VERIFYING-RELEASES.md`, and `docs/KYCALENDAR-RSVP.md` (the invitation-answer wire contract, changed together with KyPost-Server). `docs/STRONG-CRYPTO.md` is the algorithm and key-size table: a change to any algorithm, size or TLS setting updates it in the same PR. `docs/ASSURANCE-CASE.md` is the security argument: a change that moves a trust boundary or security requirement updates it in the same PR. Update the owning topic guide and preserve README links when a procedure changes. Commands in these guides run from the repository root.

## CI resource bounds

- Merge gate `ci-instrumented` requires every application CI job in `.github/workflows/ci.yml` to succeed on pull requests and merge-queue candidates.

CodeQL (`codeql.yml`) runs on pushes to `main` and on pull requests into any base, so stacked PRs are scanned; keep `pull_request` without a branch filter. It is not a required check in the `main` ruleset, so it never blocks a stacked PR. CodeQL builds all debug flavors without the build cache so extraction sees compiler work. Keep its Kotlin compilation in Gradle's 4 GiB heap with at most two workers; a separate default-sized Kotlin daemon exhausts its heap under tracing.

## Release publication

- Krotri Mail Play art and version-code notes live in `store/play/en-US/`. Use the Rookery crow in a tree beside the Mail branding. Keep KyPost F-Droid metadata separate.

- `release.yml` attaches verified assets to an existing release, preserving notes and draft
  status. It creates a draft only when no release exists; asset collisions fail without overwriting.
- `python3 scripts/test-release-publication.py` exercises existing/new releases and collision
  refusal through the actual publication shell block; CI runs it before Gradle checks.
