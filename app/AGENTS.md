# Purpose

Owns the Android app module build, manifest, source sets, resources, and test execution.

# Ownership

- Module: `app/`
- Build contract: `app/build.gradle.kts`
- Runtime package root: `app/src/main/java/org/kysecurity/mail/`

# Local Contracts

- Per-device `deviceId`/`deviceSecret` pairing (`X-Kypost-Device-Id`/`X-Kypost-Device-Secret`
  headers, `PairingAuthHeaders.kt`) is the single auth mechanism for every backend call the app
  makes: native push pull, contact sync (`/api/contacts/sync`), groups (`/api/groups`), PGP QR
  token mint (`/api/pgp/qr/token`), PGP bootstrap (`/api/pgp/bootstrap`), recipient key lookup
  (`/api/pgp/recipients/check`, and `/api/pgp/recipients/resolve` for client-side encrypted send
  only), mail relay (`/api/inbox`, `/api/inbox/folders`,
  `/api/inbox/actions`, `/api/inbox/conversations`, `/api/settings/mail`, `/api/mail/search`, `/api/mail/draft`, `/api/mail/send`, `/api/mailboxes`, `/api/mail/send-delay`, `/api/scheduled`, `/api/mail/send-pgp`, `/api/calendar/rsvp`), MFA push-respond
  (`/api/mfa/push/respond`), and self-deregistration (`/api/notifications/native/deregister`).
  `deviceSecret` is minted server-side once per successful `POST
  /api/notifications/native/register` call and returned only in that response — the app must
  persist whatever it receives unconditionally, overwriting any prior value, since every
  successful register invalidates the previous secret. A paired device's later resyncs use
  `POST /api/notifications/native/refresh`, which is authenticated by that secret and mints none.
  No bearer tokens, no cookies, no separate mobile login. (Replaces the earlier account-wide `sub`/`hash` shared-secret scheme, which the
  backend removed entirely — no dual-auth fallback.)
- The relay's TLS certificate is pinned TOFU over **the leaf certificate, and nothing else**, and
  the pin is refreshed on every successful registration. `app/src/main/AGENTS.md` is the authority
  on that boundary — read it before touching pinning; pinning any issuer admits every certificate
  that issuer signs. Certificate renewal rolls the pin over through a relay-signed statement
  (`push/TlsPinRollover.kt`); without the relay key it fails every call closed and must not require re-pairing:
  unpairing purges account-scoped data, so making it the recovery path for a routine renewal costs
  the user their cached mail. `PushRepository.resetPairingCredential` is the non-destructive
  recovery; `clearPairing` remains the destructive one. See `app/src/main/AGENTS.md`.
- Pairing proof material lives in a Keystore-backed `EncryptedSharedPreferences` file
  (`SecurePairingStore`), not plaintext DataStore — see `app/src/main/AGENTS.md` for the exact
  storage split. Push history and UnifiedPush keys are in `push_state_secure`, the same kind of
  file; delivery flags stay in plaintext DataStore. The contact-sync cursor
  lives in Room with the contact outbox so acknowledgement is atomic.
- Deep-link contract for pairing is `kypost://native-pair` with required `sub`, `srv`, and
  `pt` params (`reg` optional). `hash` is no longer part of the contract — the per-device secret
  is issued only via the registration response, never carried in the pairing QR/deep-link. The
  legacy `novu-pair` scheme is removed entirely.
- Any URL this app will send pairing credentials to must pass `pairingUrlHost()`
  (`push/PairingModels.kt`): https, non-blank host, and **no userinfo**. The pairing confirmation
  dialog renders that parsed host, never the raw `srv` string — a raw URL in a trust prompt is a
  phishing surface (`https://trusted.example@evil.tld` reads as the trusted host on a wrapped
  dialog), and `kypost://native-pair` is BROWSABLE so any web page can fire it.
- Every response body is bounded by `BodySizeLimitInterceptor` in `pairingHttpClient()`
  (`PairingAuthHeaders.kt`). Add new HTTP clients through that factory rather than bounding reads
  per call site; endpoints that read raw bytes (attachment download) still apply their own tighter
  cap on top.
- `ProcessState.resetAll` is the session boundary: the wipe, the account purge
  (`purgeAccountScopedData`) and `AppRestart` all run it. It advances `ProcessState.generation()`
  before resetting any holder. The purge and the wipe also call `advanceGeneration()` as their
  very first statement, before any data step, so outgoing-session work is stale for the whole
  teardown (`PurgeSessionOrderTest`). Work that outlives its caller (a callback, a background
  completion) captures the generation when it starts and checks `ProcessState.isCurrent` before
  touching session state; a stale result is dropped. `SessionGenerationTest` pins the ordering.
- `SecurityWipe.wipeAndResetApp` destroys local plaintext **before** any network call, records a
  durable `wipe_in_progress` marker so an interrupted wipe resumes at next launch
  (`enforceTripwire` checks it first), and returns `WipeResult` — never report a wipe as complete
  without checking it. A resume at startup runs before any screen, so no WebView is loaded yet:
  its `webViewState` step must delete `app_webview` directly and not call the WebView statics,
  which load Chromium and recreate the directory under the delete (a wipe that failed on every
  launch). With nothing paired the wipe sends no deregister and reports none: an unpair that
  escalates to a wipe has already sent it.
- The reader shows an encryption badge on every encrypted message ("PGP: encrypted", or "PGP:
  could not decrypt"), the same labels as iOS and the web reader, beside the signature notice.
- `LockedActivity` redirects in `onCreate` (not only `onStart`), so every subclass must
  `if (redirectedToUnlock) return` immediately after `super.onCreate(...)` **and** in every other
  lifecycle callback that touches a `lateinit` view. `onDestroy` is the exception: property
  initializers such as `ioExecutor` exist regardless and still need tearing down.
- The app lock re-engages after `AppLockSettings.graceMillis()` in the background (default 30s,
  user-configurable in Security settings), not instantly — locking on every background transition
  destroyed the compose screen whenever the file picker, QR scanner or webmail handoff was used.
  A successful PIN or biometric unlock clears any pending grace deadline before exposing the app;
  otherwise an expired deadline can immediately re-lock the just-authenticated session.
  `ComposeDraftCache` is the in-memory backstop; it is deliberately never written to disk so
  Hostile Location Protection needs no special case. The relay send runs in `KyPostApp.appScope`
  through `ComposeSend` (process-scoped). Its session reset, run by `ProcessState.resetAll` at the
  start of a wipe or account purge, cancels every running send and its OkHttp `Call` (handed over
  through `MailSource.sendMail`'s `onCall`), waits up to 2 s for it to stop and zeroes its
  attachments; a send queued before the reset never runs. The composer captures
  `ProcessState.generation()` before the editor's asynchronous export; `ComposeSend.start` refuses
  a submission whose generation has ended, or that arrives while a reset is still tearing down,
  without calling the transport, and zeroes its attachments. A Compose that restores the
  draft adopts a send still in flight and keeps Send disabled instead of sending it again. The
  client-encrypted send and the encrypted Save draft unlock and encrypt in `lifecycleScope` (the
  unlock prompt is bound to the Activity), then hand only the relay call to `ComposeSend`
  (`Kind.CLIENT_SEND`, `Kind.DRAFT_SAVE`), so a rotation adopts it like a send.
- MFA approval (`push/MfaApprovalActivity`) must show the sign-in's context (IP, location, user
  agent, time) and, whenever the server supplies `matchDigits`, require a number match instead of
  a bare Approve button. A contentless approval prompt is what MFA-fatigue attacks harvest. All
  context fields are optional on the wire so an un-upgraded server still works.
- Unpairing (`PushHomeViewModel.unpairDevice()`) calls `POST
  /api/notifications/native/deregister` with the device's own credentials before clearing local
  state; the local clear (and periodic pull-worker cancellation) happens unconditionally even if
  that call fails (offline, already-removed).
- Keep app behavior aligned with project goal: paired backend-relay mail, keyword-based tab
  filtering, and two-way contact sync (`contacts/` package). A local Room database
  (`data/AppDatabase`) is the UI's read model for mail and the persistence layer for contacts.
- A push notification tap must force a full inbox resync before opening its target message. The
  Room row may have stale body HTML or `bodyMode`; showing that cached row is fine for the list, but
  opening it before the resync can render the detail screen with the wrong mode. The tap is
  consumed once: `InboxActivity` strips the extras from its Intent and ignores them on a recreate,
  or a rotation reopens the message and resets the folder.
- Avoid hardcoded secrets in committed files.
- Display names come from the vendored ky-ui config in `/brand` (refresh per `brand/README.md`).
  A string that names a product goes in `src/main/brand-strings.xml` with a `{kypost}`-style token,
  never a typed name; `BrandStrings` in `build.gradle.kts` renders it per variant, `{channel}` being
  the flavor's label suffix. Kotlin text with no Context uses `BuildConfig.BRAND_*`. `app_name`
  (full name) is the application label; `launcher_label` ("Mail") labels only `MainActivity`.
  `BrandTest` keeps old names out of resources, Kotlin literals and the store listing;
  `StaysKyTest` pins the identifiers that stay Ky (ids, contacts account, channel ids, keystore
  aliases, `kypost://`, PRODID). New encrypted mail uses `OUTER_PLACEHOLDER_SUBJECT`; anything that
  recognises it calls `isOuterPlaceholderSubject`, which also accepts the pre-rename subject.
- For user-visible behavior changes, update this file or a closer child AGENTS.md.
- Settings ends with a Support action (`settings_support`). The `play` channel (`krotriPlay`) opens `TipActivity`, which sells
  and consumes the Play Console one-time product `1offtips` and subscription product
  `monthlycoffee`; `krotriGithub`, `krotriFdroid`, and `kyFdroid` open
  `https://buymeacoffee.com/yoshiofthewire` and must not package Play Billing.
  `TipActivity` and its manifest declaration therefore belong to the `play` source set only; the
  Play manifest also carries the GMS Firebase service (`src/gms` compiles into `play` only, while
  `github` and `fdroid` are Google-free and share `src/fdroid`).
  One-time purchases are consumed so they can be repeated. Subscriptions are acknowledged,
  displayed as active instead of being offered again, and link to Google Play for management or
  cancellation. Never render purchase options until both INAPP and SUBS ownership queries succeed.
- Settings links to the brand's privacy policy (`BuildConfig.PRIVACY_URL`: `https://krotri.com/privacy.html`
  on Krotri builds, `https://busnes.app/privacy.html` on Ky builds), immediately before the final Support action.
- Contact autocomplete (docs/ContactAutocomplete.md): `ComposeActivity`'s TO/CC/BCC fields are
  `RecipientInputView`s backed by `ContactDao.search` (name/email substring match, debounced
  150ms, top 5 shown). The address-book icon on the TO row opens `AddressBookSheet`
  (`contacts/` package), a `BottomSheetDialogFragment` offering TO/CC/BCC actions per contact.
  Both surfaces share `RecipientCandidate`/`RecipientField`/matching logic in
  `contacts/RecipientMatching.kt` — extend that file, don't duplicate matching logic in either UI
  layer.
- Compose is one column on every window: `activity_compose` (bottom bar), `_rail` (440dp notlong)
  and `_wide` (600dp+) share `compose_header`, `compose_editor` and `compose_format_bar`;
  `ComposeColumn` caps it at `compose_column_max_width` (720dp) and the wide layout centres it.
  Never split header and body side by side. Header rows are label plus borderless field with one
  hairline between rows. Cc and Bcc stay folded behind the To row's chevron until asked for, and
  are forced open (chevron hidden) while either holds an address, so a reply-all, restored draft
  or prefill never hides a recipient. The format bar docks above the keyboard on phone layouts
  (the bottom bar steps aside while the IME is up) and sits under Subject on wide ones.
  `applyComposeInsets` pads by the system-bar top inset only: the action bar overlays the content
  and AppCompat already adds its height there, so `applyTopInsetWithHeader`'s extra
  `actionBarSize` is a gap (other screens still carry it). A failed custody lookup is the
  in-place `composeSendOffNotice` (warning tone, Retry), not a snackbar.
- External compose entry (`mailto:`, `ACTION_SEND`, `ACTION_SEND_MULTIPLE`) is normalized by
  `ComposeIntentParser.kt` (its own query split: `MailTo.parse` decodes before splitting on older
  releases); keep public-Intent quirks out of `ComposeActivity`. Recipients come from the mailto
  path and its `to`, `cc` and `bcc` headers, or from `EXTRA_EMAIL`, `EXTRA_CC` and `EXTRA_BCC`. Shared attachments still enter through the Activity's existing bounded
  attachment reader, which accepts only `content:` URIs from other packages' providers and
  refuses a descriptor whose `/proc/self/fd` path is under this app's data directories. An external compose request starts a new draft and must not restore an
  unrelated `ComposeDraftCache` entry left by an earlier internal compose screen. It drops that
  entry without zeroing its attachments: those arrays may belong to a compose screen still alive in
  the back stack or a send in flight, and only `ProcessState.resetAll` wipes them. Compose records the
  `ProcessState.generation()` and paired account it was opened under (kept in its saved state, the
  generation only within the same process) and finishes in `onStartUnlocked` once that session has
  ended or another account is paired, so a screen left behind across an unpair and re-pair, or
  recreated afterwards, can neither send nor delete a draft under the next account. Leaving a compose with content offers Discard / Keep
  writing, plus Save draft wherever the Save draft menu item is offered (client custody, or a
  server-held key with Sign and Encrypt off); it leaves
  only once the save succeeds. Recreating that
  screen (a rotation, `savedInstanceState` set) is the same composition: it takes its own draft
  back and adopts its send in flight (`ComposeDraftCache.takeOnOpen`). A screen that sends, saves
  or discards drops only its own cached draft (`ComposeDraftCache.clear(screen)`): another composer
  still alive behind it keeps its draft and its saves. Being unpaired (Reconnect) is not another
  account, so it does not close the screen.
  In-app launches go through `ComposeActivity.internalIntent` (the non-exported
  `InternalComposeActivity` alias); only those read the `compose_*` extras, including prefilled
  HTML. Every launch of the exported `ComposeActivity` gets public extras only, as plain text.
- Inbox freshness is success-only and folder-scoped for the visible Activity lifetime. A failed
  refresh leaves the last confirmed time intact; it must not replace it with a sticky error or let
  a late result from a previously selected folder paint the current folder. A folder switch
  clears the old rows at once and shows the loading state, then the new folder's cache.

# Work Guidance

- Choose the smallest diff that fixes root cause.
- Reuse existing classes and Android components before adding new abstractions.
- Keep background behavior explicit; document Android lifecycle limits.
- Mark intentional ceilings with `ponytail:` comments and upgrade path.

# Verification

- Release builds request full native debug-symbol extraction. Libraries supplied already stripped
  by dependencies cannot produce an uploadable native-symbol archive.
- Run unit tests for logic changes under `app/src/test/`.
- Run unit tests for push parser/mapper changes under `app/src/test/`.
- Run Android instrumentation tests when UI/manifest behavior changes under `app/src/androidTest/`.
- CI reinstalls the debug APK after instrumentation cleanup, then measures the median of three
  cold launcher starts on the API 34 Play emulator through `scripts/check-startup-time.sh`; keep
  it a coarse regression ceiling, not a device benchmark.
- `ci-play-release` and `ci-fdroid-release` (ci.yml jobs calling `.github/workflows/release-smoke.yml`)
  install `ci-release-build`'s minified release APK on an API 34 emulator and drive it with
  `scripts/release-smoke.sh` (launcher, pairing link, mailto compose, no crash). Signed with a
  per-run throwaway key; no secrets. Deliberately not an instrumented test APK: it would share the app's R8-shrunk androidx
  and Kotlin classes and crash in the test runner before reaching the app.

# Child DOX Index

- `app/src/main/` — Production Android code and resources. See [app/src/main/AGENTS.md](src/main/AGENTS.md).
- `app/src/test/` — JVM unit tests for deterministic app logic. See [app/src/test/AGENTS.md](src/test/AGENTS.md).
- `app/src/androidTest/` — Instrumented device/emulator tests. See [app/src/androidTest/AGENTS.md](src/androidTest/AGENTS.md).
