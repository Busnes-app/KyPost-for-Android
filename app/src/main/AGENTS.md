# Purpose

Owns production Android app code and resources.

# Ownership

- Code: `app/src/main/java/org/kysecurity/mail/`
- Resources: `app/src/main/res/`
- Manifest: `app/src/main/AndroidManifest.xml`

# Local Contracts

- Every QR entry point shows the shared QR camera notice before launching ZXing,
  including when permission is already granted. Only Continue may open the scanner.
  Cancel and Back leave the camera closed. Keep manual entry independent of camera access.
- Camera, autofocus and portrait hardware remain optional across all channels.
- Fonts are bundled `.ttf` files in `res/font` (Space Grotesk, IBM Plex Mono; Regular only,
  copied from the repo's `fonts/`). Never a downloadable (provider) font: while a GMS font
  query is open, a GMS restart (a module update) makes Android kill our process, composer
  and all. `SourceRulesTest.noFontComesFromAProvider` and `BundledFontsTest` hold this.
  The same goes for AppCompat's emoji2: the manifest removes `EmojiCompatInitializer` from
  androidx.startup, because it fetches Noto Color Emoji Compat from that provider. Emoji use
  the system font.
- Launcher supports `kypost://native-pair` deep links and QR pairing for native (non-Novu) push onboarding. Krotri builds (`HOSTED_SERVER` set) hide the Scan QR button and pair through Krotri Account sign-in or an approval code (owner, 14 Dec 2026); the deep link still works. The legacy `novu-pair` host (under the old `llamalabels://` scheme) and Novu relay path are removed entirely — the backend no longer serves them.
- Pairing proof material (subscriber id/hash, server URL, registration URL, pairing token, last-known device id, paired-at timestamp) is persisted in a Keystore-backed `EncryptedSharedPreferences` file (`SecurePairingStore`), not the plaintext DataStore used for history/sync.
- TLS pinning is TOFU over **the leaf certificate, and nothing else**. `NativeRegistrationClient` pins the first certificate the pairing handshake presented (`SpkiPinner.pinsForChain`). Pinning any issuer would admit every certificate that issuer signs, which for a public CA is every certificate anyone can buy — `CertificatePinner` passes when ANY chain member matches ANY configured pin. A renewal minting a new key matches nothing, so the pinned client carries `TlsPinRolloverInterceptor` (`push/TlsPinRollover.kt`, owner decision 2026-11-16, certificates renew about every 30 days): on a pin failure it fetches KyPost-Server's `GET /api/notifications/native/tls-pin` over system trust with NO credential, and replaces the pin only when the relay identity key (`TlsPin.relayIdentityKey`, Ed25519, BouncyCastle) signed `kypost-tls-pin/1\n<host>\n<pin>\n<issuedAt>` for the pinned host, the exact leaf that fetch observed, within `STATEMENT_MAX_SKEW_SECONDS`, and strictly newer than the statement that installed the current pin (`TlsPin.statementIssuedAt`, so a retired leaf's statement cannot be replayed). Pairing and first key learning authenticate a signed statement for the currently pinned leaf over a credential-free pinned request (`captureTlsPinBaseline`), then durably store its time as the replay floor. Without that baseline (`statementIssuedAt == 0`) rollover is refused; later resync retries baseline capture. Pin writes preserve the maximum floor for the same host and identity key. It saves by compare-and-swap (`SecurePairingStore.replaceTlsPin`, under the mutex `saveTlsPin` and `clearPairing` share), so an unpair or re-pair landing during the fetch is never undone; then it retries the call once (a `RolledOver` tag stops a loop). `TlsPinRollover.roll` is synchronized so one renewal costs one fetch. The key is learned only from replies under the pin or the pairing handshake (`refreshTlsPin`, `completeApproval`, `finishPairing`), never cleared by a reply that omits it nor by a new pin for the same host without one (`pinToStore`), and dropped with the pin. Without a key the call fails closed and the recovery is a fresh pairing link for the same server, whose `pin` the registration call (and its approval poll) is pinned to instead of the stored one, same host only (`PinnedOrFallbackCallFactory`, owner decision on certificate pinning); `finishPairing` then stores the new leaf and keeps the mailbox. Such a re-pin is never silent: when a same-account link's `pin` is not in the stored set (`isRepin`, `PushRepository.repinsServer`), the confirm dialog says "This server's certificate changed since you paired. Only continue if you just opened this link from your own KyPost web page." (owner decision 2026-11-04). `PushHomeViewModel.reconnectToServer`, which clears the credential and pin WITHOUT deleting the mailbox, remains for a link with no `pin`. Do not reintroduce a "rolling window" of past leaves to paper over this: a key this device has never seen cannot be learned from a connection the pin itself rejects, so the window provably never held more than the leaf already in use. A `TlsPin` with an empty set is unconstructible and `pairingHttpClient` refuses one, because `CertificatePinner` passes vacuously when no pin is configured for a host. Installs predating the leaf-only rule hold a whole-chain set; `PushSyncCoordinator.refreshTlsPin` replaces it with the observed leaf on the next successful registration, exactly once. The capture is persisted BEFORE the pairing it protects (`attemptPairing`), mirroring `saveTlsPin`'s own marker-then-pin-then-cache order: a pin with no pairing is inert, while a pairing with no pin reads as `NeverPaired` and spends every credentialed call in the unpinned TOFU window until some later resync repairs it.
- TLS policy lives in `basePairingClient` (`PairingAuthHeaders.kt`), the only place a client is
  built (`SourceRulesTest.everyNetworkClientIsBuiltInOnePlace`): `ConnectionSpec.RESTRICTED_TLS`
  and `security/StrongTls`'s trust manager, which runs the platform check (trust, network
  security config) and then requires RSA >= 2048 / EC >= 256 on every certificate of the
  platform-built path, anchor included, and SHA-2 signatures below the anchor. Its public
  `checkServerTrusted(chain, authType, host): List` is what OkHttp's Android chain cleaner
  reflects on through `X509TrustManagerExtensions`; renaming it silently moves pin checks to the
  basic cleaner. Never install it process-wide.
- A pinned client pins exactly the host it was built for; `CertificatePinner` passes every other host vacuously. So `PinnedCallFactoryProvider` hands back the `TlsPin` TOGETHER with the client, re-reading the pin INSIDE its lock, and `PinnedOrFallbackCallFactory` refuses any request whose host is not the pinned one. Every URL this app builds is same-origin with the pinned relay (`sameOrigin`, `resolvePullEndpoint`), so a mismatch means a re-pair landed under an in-flight call — refusing is the only answer that does not put device credentials on plain system trust. Never return a bare `Call.Factory` from the provider: it is the pairing of pin and client that makes the check possible.
- Recovering a credential is NOT unpairing. `PushRepository.resetPairingCredential` drops the pairing proof and TLS pin while keeping mail, contacts and keys; `clearPairing`/`unpairDevice` stay the destructive pair, for a deliberate unpair and for `attemptPairing`'s account-replacement branch. A rotated certificate or a stranded device secret must route to the former — "Reconnect to server" on the pairing screen — never the latter. Because it keeps the data, it must also record whose: `SecurePairingStore.clearPairing(rememberForReconnect = true)` writes a `ReconnectExpectation` in the SAME commit that removes the pairing. `savePairing` spends it, the destructive clear drops it, and a second reconnect with no pairing left to name leaves the first one standing.
- Registration and pull are each serialized by a coordinator-owned `Mutex` (`PushSyncCoordinator.registrationGate`, `PullSyncCoordinator.pullGate`), and the current pairing is read INSIDE the lock. Both are entered from several places at once — Firebase token rotation, UnifiedPush endpoint changes, foreground resync, the pairing screen, `PullWorker` — and both have read-then-write state that overlapping runs corrupt: every registration invalidates the previous `deviceSecret`, so a late reply persisting over a newer one strands the install; the pull cursor is read at the start and advanced at the end, so two runs notify the same batch twice. `NonCancellable` does not help with either — it guards a persist against cancellation, not against a competitor. Unpair (`PushHomeViewModel.unpairDevice`) runs inside `PushSyncCoordinator.withRegistrationsHeld` and `NonCancellable`: a resync in flight finishes first and the unpair then revokes the secret it minted, and leaving the screen cannot stop it halfway. A resync reads `pairingForAuthenticatedCall()`, never the state flow's pairing, which carries no secret while the credential PIN gate is on.
- A UnifiedPush endpoint and its WebPush keys (`push_state_secure`) mean "the distributor gave us this", not "the server has it" — `transport` says what is registered. `onNewEndpoint` stores them on arrival, paired or not, AFTER the unfinished-wipe guard. It captures `ProcessState.generation()` in the callback, and `PushRepository.storeUnifiedPushEndpoint` checks it INSIDE the store's synchronized edit, so a callback released after an unpair or wipe stores nothing. Revocations (`onUnregistered`, the gms `onRegistrationFailed`) capture it the same way and clear through the same checked write (`forgetUnifiedPushEndpoint(generation)`); a stale one clears nothing and skips its error update and FCM fallback, because the coordinator's queue outlives a graph invalidation. Every UnifiedPush callback goes through `PushSyncCoordinator.enqueueUnifiedPush`, one FIFO queue fed synchronously from the callback, so a revocation can never be overtaken by the endpoint it revokes. The store-on-arrival exists because the fdroid build has no other credential, and the distributor usually answers before pairing, so the pairing screen offers the UnifiedPush choice before a device is paired. `attemptPairing` and `resyncActiveTransport` prefer a stored endpoint on every flavor, choosing inside `registrationGate`. It is dropped by a successful non-UnifiedPush registration, by `onUnregistered` and the gms `onRegistrationFailed` (`forgetUnifiedPushEndpoint`, under the gate), by `clearPairing`, and by the wipe (see the DataStore rule below). `resetPairingCredential` keeps it: the distributor is still registered and re-pairing needs it. `UnifiedPushEndpointTest` pins this.
- A preferences DataStore is never removed by deleting its file alone. DataStore 1.1 keeps serving its in-memory cache for a file deleted underneath it, and a later edit re-reads the empty file, sees no change, and never refreshes that cache. An unpair goes on in the same process, so the old values stayed readable. Every deletion goes through `clearAndDelete` (`DataStoreFiles.kt`), which clears through DataStore and then deletes the file. Every store therefore has a `ReplaceFileCorruptionHandler`: without one, a malformed file throws on the clear and is never deleted, so the wipe fails on every retry. The wipe clears each store independently. That covers the wipe's `datastores` step (all three stores), the unpair purge (`mail_sync_state`, `contacts_state`) and `deletePlaintextMetadataStores`. A new DataStore must be added to `SecurityWipe`'s `dataStores`. `WipeResurrectionTest` and `AccountPurgeDataStoreTest` pin this.
- Whether a pairing is an account replacement is `isAccountReplacement(incoming, currentPairing, reconnectExpectation)`, never "is there a pairing right now". A reconnect leaves account-scoped data with no pairing, so the pairing alone under-reports; the marker is the second input. `attemptPairing` purges on it and `PushPairingActivity` picks the replace-warning dialog from the same answer (`PushRepository.replacesAnotherAccount`), so the warning cannot disagree with what happens. No pairing and no marker is a first-ever pairing: it must purge nothing.
- Account replacement is staged: `attemptPairing` registers FIRST and only then purges the account being replaced. Nothing may be destroyed before the replacement is proven, or an offline scan of a valid QR silently unpairs a working account. `clearPairing` returns the stores that survived the purge; a non-empty result during replacement refuses the new account and escalates to `SecurityWipe.wipeAndResetApp`, because no table carries a subscriber column and survivors are readable by whoever pairs next. Never let a purge failure become a log line. `clearPairing` itself records the owed wipe (`SecurityWipe.markOwed`) before it drops the pairing, so a caller that ignores the result, or a process that dies before it escalates, cannot let the next account pair over what was left. **Before anything is destroyed, the unpair is written into the file the pairing is in** (`SecurePairingStore.markLeaving`). If that fails, nothing is removed, here or on the server (`UnpairOutcome.NotStarted`; a replacement or a wipe treats it as residue). From then on `readPairing` answers null, so a stop, or a removal that never reached the disk, can't bring back a pairing whose key is gone. `KyPostApp` runs `PushRepository.finishLeaving` before any screen opens, keeping the contacts if the person chose that, and `wipeOwed` is also true until it is through. Check the result of every `commit()` that removes a pairing. Before that purge the replaced account's device is deregistered with its own credentials (best effort, `deregisterReplaced`): its row held this installation's push token, so its mail and MFA prompts kept arriving under the new account. In any case `cutReplacedTransport` ends that token or endpoint and the new account registers another one. A link for a server other than the pinned one is not offered as a replacement: the leaf pin refuses every other host, so the pairing screen says to Unpair first. The one intended survivor is contacts (owner decision Q2): a replacement purges with `keepContacts = true`, and Remove Pairing does unless "Also remove this device's contacts" is ticked (the dialog warns with the count of unsynced contact changes and offers Sync now). Kept are the contacts, groups, contact outbox and import record; the sync cursor, recipient pins, device-contact links and the KyPost rows and account in the phone's address book go as before. `ContactsOwnerStore` (in `SecurePairingStore`, not cleared by an unpair that keeps contacts) names the account they belong to, recorded from the contact-sync cursor row for installs that synced before it existed. `ContactSyncRepository` checks it before any request (`contactsAccountCheck`): another account's contacts, or contacts made while unpaired, send and pull nothing (`ContactSyncOutcome.AwaitingAccountChoice`) until `KeptContactsPrompt` ("Bring your N contacts into <server>?", carrying the Play upload disclosure) is answered after pairing or on opening Contacts. Bring them re-queues every contact as a create without the old account's group ids, photo refs or pending changes; Remove them clears them. An answer applies only to the account the question named and only while the question is still open (`KeptContactsQuestion`). Both reset the cursor. Bring records optional `omitUnusableKey:true` with each pending create carrying a nonempty key (including whitespace): the relay's existing validator omits only rejected keys while importing the contact. The flag survives restarts/lost replies and coalesced non-key edits, but a changed or in-person-confirmed key ends that permission. Ordinary queueCreate/queueUpdate clear incoming flags, and synced contact rows never persist it. Generic errors never remove a key or acknowledge a refused change; older relays keep the change queued. `KeptContactKeyReplayTest` covers the real Room/outbox lifecycle; relay `docs/API.md` owns the optional wire behavior. Everything else still escalates as above.
- `attemptPairing` refuses a new pairing while a security wipe is owed its resume (`SecurityWipe.wipeInterrupted`), returning `NativeRegistrationResult.Error(wipeOwed = true)` before anything is registered or persisted; the pairing screen shows `push_pairing_blocked_wipe` ("Restart KyPost to finish erasing this device"). An interrupted wipe is resumed at the next cold start (`enforceTripwire`) and erases whatever is paired, so a pairing accepted in that window would read as paired and then silently unpair on relaunch. The check is an injected `wipeOwed: () -> Boolean` so the coordinator stays Context-free and the refusal is unit-tested (`PushSyncCoordinatorOrderingTest.aPairingIsRefusedWhileAWipeIsOwed`). The same holds for an unfinished unpair, and for the hosted sign-in, which saves its pairing without `attemptPairing`: both ask `PushRepository.eraseUnfinished`.
- An account that is gone must not be delivered to this phone. So the phone cuts its own route: UnifiedPush by unregistering (local; the library drops what comes for an unknown registration), Firebase by deleting the token (needs the network; the installation id delivers nothing and doesn't count). The server's word alone isn't enough: Firebase or the distributor may have a push queued. **Whose an arriving push is gets decided in one place, `pushVerdict` (`push/PushVerdict.kt`), as TAKE, PULL or DROP; a new way or a new state is a new input there and a new row in `PushVerdictTest`, never a check somewhere else.** A push by Firebase names the device ID of the pairing it is for (`DEVICE_FIELD`): another one's is dropped, and a device ID never goes along to another account, so a scanned code carries none (`NativePairingDeepLinkParserTest`). A server that is older names none. On a phone that has only ever had this account its pushes are taken; once a pairing has left the phone (`SecurityWipe.accountLeft`, written before anything of it goes, kept for good, by a wipe too) such a push proves nothing: none of it is used and `PullScheduler.pullNow` asks the paired account's own server at once, which queues every notification before it sends it. The same for whatever comes by a route that is owed. An ask shows nothing by itself; a burst makes one pull at a time with `ASK_PAUSE_MS` between, and a pull that has begun is never stopped halfway. It is expedited work, so it runs while the phone sleeps, and it waits for a network when there is none. A UnifiedPush message names none either, but one to a registration that is gone can't be decrypted. So a replacement always cuts the route (`cutReplacedTransport`) and registers the new account again: a new Firebase token, or a new UnifiedPush endpoint, which is asked for only after the purge (the purge ends the session that `onNewEndpoint` belongs to). A route that can't be cut is written into `SecurityWipe.transportsOwed`, whoever was told and whatever transport was confirmed last (Google may hold a push from before), in the wipe's own file so that it outlives both preference sweeps, before the pairing goes; if that can't be saved, the unpair stays unfinished. The account's data goes at once either way. **An owed route refuses nobody**: a phone whose Play services are switched off, or on a network that blocks Google, may never reach Firebase again, and what comes by the route isn't used. Cutting it is tried before each pairing. **Whether this phone may be registered now is asked in one place, `PushSyncCoordinator.registrationRefusal`** (inside `registrationGate`; `mayRegister` for the hosted sign-in, before its code is spent); the only reason against it is an erase or unpair that isn't finished, which a restart ends. An account that is paired already is registered through `registerPairedAccount`, which asks first and fetches the token after that, because cutting an old route deletes this phone's own token too. `KyPostApp` calls it at each start while a route is owed, after the first screen may open: `finishLeaving` only writes the routes down. Every path that removes a pairing deals with the routes: `clearPairing` itself cuts or owes them, unless its caller says `routesDealtWith` (the wipe and the replacement, which do it first). While a replacement registers and purges, `PushSyncCoordinator.replacing` is set and no push is taken: it could be the new account's, and would be stored under the old one. Between the approval on the web and the next poll only the named device ID tells them apart. Retry only the owed route: the UnifiedPush endpoint may already be the next account's. A replaced account's UnifiedPush endpoint goes whatever transport was confirmed last. Both push services hand every message to `PushReceiver.receive`, which takes the session's generation, asks `PushSyncCoordinator.replacing` and `PushRepository.pushVerdict`, before the heartbeat, and gives the generation to everything it stores or shows; a pulled message is shown through `PushReceiver.show` too. Every notification is posted inside `ProcessState.whileCurrent`, so its session can't end between the check and the post: taking one back later doesn't take it back from a notification listener or Android's history. Nothing slow goes in there. Run every Firebase teardown through `ChannelTeardown`, which bounds it. `PushVerdictTest`, `OldAccountPushTest` (`everyPushInEveryState` reaches each state for real), `HostedSignInOldAccountTest` and `UnpairEveryStepTest.whileOldPushesCannotBeStopped` pin this.
- **A wipe ends in Android's own reset of the app** (`security/PhoneReset.clear`, `ActivityManager.clearApplicationUserData`): it ends the process and deletes this app's files, Keystore keys, jobs, notifications and permissions, so nothing that still runs here can write them again. Never add cleaning that keeps a living process going after a wipe. Order in `SecurityWipe.resetPhone`: the mark with its `EraseReason` in one commit; every screen closes behind `EraseActivity`, which opens no store and no graph (none opens in the background); then what lies outside the reset: the phone's address book, saved attachments and the UnifiedPush registration, 2 s each; then the master key of the encrypted stores; then the server and the Firebase token, 3 s; then the reset. No step can stop a later one. The mark is among the deleted files, so a stop anywhere leaves it and the next start begins again. After three starts that did not get through, or when Android refuses, `runWipe` erases by hand: our own files and keys first, then the address book and Downloads with the same limits, because a call that got stuck may hold their lock. Then the screen is read, then the mark goes, then the process ends (`PhoneReset.endProcess`); mail work stays stopped throughout, and only a wipe without a failed step destroys the app lock's tripwire. If that fails too, the screen says so, and after three times `LockedActivity` points to App info. The reset doesn't touch `AccountManager`: a contacts account that could not be removed carries its own mark (`DeviceContactAccountManager.oweRemoval`), which the next start settles. The screen stands about 4 s; for a saved attachment that is left it waits for a tap, 60 s at most, because nothing on the phone can say it later. Lost with the reset, on purpose: every setting, and what `transportsOwed` and `accountLeft` knew, so a late push of an older self-hosted server, which names no device, is taken if another account is here by then. `scripts/ci-erase.sh` with `EraseFromOutsideTest` ends the process at every step and looks from outside; all other device tests run with `KyPostTestRunner`, where Android refuses the reset and the process goes on.
- **While a wipe is owed, nothing but the wipe runs.** Background work (workers, push services, the attachment provider) calls `SecurityWipe.awaitOpen` before it touches a graph: it waits for `startupVerdict` and returns at once when a wipe is owed (`SourceRulesTest` lists the entry points). Every screen gives way to `EraseActivity`, which goes on with it (`LockedActivity.blocksOnUnfinishedWipe`; `UnlockActivity` and `MfaApprovalActivity` ask for themselves), and `KyPostApp` builds no graph. The phone's address book is written only through `contacts/device/PhoneBook.write`, which takes turns with the wipe and refuses once the session of the request ended: take the session when the user asks, not when the work begins.
- A PIN change is staged, not swapped in place. The verifier (`app_lock_secure`) and the wrapped device secret (`push_pairing_secure`) are different preference files, so no single `commit()` covers both. `SecuritySettingsActivity.changePin` writes the new wrapping via `SecurePairingStore.stagePendingSecret` **before** `setPin`, `resolveDeviceSecret` tries the live wrapping then the staged one, and the following `savePairing` promotes and clears the staged copy. Without staging, a process death between the two files sealed the secret under a key no surviving PIN derived, `needsCredentialRewrap()` could not see it (it answers a scheme-version question only — `deviceSecretIsStranded` is the one that detects this), and the relay's eventual 409 read to the user as "re-pair this device". Both of its key derivations go through `CredentialCipher.deriveKeysOrNull` and abort the change on null: an unreadable Keystore pepper is not a wrong PIN, and letting `PepperUnavailableException` out killed the process mid-protocol. Both abort points sit ahead of `setPin`, so there is nothing staged to roll back. When `stagePendingSecret` or `setPin` did not reach the disk the change stops there (`saveOrUndo`; `SaveResult.UNCERTAIN` means the undo failed too, and the message then says to try the new PIN): a PIN that exists only in memory is gone after a restart, and the re-wrap that follows would leave the old one no copy to read. A staged copy left behind by a failed `setPin` is reclaimed by the next wrapped write. Every write to these two files goes through `saveOrUndo`, `commitOrUndo`, `commitInTurn` or `applyInTurn`, which share one lock: a write between a failed commit and its undo would save what failed. `enableLock` and the setters return false when the change is not on disk, and Security settings shows the stored value then, never more protection than there is. `SourceRulesTest.credentialDerivationsHandleAnUnavailableKeystore` keeps raw `deriveKeys` out of every caller but `AppLockManager`.
- The biometric unlock blob exists only while the user's biometric setting is on. `AppLockManager` seals on PIN entry only then, and a PIN unlock with it off destroys any blob (older builds sealed unconditionally). Switching it off goes through `AppLockManager.disableBiometric`, which destroys under the PIN gate so a racing unlock cannot re-seal; switching it on goes through `enableBiometric`, a throttled PIN check that seals with that PIN. Every biometric unlock, `UnlockActivity` and `MfaApprovalActivity` alike, reads the blob through `AppLockManager.biometricUnlockOnOffer`, which answers null while the setting is off; never call `BiometricUnlockVault.prepareUnlock` directly.
- A Security setting that weakens protection applies only after the same throttled PIN check that disabling the lock uses: a longer grace window, more wrong PINs before the wipe or no wipe, Hostile Location Protection off, Refuse legacy encryption off, biometric unlock on (`SecuritySettingsActivity.confirmWithPinIf`, `AppLockManager.enableBiometric`). A strengthening change applies at once. Whether a PIN is needed is decided from the stored lock (`AppLockStore.isLockEnabled`), never the lock switch, which reads off before its own PIN check resolves; every control is disabled while any PIN check is pending and re-rendered from the stored lock afterwards (`holdingControls`). `SecuritySettingsPinConfirmTest` covers each path, including a held disable-lock check.
- `PinPolicy` alone decides PIN length. A field that caps input sets
  `InputFilter.LengthFilter(PinPolicy.MAX_LENGTH)` in code; layouts never set `maxLength` on a
  `numberPassword` field (`PinLayoutLengthTest`).
- `AppLockStore.putCredentialSaltIfAbsent` is compare-and-set under a companion-scoped lock and never overwrites. It replaced a `check()` that threw `IllegalStateException` through `AppLockManager`'s PIN paths, which catch only `PepperUnavailableException`.
- Saving an attachment to Downloads is `security/AttachmentDownloads.kt`'s `saveAttachmentToDownloads`, not the detail Activity. Pass the raw sender name and MIME type: the sink resolves the safe type from both before sanitising the display name. The row is recorded in `DownloadedAttachmentLedger` BEFORE the first byte (it is the only handle a later wipe has on decrypted mail outside the sandbox) and is created `IS_PENDING = 1`, published only once the write completes; any failure deletes the row and KEEPS the ledger entry, since a row the delete could not remove must stay findable by the wipe. A decrypted-part save uses `OwnedAttachmentSave`: confirmation admits at most one owned snapshot before the executor hop; lock/destroy wipes a queued snapshot and makes its stale runnable refuse the write, while an already-started write keeps coherent ownership; completion or scheduling rejection wipes the remaining snapshot.
- `EphemeralAttachmentProvider.openFile` peeks rather than consumes: viewers that probe before reading open the same URI twice, and consuming on the first open made the attachment unreopenable. The TTL sweep is the single owner of pending bytes — the writer does not zero on completion, because that races a second reader streaming the same array. Every mutation of the pending map shares one monitor so the size budget is computed against a map nothing is concurrently draining. `PendingAttachment` sanitises `displayName` through `safeFileName` in its own constructor: the sender's Content-Disposition filename is served to the chooser as `OpenableColumns.DISPLAY_NAME`, so it gets the same treatment as the Downloads sink's name, at the sink rather than at each caller.
- `NativePairingDeepLinkParser` emits an already-resolved `registrationUrl`; it is never blank. A blank one is meaningless downstream (`readPairing` reads it as "no pairing at all", `register` rejects it), so resolution happens once at the parse boundary. `PushSyncCoordinator.syncAndPersist` still re-derives it for *stored* pairings — a different concern, guarding host divergence written by older builds.
- FCM token sync goes through the backend's native registration endpoint (`reg` from the pairing QR, or derived as `{srv}/api/notifications/native/register`) — there is no user-editable Server URL setting; `srv` is a required QR field and is always sourced from the QR.
- A resync of a paired device (FCM rotation, UnifiedPush endpoint change, Switch transport, Resync token) goes to `POST {srv}/api/notifications/native/refresh` with the device headers and register's `deviceToken`/`transport`/`p256dh`/`auth`, no pairing token (owner decision Q1): the pairing token is single-use and lives 90 s, so register refuses every later resync. Refresh does not mint a secret; success keeps the stored secret and delivery mode and updates transport and sync time. Only a 404 (a server without the route) falls back to register; a 401 means the device was removed and asks for a new pairing code. `NativeRegistrationClient.refresh`, `PushRefreshTest`.
- Device approval (KyPost-Server #516, `docs/device-approval.md` there): register may answer 202 pending. `NativeRegistrationClient` returns `NativeRegistrationResult.Pending` (code, expiry, same-origin `statusEndpoint` via `resolvePairingStatusEndpoint`, the 202's TOFU leaf, and the pairing and credential it registered with). `attemptPairing` stores and purges NOTHING for it; the pending secret lives only in that object. `PushSyncCoordinator.awaitApproval` polls `pairing-status` (pinned to the 202's leaf via `LinkPin` while nothing is stored) at the server's interval, doubling to 30 s after a failed check and honouring `Retry-After`, until 200, 410 or `expiresAt`; 200 runs the same `finishPairing` a 200 from register does, using the approved response's `deviceId`. Its `finally` wipes the secret, so cancel, 410 and expiry leave nothing behind. An approval seen while the app is locked (no PIN-derived key) is held until unlock, with no expiry bound: the server row is already approved and needs no further call. Cancel, a newer link, Unpair and a session reset still end it. The wait's outcome is held in `ApprovalWait.result` (single-use, `takeResult`; cleared by cancel and by the session reset), and the pairing screen that is started reports it (`PushHomeViewModel.reportApprovalResults`, collected inside `repeatOnLifecycle(STARTED)` and taken only by a screen that is not finishing or being redirected to unlock): a denial, expiry or wipe-owed outcome reaches the next pairing screen and a success still triggers `AppLockOffer`. A success starts the first pull at once. A lock that returns before the approval is stored sends the wait back to waiting for unlock. `PushPairingActivity` swaps the whole screen for the waiting card while `PushHomeUiState.pendingApproval` is set. The poll runs in `KyPostApp.appScope` and is held by the process-scoped `ApprovalWait`, not the ViewModel: the user approves in a browser, and coming back past the app lock finishes the pairing screen, so the next screen shows the same card and its Cancel. Cancel, a newer confirmed pairing link, Unpair and a session reset (`ProcessState`) cancel it, except the reset the wait itself runs: an approved account replacement purges inside `finishPairing`, and `ApprovalWait` marks its own threads so that reset leaves it to report. A link's `pin` re-pins the pinned server only for the same account: `attemptPairing` drops it for an account replacement while a pin is stored. `DeviceApprovalTest` and `PairingApprovalScreenTest` cover it.
- A device is marked paired only after the native register call returns success (`ok:true`/`synced:true`); a QR scan alone does not pair the device. `503` from the registration endpoint means the backend is missing `PAIRING_SECRET` (a persistent misconfiguration) and is not retried.
- A UnifiedPush message is KyPost-Server's `{"title","body","data":{…}}`; `unifiedPushData` takes the `data`, which is what Firebase hands on, or the fields alone (`UnifiedPushDataTest` holds the server's exact messages).
- The server's test button (`POST /api/notifications/test`) sends no type, only `data.url` = `/config?tab=notifications`; `IncomingPushRouter.isTest` knows it by that. `PushNotificationDispatcher.showTest` shows fixed words, never the message's own. It counts as a push received and isn't written to the history. The server queues it for pull as well, so in push mode a pulled test is shown only if no push was received since it was made and it is younger than `PUSH_QUIET_THRESHOLD_MS` (`PullHeartbeatTest`).
- Incoming FCM payload parser contract keys are `messageId`, `senderName`, `emailSubject`, `deviceId` (the pairing it is for; `pushVerdict` checks it, for mail and sign-in requests alike), and `keywords`/`Keywords` (either casing is accepted — the server sends the capitalised one, everything else is camelCase).
- Both delivery paths bound relay-supplied strings in ONE place, `PushPayloadParser.sanitize` (messageId 256, sender/subject 512, 32 keywords): `parse` for push, `PullNotification.toPushPayload` for pull. The relay picks a device's `deliveryMode`, so a pull path that skipped those bounds made them optional — and `push_state_secure` re-serialises its whole history on every append, so oversized strings there are an OOM the app hits before it can delete them. A new delivery path must call `sanitize`; `PullNotificationTest` asserts the two paths agree.
- Pull is also the push-mode heartbeat (`PullSyncCoordinator`, server issue #137 option 1). The server queues every notification in both delivery modes and never flips the mode itself, so a device on a dead relay recovers only by polling. `PullWorker` is armed whenever the device is paired (15-minute floor, both modes) and `pullOnce()` decides: PULL mode always polls; PUSH mode polls at once after a push that could not be used (`evenIfHealthy`), and otherwise only once no push has arrived for `PUSH_QUIET_THRESHOLD_MS` (3 h, a constant), counted from `lastPushReceivedAtEpochMs`, which `PushReceiver` stamps on every push that is used, or from the last registration when no push has ever arrived. A PUSH answer from the pull endpoint is NOT "stop polling". Pulled entries take the same MFA-first decision as pushed ones (`IncomingPushRouter.route(PullNotification, now)`), and a pulled mail is only alerted when `appendPayload` reports it new, so a message push already delivered is not shown twice. A heartbeat's cursor can be months stale and history holds 30 rows, so a heartbeat drops entries older than twice the threshold while still advancing the cursor past them. `PullHeartbeatTest` pins all of this. A pull captures `ProcessState.generation()` before reading the pairing and drops a reply whose session ended: no delivery-mode, history, notification, cursor or sync-state write. Unpair cancels notifications again after its purge.
- MFA push 2FA: an incoming FCM data payload with `type: "mfa_challenge"` and `challengeId` is parsed by `MfaChallengePayloadParser` (distinct from the mail payload parser) and shown via a separate high-importance notification channel (`PushNotificationDispatcher.showMfaChallenge`). The notification carries **no Approve/Deny actions and no challenge detail** — it is tap-to-open only. Notification actions fire from the lock screen with no authentication, which let anyone holding the powered-on device approve a sign-in and bypassed the PIN/biometric/lockout/wipe apparatus entirely; the `MfaResponseReceiver` that backed them has been deleted. The decision happens only in `MfaApprovalActivity`, which re-authenticates via `BiometricPrompt` (`BIOMETRIC_STRONG or DEVICE_CREDENTIAL`) and re-checks `MfaChallengeTracker.isPending` before either button does anything. An answer belongs to the session its request was opened in (`ProcessState.generation()`): once the account is gone, `MfaResponder` sends nothing and the screen closes. `MfaResponder.respond` POSTs to `{serverUrl}/api/mfa/push/respond` via `MfaResponseClient` using the same device-id/secret pairing credential as native register/pull. `MfaChallengeTracker` is SharedPreferences-backed, not in-memory: FCM delivers to short-lived processes, so an in-memory record was usually gone before the user tapped. Each challenge gets its own notification id — coalescing distinct challenges onto one id meant answering either cancelled both.
- Push notifications are shown via Android notification channel and copied into in-app history preview. While `AppLockManager.locked` is true, title/text are replaced with a generic string and visibility is `VISIBILITY_SECRET`; while Hostile Location Protection is on, history is held in memory only and never written to disk.
- **No server answer deletes local state on its own.** `push/AccountAccess` is the only judge of the device credential. It is an interceptor on every client that carries it (`PinnedCallFactoryProvider`, `unpinnedPairingClient`), so a client or screen may report a refusal but never acts on it. A plain 401 or 403, a 5xx, a timeout and an unreadable answer change nothing by themselves. A **hosted** account (`isHostedMail`) must be confirmed by the server after each restart of the phone and once in 24 hours (`OUTAGE_LIMIT_MS`), or access pauses; a self-hosted one never pauses for this. Reading `AccountAccess.isPaused` checks that on the phone's own running clock (`PhoneTime`: the same boot count and `elapsedRealtime`; the wall clock never decides, and an account without a saved confirmation is not confirmed), so every screen checks it before it draws and no request has to fail first; read `isPaused`, not `state`, before showing anything. Only a `recheck()` answer whose body its probe recognises counts as a confirmation; an ordinary 200 merely asks for one, at most every 5 minutes, and `PullWorker` asks after an hour on an unused phone. `session_expired` and `403 org_not_active` pause at once and are never a reason to delete. `device_revoked` pauses at once, and only `recheck()` may end the account: both of its endpoints must answer `device_revoked` to fresh requests for the credential still stored. Then `PushGraph.endRevokedAccount` runs the whole wipe (the phone may be lost), after `SecurityWipe.beginRemoval` has written that it is owed, and why, in ONE commit; if that fails nothing is deleted and access stays paused. `RemovedAccountCover` closes the screens that were open, and at the next start those Android restores. `KyPostApp` calls `recheckOnReturn` at the start, after an unlock and on every return, for self-hosted accounts at most every 15 minutes while all is well: with push on nothing else may ask for hours. With the app lock's credential gate the background has no credentials, so it is asked after the next unlock. Any other 401 from the shared address book asks for a new sign-in and keeps the wrapped key. A pause deletes nothing: it refuses requests except registration, sign-in and MFA approval, covers every screen with `PausedActivity` (not finishing it, so a draft survives), withdraws posted mail and drops the unlocked PGP key from memory. After a return to the app with a hosted confirmation older than 5 minutes, `LockedActivity` hides the content and its open dialogs and menus (windows of their own, `hideDialogs`) until `recheckOnReturn` has an answer of any kind, at most 3 seconds (`AccountAccess.awaitsReturn`), so a phone without a connection still shows its mail. A push during an overdue confirmation posts the content-free row; during any other pause it posts nothing. The state lives in `SecurePairingStore.access`; a pause that cannot be saved deletes `ACCESS_OPEN_FILE`, so the next start is paused until the server answers. An account of an older version, which has no such mark, opens only once the mark is on disk. Only a clear answer from both routes lifts a pause the server reported (the settings route's plain 401 of an older server counts, a missing route does not). `AccountAccess` saves through `saveAccessOfAccount`, so a pause worked out just before the account went is dropped. Reconnect keeps it, a new credential (`accessConfirmed`) or a destructive clear ends it. A credential counts only once it is on disk: `SecurePairingStore.savePairing` throws `PairingNotSavedException` otherwise and puts the old values back in memory, so the pause goes on and nothing is deleted. A new screen is covered by default; set `openWhilePaused` only on one that shows no mail and leads out of the pause. `AccountAccessTest`, `PausedAccessTest`, `RevokedAccountTest`, `RemovedAccountScreensTest` and `SourceRulesTest.accountDataIsDeletedOnlyFromTheKnownPlaces` pin this.
- **A sync answer must be complete before it may remove anything.** `RelayMailSource.fetchInbox` needs `tabs`, `byTab`, `cursor`, `delta` and `removed` and an id on every row; `ContactSyncPullResponseDto.isComplete` and `GroupsSyncClient` do the same for contacts and groups. A missing field is a failed refresh, never an empty list. A listing with neither cursor nor delta is an account without a mailbox (`NotConfigured`). A contact snapshot at cursor 0, or a hosted reply with no book on a first sync, is refused while synced contacts are held here.
- Every screen except `UnlockActivity` and `MfaApprovalActivity` extends `security.LockedActivity`, which redirects to the unlock screen in `onStart` (and `finish()`es, so nothing is left underneath to reveal with Back) and applies `FLAG_SECURE`. Do not extend `AppCompatActivity` directly for a new screen. Both exceptions gate on `SecurityWipe.startupVerdict` themselves, and a gate that returns from `onCreate` without `finish()` still starts and resumes the activity — so each carries a stand-down flag (`redirectedToUnlock`, `awaitingStartupVerdict`) that every other lifecycle callback touching a `lateinit` view must honour. `MfaApprovalActivity` reads the app-lock store through `readUnlessLockStoreUnavailable`: a store that will not open (`EncryptedStoreUnavailableException`) gets `LockedActivity`'s blocking dialog and no approval, never a crash.
- A dialog is a separate window and does not inherit the Activity's `FLAG_SECURE`. Show every
  `AlertDialog` with `.create().showSecurely()`; `SourceRulesTest.alertDialogBuildersAreShownSecurely`
  refuses a builder chain ending in `.show()`.
- The startup notices (credential reset, stranded downloads) are one-shot **per process**: the latch is spent when the dialog is built, and the pref behind it is cleared only by the user tapping OK. They are therefore claimed through `claimNotice` *after* the unlock redirect, and never by a screen that is going away — `MainActivity` sets `showsStartupNotices = false` because it routes on and finishes. A screen that finishes itself must do the same, or the notice (including "your cached mail is gone") dies unseen for the rest of the process. `StartupNoticeLatchTest` covers the gate.
- Android 13+ notification runtime permission is requested from launcher UI.
- Predictive back is on (`enableOnBackInvokedCallback`). Intercept Back only through
  `onBackPressedDispatcher`; an `onBackPressed` override or a `KEYCODE_BACK` handler is never
  called under it.
- `signon/` is KyIdentity sign-in through KyAuth's AccountManager account. Details:
  - `AuthenticatorPin`: `decide` / `decideWithAccounts` are the pure halves. The button and the activity require exactly one authenticator of type `org.kysecurity.identity`, package `org.kysecurity.authenticator`, one signer, and every certificate in KyAuth's signing history within the pinned SHA-256 set (`containsAll`; fail closed). The sign-in button also requires at least one configured `org.kysecurity.identity` account (`hasConfiguredAccount`), so the button is hidden when KyAuth is absent or unconfigured (never a gate). Trade-off: a rotation makes KyAuth untrusted until KyPost pins the new certificate too. Production pins include the GitHub release key and the Play App Signing keys (including v3.2 rotation), matching KyIdentity's `DefaultKyAuthCertSHA256`; keep both consumers aligned when a supported signer changes. The manifest `<queries>` entry lets KyPost read KyAuth's certificate. Only debug builds honour Gradle property `kypostDebugKyAuthCert` (64 lowercase hex, validated at configuration time) as one extra digest, for a debug-signed KyAuth.
- Krotri (`play`) unpaired pairing (`push/ReviewPairing.kt`, `demo/DemoMode.kt`):
  - `PushPairingActivity` shows **Sign in with Krotri Account** (`https://mail.krotri.app/api/auth/oidc/login` in browser), **Enter pairing code** (`ManualPairingRouter` + `ReviewPairingClient`), **Try demo**, and optional **Sign in with Krotri Auth** (only when `AuthenticatorPin.hasConfiguredAccount` is true). No server-address input or display is shown before pairing on Krotri builds.
  - `ReviewPairing`: `KR-` codes with 20+ Crockford base32 symbols (100+ bits) are posted only to the compiled-in `BuildConfig.REVIEW_PAIR_URL` (`https://id.demo.krotri.app/review/pair`, empty on `github`/`fdroid`), and the returned `deepLink` plus top-level `origin` must both resolve to `BuildConfig.REVIEW_APP_ORIGIN` (`https://mail.demo.krotri.app`) before delivering the outcome via observable process-scoped `ReviewExchangeState` into `confirmAndApplyPairing`. Malformed `KR-` codes fail closed locally; normal codes are refused if they point at the demo origin.
  - `DemoMode`: offline, in-memory Room (`Room.inMemoryDatabaseBuilder`) + `DemoMailSource`, seeded with sample mail/folders/contacts/scheduled messages and reset on `ProcessState.resetAll`. Makes zero network calls and writes no files, preferences, or accounts; `SettingsActivity` exposes **Exit demo**.
  - `KyIdentitySignOnClient` is pure JVM (no Android imports, never logs the ID token): `GET /api/auth/sso-config`, then `POST /api/auth/native/signon {idToken, proofKey, proof}`, answered like `review-pairing`. Token binding (`kypost-signon-pop/1`, owner decision 2026-11-16, unconditional on the relay): `SignOnProof` (pure, golden vector in `SignOnProofTest`) holds the thumb (base64url-no-pad SHA-256 of the SPKI DER), the message `kypost-signon-pop/1\n<origin>\n<b64url-nopad SHA-256(idToken)>` and the std-base64 DER `SHA256withECDSA` proof; `proofKey` is the std-base64 SPKI. `<origin>` is the exact `relayOrigin` string sent to KyAuth. The relay's 403 texts ("Update KyAuth and KyIdentity…", "…sign-in proof does not match.") go through the refusal path below. Error bodies are bounded and sanitised; a 403 body is shown only if plain text, first line, at most 200 chars. It refuses a deep link whose host differs from the relay host.
  - `KyIdentitySignOnActivity`: one account is used directly; zero or several go to `AccountManager.newChooseAccountIntent`, used only to pick (accounts are created in KyAuth, so no add-account fallback). Cancelling the chooser or KyAuth's prompt leaves the user on the sign-in screen with no message, except a chooser opened with zero accounts, which sets the `kyidentity_signon_no_account` hint. The account's `server_url` must equal the config's `issuerUrl` (`IssuerMatch.sameIssuer`, pure; both sides must parse; the error shows full canonical origins). Each attempt makes one ephemeral software P-256 key pair (`SignOnProof.newKeyPair`, JCA, in memory, never stored, dropped with the attempt) and passes its thumb as option `KyIdentitySignOn.OPTION_CNF` (`org.kysecurity.identity.cnf`), which KyAuth copies into the token's `cnf`; the same pair signs the exchange. `getAuthToken` also passes option `KyIdentitySignOn.OPTION_ORIGIN` (`org.kysecurity.identity.origin`), the canonical origin (`relayOrigin`: scheme, punycoded lowercase host, port unless 443) of the URL the client connected to, parsed by the same `pairingEndpoint` path; an unusable URL is refused locally before `getAuthToken`; KyAuth's prompt names the relay host and binds the token to it, and refuses a missing or insecure one with `IllegalArgumentException` ("A secure relay address is required"), shown via the sanitised path below. `getAuthToken` and the exchange run in `KyPostApp.appScope`, not `lifecycleScope`: KyAuth's full-screen prompt stops KyPost, and with the "Immediately" lock (or a >30 s detour) `LockedActivity` redirects to Unlock and finishes this activity, which would cancel the flow and drop the approved token. The result (the parsed `PairingData`, never the token) goes to the process-scoped, single-use `PendingPairingLink` (cleared on `SecurityWipe` via `ProcessState`); `PushPairingActivity.onResume` takes it and runs `confirmAndApplyPairing`, so the host-confirm dialog still applies. If the activity is alive it also finishes and shows errors as status text; if destroyed it does neither. The token and key pair stay locals. The activity is `configChanges`-protected against rotation.
  - Flavors: KyAuth pins only `org.kysecurity.mail`, so the button shows only when `BuildConfig.APPLICATION_ID` is that and the authenticator pin passes. `github` and `fdroid` hide it until KyAuth pins them. KyAuth authors its own `AuthenticatorException`, `UnsupportedOperationException` and `IllegalArgumentException` texts; the activity shows their first line (at most 200 chars). Other failures show a generic string.
  - Device checklist (unverified on hardware): chooser with zero and with several accounts; cancelling KyAuth's prompt; visibility of an account KyAuth created before KyPost was installed; `getPackageInfo` on KyAuth succeeding through `<queries>`; rotation mid-flow; prompt shows the typed relay host; "Immediately" lock setting round trip (KyAuth prompt, unlock, pairing confirm dialog appears); 30 s grace with the chooser to KyAuth pairing detour; github-flavor refusal (button hidden).
- After a registration succeeds from the pairing screen (`PushHomeViewModel.paired`, a conflated
  channel, so a screen stopped by KyAuth's prompt still receives it), `AppLockOffer` suggests an
  app lock once per install, and only if none is set. It is never forced: "Not now" is a final
  answer. The offer is spent when shown, committed synchronously, so rotation or Back cannot make
  it nag. Accepting opens Security settings.
- `MainActivity` is a router, not a home screen: it sends paired devices to `InboxActivity` and
  unpaired devices to `PushPairingActivity`, then finishes itself. It passes `EXTRA_MESSAGE_ID`
  from push notifications to `InboxActivity` to
  enable deep-linking directly to a new email. It does not manage pairing, token sync, or push
  history UI — that lives in `push/PushPairingActivity`, reached from the Settings hub.
- The device must be paired via `PushPairingActivity` to use relay mail; there is no separate
  mobile login or mail-password form. Never build UI for the server's web-only mail configuration
  endpoints; an unconfigured relay is an empty state, not a form.
- `PasswordPairingActivity` is the review-only convenience path. `PasswordPairingClient` reads
  `GET /api/auth/captcha-config`, then `GET /api/auth/login-params?username=`, derives
  `authSecret` on-device exactly as the web client's `authSecret.ts` (`deriveAuthSecret`; the
  plaintext password never leaves the device), and posts `{username, authSecret, captchaToken?}`
  to `/api/notifications/review-pairing`. For the built-in proof-of-work CAPTCHA (`pow`, the
  server default) it fetches `GET /api/auth/pow-challenge` after the derivation (the challenge
  is single-use, IP-bound and expires in 5 minutes) and solves it like `pow.ts` (`solvePow`).
  The relay is untrusted input there: `solvePow` accepts only the server's exact format (32-hex
  salt, 64-hex challenge, `SHA-256`, `maxnumber` at most 10,000,000), hashes the salt once and
  clones the digest per candidate, and checks cancellation every 4096 candidates. A
  third-party provider (Turnstile, Friendly Captcha) is refused with a message naming
  `CAPTCHA_PROVIDER=pow`, before anything else is sent. `PasswordPairingClientTest` pins both
  against server-generated vectors. The activity clears the password field, then feeds the
  returned deep link through the ordinary parser, confirmation, registration, TLS-pin, and
  credential-storage flow. The relay exposes that endpoint only when its
  `REVIEW_PAIRING_USERNAME` flag names one disposable account (exact match). This is not a
  second mobile auth mode. Normal builds hide its entry button; `-PenableReviewPairing=true`
  shows it (screenshot and test builds). The live Play build reaches it through
  `ReviewLoginTaps`: 10 taps on "Use Firebase" on an install that has never paired
  (`SecurePairingStore.everPaired`, which unpair and reconnect do not reset). F-Droid and
  GitHub builds never arm it. Play Console's App access instructions name the sequence.
- `mail/RelayMailSource` calls relay endpoints over OkHttp with device-id/device-secret headers.
  `mail/MailRepository` writes results into the Room cache (`data/AppDatabase`,
  `EmailDao.replaceFolderSnapshot`) and is what `InboxActivity`/`EmailDetailActivity`/
  `ComposeActivity` call.
- Client-custody draft handoff on an enrolled device encrypts and signs the complete draft to the
  locally unsealed account key through `ClientEncryptedDraftSaver`; the relay receives only `to`
  and `pgpDraft`. Protected To/Cc/Bcc/Subject, body and attachments travel inside the ciphertext;
  the outer MIME has To and a placeholder Subject, with no Cc/Bcc. Bootstrap keys and recipient
  discovery are not inputs to self-encryption. Consent names the exposed From/To/date metadata.
  Initial restored/prefilled HTML seeds the synchronous body mirror before the editor export, so
  an immediate recreation cannot replace it with an empty body.
  Whether the body is empty (Send's check, the placeholder) comes from the editor's own HTML
  export, refreshed by the mirror and on each editor report, falling back to `mirroredBodyHtml`
  only while `bodyEmpty` is still `null` (before the first async export after launch or
  recreation). Never read `isEmptyFlow` directly: the library posts each report as its own
  coroutine, so a late "empty" can outlive the prefill.
  The encrypted transport requires JSON `ok:true`, but this is not a receipt proving ciphertext
  was stored by an older relay. The composer therefore stays available even after save and browser
  launch succeed; only the user's normal discard/send action removes it. A modal
  prevents edits during saving, and Activity destruction cancels its vault prompt.
  Unenrolled devices open webmail without transferring any composition; unknown custody refuses
  the operation. Compose calls the plaintext `saveDraft` transport only for a server-held key, and
  never for a composition marked to sign or encrypt (owner Q4 A). Retry after a successful
  save but failed browser launch can create another draft: the relay exposes no draft ID/upsert.
- Encryption setup required (KyPost-Server #666): every mailbox route answers a device whose
  account still owes first sign-in encryption setup with `403 {"error":"encryption_setup_required"}`.
  `RelayMailSource` decodes it once, in its shared request paths before any per-route mapping, to
  `MailOutcome.EncryptionSetupRequired` (matched on `error`, never on prose; the server's `message`
  is shown when present). It is not a sign-out, a network error or a retry: nothing touches pairing,
  keys, Room, cursors or compose drafts. `InboxActivity` keeps it in `EncryptionSetupGate`, shows the
  full-pane "Finish encryption setup" state with "Open KyPost on the web" (`<serverUrl>/setup/encryption`
  through `openWebmail`) and "Check again", and stops its 90 s poll and notification-message poll.
  Only a foreground return (`onStartUnlocked`) or Check again asks again, one inbox request; the first
  success clears the state and restarts the poll. Other screens show the message as a toast.
- Conversations (KyPost-Server #667): while the user's `GET /api/settings/mail` `conversations` is
  on (the default; last read kept in `MailSettings`, read on each inbox foreground and on Settings),
  `InboxActivity` fetches `GET /api/inbox/conversations` after each successful folder refresh, with
  `limit` = rows cached for that folder (max 500), and `groupInboxRows` folds the list. The refresh
  paints the mail first and regroups when that answer lands (`paintThenGroup`), so a slow route never
  holds new mail back. `/api/inbox` and Room are unchanged; grouping is in memory only, in a
  `ConversationCache` owned by one account in one session generation: either changing empties it, and
  an answer from an ended session is dropped. A failed or absent route keeps the last grouping (that
  account's only), never toasts. A conversation row stands at its newest shown member; its `members` are
  every loaded member in that folder (not only the keyword tab), and swipes, row accessibility
  actions and bulk selection act on all of them (chunked to `MAX_ACTION_IDS`). A selection holds lead
  ids; when a refresh brings a newer lead, `followLeads` moves it to the new one. Your replies in Sent
  count and show, but list actions never touch them. Tapping the row expands it in place: `nested`
  rows (oldest first, replies included) only open the reader, which acts on one message; they
  neither swipe nor select. Search results stay ungrouped. Settings → Conversations writes
  `PUT /api/settings/mail` and shows only what the server confirms. The server registers the
  write session-only (`withAuth`), so a paired device gets 401 there: the app keeps
  the last value (on), and the Settings row says to change it on the web. Never word that 401 as
  re-pairing.
- **`MailRepository` is the one synchronization boundary: the source returns facts, the repository
  decides when they become durable.** Two rules follow from that, and both were once broken.
  0. `refreshFolder`, `loadOlder`/`loadOlderFrom` and `fetchBody` capture `ProcessState.generation()`
     when called and write Room only inside a transaction that re-checks it (`writeIfCurrent`); an
     ended session writes no rows, commits no checkpoint and returns `Unauthorized`.
  1. `RelayMailSource.fetchInbox` READS the cursor (to build `since`) and returns the next one as
     `MailFetchResult.checkpoint`; it must never write it. `MailRepository.refreshFolder`
     reconciles into Room FIRST and commits the checkpoint SECOND. Room and DataStore cannot share
     a transaction, so the ordering is the guarantee: a crash in between replays the window (upserts
     and deletes are idempotent), whereas advancing first made the relay skip that mail until the
     daily since=0 self-heal — a day of silently missing messages. The delta itself lands through
     `EmailDao.applyFolderDelta`, one transaction, so it cannot half-apply.
  2. HTTP 200 from `/api/inbox/actions` is transport success, not operation success: the relay
     answers 200 with per-id `failed[]` (docs/Mobile_Mail_Relay.md Part 2). `MailOutcome<MailActionOutcome>
     .appliedTo(id)` is the only gate on touching the local row — archive/spam/delete/move drop the
     cached row and `markRead` sets `status`, both **after** the relay confirms that id, never
     before. A rejection becomes `MailOutcome.ActionRejected`, not `UpstreamFailure`: the request
     did reach the server, and "Couldn't reach the mail server" sends the user to check a
     connection that is fine. `processed` is a count rather than a list, so `processed < 1` with an
     empty `failed[]` is also treated as rejected — an unconfirmed operation must not delete a
     locally visible row. The *display* is optimistic, Room is not: `PendingMailActions`
     (in memory, session-scoped through `ProcessState`) makes `cachedEmails` hide a row with an
     archive/spam/delete/move in flight and show a row read while the open's `markRead` is in
     flight, and forgets both when the call fails. Each key holds its latest `PendingMail`, so an
     earlier claim finishing never clears a later one's overlay. `markUnread` (KyPost-Server #350),
     from the detail screen's Mark unread button and the inbox selection's overflow (Mark read /
     Mark unread, one call per row; long-press stays select), takes no overlay: neither explicit
     action repaints the row until the relay confirms, and both are session-guarded like the rest
     (the generation is captured when the user acts). A server without the action answers 400
     "unsupported action", which is toasted as is. The open's markRead (claimed with `beginRead`
     before it is queued), the detail button and the inbox selection all go through
     `ReadStateLane.ordered`, a process-wide chain: each read-state change waits for the one
     requested before it (30 s at most), across screens and reopens. The pool has two threads, so
     without it a read still in flight could land after the unread and win; it also means the
     open's read overlay is gone before a later unread runs. The row repaint matches folder as well
     as id. A confirmed removal stays in `removed` with the `removalMark` it took, and refresh and
     older-mail writes drop those ids when the fetch started before the removal landed: a refresh
     that read the window before the removal must not resurrect it. A fetch started after it is
     the server's word: a native mailbox keeps a message's id across a move, so a snooze wakes
     under the id it was removed with, and that listing shows it and drops the entry. The inbox puts a row whose swipe failed back in
     place with a Retry snackbar. A row action carries the `MailAccount` (subscriberId, serverUrl)
     its rows were read under; `RelayMailSource.performAction` sends nothing when the pairing it
     builds the request from is a different account. The inbox drops a failure (no row, no Retry)
     unless the session generation captured at the swipe is still current and the active pairing
     (read on the worker, since the screen's account only updates on repaint) is still the row's
     account. Every removal and the open's read is claimed on the caller's thread before it is queued
     (`MailRepository.beginRemoval`/`beginRead` return a `PendingMail` carrying the generation
     then): the overlay shows at once, the action is not sent if that generation has ended, and a
     completion writes the removal set or Room only while it is current, under the lock the reset
     takes. Refresh filtering and writes take that same lock. A task the executor refuses or
     discards unrun calls `abandon`. `PushRepository.clearPairing` holds mail work
     (`MailBackgroundExecutor.quiesce`) until the outgoing pairing is cleared. A failed read
     notifies `setOverlayListener`, and the inbox repaints from the cache (a failed removal is the
     inbox's own failure path to restore or drop, never a cache repaint); it also paints the
     cache before every non-pull network refresh, so a row opened and marked read shows read at once.
- **Older mail and reliable deltas (KyPost-Server #348/#349; each part degrades to the old
  behaviour on a server without it).** Every `/api/inbox` request uses `WINDOW_LIMIT`: the relay
  keeps one window and cursor per `limit`. `EmailEntity.inWindow` is false for rows older than the
  window — paged in by "Load older mail" (`MailRepository.loadOlder`, `before=`) or reported
  `agedOut` — and snapshots prune only `inWindow` rows, so the daily since=0 resync never drops
  paged-in mail. A snapshot first takes absent rows dated before its oldest row out of the window
  (they aged out unreported, e.g. under a forgotten cursor); it prunes only absent rows inside its
  date range. `removed` still deletes any row. Nothing else speaks for below-window rows, so
  pull-to-refresh and the daily self-heal ask `present=` (batches of 100) which still exist and
  drop the rest (`MailRepository.dropGoneOlderMail`); a server without it cannot tell, and the
  rows stay. A page row is metadata only, so a held row keeps
  its body and PGP/attachment flags and takes only status and labels. A body opened on an
  out-of-window row is never cached: a paged row has no `pgpEncrypted`, which is what
  `clearServerDecryptedBodies` keys on at enrollment. A delta with `hasMore`
  pages down from `nextBefore` until a page holds an id Room already had, stores those rows, and
  only then commits the cursor. The window and the walk are written in one Room transaction
  (`EmailDao.inTransaction`). A failed or contradictory walk (no `nextBefore`, a page without
  `hasMore`) stores nothing, not even the window, and keeps the old cursor: any stored row would
  count as held, and a retry after newer mail would stop at it and commit past the gap. `delta: false` answering a
  cursor is a snapshot. A `before=` answer without `hasMore` is a server that ignored it; it is
  refused, never stored. A storage failure reading the row to page from or storing a page is reported as
  `OLDER_MAIL_NOT_SAVED`, never thrown, and keeps the paging frontier and the footer for a retry; only an empty folder hides it. Known gaps: the relay tracks deletions only inside its window, so an
  out-of-window row stays until the user acts on it; such rows are not healed by the daily resync
  after a UIDVALIDITY reset; encrypted mail stored from a page (older mail, or delta overflow)
  lacks its PGP flags because the page carries none, so it opens through `/api/mail/body` with no
  webmail handoff; overflow paging stops after `MAX_OVERFLOW_PAGES`.
- **`emails` is keyed on (folder, messageId), not messageId.** The relay's id is an IMAP UID,
  unique only within one mailbox, so INBOX and Archive can both hold `42`; under the old
  single-column key a refresh of either folder overwrote or relocated the other's row, and a
  removal in one folder deleted the other. Every per-message DAO statement takes the folder.
  Still not UIDVALIDITY-aware — the relay does not expose it and a client cannot invent one; the
  daily full resync rewrites the window, so id reuse self-heals within a day. See `EmailEntity`.
- `EmailDao.getByFolder` returns `EmailListRow`: every column but `body`, plus a computed
  `hasBody`. The list repaints often and a cached body can be megabytes; the reader reads the body
  by id (`MailRepository.fetchBody`). Never `SELECT *` emails for a list. Inbox work on the IO
  executor goes through `executeGuarded`: a throw there would kill the process, so it keeps the
  rows, marks the folder stale and toasts instead.
- Woken snooze pin (KyPost-Server #386): an inbox row's optional `wokenAt` is when a snoozed message
  returned to INBOX. `EmailDao.getByFolder` orders by `COALESCE(wokenAt, atUtc)`, the row shows
  `atUtc` plus a "Snoozed" badge. An "updated" delta row replaces it, so one without `wokenAt`
  clears the pin. Older-mail pages (`reconcileOlderMail`) keep a held row's value.
- Snoozing (`MailAction.SNOOZE`, KyPost-Server #386) is a removal like Move: the selection bar holds
  it behind Undo, the detail screen's overflow runs it and finishes, and the row leaves Room only
  once the relay confirms. `wakeAt` goes out as whole-second UTC RFC 3339 and only on SNOOZE.
  Times come from `pickWhen` (`WhenPicker.kt`): presets plus a date and time picker, bounded to a
  minute ahead and 365 days (the server allows any future moment up to 366). Not offered inside
  Snoozed, where the server only moves the wake time and the row would wrongly vanish; to
  unsnooze, Move the message out. Snoozed is never a Move target, because mail moved there has
  no wake time. Snoozed is a picker entry (`SpecialFolder.SNOOZED`), matched only by the server's exact
  top-level name, so a user's own `INBOX/Snoozed` stays theirs.
- Files in outgoing mail (KyPost-Server #1063): `outboundFiles` in `GET /api/pgp/bootstrap` says which domains
  files may go to, and whether the account may send any yet; without the field there is no rule. `sendEmail` asks
  `ComposePgpController.fileRefusal` for the finished draft, before anything is encrypted, and every later re-send
  uses that same draft. `filesInText` counts `data:` addresses in the text as files. Keep both the same as the web
  app's `outboundFilesRefusal` and `filesInText` (`frontend/src/app/compose.ts`), words included. The rule is asked
  again for each message with files; the cached one counts only when the server doesn't answer. `granted` (#1209) means
  outside mail before a payment: the refusal then doesn't suggest Drive, whose public links are closed too.
- Scheduled send (KyPost-Server #388) is offered only where this device holds the key
  (`clientSideAccount`): its fallback copy for Drafts is encrypted here, to the account's own key,
  and server-held keys get no new features. Compose's overflow "Schedule send" asks `pickWhen`
  (5 minutes to 365 days, the margin covering the unlock prompt) and passes `sendAt` through
  `sendEmail`. With Sign or Encrypt it goes to `/api/mail/send-pgp`: `ClientEncryptedSender` dates
  every delivery and the Sent copy at `sendAt` (the relay refuses a Date more than a minute off)
  and adds `draftCopy` from `encryptDraftCopy`, the builder `ClientEncryptedDraftSaver` uses.
  Without them it goes to `/api/mail/send` with a `pgpDraft` from `ClientEncryptedDraftSaver.encrypt`.
  `sendOutcome` reads 200 as sent and 202 as held, each only where it was asked for, so a hold is
  never shown as sent. `ScheduledActivity` (folder picker, "Scheduled") lists `GET /api/scheduled`
  and cancels only a waiting row, after a confirm; the id is one escaped path segment.
- Reply identity (KyPost-Server #665): Reply, Reply all and Forward ask `MailRepository.replyFrom`, which
  fetches the body fresh (`deliveredTo`, the receipt's addresses, Bcc included; a cached body has
  none) and the primary mailbox's addresses (`GET /api/mailboxes`, masked included), then applies
  `replyFromAddress`, the web client's rule: the To/Cc address naming a delivered one keeps its plus
  tag, else the delivered own address, else null. Without a receipt (external IMAP, Sent) the user's own
  address among sender, To and Cc; with none, "" (account default), or null when the mailbox has a masked
  address. An answer to mail in Sent from an address listed no more is null too (`unlistedSender`).
  Null (including any failed fetch, of the addresses too) opens Compose with
  `EXTRA_FROM_REQUIRED`: From reads "Choose an address", and Send and Save draft refuse until the
  user picks one of the mailbox's addresses (`fromPickPending`). An empty list (no native mailboxes)
  has nothing to pick, so the account default stands. Nothing ever substitutes the primary: a From the
  mailbox no longer has (`fromStillOurs`: paused, deleted, an old draft's) is asked for again. The From and the
  requirement ride `CachedDraft` through a lock or rotation; a server draft is saved only once From
  is chosen, and Edit draft reopens with the draft's own From. A plaintext draft (`/api/mail/draft`,
  server-held key) stores no From, so `plainDraftKeepsFrom` refuses Save draft unless From is blank,
  the primary address (`ownAddresses` lists it first), or the list is empty; an unloaded list is
  loaded first. The chosen From goes as `from` on
  `/api/mail/send` and as the From of client-encrypted deliveries and drafts. `EXTRA_FROM*` are read
  from in-app launches only. A masked From (`EXTRA_FROM_MASKED` or `CachedDraft.fromMasked` until the addresses are loaded, then
  `OwnAddresses.isMasked`) hides Sign, which then counts as off, and gets no signature text; a From still
  to be chosen gets none either. Switching to a masked one takes out the signature the draft was given
  (`CachedDraft.signature`, whatever the setting says by now) or the current one (`takeSignatureOut`).
  Reply and Forward quote the sender through `quotedSender`: never one of the user's own beside a masked
  From. Drafts from a masked From are encrypted unsigned (`ClientEncryptedDraftSaver.sign`).
  Any other text of the user's own, above or below the quote, a forwarded message included, raises
  "Check your text", also when a
  saved draft with a masked From is opened (`draftUnchecked` until the addresses are loaded); Send,
  Save draft and webmail wait until that is answered (`signatureToGo`, kept through a lock). The From
  can't be changed while a send is under way. `/api/mail/send-pgp` carries `signed`, which must be what the deliveries,
  `sentCopy` and `draftCopy` are: the server refuses a signed message from a masked address.
  Masked-address management is not in this app.
- Send delay (KyPost-Server #668): Compose reads `GET /api/mail/send-delay` as it opens (404 or a
  failure reads as 0, Off). Above 0, a send without a chosen time carries `sendDelay: true`; on a
  client-custody account a plain one goes through `dispatchScheduledPlainSend` for its `pgpDraft`,
  and an encrypted one gets a `draftCopy` (dated now, unlike a scheduled send), since the server
  refuses a held message it could not return to Drafts encrypted. A 202 with `delayed` and an id is
  a hold (`MailSendOutcome.heldId`); a 200 is an ordinary send (delay Off, or a message the server
  never holds). Held, Compose stays open with Send off and a "Sending in Ns · Cancel sending" bar
  timed from this device's clock with the delay it read. Cancel posts `/api/scheduled/{id}/cancel`:
  success leaves the composition exactly as it was, to edit and send again (the server also puts
  a copy in Drafts); 409 says "Already sent" and closes. At release, or on Back, Compose closes as
  sent; Back does nothing while a Cancel is in flight (`ComposeSend.onBack`), so its answer lands. The hold lives in `ComposeSend.held` (process-scoped, dropped on a session reset), so a
  rotation or the app lock resumes the bar on the restored draft instead of offering Send again; a
  new composition just lets it go. The delay is set on the web only. The words are "Sending in Ns" and
  "Cancel sending", as on the web (KyPost-Server #663 rules out the other word).
- Save draft: client custody encrypts the draft here (above). A server-held key saves it through
  the relay's plaintext `/api/mail/draft`, as the web app does (the server stores those drafts
  unencrypted anyway), but only while Sign and Encrypt are both off: `draftSaveAllowed` withdraws
  the menu item and the leave prompt's button for a composition marked to sign or encrypt. Drafts
  are edited only where this device holds the key. "Edit draft" (detail overflow) exists only for a draft this device decrypted
  (`decryptedDraft`, zeroed with `decryptedAttachments`) and refuses one it cannot carry whole.
  The relay cannot replace a draft, so `deleteSourceDraft` deletes the old copy only after the new
  one is saved, sent or scheduled, and never when fewer attachments arrived than it had: two
  copies, never none. The source ref is honoured only on an in-app launch.
- PGP state on relay inbox rows: `pgpEncrypted`, `pgpSigned`, `pgpVerified`, `pgpSignerFingerprint`,
  `pgpDecryptError`. All are `omitempty` server-side, so the Kotlin defaults (false/"") are the
  contract for a message with no OpenPGP content, not an unknown state. `pgp.PgpMessageState` is the
  single place the rule lives: `pgpEncrypted` with an EMPTY `pgpDecryptError` means the account's key
  is end-to-end protected — the server holds no key, there is no body, and whether this device can
  read it depends on its enrollment state, below; a NON-empty `pgpDecryptError` means the server
  tried and failed, which is a different state with a real error to show; `pgpEncrypted` with a body
  means the server decrypted it, which `EmailDetailActivity` surfaces rather than rendering silently,
  because the user should be able to tell the server read their mail.
  **There IS an on-device private key, and this replaced the earlier "deliberately none" contract.**
  The device enrollment ceremony seals the account's PGP private key into a StrongBox/TEE AES-GCM
  envelope with `setUserAuthenticationRequired(true)` (`pgp/EnrollmentVault`), and no passphrase is
  ever typed on the phone — which is what made the old objection ("the phone never learns the
  account password") stop applying. `pgp/EncryptedMessageReader` unseals it through
  `pgp/VaultOpener`, holds it in `pgp/EnrollmentSession` for the configured lock window, and
  decrypts client-protected messages locally. So `CLIENT_PROTECTED` no longer means "cannot be read
  here": it means "not readable here **unless** this device is enrolled and unlocked". Webmail
  remains the fallback for every device that is not.
  A key rotation merges the newly enrolled secret-key collection first, then every retired primary
  identity; a matching primary also recovers any historical subkey absent from the new collection.
  For the same fingerprint, retain a nonempty historical private packet with incoming public
  metadata. Merge never extracts private keys or runs incoming password KDFs: a small Argon2
  packet can request more memory than the entire app budget. A corrupt nonempty historical
  packet requires explicit recovery; re-enrollment does not silently replace it.
  Invalid, empty, oversized, or over-count material fails the entire merge, preserving the old
  vault rather than sealing a partial history. `MemoryBudget` owns the input, output, ring-count,
  and separate enrollment-peak ceilings. Secret-key consumers parse packet order through
  `orderedSecretKeyRings`; Bouncy Castle's collection iterator returns map order, which cannot
  choose the current ring for signing or own-public-key derivation. That parser accepts exactly one
  complete private-key armor block and checks the underlying bounded input has only whitespace left
  after decoder EOF; Bouncy Castle accepts several whitespace-prefixed dash terminators, so a
  hand-written approximation of its footer grammar is not sufficient.
  Re-enrollment opens that existing vault through the live enrollment Activity and seals only a
  successful current-first merge. `EnrollmentVault.stored()` returns null only when no record exists
  in either format; incomplete/corrupt/oversized records and read errors propagate to
  `AndroidVaultOpener` as `Failed`. Only `NotEnrolled` permits a current-only seal; cancellation,
  open failure, a lost opened session, or merge refusal must leave the old vault and server state
  unchanged. A successful seal wipes both plaintext arrays and clears `EnrollmentSession` before
  cache deletion or the enrollment report. Both enrollment biometric operations are owned by the
  live Activity: destruction explicitly resolves a pending open or seal exactly once, and a late
  callback from the destroyed Activity cannot write the session or vault.
  **An enrollment writes only for the account it began under.** `EnrollmentTurn` is taken when the
  ceremony is created. Creating the vault key, storing the record and holding the ring go through
  `take`/`hold`, `EnrollmentTeardown.destroy` runs inside `erase`, and the two take turns. Nothing is
  written after a teardown or a session end (`ProcessState`), nor, in the last step, after a lock
  (`EnrollmentSession.epoch`). The sealer then answers `Cancelled`, and the ceremony says
  `ACCOUNT_LEFT` when it was more than a lock. Never prompt inside `take`. The agreement key is not
  covered: it holds nothing of the account and every exit deletes it.
  `PushRepository.clearPairing` runs inside `EnrollmentTurn.whileLeaving`: from its start until the
  pairing is gone no enrollment begins or writes, because the old pairing is still readable until then.
  A reconnect (`resetPairingCredential`) doesn't: it keeps the key, which stays that account's own.
  **The order inside an unpair is fixed:** `markLeaving` first, in the pairing's own file and with the
  kept contacts' owner in the same commit (the purge removes the cursor that proves it), also after a
  reconnect, when only the data is left; then everything else; the pairing and the mark last, in one
  commit. A step that fails leaves the mark, and `finishLeaving` does all of it again at the next start.
  Announce every new step to `purgeStepObserverForTest`: `UnpairEveryStepTest` stops the unpair and
  fails its writes at each announced step, then starts again and pairs another account.
  A lock after the record is durable still finishes the enrollment, with nothing held. The turn is
  checked again before and after the report to the server; a key removed while the report was on its way
  is reported as removed once more (`reportRemoval`), because the older report can arrive last. If the
  teardown marker can't be saved, that report is sent at once instead of being left to the worker.
  The sealed record is one file, `files/device_envelope.bin` (version byte, IV, ciphertext),
  replaced by writing `device_envelope.bin.new`, syncing it, renaming over the old record, and
  then fsyncing the directory: a rename is metadata, and without the directory sync an unclean
  shutdown inside the ext4 commit window reverts it to the previous record after the ceremony has
  already acknowledged enrollment (`scripts/vault-crash-check.sh` reproduced exactly that).
  `EnrollmentVault.store` reports false on any failure and leaves the previous record and key
  untouched; `commitSeal` maps that to `SealOutcome.Failed`, so `Sealed` means durable. androidx
  `AtomicFile` is not used because its `finishWrite` logs a failed sync or rename instead of
  reporting it. Vaults sealed before this format live in the `device_envelope_secure` encrypted
  preference file: they are read in place, never rewritten on unlock, and retired only after a
  replacement file is on disk. `destroy` removes the file, its pending sibling, and the legacy
  store. `ensureKey` regenerates freely when no record exists. While a record exists it regenerates
  only over a Keystore alias whose absence is corroborated: three `containsAlias` reads with the
  encrypted-prefs backoff all answer absent, and `keystoreAnswers()` (a master-key round trip)
  proves the Keystore is answering rather than briefly unwell. That is what removing the lock
  screen leaves behind, and the record such a key sealed can never open again, so it is cleared
  first. A present key that will not inspect or no longer matches its spec, an uncorroborated
  absence, or a store that cannot be read, fails closed while a record exists: only "Remove from
  this device" may discard it. The one unavoidable loss is a legacy preference keyset `openEncryptedPrefs` proves
  unrecoverable; that record was already unopenable.
  **Enrollment is HPKE only (v4/v5/v6).** The parser accepts `[4, 5, 6]`; publication claims
  `[6]` for its one X-Wing key or `[4, 5]` for a legacy P-256 key. Custom v2/v3 formats stay
  retired and are refused before any key operation. Every opened envelope must match the verified
  delivery version and checked identity. Both device ID (unchanged UTF-8) and normalized full
  fingerprint are length-prefixed in HPKE `info`, with domain `kypost-device-envelope/vN`;
  HPKE `aad` is empty. JSON has exactly `{v, alg, enc, ct}`, once each, numeric version and
  canonical padded standard base64. v4/v5 use `HPKE-Base-P256-SHA256-A256GCM`, a 65-byte on-curve
  `enc`, non-exportable Keystore ECDH and `HpkeRecipient.kt`. v6 uses
  `HPKE-Base-XWing-SHA256-A256GCM`, KEM 0x647A / HKDF-SHA256 / AES-256-GCM, a 1120-byte `enc`
  and BC 1.87's lightweight HPKE API (`XWingEnvelope.kt`). v5 retains its 128 KiB wire cap;
  v6 admits 512 KiB serialized; the legacy armor bound is unchanged. v6 generation > 0 carries
  a complete ring; generation 0 carries one armored private key. Metadata, durable import and
  acknowledgement rules apply before anything is reported enrolled.
  New Android ceremonies use `XWingEnrollmentKeys`: a fresh seed is wrapped under an owned,
  non-exportable StrongBox/TEE AES-256-GCM key with per-use user authentication, never a software
  fallback. Only wrapped seed bytes, nonce and public key survive between operations; no seed is
  written to disk. Seed buffers are wiped after wrapping and opening; BC expanded key objects
  cannot be reliably wiped and are transient. `EnrollmentCipherPrompt` is Activity-owned and
  cancels on destruction; seed-open cancellation leaves the ceremony retryable. Each holder has
  its own alias, so a cancelled generation cannot delete another holder's key. Teardown revokes
  every owned wrap alias. Legacy P-256 opening remains available through `EnrollmentKeys`.
  SAS v1 stays byte-identical for P-256; SAS v2 hashes the domain `kypost-device-sas/v2`, the
  length-prefixed full 1216-byte X-Wing key, length-prefixed device ID and uint64BE bucket.
  The Go and WASM fixtures and every-byte SAS mutation are pinned by JVM tests.
  `pgp/PgpKeyring.kt` parses v1 and `kypost-pgp-keyring-v2` plaintext into a validated holder without
  touching the vault or session: at most `PGP_KEYRING_JSON_BYTES`, strict UTF-8, no duplicate JSON
  keys (kotlinx keeps the last silently, so `jsonHasDuplicateKeys` scans first), exactly the versioned
  ring fields and two-or-three member fields, a positive safe-integer generation, fingerprints
  compared case-insensitively and reported uppercase, at most 16 members and 256 inventory
  entries. Each member is one unprotected private ring whose primary fingerprint matches its
  entry, checked from the packet header before any extraction so no attacker-chosen passphrase KDF
  runs, with every subkey bound by the primary; the fingerprints derived from all packets must
  equal the declared inventory exactly, and each active fingerprint names exactly one member of its declared key version.
  v1 uses `activeFingerprint`; v2 replaces it with `active: {v4?: <40-hex>, v6?: <64-hex>}`,
  at least one present, with all other fields unchanged. The caller's delivery fingerprint must
  name an active member. `PgpKeyring.active` is the v4 one when present; what a send or a draft signs
  with is chosen per message version (`ActiveSigners`, below). Original v1/v2 bytes persist unchanged under
  the existing authenticated KEYRING record kind; its local plaintext cap is 512 KiB. The caller
  passes the active fingerprint it committed to in the AAD and the ring must name that key as active:
  every AAD input is public, so a self-consistent ring alone could name any active key its author
  controls. Historical
  members stay for decryption and are not signers. The holder keeps the original plaintext bytes
  and each member's armor for later sealing and wipes those on `wipe()`; the JSON String, element
  tree and Bouncy Castle packet objects cannot be zeroed and are documented as transient.
  `PGP_KEYRING_IMPORT_PEAK_BYTES` accounts for that import beside, not instead of, the legacy
  enrollment peak. Legacy armor keeps its own parser and limits.
  The sealed record carries its plaintext kind as its format byte (`VaultRecordKind`: 1 legacy
  armor, 2 keyring); preference records are legacy by definition, and an unknown byte fails
  closed. Nothing inspects plaintext to choose a parser: `installOpenedMaterial` installs by the
  declared kind, and a keyring record that no longer validates installs nothing and opens as
  `Failed`. `EnrollmentSession` holds one thing at a time — legacy armor as a wipeable
  `CharArray`, or one validated `PgpKeyring` — and exposes only scoped access: `withDecryptionKeys`
  (every member but the address secret below, so history and hidden recipients decrypt), `withSigner` (the explicit active
  member, or a legacy collection's first ring; null means unusable and callers must fail, never
  substitute a historical member), `withSigners` (the active members by key version), `withLegacyArmor` (legacy only, for the merge) and
  `withKeyring`. There is no raw accessor, so a keyring can never reach the armor parser.
  **Keys of private addresses are calculated, not stored.** One ring member may be the secret of the account's
  private addresses (`PgpKeyringMember.isAddressSecret`, by its form: v6 Ed25519, no subkey, the user ID
  "Address keys"). It is never active, never tried on a message and never signs. `EncryptedMessageReader` tries the
  ring's own keys first; only when none fits does `AddressKeySearch` look for a record in `GET /api/addresses/keys`
  and calculate that address's key (`AddressKeyV1`, frozen, vectors in `address-key-v1.json`). Rules: use exactly the
  member a record names by fingerprint, never another one; use a key only when both its fingerprints equal the
  record's, also when it was calculated before; never read a record of an unknown version as v1, but say that the app needs an update. A message that
  names its key tries the records with that subkey, newest first and one at a time, and asks the server again when no
  kept one is right. One that hides its recipient tries the addresses it is written to, then the newest others. One
  tap tries 20 records and calculates 20 named keys. The list only grows, up to 10,000 records: an empty or shorter
  answer removes nothing, and a 200 without `records`, or one with more than 20,000 records, is no answer. After an answer the server isn't
  asked again for a minute, after a failed request for ten seconds; until then a tap still tries the records that are here
  and says that the list could not be loaded. It is kept encrypted (`AddressKeyStore`) so old mail opens
  offline, is written only through an `EnrollmentTurn` taken before the pairing is read, and goes in `EnrollmentTeardown.destroy`. Records, calculated
  keys and the times of the last answer and failure live in the held ring and go with it (`PgpKeyring.wipe`).
  A message opened while the keys went, or for an account that was left meanwhile, is wiped and not shown
  (`AddressKeySearch`, and `accountStays` in `ReadOutcomeDelivery`).
  An unlock takes `EnrollmentSession.epoch` before it reads the record, and installs only if nothing
  cleared or replaced the key since (`installIfCurrent`); otherwise it opens as `Cancelled`, so a
  prompt answered after a lock, an unpair or a removal cannot bring the key back. A caller that
  clears for memory alone clears only a held key, or it would cancel an unlock in progress.
  `PgpDecryptor` tries every encryption-capable key for a hidden (zero) recipient key id;
  `PgpEncryptor` writes one key version per message: v6 recipients get PKESK v6 and SEIPDv2/OCB with a
  v6 signature, v4 ones the integrity packet with a v4 signature, and a mix of recipients or signer
  is refused. It signs only with the given ring's own unrevoked, unexpired signing key, prefers the
  post-quantum one of two encryption subkeys made at the same moment, and
  encrypts only to a subkey whose key flags allow encryption (`isEncryptionKey` is the algorithm
  only; no flags at all falls back to it) under an unrevoked, unexpired primary.
  `PgpStrengthPolicy` gates new encryption/signing and positive signature trust: RSA >=2048 bits,
  supported elliptic keys >=224 bits, both primary and selected subkey, with a verified strong
  subkey binding. Allowed signature/binding hashes are SHA-256/384/512 and SHA3-256/512.
  Disabled material yields UNCHECKED, while existing key-change/revocation alarms retain priority.
  Fingerprinting, historical keyring parsing and archive decryption retain old keys/bindings;
  verified old revocations still remove trust. Never tighten those parsers to authorize new use.
  Archive decryption is gated only by `PgpStrengthPolicy.archiveCipherAllowed`, checked through
  `getSymmetricAlgorithm` before `getDataStream`: plaintext, single DES, SAFER and unknown session
  ciphers never open. The user's "Refuse legacy encryption" (`security/CryptoPolicySettings`,
  read per message by `EncryptedMessageReader`) also refuses 64-bit-block ciphers and a
  decrypting key or primary failing `keyAllowed`. Turning it off is PIN-confirmed; the wipe keeps
  it. `docs/STRONG-CRYPTO.md` documents the default-on legacy-read exception; keep them in step.
  Its signature names every recipient primary key in hashed, non-critical RFC 9580 Intended Recipient
  Fingerprint subpackets (`IntendedRecipientTest`).
  `importKeyring` is the local keyring (v5) import, pure and transport-free: validate the whole ring against
  the AAD's active fingerprint, then open the previous vault to establish replacement safety,
  then seal the original bytes as a KEYRING record, then install the session from those committed
  bytes, then `onLocalComplete`; any acknowledgement caller hangs off that callback and nothing
  earlier. Identical bytes replay without resealing only when a KEYRING record is on disk, read
  through the unauthenticated `sealedKind` probe: a held session proves nothing about the disk,
  since teardown and key invalidation delete the record without clearing the session, so a held
  ring with no record behind it is sealed like a fresh import. A different ring replaces what is
  held only when `replacesHeldKeys` (`KeyringSuccession.kt`) shows that nothing is lost: a higher
  generation (or the older one-key record is held), every held primary and subkey under the same
  primary with the same secret part, and every revocation signature and revocation certificate the
  phone has. Anything else, and anything that can't be compared, is `RefusedIncomparable` and kept.
  `EnrollmentVault.store` renames over the old record only after the new one is synced.
  A keyring record binds its format byte into the GCM tag as AAD on seal and open; legacy records
  predate that and stay AAD-free. A
  legacy ceremony over a held keyring refuses the merge (`withLegacyArmor` is null) and leaves the
  record. Identical-ring replay refreshes the stored delivery acknowledgement before completion,
  so changing the active binding or transport cannot leave a stale worker report.
  `probeEnrollment` reports a keyring record as `ENROLLED_KEYRING`: `isEnrolled()` for this
  device's own reading, signing and settings row.
  **Live keyring delivery (KyPost-Server #201, #210, #212, #492).** `EnrollmentClients.publishKey`
  advertises the matching per-key `envelopeVersions` and `openpgp: ["v4", "v6", "rfc9980"]`
  (`OPENPGP_CAPABILITIES`). Every `reportState` body carries the same list: the server stores an
  omitted one as `["v4"]`, so a single state write without it blocks the account's v6 switch.
  Devices enrolled before that are refreshed: the first credentialed pull of each process enqueues
  `EnrollmentStateWorker` once (`PullSyncCoordinator.capabilitiesRestated`). Never persist a
  "reported" marker: an old server answers `{"ok":true}` and drops the list, and no device-credential
  read returns what it stored, so neither the worker nor the ceremony can confirm the report.
  Old servers ignore `openpgp`; the claim describes codec support, not durable material import.
  An omitted envelope list is no claim, so never drop it. The envelope fetch carries `DeliveryMetadata`
  (`version`, `fingerprint`, `materialGeneration`, the keyring's `primaryFingerprints` and
  `keyFingerprints`), absent only from a server older than #210. The ceremony opens any envelope
  only with a delivery record of the same version whose fingerprint is the checked identity
  (`ENVELOPE_MALFORMED` otherwise). A v4 plaintext must be exactly one secret key ring whose
  primary is that identity, and `importKeyring`'s `validate` rejects a ring whose generation,
  member set or inventory differs from the record (both `KEYRING_REJECTED`, nothing sealed). Every acknowledgement is an `EnrollmentReport`:
  `NotEnrolled` (which also makes the server forget its delivery record), `Legacy` (the bare
  boolean; a converted account refuses it with 409), or `Keyring(materialGeneration, fingerprint)`
  sent with the delivered `envelopeVersion` (5; the stored acknowledgement keeps it, and one
  stored before v5 existed reads as 3, `ENVELOPE_VERSION_KEYRING`, and is restated unchanged). A v4 delivery is acknowledged as `Legacy`. The server matches a keyring acknowledgement against the
  delivery it recorded for this device, so a bare boolean is never sent for a keyring record and
  a 409 (`EnrollmentCallResult.Conflict`) is never retried. The sealer stores the acknowledgement
  beside a keyring record (`EnrollmentVault.storeKeyringAck`, plain preferences: both values are
  what the owner's device listing shows); `store` and `destroy` clear it, and
  `enrollmentReportFor` gives the worker `Keyring` from it, or null (say nothing) when a keyring
  record has no stored acknowledgement. `NotEnrolled` makes the server forget its delivery record,
  so the worker sends it only on a proven loss: `KEY_INVALIDATED` (the Keystore's own verdict) or
  `NO_BLOB` with the teardown marker `EnrollmentTeardown.destroy` leaves in the same preferences
  (`markTeardownReport`; `store` clears it, the worker clears it only when the report landed or no
  device row remains (`teardownReportSpent`: Ok, Unauthorized, NotFound), never on a transient
  failure even past the attempt ceiling, and only the revision it reported,
  and the account-scoped purge clears it because a dropped pairing has no device row to correct;
  `clearKeyringAck` removes only the two acknowledgement keys so key regeneration and `destroy`
  leave the marker alone).
  Because only a browser can deliver again, `NotEnrolled` never runs beside a setup (`RemovalReports`): the
  ceremony's `beginSetup` waits for a report on its way, says `NotEnrolled` itself when nothing this device can open
  is stored, and publishes no key without an answer. A state report ends after 30 seconds; then setup
  ends with `NO_ANSWER`, whose "Try again" starts over. Until `endSetup` the worker holds its own `NotEnrolled` back.
  `NO_BLOB` means the record is proven absent, with or without its key: a removal deletes both. A record that is there
  but can't be read, or a Keystore that fails, is `NO_KEY` ("can't tell"): only `KeyPermanentlyInvalidatedException` is
  `KEY_INVALIDATED`. `NO_KEY` (the catch-all probe exception) and an ordinary `NO_BLOB` say nothing: the worker runs
  on every unlock, and a device awaiting its first delivery looks exactly like `NO_BLOB`. A 409 on
  the ceremony's own acknowledgement is `ACKNOWLEDGEMENT_REFUSED`, a terminal failure whose copy
  says the record was saved but the account moved on; it is never `Enrolled` and never retried.
  `ClientEncryptedMessage.materialGeneration` is the held keyring's generation (null for legacy
  armor) and rides on `/api/mail/send-pgp`; the relay maps 409 `reenrollmentRequired` and
  `pgpStateChanged` to messages that say to enroll the device again. Still gated server-side:
  ring merging, readback. A 409 to a state report that names a newer generation (`newerGeneration`)
  is kept beside the acknowledgement (`EnrollmentVault.markKeysChanged`) and dies with the record.
  Only that note makes the settings row and a message no key here opens say that the mail keys
  changed; the message screen asks the server first (`accountKeysChanged`), other failures never do.
  `LastReportAnswer` keeps the last answer for 15 minutes (a failure for one), so opening message after
  message asks once, and the same report isn't sent again before a 429's Retry-After has passed. A
  different report is never held back, since it may correct the server. In that state the
  question before Remove says older mail may be lost for good and points to Set up again, which keeps
  the record until the new one is sealed.
  Hostile Location Protection destroys the envelope and is the mode in which none of this exists.
  `pgpRowMarker` marks inbox rows for the two states that yield nothing readable (🔒 client-protected,
  ⚠ decrypt failed) and deliberately leaves server-decrypted rows unmarked — those open normally, so
  a marker would sit on most rows of a server-mode mailbox carrying nothing actionable. `EmailAdapter`
  spells those two out in the row's `contentDescription`, because screen readers announce emoji
  inconsistently, together with unread and attachment state (the dot and 📎 have no voice) and the
  preview line, which the row-level description would otherwise hide. Inbox rows also carry Archive
  and Delete accessibility actions, the screen-reader form of the swipes.
  A failed signature or a CHANGED signer key (`PgpSignatureState.KEY_CHANGED`) outranks both with
  ⚠. `SIGNER_UNKNOWN` deliberately does not mark: it is the ordinary state for a correspondent not
  yet in the address book, and a glyph on most rows carries nothing actionable.
- `PgpSignatureState` has nine values, not a verified/unverified pair: `NONE` (no opinion expressed),
  `UNSIGNED` (local decryption found neither a packet signature nor a declared PGP/MIME signature
  wrapper; it gets an informational detail notice but no inbox warning, even when the relay resolved
  no sender), `VERIFIED_CONFIRMED`
  (a key bound to the sender that the user
  confirmed out of band — the only state that claims identity), `VERIFIED_SEEN_BEFORE` (a bound key still matching its TOFU
  pin, but never confirmed — most keys arrive by Autocrypt harvest, so this claims only continuity,
  "same key as last time", not who they say they are; only a key this device holds earns it — a
  relay-supplied key or the relay's `pgpVerified` flag alone yields `SIGNER_UNKNOWN`), `SIGNER_UNKNOWN` (no key bound to this sender
  at all — an ordinary correspondent not yet in the address book, a key that rotated before harvest,
  and a forged `From` are locally indistinguishable, so this is not an accusation), `KEY_CHANGED` (a
  key IS bound to this sender and no longer matches its TOFU pin — the one alarm worth raising),
  `INVALID` (signed, but it does not verify against the bound key), and `FOR_ANOTHER_RECIPIENT` (a good
  signature whose hashed RFC 9580 Intended Recipient Fingerprints name none of the keys this device
  decrypted with: signed for someone else and re-encrypted to us; "Signed for someone else"). **The client parses no address out
  of the `From` header at all.** `senderAddrSpec` and its helpers were deleted after a differential
  harness found 27 divergences from the server's parser across 111 adversarial headers — worst, an
  RFC 5322 comment like `Bob (Eve <eve@evil>) <bob@x>`, where the client bound `eve@evil` and the
  server binds `bob@x`, letting any contact forge a verified badge for anyone. The server now ships
  `signerKeys` already narrowed to the sender it resolved (`pgp/SignerBinding.signatureStateFor`,
  consumed by `pgp/EncryptedMessageReader`). Root and nested `multipart/signed` wrappers with
  `protocol=application/pgp-signature` suppress UNSIGNED. They are detected, not verified: without
  a packet signature the verdict is UNCHECKED ("Signature not checked"), including malformed
  signature contents. Policy-disabled packet signatures also yield UNCHECKED, never a badge.
  This message-level notice remains visible even without a resolved sender.
  Existing sender-bound packet verification remains authoritative when present.
  `EncryptedMessageReaderTest` covers real encrypted root/nested signatures and invalid declarations.
  Do not reintroduce a client-side `From` parser to "wire up" that narrowing yourself — a second parser deciding the same binding is exactly the defect that
  was removed. `signerKeyIdsOf` also excludes revoked and expired OpenPGP keys before a signature can
  become a trusted state, and `PgpDecryptor` caps decompressed plaintext at 32 MiB before allocation.
- **The account's own PGP identity is never in the contacts database.** `ContactEntity.pgpKey` — even
  on the self-contact (`isSelf = 1`) — is an ordinary contact field, written only when a key is
  attached to a contact by hand or by the QR scan; the account's real identity lives server-side.
  Two helpers exist because of this and are the only correct readers: `contactHasLinkedPgpKey`
  (badge: self also counts as linked when `pgp.hasPgpIdentity` says so) and
  `pgp.ownFingerprintFromBootstrap` (the server-reported fallback `pgp.ownFingerprint` gives
  `PgpKeyActivity` when the vault holds no signer, from `GET /api/pgp/bootstrap`'s `publicKey`,
  hashed locally by `PgpFingerprint`). Reading
  `contactDao().getSelf()?.pgpKey` for either is the bug both replaced — it is empty for
  essentially every user. Do not source that fingerprint from the QR token instead: `/api/pgp/qr/key`
  is single-use server-side, so fetching our own key with it burns the code being displayed.
  Never render the server's own `fingerprint` field for either side of the exchange; it is a claim
  beside the key with no cryptographic tie to it.
- **The QR key check compares two devices, not the server with itself.** The code is
  `{server}/api/pgp/qr/key?t=<token>#fp=<40 uppercase hex>`; the fragment never reaches the server.
  `fp` and the fingerprint shown beside the code come from this device's own signer
  (`EnrollmentSession.withSigner`, the vault opened once per screen). With no signer the screen
  shows the bootstrap fingerprint labelled as the server's report and the code carries no `fp`.
  The scanner fingerprints the fetched key itself (`checkScannedKey`): equal `fp` pins it
  confirmed; a different or malformed `fp`, or any other fragment, saves nothing; no fragment
  saves it as a plain contact key (`verifiedInPerson = false`), never a pin. The scan's key fetch
  goes to the code's relay: the pinned client when that is this device's relay, system trust for
  any other (it carries only the code's token, and the key is fingerprinted here). `PgpKeyActivityTest`,
  `PgpIdentityStatusTest`.
- Client-protected messages offer "Open in webmail" via `pgp.webmailMessageUrl`, which builds
  `{serverUrl}/read?mailbox=&message=` — the same route a web push click uses, so no server change
  backs it. INBOX is sent as an absent `mailbox` param, matching the links the web app builds for
  itself. It is launched as an `ACTION_VIEW` intent so an installed PWA or the user's browser handles
  it, with the session it already has; **never** an in-app WebView, which would share no session and
  would put an account-password field inside this app.
- **Reply threading (KyPost-Server #352).** Reply and Reply All send `replyToMessageId` and
  `replyToMailbox` (the row's id and folder) on `/api/mail/send` and, for an encrypted or signed
  reply, on `/api/mail/send-pgp` (owner decision Q3), never on drafts; the fields are omitted when
  null, so an older relay sees the request it always did and sends unthreaded (an older send-pgp
  ignores unknown fields rather than refusing them, so there is nothing to retry). A threading
  refusal on send-pgp gets the same "Send without threading?" prompt, which re-sends through
  `dispatchClientSend`, never the plain send. The reference reaches Compose through `ReplyThreadHandoff`, a
  process-scoped map keyed by a random token on the Intent, because `ComposeActivity` is exported
  and a plain extra would let any app thread its prefilled message onto mail in this mailbox. It
  survives the lock in `CachedDraft.replyTo`. `MailOutcome.ReplyThreadingRefused` is one of the
  relay's four exact refusal sentences (`isReplyThreadingRefusal`), matched whole: other 502s on
  this endpoint can follow a delivery and quote SMTP text, so a word match could offer to re-send
  mail that already went out. On a refusal (sent before any delivery) Compose asks whether to send
  unthreaded and only re-sends on a yes. Any other failure is reported and
  never re-sent. A send whose whole body went out without an answer (`SendBody.written`, or a 504/524 from a proxy, or an
  unreadable 200/202) is `MailOutcome.SendUnanswered`: the composer says it may have gone, keeps that with the
  draft (`CachedDraft.unanswered`) and asks before the next Send; the send and send-pgp bodies are one-shot, so OkHttp cannot silently re-send one
  after a connection failure either. `dispatchSend` allows one send in flight (the composer's `ComposeSend.InFlight`,
  started or adopted after a rotation) and records the draft it sent, so the pickup and unthreaded
  dialogs re-send from each other's result rather than looping.
- `MailOutcome.ClientSideNeeded` is relay 409 carrying `clientSideNeeded` on `/api/mail/send` — a
  client-protected account asked the server to sign or encrypt and it refused rather than silently
  sending in the clear. `MailOutcome.RateLimited` is relay 429 with `Retry-After` (the per-device
  lockout); it is mapped in `RelayMailSource.execute`/`downloadAttachment` rather than `mapErrorCode`,
  which cannot see response headers.
- Encrypted send: `MailDraft.sign`/`encrypt`/`allowPickupFallback` reach `/api/mail/send` through
  `toSendWireDto()`, deliberately *not* the shared `toWireDto()` — `/api/mail/draft` ignores them,
  so the draft path stays flagless. `/api/mail/send` has **three** 409s, told apart by which JSON
  field is present, never by status or error prose: `clientSideNeeded` (the account's key is
  client-custody; no re-send helps, hand off to webmail) and `keylessRecipients` (nothing was
  delivered; re-sending the *same* draft with `allowPickupFallback = true` is safe and cannot
  duplicate) and, before both, `code: encryption_required` (hosted rule, below). Only those 409s and the 200 are JSON — every other status returns plain text, so
  no decoder runs over it. The recipient preflight is `POST /api/pgp/recipients/check`; it reads
  contacts only, so `hasKey: false` is a lower bound and must never be worded as a promise.
  (`/resolve` still 409s for every non-client-custody account, so it remains wrong for *this* path —
  but it is no longer wrong for the app as a whole; see the client-side send bullet below.) The pickup fallback
  stores the message's plaintext on the server for seven days, which is why its confirmation copy
  is fixed in `strings.xml` and is per-message — never a remembered preference.
- **Hosted rule: mail to an address on the server goes out encrypted or not at all.** Hosted is
  `requiresEncryptedBook()` on the pairing's host. `ComposePgpController.hostedCheck` asks `/check`
  on every recipient change and again at Send, for exactly those recipients; `hostedSendStep`
  (`pgp/HostedSendRule.kt`) is the whole rule. A key on the server (`hosted`, `hasKey`) turns Encrypt
  on and locks it. That is encryption on this phone: with a server-held key Encrypt can be on too, but
  the server would get the text, so such a message goes to webmail, whatever the chip says. No key there while the server says `encryptedOnly` means nothing can be sent to
  them. Someone outside without a key is named, then gets the ordinary readable send; together with
  someone who has a key the message is refused and offered to webmail, because this app can't put
  both kinds of copies in one send yet. A failed lookup, or one that leaves someone out, stops the
  send: it never means "no key". `MailOutcome.EncryptionRequired` is the server's own refusal
  (409 `encryption_required`) on either route; `noKey` lists those without a key, and webmail can't
  help with them. Never say why an address has none: the server doesn't either, since that would give
  masked addresses away. Whoever is on `HOSTED_MAIL_DOMAIN` or on a domain of the account's own
  addresses, in any of its mailboxes (`GET /api/mailboxes`), counts as on the server whatever it
  answers (`hostedCheckOf`; exact match, never a suffix); without that list the answer is `Unknown`.
  Without a pairing it is `Unknown` too, except in demo mode: "Reconnect to server" may bring a hosted
  account. The answer comes with the account that gave it, and `MailDraft.account` binds the send to
  it; both caches are kept by account for the same reason. 429 `key_lookup_limit` and 413 stop the
  send with their own sentence. A readable calendar reply by mail asks the same check
  (`readableReply`), and "send as a new message" is a send of its own. On a hosted server every
  recipient has one form (`mail/MailAddress.kt`, cases shared with the server and webmail in
  `recipient-addresses.json`): the lookup, the domain rule and the message use it, and an entry
  without one stops the send with what is wrong. Who was named before Send is
  read first at the tap, before a typed address becomes a chip: a check that starts then, even one
  that answers inside the tap, has told nobody, and neither has the question about a missing subject or about when to send.
  An answer about recipients that changed meanwhile touches nothing on screen. `sendStarting` is one
  state from the tap until the dispatch has taken over: nothing else sends, saves or hands off then.
  Saving a draft shares that state. No readable draft goes to a hosted server either
  (`PgpComposeState.readableDrafts`, and `RelayMailSource.saveDraft` refuses it). The word given on
  pickup links covers one message (`isSameMessageAs`): a rebuilt one that differs is asked about again.
  Pins and contact keys are compared by `addressKey`, never as written: a miss skips the pin in silence.
  Self-hosted servers are unchanged.
- **A Sent copy that records a readable copy** (`X-KyPost-Readable-Recipients` in the ciphertext,
  written by webmail) decides the reader's badge (`pgp/SentCopies.kt`): "Partly encrypted" or "Not
  end-to-end encrypted". The header being there counts, not whether its entries can be shown, and only
  in the Sent folder: anybody can write it into a message they send. Entries `mailAddress` refuses are
  not shown. This app never sends both kinds in one message, so it writes neither header. No badge
  says "encrypted" before the message was opened (`openedBadge`).
- **An address list somebody typed is split by `splitRecipients`** (`mail/AddressText.kt`): a comma
  inside a quoted name splits nothing. **The From, To and Cc of a message are split by
  `splitHeaderList`:** there a quote counts only at the start of an entry, and one that never closes
  keeps the rest together, since the sender chose that text. Never `split(',')`.
- **Client-side encrypted send.** A client-custody account on an **enrolled** device encrypts and
  signs on the phone and posts ciphertext to `POST /api/mail/send-pgp`; it no longer falls back to
  webmail. `pgpComposeStateOf(hasIdentity, protection, deviceEnrolled, accountAddress)` is the whole
  rule, and its `clientSide` flag is what routes `ComposeActivity.sendEmail` to
  `ClientEncryptedSender` instead of `MailRepository.send`. Webmail remains the fallback for an
  unenrolled device, and for an enrolled one whose `accountAddress` is blank (no `From` could be
  built, so the relay would 403).
  - Recipient keys come from `POST /api/pgp/recipients/resolve` (`RecipientResolveClient`) — the
    endpoint the server-custody path must never call. Here 200, 409 and 413 are JSON while 400/500
    are plain text, which differs from `/check`.
  - The address split is `splitRecipientFields`, **not** `splitAddresses`: the latter dedupes across
    To/CC/BCC and would collapse a BCC recipient into the To header.
  - To+CC share one ciphertext per `KeyProfile` (key version, post-quantum or not); each BCC gets its
    own, so no BCC recipient's key id appears in a packet another recipient can read. A classical key
    in a post-quantum message would undo it, so the two never share one. The To+CC groups must stay
    first — index 0 failing is a hard 502 while later failures only become a `warning`.
  - **Which version a send uses** (`PostQuantumSendTest`). The resolve request says `acceptsV6` and
    whether the message is signed; the relay then names each recipient's v6 key when it has one that
    may be used. Each group is signed by the account's active key of its own version. A signed send
    whose ring here holds no v6 signer asks once more with `acceptsV6: false`; an unsigned one needs
    none. The Sent copy and drafts use the account's v6 key only when bootstrap says `v6Ready` (every
    device reads it) and the ring holds it, else v4 (`ActiveSigners.forOwnCopies`).
  - The Sent copy alone carries `X-KyPost-Classical-Recipients`, the addresses reached without
    post-quantum encryption, inside the ciphertext. It names Bcc, so no delivery may carry it.
  - `OutgoingEnvelope` has no `bcc` field by construction, and the writer emits a fixed, closed
    header set — that is what structurally guarantees the relay's forbidden headers (`Received`,
    `Authentication-Results`, `Return-Path`, `Bcc`) can never appear.
  - The real subject rides inside the ciphertext as a protected header; the outer subject is always
    `OUTER_PLACEHOLDER_SUBJECT`, matching `pgpmail.OuterPlaceholderSubject`.
  - The Sent copy is encrypted to the public half of the **vault** key (`PgpEncryptor.ownPublicKey`),
    never to bootstrap's `publicKey`: a hostile server supplying "your" key would otherwise get a
    readable copy of every message sent.
  - **The held key must be the account's before it signs a send or a draft.** `ClientEncryptedSender`
    and `ClientEncryptedDraftSaver` ask `accountKeys` (`ComposePgpController.accountKeys`:
    a fresh bootstrap, the fingerprints computed from its `publicKey` and `publicKeyV6`) before the
    unlock prompt and compare the last answer with every key they sign or encrypt an own copy with
    inside `withSigners`; after a prompt they ask again, because the key can change while it is up. No answer is `AccountKeyUnconfirmed`,
    another key is `KeyNotTheAccounts`; both send and save nothing, signed or not. It only ever
    refuses: what is encrypted to stays the local key. Never compare against the cached bootstrap,
    which a key change outdates.
  - A **locally pinned contact key outranks the relay**: `ClientEncryptedSender` fingerprints the
    resolved key and the pinned one itself (`PgpFingerprint.compute` over the key bytes, never the
    relay's `fingerprint` field), answers `KeyChanged` on a disagreement, and encrypts to the
    pinned bytes on a match. It is the write-path counterpart of `RoomLocalSignerKeys` on the read
    path; without it the outgoing key is only whatever the relay chose to hand back. `localKeys` is
    deliberately not defaulted.
  - A contact pinned by a v4 key whose relay answer is a v6 key is asked for again with
    `acceptsV6: false`. Only when that v4 key still matches the pin is the v6 key an addition; else it
    is `KeyChanged`. A pin made or confirmed on this device then keeps its v4 key until the new one is
    verified; a merely synced key moves to v6. A failed second ask sends nothing.
  - The choice of keys rests on what this device trusted when the relay was asked. `send` reads that
    again (`trustedKeys`) after its last wait, right before it encrypts, and chooses anew when a contact
    sync changed it meanwhile; after three choices it sends nothing. Put no suspending call between
    that check and `withSigners`. It reads them once more when the message is encrypted, right before
    the transport, and sends nothing if they changed. Each read is one database transaction for all
    recipients (`keysForAll`), never one per address.
  - `PgpEncryptor.encrypt` picks the subkey itself, so the caller passes the `KeyProfile` it grouped by
    and a key of another kind by then (one subkey expired) is refused.
  - Every copy repeats the attachments. `encryptedAttachmentBudget` (the same sum as webmail's, from the
    relay's 25 MiB per message and 64 MiB per request) is measured against the copies of the final
    keys. Before the unlock prompt only what fits under no choice of keys is refused.
  - Two rules make that pin **fail closed**, and both were once open. A pin that will not
    fingerprint is a REFUSAL, not an absence: `ContactMappers.toEntity` stores a relay key verbatim
    when `PgpFingerprint.compute` rejects it (unbound subkey, trailing ring) and keeps the previous
    fingerprint, so the lookup can hand back a pin that fingerprints to null — collapsing that into
    "never pinned" let a relay erase an in-person pin by serving a BROKEN key and then substitute
    any key it liked, where serving a merely different one would have been caught. And the lookup is
    `ContactDao.pinnedForEmail`, never `search`: `search` is the autocomplete query, name-ordered and
    capped at five rows, and the relay supplies the contact list, so same-address decoys sorting
    ahead of the pinned contact evicted the pin from its own lookup. `pinnedForEmail` is unbounded
    and unordered; the exact-address match stays in Kotlin so a substring cannot admit a lookalike.
  - `tier == "key_changed"` is a broken TOFU pin and must stay a distinct, louder outcome — never
    folded into "no key on file". There is **no** pickup fallback on this path and there must not be:
    the server-side one works by storing plaintext, which is what client custody exists to prevent.
  - `accountAddress` is bootstrap's `suggestedUserIDs[0]` and nothing else — the server derives it
    from the same expression `handleMailSendPGP` feeds to `resolveMailFrom`. Do not derive it from
    the public key's User ID or the self-contact. The account's own addresses are `addresses`
    (`accountAddresses()`), which Reply All (`replyAllRecipients`) leaves out, tagged or not, together with
    those of `ReplyFrom.allOwn`: bootstrap's
    `accountAddresses` (KyPost-Server #453, real sending address first, then verified aliases) when
    the key is present, even as an empty array, else `suggestedUserIDs` for older relays. Never
    repurpose `suggestedUserIDs`: it drives key User IDs and puts a non-address login first.
  - The bootstrap is cached only if the generation captured before the fetch is still current,
    checked under the same lock as `resetSessionCache`; a stale fetch reads as couldn't-check.
  - `ComposePgpController` caches the **bootstrap**, not the composed state: custody is fixed at key
    creation but enrollment can change mid-process, so it is re-probed on every `composeState()`.
  - Sign-only is impossible (the relay accepts `multipart/encrypted` only), so the two chips are
    coupled when `clientSide`.
- Inbox tabs come from the relay's `tabs`/`label` response fields. IMAP system keywords (`$…`,
  `\…`) are message state, never tabs: `KeywordTabs.isSystemKeyword` filters them in `buildTabs`
  and on both the write and read side of `KeywordSettings`. They stay on `Email.keywords`, where
  `isFlaggedPhishing` reads `$Phishing`.
- Inbox search (`MailRepository.search` → `GET /api/mail/search?q=&mailbox=&limit=`) searches the
  folder on screen, all fields. Results are never written to Room (they are a view of the folder,
  not its sync window), each row is stamped with the searched mailbox, and they replace the list only while their query and folder are still on
  screen (`applySearchResults`). A folder switch, a notification tap or editing the submitted text ends the search; a failed search shows the folder list. The query is
  kept out of the saved-state Bundle. `InboxSearchTest` covers the stale-result guards.
  Because a result has no Room row, opening one passes its To/Cc to the detail screen
  (`email_sent_to`/`email_cc`). They seed Reply All and are handed to `fetchBody`, which uses them
  when no row exists (`SearchResultReplyAllTest`).
- `showThemed()` (`ThemedDialog.kt`) shows a native AlertDialog through `showSecurely()` and then
  tints its native surface (shape and insets kept), title, message, buttons, list rows and fields in the active palette
  (STYLE_GUIDE.md §6). A dialog is its own window, so the Activity's theme walk never reaches it.
  `ThemedDialogsTest` names the dialogs that must use it. The message screen's eight actions use
  `@dimen/detail_action_size`: 35dp below a 360dp window, 40dp from it, 44dp from 400dp, so all
  eight are on screen at 320dp and 360dp (`EmailDetailActionRowTest` checks positions, since
  overflowing fixed-size buttons keep their size and are only clipped).
- "Move to folder" (`MoveToFolder.kt`, detail screen) offers INBOX, the relay's top-level folders
  and the Archive subfolders, minus the message's own folder (`moveTargets`), and runs
  `MailRepository.move`, so the local row goes only once the relay confirms the id.
- Long-pressing an inbox row starts selection mode (an AppCompat `ActionMode`: Archive, Move,
  Junk, Delete, Snooze). Taps toggle rows, swipes are off, and a folder switch or search ends it. Bulk
  actions go through `MailRepository.mutateAll`, one relay call per source folder, with the same
  claim-before-queue guard as a single action (`beginRemovals`; session and account captured at
  the tap). That method
  applies rule 2 above to a batch: it drops only ids absent from `failed[]`, and only when
  `processed` equals their count. A shortfall `failed[]` does not explain (the relay stops early on
  a cancelled request) confirms none.
  A selection holds at most `MAX_ACTION_IDS` (500, the relay's per-request cap); `toggleSelected`
  is the only entry point and refuses the 501st row with a toast. Search results replacing the
  list end the selection, so a bulk action never covers rows the user can no longer see.
  Selected rows have their folder pinned when the action is tapped, and the optimistic removal
  matches (folder, id), so a Move answered after a folder switch cannot hide a same-id row in the
  folder now on screen (`aLateBulkMoveRemovesOnlyRowsFromTheirOwnFolder`).
- Inbox swipes and bulk actions are undoable: the rows are hidden at once, a 5 s Snackbar offers
  Undo, and the relay is asked nothing until the window closes. One bar covers everything held:
  a new action replaces the bar (`DISMISS_EVENT_CONSECUTIVE` commits nothing), and its Undo takes
  back every held action. The bar itself closes the window (`commitsOnDismiss`: timeout or
  swipe), because Android stretches its timeout for the accessibility "time to take action"
  setting and a separate timer would commit while Undo is still on screen. Only the bar on screen
  commits: a replaced bar can still time out after its replacement shows, and that dismissal is
  ignored (`onUndoBarDismissed`). `PendingRowActions`
  runs each held action exactly once, at that dismissal or at `onStop` (leaving the screen
  confirms it), or never once undone. A process killed in the foreground inside the window loses
  the action, so the mail stays where it was. The detail screen's actions finish the Activity and
  are not undoable. `InboxUndoTest` and `PendingRowActionsTest` cover this.
- The folder picker's Sent and Drafts entries never guess a mailbox name. Each tap lists the
  top-level folders (`GET /api/inbox/folders`, no parent) and opens the folder whose `special`
  field carries the RFC 6154 role (`sent`, `drafts`), which is how a localized "Gesendet" is found
  (`specialFolderPath`). Older servers send no `special`, so the fallback is the first leaf
  matching the server's own alias list (`SpecialFolder`, mirroring `special_folders.go`). A
  flagged path is remembered for the process so `specialFolderOf` labels it once opened.
- "All folders" in the folder picker opens `FoldersActivity`, one level per screen, which returns
  the tapped path for the inbox to open; a custom folder is titled by its leaf, and only a
  top-level or INBOX-child path counts as Sent or Drafts (`specialFolderOf`), so `Projects/Sent`
  stays the user's. The top level adds back Archive (`withArchive`), which the relay omits.
  Rename and Delete show only on `deletable` rows, because the server refuses both for built-in
  and top-level folders; creating at the top level says so first. The server answers several
  refusals (subfolders present, name taken) with a plain-text 502 that reads as a mail server
  fault, so the screen checks first: Delete lists the folder's children and refuses locally,
  and Rename refuses a sibling's name (`folderNameProblem`, which also enforces one level and
  keeps the dialog open). Mutations run on `MailBackgroundExecutor`. A rename or delete that
  moves the inbox's open folder returns its new path (`movedOpenFolder`), so the inbox does not
  keep refreshing a mailbox that is gone.
- The inbox asks for `preview=1` (KyPost-Server #351): at most 200 characters of plain text the
  server flattened from a body it already holds, shown muted under the sender in
  `item_email.xml` as plain `TextView` text, never markup, with format characters (bidi
  overrides, zero-width, tags; whole code points) dropped (`previewText`). A delta "updated" row carries none and keeps
  its stored one; any other row takes what the server sent. It is never stored for a
  `pgpEncrypted` row, whatever the server sends, and `clearServerDecryptedBodies` clears an
  encrypted row's preview even without a cached body. An older server sends none and the row
  shows no preview; a body is never used as one. The preview is not passed to the detail
  screen: a summary must not be quoted or rendered as if it were the message.
- **Encrypted rows show their own subject and sender name** (`pgp/ListHeaders.kt`) once the key is
  held in `EnrollmentSession`; the list never asks for an unlock. Only rows on screen are read, with
  the members whose names a conversation row shows (`conversationNameSources`, at most
  `NAME_READS_MAX` for one screen of rows), three fetches and one decryption at a time; a row that
  leaves the screen ends its request (`executeDecodingCancellable`). `MemoryBudget.LIST_PAYLOAD_BYTES`
  and `LIST_PLAINTEXT_BYTES` limit each; a larger message keeps its placeholder. The results live in `ListHeaders`,
  in memory, keyed by account, folder, id, time and sender, and go in `EnrollmentSession.clear()`; a
  result from before a clear is refused by its epoch. Each clear also empties the row views at once
  (`ListHeaders.onForget`, `EmailAdapter.forgetShown`), a stopped inbox's too. A failed read waits
  1 minute, doubling up to 1 hour; pulling to refresh or coming back asks again at once. They are applied only when a row is painted
  (`EmailAdapter.shown`): `Email`, Room, Intents, Bundles, search and every action keep the server's
  row. The encrypted From gives a name only when its one address is the row's. No text of the message
  is shown.
- The inbox is fetched with `bodies=0`, so **an inbox row never carries a body** and the `emails`
  table is a cache of the messages actually opened, not a mirror of the window. `fetchBody` fills a
  blank one from `GET /api/mail/body` and writes it back. Two rules hold this together, both with
  tests named for them in `MailRepositoryTest`:
  - A blank body on a `pgpEncrypted` row is the client-protected shape, not a cache miss — fetching
    there turns it into `BODY_UNAVAILABLE` and drops the webmail handoff. Signed-but-not-encrypted
    mail is *not* `pgpEncrypted`, so it fetches and keeps the server's copy as the fallback for a
    signature this device cannot verify.
  - `reconcileFetchResult` preserves a cached body whenever the response carries none, on both write
    paths. The relay answers `"delta": since > 0`, so the daily self-heal arrives as a *snapshot*
    through `replaceFolderSnapshot`, whose `@Upsert` rewrites whole rows — without this it would
    blank every opened body once a day, per folder.
- Email bodies carry the relay's `bodyMode` (`html`/`plain`) through the Room cache and into
  `EmailDetailActivity`; plain bodies must be escaped into whitespace-preserving block markup for
  HTML fallback/quoting, while HTML bodies must not be detected by content when the server supplied
  a mode. The detail screen renders known plain bodies in a native wrapping `TextView`, so email
  reading never requires horizontal scrolling.
- Calendar invites (`mail/CalendarInvite.kt`, `CalendarHandoff.kt`). KyPost writes no calendar
  and syncs none (DAVx5 does that). The detail screen downloads the first listed `text/calendar`
  part (else `application/ics` / `.ics`) and parses it on the device with a strict RFC 5545
  subset parser — no ical4j. Over 256 KiB, over 50 VEVENTs, or any structural error refuses the
  whole invite; a refusal or throw only hides the card. Only a VEVENT's own properties count
  (a VALARM's DESCRIPTION does not); RECURRENCE-ID overrides are never the headline event; an invite with no series master
  (override-only, e.g. an Outlook single-occurrence update) does not parse and shows no card.
  Lines are unfolded as bytes before UTF-8 decoding; dates resolve STRICT; format characters
  (bidi, zero-width) are stripped from text and refused in addresses. The organizer is shown as
  its bare `mailto:` address, never CN, and the card says when it is not the From address — the
  sender writes both. A TZID over 128 chars, or one no IANA, last-2/3-segment or ICU Windows-name
  lookup resolves, is read as floating and the card says so. **Add**
  fires `ACTION_INSERT` on `Events.CONTENT_URI` (no calendar permission) and only on a tap;
  CANCEL and REPLY offer no Add. Under Hostile Location Protection every calendar handoff,
  including the "Create event from this email" overflow item (subject and body only, no date
  guessing, never the decrypted body or protected subject), is confirmed first. A "Create
  event" tap during the body fetch waits for it (`BodyFetchGate`) rather than going out
  subject-only. The card is
  only as reliable as the relay's listing: invites appear only when `hasAttachments` is true.
- RSVP (Accept/Maybe/Decline on the invite card) answers through KyCalendar first, exactly as
  the web client: `MailRepository.answerInvite` → `POST /api/calendar/rsvp` with the listed
  part's `index`, `messageId`, folder and PARTSTAT, never the ics and never a `recurrenceId`.
  The contract is `docs/KYCALENDAR-RSVP.md` (KyPost-Server `docs/NATIVE-RSVP.md`); `calendarAnswer`
  maps it. Only `kycalendar_off` and `no_event` fall back to mail; every other answer (and a
  network error) is shown and re-arms the buttons, and nothing is mailed. Deviation: a 404 with
  no JSON body is a relay that predates the route and counts as `kycalendar_off`.
  - The fallback is `RsvpPhase.CONFIRM_MAIL` in `RsvpTracker`; whichever screen shows the invite
    asks, naming the reason ("KyCalendar is not in use for this mailbox" / "has no event for this
    invitation"), and `confirmMail` lets exactly one confirmation send.
- The mailed fallback sends an RFC 5546 REPLY through
  `MailRepository.send` with `MailDraft.calendarReply` → `/api/mail/send` `calendarReply.ics`
  (KyPost-Server #354), addressed to the ORGANIZER.
  - `rsvpDraft` copies UID and SEQUENCE, restates RECURRENCE-ID without TZID (the REPLY has no
    VTIMEZONE), adds DTSTAMP, folds at 75 octets. An unreadable SEQUENCE or RECURRENCE-ID means
    no RSVP.
  - ATTENDEE (`rsvpAttendee`) is the user's own address the invite lists, its plus tag kept. With a
    receipt only addresses the message was delivered to count, masked ones first; without one and with
    none listed, the first address, or nobody when the mailbox has a masked address. One that is not
    `accountAddress` is also sent as `from`. No attendee, or a failed lookup, means no RSVP.
  - **Always** unencrypted and unsigned (the relay 400s `calendarReply` beside either flag), so
    each mailed RSVP is confirmed in a dialog that says so. The draft never sets `sign`/`encrypt`.
  - Buttons need the part listed as `text/calendar` with `calendarMethod` REQUEST (#353): an older
    relay ignores `calendarReply` and would send plain mail. Only a 200 carrying
    `"calendarReply": true` (#354) is an RSVP (`rsvpResult`). A 200 without it means the
    organizer got plain mail: the user is told their calendar may not update, and nothing is retried.
  - A refusal shows the relay's reason; nothing else is sent instead. Only a definite refusal
    (`refusedBeforeSending`) re-arms the buttons; a timeout says "may have been sent".
  - `RsvpTracker` (process-wide, keyed on UID + RECURRENCE-ID + SEQUENCE + DTSTAMP) owns RSVP state;
    screens derive their buttons from its `phases` and an answer never touches the Activity that
    started it, so a rotation can neither double-send nor miss the outcome. A raised SEQUENCE or
    later DTSTAMP is answerable again. An unsure send stays locked across a rotation; a fresh open may retry.
    Both the KyCalendar call and the mail capture `ProcessState.generation()` and
    `MailRepository.currentAccount()`; `answerInvite` and `sendMail(draft, account)` refuse a
    replaced pairing from the same read that authenticates the request (the `MailAccount` shape
    of #155), so an old account's answer never reaches a new relay. `RsvpTracker.answered` and
    `complete` drop a completion from an ended session (no state, no toast).
- Invite card states (KyPost-Server #606). `InviteAnswers` remembers each answered revision as
  SHA-256 digests only (no title, place, time, address or UID readable), at most 200; a newer
  REQUEST (higher SEQUENCE, or equal SEQUENCE and later DTSTAMP) says which of time, place and
  title changed and asks again. Its prefs file is deleted by the pairing purge and the Hostile
  Location Protection enable path, and nothing is read or written while protection is on.
  `record` runs off the main thread under `InviteAnswers.withWritesBlocked`'s lock, and the
  enable path flips the flag and deletes the file inside that lock, so an answer finishing
  mid-purge cannot recreate the file (`InviteAnswersTest`). A CANCEL
  shows "Cancelled" and no answer buttons. The first `CONFERENCE` that is an `https:` URL with a
  host and no credentials gets "Join meeting (host)", which goes through the same confirm as a
  message link (`confirmOpenLink`) to the system browser; other schemes are ignored. The device
  calendar actions ("Add to calendar", "Create event") are unchanged.
- `pgp/deliverReadOutcome` owns completed attachment arrays inside the worker until rendering
  accepts them. Cancellation across the dispatcher return, render rejection, or a rendering
  exception wipes unadopted bytes; successful adoption transfers cleanup to the detail Activity.
- `renderableBody`/`blockExternalResources` strip remote resources from **both** reader variants
  before anything reaches the WebView; "Show images" restores `<img src>` and a remote
  `background` on a table part, so a message whose only picture is one still gets the bar. An
  `<iframe>` is dropped whole, because `srcdoc` carries an inline document no attribute strip
  reaches. Form controls are removed too: `input`/`select` whole, `form`/`button`/`textarea`
  unwrapped to their text. `EmailDetailActivityTest` is the contract for that. Rewritten style
  text is written back raw, so `styleData` escapes every `<` as `\3C `: a comment, `@import`,
  escape or `!important` strip could otherwise assemble `</style>` and hand the rest to the
  WebView unsanitized (`StyleRewriteInjectionTest`). CSS escapes are decoded hex and non-hex alike.
- A message with any text or background colour of its own (attribute, inline CSS or `<style>`) gets
  `mail/MailPaper.kt`'s page in every theme: white with `#111111` ink, or the solid colour its
  `<body>` asks for, and none of the dark theme's wildcard rules. Ground and ink always change
  together: a `<body>` text colour counts only with a solid page, on `<body>` or in `<style>`. A message without colours keeps the theme's pair and those rules. The rule matches
  KyPost-Server's `emailCss.ts`; change both. The two values reach the reader's `<style>`, so they
  are only ever `SAFE_COLOUR` matches. `MailPaperTest` is the contract.
- A blocked `<img>` keeps its layout with a generated SVG box holding its escaped alt text
  (`standInForBlockedImage`); a hidden or tracking-size one is removed. "Show images" restores the
  sender's URL. At most 300 boxes per message, because each is far longer than the tag it fills. The
  mismatched-link check covers the alt text of every image that cannot load, also after "Show
  images" (an unresolved `cid:`), but not of an inline picture that is already shown.
- A tapped http(s) link in a message never opens directly. `mail/LinkTarget.kt` parses it once with
  OkHttp's `HttpUrl`, which parses like a browser: userinfo is not the host, a backslash ends the
  authority, and IDNs come out as `xn--` punycode. The confirm dialog shows that host, and the
  re-serialized `HttpUrl` is what gets opened, so the confirmed host and the loaded page cannot
  differ. The dialog is palette-themed (`showThemed`), with the host and address in the bundled
  IBM Plex Mono. Separately, `blockExternalResources` outlines any anchor whose text reads as an
  address on a different host (`linkTextMismatch`; `www.` and subdomains of the shown host agree)
  and appends "⚠ real-host" after it. That is advisory: the confirm dialog is the guard. A
  `$Phishing`-flagged message adds a warning to the dialog. `mailto:`/`tel:` open as
  before, and every other scheme stays refused. `LinkTargetTest` covers the parsing.
- Decrypted reader variants share a sanitizer-enforced aggregate data-image allowance, covering
  literal data URLs and rewritten CIDs even after "Show images". The 128 KiB inline ceiling leaves
  larger parts available for attachment open/save under the separate 4 MiB attachment budget.
  `MemoryBudget` counts conservative retained/render image buffers and reserves at least 4 MiB
  read headroom; this is not a bound on general HTML parsing or WebView image decoding.
- Keyword tuning is managed in `KeywordSettingsActivity` and persists both hidden/visible state and
  the user-defined drag order used by Inbox tabs. Newly discovered keywords append to that order.
  Its RecyclerView owns theming its checkbox rows because the global theme walker deliberately
  skips RecyclerView children.
  The Inbox freshness label stays centered immediately below those tabs. Before the first
  successful refresh it reads "Not updated yet", so its row never appears empty and the first
  success does not shift the message list.
  Each inbox row shows `atUtc` in the device zone (`inboxRowDate`: time for today, date otherwise,
  blank if unparseable). The "No messages in {folder}" empty state shows only once that folder has
  refreshed successfully (`inboxEmptyVisible`): a loading or unreachable folder never reads as empty.
  A refresh that lands mail above the top row scrolls to it when the list is at the top;
  otherwise a "N new messages" pill (`inbox_new_mail` plurals, polite live region) over the list
  counts it and scrolls up on tap. Only a repaint of the folder and tab already painted counts,
  and a pending saved-position restore wins. `InboxNewMailTest` covers both branches.
- Theme selection is managed in `ThemesActivity`: a System default / Light / Dark radio group
  (`ThemeMode`) over the six ky-ui pairs (`THEME_PAIRS`: Busnes, Matter, Ocean, Forest, Ky,
  Nord). Values mirror ky-ui `src/themes.js` and `src/tokens.css` exactly. `DEFAULT_THEME_CHOICE`
  (Busnes, System) is the only fallback. The pair ID is saved under `kypost-theme` and the mode
  under `kypost-theme-mode`; `saveThemeChoice` always writes both. `resolveThemeChoice` reads old
  single-key names: a surviving half (`Busnes Light`, `Dark Matter`, `Ocean`, `Forest`,
  `Patina Ky`, ...) becomes its pair with that half forced (`LEGACY_THEME_NAMES`). "Follow system"
  and every removed palette reset to the default. `ThemeMigrationTest` covers both.
  `themePaletteFor(choice, systemDark)` picks the half; `getStoredThemePalette` reads
  `systemDark` from the context's `uiMode`. A night-mode flip recreates the Activity; a screen
  that declares `uiMode` in `configChanges` (`KyIdentitySignOnActivity`) must repaint in
  `onConfigurationChanged` instead. `FollowSystemThemeTest` covers both kinds. Palette colors are
  opaque six-digit hex without exception: `blend()` returns `Color.rgb`, so alpha in `line`
  survives as a fully opaque near-black in `applyEmptyStateBackground`.
  `ThemePaletteTableTest` holds that rule and pins the ky-ui values.
- Status colours are per half (`ThemePalette.danger/warning/success`), never the accent. The
  soft fill is `statusSoft()`, which is ky-ui's 12% `color-mix` over `panel`. Draw states
  through `StatusTone` and the helpers: `applyStatusBadgeTheme`, `applyStatusText`,
  `applyWarningCalloutTheme`, `applyDangerButtonTheme` and `applySuccessChipTheme`. A status always
  carries a word plus a dot or icon. `StatusColourGateTest` ports ky-ui's
  `check-status-colours.mjs` (180 checks): a new or changed half must pass it.
- `SettingsActivity` is only a hub for existing settings surfaces: Security, Themes, Keywords,
  Pairing, PGP Key, Signature, and About. Keep settings logic in the destination screens rather
  than duplicating it in the hub; Signature's destination is `SignatureSettingsActivity`.
- The signature (`MailSignature.kt`) is this device's own ("mobile signature"), separate from the
  web signatures KyPost-Server stores: the app never fetches or uses those. Plain text in its own
  private preferences file (not Keystore, not synced), with an on/off switch (off for a new
  install; a signature saved before the switch existed stays on) and "Add to replies" / "Add to
  forwards" (on). Text follows the server's `config/signatures.go` rules (`signatureProblem`): at
  most 2000 code points, no control characters but newline and tab, no bidi override or isolate
  characters; refused text is shown inline and not saved. It is account data: the pairing purge
  deletes the file, and so does a security wipe. It is a user-typed setting, not mail metadata, so
  Hostile Location Protection does not suppress it. Compose escapes it and places it as web does
  (`withSignature`, KyPost-Server `docs/SIGNATURES.md`): a blank line each side, above any quote,
  no `-- ` delimiter. `EmailDetailActivity` passes `EXTRA_KIND` (internal launches only) so the
  reply/forward switches apply. Inserted once on open, never into a restored or edited draft nor
  above text another app shared in; edits in the body are left alone. A signature-only body
  counts as content, so Back on an untouched composer prompts once. `MailSignatureTest` covers
  the rules and placement; `ComposeSignatureTest` the escaping, switches, restored draft, share
  exclusion and persistence.
- Primary navigation uses `bottom_nav_menu.xml` for both phone bottom navigation and the rail on
  Inbox, Compose, Contacts, and Settings. The rail shows on `w600dp` windows (the Material medium
  width class: an unfolded book-style foldable, a tablet, a phone turned sideways) **and** on
  `notlong` ones at least 440dp wide (a squarish 475x751dp book-fold cover screen). A long phone, a
  tall flip's inner screen, a tall cover screen and a squarish flip cover below 440dp keep the
  bottom bar. `ui/WindowLayoutRulesTest` resolves these qualifiers at real foldable sizes. Each rail
  layout exists once in `layout/` (`activity_*_rail`, `activity_compose_wide`) and is swapped in by
  `values-w600dp/layouts.xml` and `values-w440dp-notlong/layouts.xml` aliases; `nav_is_rail` follows the
  same two qualifiers. Compose has two rail layouts: `activity_compose_wide` (two columns, w600dp)
  and `activity_compose_rail` (the phone body from `compose_phone_body` beside a rail, for a 440-600dp
  `notlong` window). `LayoutVariantIdsTest` checks every alias target carries the phone layout's
  ids. Both bars follow the suite shell rules (`applyPrimaryNavigationTheme`): `panel` with a
  1dp `line` hairline toward the content and no shadow, outline icons (`ic_nav_*`), and the
  active item in an `accentSoft` pill with `inkStrong` icon and label. The rail pads by the
  status-bar inset only; AppCompat already places it below the action bar. The top bar
  (`applyKyPostTopBar`) is the brand row, a 28dp logo tile and an `inkStrong` "KyPost" with
  nothing under it, then the page name as a separate sentence-case title after a hairline.
  Settings is a list of rows (`settings_rows.xml`, `applyListRowTheme`): icon, title over
  description, chevron, hairlines between rows, capped at 720dp by `ComposeColumn`. Each row keeps
  the id and click of the button it replaced. The item order is Inbox, Compose, Lock, Contacts,
  Settings; Lock is an action that either locks immediately or opens Security when app lock is
  disabled, not a selected destination. Keep the destination behavior in `AppNavigation.kt`. Primary
  destination switches reuse existing destination activities with `FLAG_ACTIVITY_REORDER_TO_FRONT`
  and use the 120ms card-slide animations in `res/anim/nav_card_*`; settings subpages and security
  handoff use normal platform transitions. A screen being left keeps its own item checked so that
  reordering it to the front later cannot reveal the destination it previously launched. The rail
  sits on the **right** by default; Themes offers Rail position Right / Left (`RailPosition.kt`,
  the `kypost-rail-position` key in the settings prefs, `RailPositionTest`). The sides are physical,
  so a right-to-left locale swaps which layout edge they are. Every rail layout declares the rail
  last; `placeRail` moves it first for Left. A screen resumed after the setting changed recreates
  (`LockedActivity.onResume`). With the rail on the end edge, in the Inbox | message split the
  message pane (`EmailDetailActivity`, `detailRail`) carries the rail and the inbox pane hides its
  own navigation, giving List | Message | Rail; with it on the start edge the inbox pane keeps it
  and the message pane hides its own, giving Rail | List | Message; `ui/observeSplitPane` decides "in a split" from
  embedding plus a pane narrower than the window, because a message kept full width is embedded
  too. Outside a split the message rail follows `nav_is_rail`. Its Inbox item closes the
  message. Compose, Contacts and Settings are `alwaysExpand` in `split_config.xml`, so starting
  them from that pane fills the window instead of opening beside the list. A separating vertical fold (a book-style foldable
  half open) splits along the hinge instead of 40/60 (`SplitInitializer`'s calculator,
  `splitsAtHinge`); a flat fold keeps 40/60. `applySideInsets` (run by `LockedActivity` after
  `onCreateUnlocked`) pads the content view by side system bars and short-edge cutouts and hands
  its children insets without them, so a landscape cutout or 3-button bar never covers content and
  nothing pads twice. Folding or unfolding recreates the Activity: the inbox saves its scroll and
  folder, Compose restores its draft through `ComposeDraftCache` (only once the screen that saved
  it is destroyed; a draft whose screen is still alive in the back stack is never restored into
  another), and a scroll view whose position
  should survive needs an id (`settingsScroll`). Rail
  insets must clear both the status bar and top app
  bar; content top insets must clear both too, because edge-to-edge content otherwise starts under
  the custom ActionBar. Ask for insets with `requestInsets`, never
  `ViewCompat.requestApplyInsets`: AppCompat passes the content its insets only when they change, so content
  set on a laid-out window would get none (`ui/LateContentInsetsTest`). Launcher artwork shown inside the app is clipped to the shared 14dp panel
  radius so its dark source-image corners do not clash with lighter themes. Inbox remains the
  selected primary destination for mail folders, but its
  displayed label must mirror the active folder so Junk/Trash/Archive do not leave Inbox highlighted
  by name.
- Unread counts are local-cache counts, not server totals: each keyword chip shows how many unread
  rows of the folder on screen carry it (`KeywordTabs.unreadCounts`, with a spelled-out
  `contentDescription`), and the folder picker shows `EmailDao.unreadCounts()` per folder as of the
  last cache read, Archive summing its subfolders (`unreadInFolderTree`). Counts are only ever
  re-read from Room, never adjusted by arithmetic: a refresh reads rows and counts in one
  transaction (`cachedEmailsAndUnread`), and a confirmed read, unread, swipe or bulk action
  (once its Undo window lets it go) re-reads them on the Inbox IO thread whatever folder is on
  screen (`recountUnread`); a detail-screen removal shows at the next refresh. Chip counts skip
  rows held for Undo, as the list does. A
  chip's keyword lives in its `tag`; its text carries the count, so never read the keyword from
  the text. Paged-in rows count too, and their read state only refreshes when paged again. No
  launcher badge.
- Keyword refresh is best-effort every 90 seconds while inbox UI is foregrounded (both connection modes).
- Background keyword staleness is accepted; app catches up on next foreground refresh.
- A refused Room write rolls back the entire import. Only report success, mirror or schedule sync after the edit commits.
- Rebase complete authenticated JSON snapshots with `mergeContactBook`. Preserve unknown fields, block conflicts and dangling group memberships, and never publish a partial merge. Offer Keep phone version, Keep web version and Decide later for concurrent contact edits. Scope decisions to the exact versions reviewed in the current account.
- Hosted contacts require the encrypted web book. Reject legacy contact, dedupe and group traffic
  to production, staging and demo Mail hosts regardless of build brand. Do not acknowledge pending
  edits on refusal. Stop before adoption, retained-contact decisions, device mirroring, changes
  to local contacts and group refresh. Use the non-secret stored origin even when locked.
  Recheck at Room writes. Unknown origins cannot authorize mirroring or mutation. Leave the offline sample database independent.
  Only `HostedSignIn` may install the scoped Mail subkey after verified App Link sign-in.
  - That sign-in stores the pairing before the server has a push address. `PushState.registrationOwed`
    says so by the device that was last registered, never by the time of the last sync, which a pull
    writes too. `PushSyncCoordinator.registerIfOwed` settles it after the sign-in, at the start and on
    every return to the app, also when the key for the next certificate is missing. Until then every
    pull goes out. Self-hosted pairings owe nothing: they register while pairing. A new Firebase address is
    owed from before the server is asked, and both push services work in `KyPostApp.appScope`: Android ends
    the service itself as soon as its callback returns.
  - An answer that finds the app locked waits in `PendingSignIn` (memory only, gone with the sign-in, after
    18 minutes by `elapsedRealtime` and at `ProcessState.resetAll`); `UnlockActivity` goes on to it alone and
    opens nothing else. It leaves a one-time note in memory (`handOver`): the callback screen is exported, and
    opened empty without that note it closes itself and touches nothing.
  - From the exchange on the server has a device for this phone. If anything fails before it is stored, the
    app deregisters it, also when the screen is closed. Storing it is not cancellable, and
    `SecurePairingStore` updates its state in the same step as the file: a device that is on disk is
    never taken back. Whether the app is locked is asked before the storing begins, never in the middle of it.
    Device credentials and the setup token go only over the certificate the exchange saw, also before a pin is
    stored. A pin that is stored for this server stays: it may be newer, and it holds the key of the next
    certificate. Storing also ends a pairing that still waits for approval (`ApprovalWait`). Once it is stored, the device the same account had on this phone before is
    deregistered, best effort: the server gives out a new one for every sign-in. Another account, and contacts that aren't this
    account's, are named; the contacts go only when the user says so (`HostedCompletion.removeHeld`, which holds the
    registrations), and not if another account was paired or is reconnecting while the question was open.
    The keys for storing are taken once, before the last look at the lock, and read the previous device too. If a
    step after the pairing fails, the waiting approval and the previous device still end.
  - An unlock counts from its start (`AppLockManager.beginUnlock`: before the PIN check, before the fingerprint
    prompt). A lock or a new grace window since then wins: `UnlockAttemptResult.LockedAgain`, and
    `UnlockActivity` stays where it is and opens nothing.
  - The callback's task is hidden from the recents, so it opens the inbox in the app's own task.
  `HostedBookSync` runs from the foreground Contacts screen after a system unlock.
  Suppress automatic refresh only within 30 seconds of a successful sync on the same
  device with no pending edits. Manual refresh always bypasses this freshness window.
  Use a fresh Keystore-generated GCM IV per wrap. Only decryption accepts a stored IV.
  Room v19 stores the complete snapshot in chunks alongside the edit outbox. Keep the
  authenticated baseline until the new snapshot and exact acknowledged edits commit together.
  Webmail alone migrates readable books. Defer conflicting writes until the user chooses
  the phone or web version. Warn before excluding web-deleted groups from a retained
  phone version. A change in the affected groups invalidates the choice.
  `ContactBookCrypto` implements the web envelope and address tags. It must
  receive the verified foreground keyring scope, never a scope inferred from the book response.
- Self-hosted contact sync (`contacts/` package) mirrors `push/`'s repository+coordinator+singleton-graph shape:
  `ContactSyncClient` (OkHttp, device-id/secret auth) pulls/pushes `/api/contacts/sync`,
  `ContactSyncRepository` applies the delta into Room, and `ContactCursorStore` persists a
  per-subscriber cursor in Room alongside the contact outbox so acknowledgement is atomic.
  A create is pushed under the UUID `queueCreate` minted, never a blank uid: the server stores an
  unknown uid as a create under that uid, so a push replayed after a lost reply, or a create
  followed by an edit or delete in the same outbox, lands on one contact. That uid is permanent,
  so nothing remaps it after sync. `ContactCreateIdempotencyTest` pins all three cases.
  The outbox holds one row per uid (`coalescedChange`): an update to an unsynced create stays a
  create with the new payload; a delete always replaces whatever was queued and is still sent,
  because the create may already be on the server from a push whose reply is in flight. Rows are
  replaced with new ids, never edited in place — a running sync acks by the ids it read, and
  in-place edits would be acked unsent. `ContactOutboxCoalesceTest` covers both races.
  Pushes go in batches under the server's caps (`pushBatches`: 500 changes, 900 KiB of change
  JSON against its 1 MiB body limit), each acked and advancing the cursor on its own. 400/413 is
  "this request is too big": the batch is halved, and a single change still refused stays queued
  while the rest go out. Once a reply says `tooOld`, the remaining batches keep the stale cursor
  (cheap `tooOld` replies with no lists) and one `since=0` pull ends the sync. So does any sync
  that starts at cursor zero, pushes queued or not: a `tooOld` sync that failed before its pull
  leaves only the reset cursor to say a snapshot is owed. Until that pull commits, pushes ack their
  changes but leave the stored cursor at zero, so a failed pull is retried next sync. A refused
  change still triggers the pull, or incoming changes would stop for as long as it stays queued.
  Every contact and group write from a sync reply checks the `ProcessState` generation captured at
  sync start, inside its transaction: a reply landing after an unpair writes nothing.
  `ContactPushBatchingTest` pins all five.
  A `since=0` pull is a snapshot: after tombstone GC the server can no longer list what it
  deleted, so `applyDelta(snapshot = true)` removes every Room contact absent from it except
  uids still in the outbox. A snapshot at cursor 0 comes from a server that never held a contact, so
  it is refused while synced contacts are here. `ContactFullResyncTest` covers all three.
  **Per address, a key verified on this device is authoritative; a synced key never is.** The PGP
  QR flow's two saves (`queueCreate`/`queueUpdate` with `verifiedInPerson`) are the only writers of
  `recipient_pins` after `MIGRATION_12_13`, and each replaces the pins for that contact's addresses
  — re-scanning is how a pin changes. The migration itself seeds the table with exactly what the
  lookup before it trusted (`legacyPins`: every contact key per address, with its confirmation), so
  an upgrade never turns a trusted key into an untrusted one. Pins are keyed on the fingerprint of
  their own bytes, and a confirmation stays only with a key its stored fingerprint names, bytes
  included when rows merge; `authoritativeKeys` re-checks that on every read. `LegacyKeyMigrationTest`. `RoomLocalSignerKeys` (`authoritativeKeys`) returns ONLY the pins
  for a pinned address, so a contact key the server delivers, on a replacement contact or as an
  update, cannot satisfy `ClientEncryptedSender.applyPins` and the send is `KeyChanged`. Sync never
  writes the table, so removing or rewriting the contact does not touch the pin; a wipe (database
  file) or unpair (`purgeAccountScopedData`) clears it. An address with no pin keeps the earlier
  behaviour: the contact's key, whatever its origin. Server-side provenance (`pgpKeySource`,
  `pgpKeyVerified`) is not read: it is the relay's claim. `RecipientPinRetentionTest`.
  The one thing a synced copy can do to a pin is revoke it, recorded when a contact is saved
  (sync or local), never by a lookup: `withVerifiedRevocation` takes, from a
  synced copy of the SAME primary key, revocations of that primary or of any subkey the pin holds
  (matched by fingerprint), each verified against the pinned primary, adds only those signatures
  to the pin and saves it. Encryption already skips a revoked subkey of the pinned bytes. A
  revoked pin is still the address's pin — no fallback — so the reader gives `KEY_CHANGED` and the
  sender `RecipientKeyRevoked`, before the vault opens. That outcome is for pins only
  (`LocalSignerKey.pinned`), and `isPrimaryRevoked` verifies the revocation rather than trusting a
  packet: the synced fallback key and pins seeded by `MIGRATION_12_13` hold bytes no one checked,
  so a revocation packet already on a v12 key counts only if it verifies. Seeded pins take synced
  revocations like any other pin: pins are matched by address alone. `PinnedKeyRevocationTest`,
  `PinnedKeyRevocationMergeTest`, `RevocationTrustTest`,
  `LegacyKeyMigrationTest.aBackfilledPin_takesASyncedRevocationOfItsKey`.
  Entry point is the Contacts nav item and the settings hub; CardDAV (the doc's alternative sync
  surface) has no mobile client — it is web/OS-driven.
  The contacts list shows a sync banner from `ContactSyncRepository.observeSyncStatus`: "N changes
  waiting" counts contacts (not outbox rows) with queued changes; "Sync stuck" with Retry and the
  latest failure's first line appears once a queued change is over an hour old or
  `STUCK_AFTER_FAILURES` syncs in a row failed. `ContactSyncHealth` keeps that failure count in
  memory only, so a restart forgets it; the outbox age does not. `NotPaired` is not a failure.
  vCard export (`contacts/VCard.kt` writer, `VCardShare.kt`): one contact from the detail screen
  or all from the list, as 4.0 or 3.0, shared as `text/vcard` through
  `EphemeralAttachmentBytes` (never storage; its 60 s TTL applies to the share sheet too).
  Refused under Hostile Location Protection by the same `attachmentSaveOffered` rule as saving an
  attachment, because the receiving app can persist it. The writer escapes every text value and
  strips control characters from URLs and TYPE labels, so a field cannot inject a property;
  `VCardWriterTest` holds that. The server uid is not exported. `VCardShareTest`
  (instrumentation) reads each dialog choice back through the provider as a receiver would.
  vCard import (list overflow) opens the system picker (`ACTION_OPEN_DOCUMENT`, no storage
  permission) and treats the file as hostile: `readVCardImport` reads at most
  `MAX_VCARD_IMPORT_BYTES` (256 KiB), then `parseVCards` requires strict UTF-8, vCard 3.0/4.0, and
  balanced BEGIN/END, and refuses the whole file past `MAX_VCARD_IMPORT_CONTACTS` (200) or the
  server's 64 values per field. It reads only the writer's properties: UID, KEY, PHOTO, groups and
  encoded values are ignored, so a file can never pin a PGP key or pick a server uid. A preview
  (count, first ten names, skipped cards) is confirmed before `ContactSyncRepository.queueImport`
  queues every contact as an ordinary create in one transaction. It refuses while the outbox is
  non-empty, because the push is not batched yet and a larger one could pass the server's
  500-change cap. `VCardParserTest` holds the refusals and the writer round trip.
  Its strings are `contacts_vcard_import_*`; `contacts_import_*` belongs to the separate
  "Import from other accounts" consent dialog.
- **CP2's `TYPE` columns are integer codes, not labels.** `Email`/`Phone`/`StructuredPostal` `TYPE`
  is DATA2, and the free-text name belongs in the paired `LABEL` (DATA3) with `TYPE_CUSTOM`;
  `DeviceContactFieldCoding` owns both directions of that mapping for every field kind. A label
  written into DATA2 shows blank in the system Contacts app and round-trips back into Room as `"2"`.
  `updateRawContactForDto` pushes every field `createRawContactForDto` writes (structured name and
  phonetics, organization with title and department, notes, birthday, emails, phones, addresses,
  IMs, websites, relations, other events) through `DeviceContactUpdatePlan`; the IM, website,
  relation and event rows come from builders both paths share. It advances the link's
  `deviceUpdatedAtEpochMs` only when the batch actually landed — stamping it for a write that never
  happened tells the next merge the device is already current.
- **KyPost is the declared contacts sync adapter for its own account** (`res/xml/syncadapter.xml`:
  `com.android.contacts`, `supportsUploading`, not user-visible), so contacts apps can treat its
  raw contacts as editable. `KyPostContactSyncService` is a non-exported stub: SyncManager binds it
  from system_server, as AccountManager binds the authenticator, so neither enters the
  exported-components allowlist; a system-initiated pass does nothing, because the coordinator and
  worker own sync and its gates. The same service carries `android.provider.CONTACTS_STRUCTURE`
  (`res/xml/contacts.xml`): AOSP Contacts treats an account without an `EditSchema` as read-only
  and discards a schema that breaks any of its parser rules, which `ContactsStructureSchemaTest`
  mirrors. `KyPostContactAuthenticator.addAccount` answers with the existing account, or holds the
  caller's response in `PendingAccountSetup` and opens the Contacts screen in account-setup mode.
  Any app can make that request, so setup never enables on its own: it asks first
  (`contacts_account_setup_message` above the disclosure), even with contacts permission already
  granted; Agree runs the normal enable flow and answers with the account once it exists, while
  declining or leaving answers with a cancel. An outstanding permission request is saved state of
  its own, so a recreate resumes it or asks again. The app-lock redirect keeps the request
  (MainActivity resumes the flow after unlock). Each request's token rides in the setup intent
  (`ContactsListActivity.setupIntent`), and a screen acts on and cancels only its own request, so
  closing a screen whose request a newer one displaced leaves the newer one waiting.
  `AccountSetupConsentTest`. `editProperties` answers
  an empty bundle. `ContactSyncAdapterDeclarationTest`, `ContactAccountFlowsTest`. Unverified on
  hardware: how stock Contacts apps render and edit these contacts with the schema.
- **Contacts access is requested only behind Google Play's prominent disclosure (#282).**
  `DeviceContactSyncEnabler.askToEnable` is the one way in: it shows `contacts_access_disclosure`
  (what is sent, that it goes to the user's KyPost server, named by the paired origin, and why)
  with Agree / Not now, and only Agree reaches the runtime prompt; `checkAndEnable` is private.
  Agree first records `DeviceContactSyncSettings.recordConsent(destination)`; `isEnabled()` is
  false without it, so installs enabled before the disclosure named the server read as off until
  the user agrees. Unpaired, there is no server to name: callers get `pairedDestination()` null
  and ask nothing. Replacing or clearing the pairing clears the consent (`clearConsentDuring`).
  The menu toggle, Settings' Contact sync row, import's re-ask and account setup all call it; the
  pairing screen no longer asks before scanning, since no server is known yet. Revoking (menu or
  Settings) is `DeviceContactSyncEnabler.revoke`: consent and import choices cleared, sync off,
  account removed, all under the consent lock; enabling ensures the account and turns sync on
  under the same lock (`withPurgeLock`), so Agree tapped mid-revoke cannot have its account
  removed after it. Both finish after their dialog closes, so Settings' row observes the setting
  (`DeviceContactSyncSettings.observe`) rather than waiting on a callback; the API 31 emulator
  showed the stale "On". `SourceRulesTest.contactsPermissionIsRequestedOnlyBehindTheDisclosure`,
  `AccountSetupConsentTest.theMenuToggle_disclosesTheUploadBeforeEnabling`,
  `ContactSyncConsentTest` (agree, decline, revoke, agree during revoke, consent cleared
  elsewhere, unpaired, pre-consent installs).
- **A raw contact carries its contact uid in `RawContacts.SOURCE_ID`**, written in the same
  `applyBatch` as the insert. `device_contact_links` is a cache of that: `adoptLostLinks` runs
  before the pull and relinks every row of our account by SOURCE_ID, tombstones included and
  whether or not the uid is still in Room, so a death between insert and link write, or cleared
  app data, rebuilds the link instead of duplicating the contact. A phone edit made while the link
  was gone is then pulled, not overwritten; a phone delete is queued and purged, not replaced; a
  row whose contact left Room is removed (`DeviceContactDeleteTest`). The push repeats the
  live-row lookup before any create. Linked rows from before SOURCE_ID are backfilled.
  A live row of our account with neither SOURCE_ID nor link was created there by another
  Contacts app: `queueRowsCreatedElsewhere` queues it as a create and writes its link in one
  transaction, and the backfill then stamps SOURCE_ID. Like an import, each write holds the purge's
  lock (`withPurgeLock`) and needs the pass's session, its pairing, and sync still on — the
  purge's database step turns sync off under that lock, before the session ends. Without it the row never reached the
  server, and turning sync off, unpairing or Hostile Location Protection deleted it.
  `DeviceContactSourceIdTest` (real CP2) pins it; `MIGRATION_13_14` indexes the link table's
  `rawContactId`.
- **The periodic `DeviceContactSyncWorker` is the only background path to the server**, so it runs
  `ContactSyncRepository.sync()` before `syncAll()` (`runContactSync`). A server failure is the
  `serverSync` stage and does not skip the local device pass; device edits queued by a pass reach
  the server on the next one. `refreshGroups` fails when the group refresh did not succeed — the
  repository reports that as an outcome, not a throw.
- **Device sync must not lose a change that lands while it runs, nor wake itself.** A
  `DeviceContactSyncCoordinator` request during a pass sets `rerun` and gets one more pass rather
  than being dropped; the request (`claimPass`) and the pass's decision to stop (`runAgainOrStop`)
  share one lock, so a request can never land between the pass's last check and its exit. A dirty raw contact is cleared only at the `VERSION` the pull read, so a later
  edit stays dirty. The foreign-import watermark is the scan's start time, not its end.
  `makeContactsVisible` writes only when `UNGROUPED_VISIBLE` is off: each write notifies the
  contacts observer, which used to trigger the next sync, which wrote again.
- **No pass after sync is turned off.** A debounced pass re-checks the enable and Hostile Location
  gates after its delay, not only when queued: a pass queued just before sync was turned off ran
  anyway, and against a database without the device's contacts it hard-deletes every row of our
  account (in tests, the next test's probe). Dropping `DeviceContactsRuntime` closes the graph
  (`ClosableGraph`): its observer is unregistered and its coordinator's passes cancelled, so a
  dropped graph never syncs against the database dropped with it. `DeviceContactSyncCoordinatorTest`.
- **A backend group's lifetime is the device group's.** After a group refresh that succeeded,
  `reconcileGroups` deletes, as the sync adapter and only within our account, the device group of
  every link whose group the server no longer lists (`groupRemovals`), then drops the link. A failed
  refresh removes nothing, since the Room groups were not refreshed. Title matching can link two
  backend groups to one device row, so a row a live group still links to is kept and only the
  obsolete link goes. `DeviceGroupDeleteTest` covers that and the account-type scoping.
  Memberships are reconciled on every push of a linked contact: `updateRawContactForDto` adds and
  deletes GroupMembership rows so the raw contact is in exactly Room's `groupIDs` among this account
  type's own groups (`membershipChanges`, `ownedGroupRowIds`); memberships in other accounts' groups
  are never touched, and phone-side membership edits in our groups are reverted.
- **Device merges are three-way.** `device_contact_links.syncedJson` (`MIGRATION_15_16`) holds the
  `ContactDto` both sides agreed on after the last sync. It is written on create and by the push
  pass, per field: `DeviceContactUpdatePlan.nextBase` takes Room's value for each field the phone
  will then hold too and keeps the old base for the rest, including fields the push never
  writes (websites, IMs, relations, events) — never by the pull, which runs before the phone has
  the merge. With no old base it needs every field to agree. `DeviceContactMergeBaseTest`.
  `DeviceContactFieldMerge.againstBase` gives each field to the side that changed it since then,
  so a field emptied on either side stays empty. `same` compares as CP2 stores: null, blank and
  empty are equal because CP2 drops empty rows, and labels ignore case because CP2 reads Room's
  "home" back as "Home". With no base (links
  older than the column, or adopted by SOURCE_ID) or a change on both sides, the old two-way rule
  decides, and it cannot tell cleared from unset. In `DeviceContactUpdatePlan` a blank or empty
  value is a clear: rows are deleted and nothing is inserted.
- **Importing another account's contacts uploads them, so it is per-account opt-in.**
  `importNewDeviceContacts` reads only raw contacts whose `DeviceAccount` (type, name; both null
  for the phone's own storage) is in `DeviceContactSyncSettings.importAccounts()`, which is empty
  by default and stored under a key no earlier build wrote — installs that imported everything
  start with nothing chosen. Consent is bound to the pairing it was given under
  (`ContactSyncRepository.destination`: the relay's canonical origin and the subscriber id); any
  other pairing reads none. It is checked again for each contact just before it is queued, inside
  `whileConsented`, which shares a lock with `setImportAccounts`, so withdrawing consent stops a
  scan already running. Inside that lock the scan also checks that its session
  (`ProcessState.generation()`, captured at scan start) and its pairing destination are still
  current, and abandons the scan if not. The account purge's database step runs under the same
  lock and clears consent and turns device sync off (`clearConsentDuring`): the purge advances the generation only at its
  end, so this is what stops an import from landing in the outbox the next pairing inherits. Adding an account rewinds the scan watermark so its existing contacts
  are seen; a scan moves the watermark to its own start time only if `consentRevision` is
  unchanged since it began, so a rewind made mid-scan survives it. Each create a scan queues joins its match index, so the
  same person in two consented accounts is uploaded once
  (`DeviceContactImportConsentTest.theSamePersonTwiceInOneScan_isImportedOnce`).
  Each foreign raw contact the import queues, or finds already in KyPost, is recorded in
  `imported_device_contacts` (`MIGRATION_17_18`) in the same transaction, and never imported
  again, so a contact deleted in KyPost stays deleted even after a rewind. The key
  (`importSourceKey`) is the account plus its SOURCE_ID, the other account's server id, which
  survives that account being resynced or re-added; rows without one (phone storage, SIM) use
  the raw contact id. The unpair purge clears the table; the wipe deletes the database. Imports
  made before v18 are unrecorded until the next scan matches them
  (`anImportedContactDeletedInKyPost_isNotImportedAgain`, `ImportSourceKeyTest`). The choice is the Contacts menu's "Import from other accounts…" dialog, whose copy
  says the contacts go to the user's KyPost server. `DeviceContactImportConsentTest`.
- **Deletes reach the phone through Room.** `syncAll`'s `removeDeletedContacts` stage removes the
  raw contact of every link whose Room contact is gone, so server tombstones, snapshot prunes and
  local deletes share one path. A device-side delete is queued and then hard-deleted as the sync
  adapter: CP2 keeps `DELETED=1` rows until their adapter purges them. `deleteDeviceRawContact`
  drops the link only after CP2 confirms, so a failed delete is retried. `DeviceContactDeleteTest`.
- **A CP2 row that is deleted and reinserted destroys every column the reinsert does not re-emit.**
  The Organization row is therefore rebuilt from all three of company, title and department, each
  the plan's value or else the snapshot's; title and department are also merged into Room by the
  device pull, so a value typed on the phone is not just kept but synced. The create path writes the
  Organization row whenever any of the three is set (`organizationRowOf`), and its merge base is the
  DTO as written. `repairedBase` treats the base title of links made before that (no company on
  either side, no Organization row on the phone) as unknown, so Room's title is written back rather
  than read as a deletion. It runs once per install (`repairTitleBasesOnce`, flag in
  `DeviceContactSyncSettings`), so a title the user later clears on the phone stays cleared. Custom relation labels
  read back from `Relation.LABEL` rather than collapsing to "other". IM, website, relation and event
  rows are rebuilt in Room's encoding and then take back the phone's own columns Room has no slot
  for: TYPE and LABEL, and an IM's PROTOCOL and CUSTOM_PROTOCOL (`DeviceRawContactSnapshot.keptRows`,
  keyed by `keptRowKey`: kind, how Room names the row, value; duplicates in row order). So Home/Work,
  a built-in protocol such as Jabber, Brother and Other survive an append (`DeviceContactImTypeTest`). Still unfixed
  on the same shape: `JOB_DESCRIPTION`, `OFFICE_LOCATION`, `SYMBOL`, `PHONETIC_NAME` and
  `StructuredPostal`'s `POBOX`/`NEIGHBORHOOD` are not in the snapshot at all, so every replace drops
  them. Widen the snapshot before adding another replaced group.
- **Writing a raw contact into CP2 is not the same as the user seeing it.** A raw contact that
  belongs to no group is hidden unless its account's `ContactsContract.Settings` row sets
  `UNGROUPED_VISIBLE = 1`; grouped contacts are exempt because `DeviceGroupLinker` sets
  `GROUP_VISIBLE`. Skipping it does not fail a write, log an error, or fail any test that only
  reads back `RawContacts` — it just presents an empty address book. `DeviceContactAccount
  .makeContactsVisible` owns the opt-in and `DeviceContactRepository.syncAll`'s
  `ensureAccountVisible` stage runs it on every sync, not only at enable time, so installs that
  predate it repair themselves. Assert visibility through `Contacts.IN_VISIBLE_GROUP`, never
  through the presence of the row.
- Room (`androidx.room`, `data/AppDatabase`) is a deliberate, user-requested exception to "do not
  add new dependencies unless they reduce overall code size/complexity" below — it's the local email
  and contacts cache. KSP (Room's annotation processor) needs
  `android.disallowKotlinSourceSets=false` in `gradle.properties` to coexist with AGP's built-in
  Kotlin compilation (this project applies no separate `org.jetbrains.kotlin.android` plugin) — a
  known KSP/AGP-9 interaction (google/ksp#2729), not a general opt-out of that migration.
- **Comments say what the code cannot; commits say what it used to be.** A third of this
  module's non-blank lines are comments, and most of them follow the shape "X used to be Y, which
  was wrong because Z". That is a commit message — `git log` already holds it, permanently, attached
  to the diff that made the change — and in source it goes stale silently. It did: this file spent a
  release telling every reader `kypost_mail.db` was plaintext, one commit after it was encrypted.
  Keep in-source comments for what the code genuinely cannot state: a wire-format contract
  (`Sec1Point.kt`), a packet-ordering requirement (`PgpEncryptor`), a non-obvious ordering
  constraint. **Where a comment asserts a security property, write the test instead** — every
  "this cannot happen" in the at-rest path that was checked in this review turned out to be able to
  happen.
- **`kypost_mail.db` IS encrypted at rest, with SQLCipher.** Room is built through
  `SupportOpenHelperFactory` keyed from `security/DatabaseKey.kt`: 32 random bytes, base64, held in
  a Keystore-backed `EncryptedSharedPreferences` file (`db_key_secure`) and never derived from the
  app-lock PIN — the database has to open in processes where no PIN has been entered (an FCM
  delivery, a WorkManager sync). The threat this closes is **offline** reading of the file: root, an
  unlocked bootloader, a forensic image. It is explicitly not a defence against a live, rooted,
  running device.
  - Existing plaintext databases are converted in place by `data/DatabaseMigration.kt`
    (`sqlcipher_export` into a temp file, verified under the new key, then one atomic `rename(2)`).
    The conversion must never delete the original before the rename — a process death in that
    window destroyed the mailbox, and `pending_contact_changes` exists nowhere else.
    `recoverInterrupted` salvages temp files left by builds that did. `DatabaseKey` deletes a
    database it finds with no stored key only when the file is encrypted; a plaintext file is a
    pre-encryption install and goes to the conversion.
  - `DataGraph` **checks** `encryptIfNeeded`'s return and throws `DatabaseUnavailableException`
    rather than handing a plaintext file to SQLCipher, which surfaced as `SQLITE_NOTADB` on a
    background thread on every launch with the cause nowhere near the symptom.
  - `SecurityWipe` has a `databaseKey` step: an encrypted database is only as gone as its key.
  - The app-lock apparatus (PIN, lockout ladder, wipe threshold, `AppLockStore`'s tripwire) still
    defends the **UI** and is a separate control from this one. Hostile Location Protection
    (`security/HostileLocationSettings` → `data/DataGraph` builds Room in-memory) remains the
    stronger mode for users whose threat model includes a live rooted device, at the cost of all
    offline access — under it there is no file at all.
  - SQLCipher was previously rejected here as a large native dependency. That call was reversed on
    2026-08-18 because the alternative was "your mail is in the clear on disk unless you find and
    enable an off-by-default setting", which is the wrong default for a confidential mail client.
    The AAR ships `libsqlcipher.so` and loads it nowhere, hence `sqlCipherLoaded` in
    `DatabaseMigration.kt`. **If this decision is ever revisited again, update this bullet and
    `AppLockStore.tripwire`'s KDoc in the same commit** — the previous change did not, and this
    file spent a release telling every reader the database was plaintext.
- Every text field asks the keyboard not to learn what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`).
  XML fields declare `flagNoPersonalizedLearning` in `imeOptions`, and fields built in code call
  `noPersonalizedLearning()`. `KeyboardPrivacyTest` fails on any new field without it. Keyboards
  may ignore the flag. The compose body is out of reach: `RichHtmlEditorWebView` is a `final`
  library WebView whose `onCreateInputConnection` cannot be overridden.
- Compose's address-book and Send action icons use the active palette's `inkStrong` color.
- Send needs a recipient and a body. A blank subject is legal (the relay doesn't require one), so
  compose asks "Send without a subject?" instead of refusing (`sendReadiness`).
  Every path to the relay (menu, that confirmation, the editor's export callback, the client send
  and the pickup-fallback re-send) asks one gate, `custodyPermitsSend`, at the moment it would
  send: custody can resolve while a prompt is open. Send stays disabled until custody is known.
  `ComposePgpController.composeState()` returns null when it couldn't check (unpaired or bootstrap
  failed); that is not "no identity" and must never be mapped to all-false flags, or a
  client-custody account sends in the clear. Compose keeps custody unknown, shows a Retry
  Snackbar, and retries on resume or a Send tap (`resolveCustody`).
  `ComposeCustodyGuardTest` covers the confirmation path and a failed bootstrap.
  On the client-encrypted path the protected `Subject` header is always written, empty if need
  be, and `PgpMimeReader` reads a present-but-blank header as an empty subject. An absent header
  still means "none", so the outer placeholder never stands in for a subject the sender left
  blank.
- STYLE_GUIDE.md §7 gaps are closed: `EmailDetailActivity`'s WebView renders the body in the real
  IBM Plex Mono font via a base64-inlined `@font-face` (`AppTheme.ibmPlexMonoFontFaceCss`, backed
  by `res/font/ibm_plex_mono.ttf`) rather than a `file://` base URL, to avoid granting
  untrusted email HTML `file://` origin access. `AppTheme.applyStatusBadgeTheme` is the
  active/inactive status-badge+dot component (mirrors iOS `StatusBadgeView`/Linux `StatusBadge`);
  its only current consumer is `ContactAdapter`, keyed off `ContactEntity.pgpKey` presence — the
  address-book picker (`RecipientRowAdapter`/`RecipientCandidate`) does not project `pgpKey` and
  wasn't wired up. `AppTheme.animateChipColorTransition` (120ms, `FastOutSlowIn`) is the shared
  motion helper; only `applySuccessChipTheme`'s address-book "added" transition uses it
  (`animate = true` param, default `false`) — `applyPillChipTheme`'s checked/unchecked toggle was
  deliberately left un-animated (Chip's own state machine already transitions it; STYLE_GUIDE.md §7
  doesn't require a full pass).

# Work Guidance

- Keep network off the main thread.
- Keep lifecycle-safe polling: start in foreground lifecycle, stop on background lifecycle.
- Prefer immutable model updates for inbox list and keyword tabs.
- Do not add new dependencies unless they reduce overall code size/complexity.

# Verification

- Add or update unit tests in `app/src/test/` for tab computation and filtering logic.
- Add or update unit tests for deep-link parsing, pairing validation, native registration endpoint resolution, payload parsing, and native registration request mapping.
- `SecurePairingStore` (EncryptedSharedPreferences-backed) requires a real Android Keystore and is covered by an instrumentation test in `app/src/androidTest/` instead of a JVM unit test.
- Certificate-chain pinning has a JVM test (`push/TlsChainPinningTest`) asserting every captured pin is registered for the host and that an empty pin set is refused. A pinning change that only tests the state machine (pinned / never-paired / lost) does not cover the lifecycle event that actually happens — renewal — so add the rotation case too. Rollover has `push/TlsPinRolloverTest` (KyPost-Server's cross-language signature vector, relayed-statement, stale, wrong-host and wrong-key refusals) and `push/TlsPinRolloverWiringTest` (key learned on resync and kept from an older server; one retry, never a second roll).
- The pin cache has JVM tests (`push/PinnedCallFactoryProviderTest`, `push/PinnedOrFallbackCallFactoryTest`): a pin replaced while a caller waits must not be built from the stale read, and a request for an unpinned host must be refused. Attachment saves have `security/AttachmentDownloadCleanupTest` in `app/src/androidTest/` (real MediaStore): a failed write leaves no row in Downloads and keeps its ledger entry.
- Interrupted-PIN-change recovery is covered by `push/PinChangeSecretRecoveryTest` in `app/src/androidTest/` (real Keystore required): it kills the change at each step and asserts the device secret is still readable, and that a genuinely stranded secret is reported by `deviceSecretIsStranded`.
- Validate manifest registration when adding activities or permissions.
- Room DAO behavior (e.g. `EmailDao.replaceFolderSnapshot`, contact upsert/delete) is covered by
  instrumentation tests in `app/src/androidTest/` using `Room.inMemoryDatabaseBuilder` (no
  Robolectric dependency in this project — don't add one for this).
- The email `bodyMode` column is additive and requires `MIGRATION_10_11` plus a migration test when
  the schema contract changes again. `MIGRATION_11_12` re-keys `emails` on (folder, messageId);
  SQLite cannot alter a primary key, so it rebuilds the table and copies rows rather than dropping
  the cache. `MIGRATION_14_15` adds `inWindow` (default 1: every earlier row came from the window). `EmailDaoFolderScopeTest` is the authority on that key against real SQL — the JVM fake
  in `MailRepositoryTest` mirrors it, and a fake keyed on the id alone reproduces the very bug the
  key exists to prevent.
- The mail failure contract has JVM regression tests in `MailRepositoryTest`: a failed reconcile
  must leave the cursor where it was, an action returned in `failed[]` must not mutate Room, and
  `markRead` must not mark a row read the server rejected. Adding a mail sync or action path
  without one of these is how the contract rots back.
- Add or update unit tests for contact-sync reconciliation/delta-merge logic and relay response
  mapping (HTTP status → `MailOutcome`/`ContactSyncOutcome`, and the `to`/`cc`/`bcc`
  comma-string-not-array request shape) under `app/src/test/`.
- Keep the PGP banner rule and the webmail URL as pure functions (`pgp/PgpMessageState.kt`,
  `pgp/WebmailDeepLink.kt`) with JVM unit tests, rather than deriving either inside an Activity —
  the Activity only picks views. Room schema changes need a matching `MigrationTest` case in
  `app/src/androidTest/`; migrations may set SQLite column defaults without the entity declaring
  `@ColumnInfo(defaultValue=…)`, since Room only validates a default when the entity side has one.
- `pgp/SecretKeyRingMergeTest` proves current-first signing, retired-key decryption, same-primary
  subkey retention, idempotence, invalid-input refusal, and every enrollment limit on the JVM.

# Child DOX Index

- No child AGENTS.md files.

## Product icon

Notification small icons use `drawable/ic_notification`, a white envelope with a transparent
flap cutout and background. Android renders the alpha mask; an opaque launcher background
loses its artwork when tinted. Use this drawable for mail, redacted mail, and MFA notifications.

App/launcher assets in `app/src/main/res/` use the Busnes.app-site Systems stamp family for the Ky brand (`kyGithub`, `kyFdroid`), and F-Droid's store metadata in `fastlane/metadata/android/en-US/` stays Ky. Regenerate platform sizes from the matching master in `../Busnes.app-site`; preserve resource names and adaptive foreground safe margins. The adaptive background (`ic_launcher_background.xml`) is `#182326`, matching the badge
baked into `ic_launcher_foreground` so the badge edge disappears and the launcher shows one
charcoal field behind the envelope — a cream background left a ring inside the launcher's
mask, since the foreground is a 64dp badge on a transparent 108dp canvas. Changing it is
launcher-only: the two adaptive-icon XMLs are its only referents, and the in-app artwork
(`applyKyPostTopBar`) draws `ic_launcher_foreground` directly. At
`minSdk 31` those XMLs in `mipmap-anydpi` resolve ahead of the per-density
`ic_launcher*.webp`, which still carry the older cream-ringed composite.

The `krotri` brand (`krotriPlay`, `krotriGithub`, `krotriFdroid`) overrides the launcher icons in `app/src/krotri/res/` with the Krotri Mail Heather adaptive/monochrome/mipmap set from the Krotri brand kit (`#5b4482` background), and stores the Play 512 px icon and 1024×500 feature graphic under `store/play/en-US/images/`. That set includes `ic_launcher_foreground.png` at every density (`mipmap-mdpi` to `mipmap-xxxhdpi`), the only densities `app/src/main/res/` defines it at, so in Krotri builds the adaptive icons' `@mipmap/ic_launcher_foreground` resolves to the Krotri foreground and the Ky charcoal badge described above never appears. The in-app artwork that draws `ic_launcher_foreground` directly (`applyKyPostTopBar`) shows the Krotri foreground in Krotri builds too. Keep the `app/src/krotri/res/` set complete: a density missing from `app/src/krotri/res/` falls back to the Ky badge on that density.

## Spec A reader qualification

- `PqcInteropTest` uses BC 1.87 through the app decryptor for v6 PKESK, SEIPDv2/OCB and ID 35,
  including strict policy, and verifies ML-DSA-65+Ed25519 signatures with tamper rejection.
- `PgpEncryptorTest` writes and reads back all four kinds of key (v4, v4 with ML-KEM, v6, v6 with
  ML-KEM); `PostQuantumSendTest` holds the rules of a send.
- PGP QR generation and comparison retain all 40 v4 or 64 v6 hex digits, case-insensitively;
  truncated and mismatched fingerprints remain failures.

- AEAD failures may throw while streaming, parsing a signature tail or verifying the final tag.
  `PgpDecryptor` wipes collected plaintext on every such exception as well as a false MDC result;
  `PgpReadFailureWipeTest` observes the abandoned buffer directly.
