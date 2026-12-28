package org.kysecurity.mail

import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SourceRulesTest {

    @Test
    fun noDataClassCarriesKeyMaterialWithoutOverridingEquality() {
        val offenders = mainSources().flatMap { file ->
            dataClassesIn(file.readText())
                .filter { PARAM_IS_KEY_MATERIAL.containsMatchIn(it.parameters) }
                .filterNot { it.declaresOwnEquality() }
                .map { "${file.path}: data class ${it.name}" }
        }
        assertEquals(
            emptyList(), offenders,
            "Use a plain class (or override equals/hashCode). See WrappedSecret and PinHash.",
        )
    }

    @Test
    fun noDataClassPrintsASecretOrAPlaintextBody() {
        val offenders = mainSources().flatMap { file ->
            dataClassesIn(file.readText())
                .filter { clazz -> clazz.parameterNames().any { it in SENSITIVE_PROPERTY_NAMES } }
                .filterNot { it.declaresOwnToString() }
                .map { clazz ->
                    val named = clazz.parameterNames().filter { it in SENSITIVE_PROPERTY_NAMES }
                    "${file.path}: data class ${clazz.name} (${named.joinToString()})"
                }
        }
        assertEquals(
            emptyList(), offenders,
            "Override toString() to redact. See PgpMimeReader.DecryptedBody.",
        )
    }

    /** Android ends a push service as soon as its callback returns. Work in a scope of its own ended with it, and
     *  a new address, which comes once, was lost. */
    @Test
    fun pushReceivingServicesWorkInTheAppsScope() {
        val services = (mainSources() + sourcesUnder("src/gms/java"))
            .filter { it.relativePath.substringAfterLast('/') in PUSH_RECEIVING_SERVICES }
        assertEquals(PUSH_RECEIVING_SERVICES.size, services.size)
        for (service in services) {
            val text = service.readText()
            assertTrue("CoroutineScope(" !in text && ".appScope" in text, "${service.path} needs KyPostApp.appScope")
        }
    }

    /** Every transport that receives a push must decide what it is the same way.
     *
     *  The Firebase and UnifiedPush services each used to make that call themselves and drifted:
     *  only one of them checked for an MFA challenge, so a challenge delivered over UnifiedPush
     *  was read as mail, failed to parse, and was dropped in silence. IncomingPushRouter is the
     *  single answer now, and a service reaching past it to a parser directly is the exact shape
     *  of the regression. */
    @Test
    fun pushReceivingServicesRouteThroughIncomingPushRouter() {
        val offenders = mainSources()
            .filter { it.relativePath.substringAfterLast('/') in PUSH_RECEIVING_SERVICES }
            .filter { file ->
                val text = file.readText()
                PARSER_CALLED_DIRECTLY.containsMatchIn(text)
            }
            .map { it.path }
        assertEquals(
            emptyList(), offenders,
            "Call IncomingPushRouter.route(data) and branch on IncomingPush instead. " +
                "See IncomingPushRouter for why this is one decision and not one per transport.",
        )
    }

    /** Work that starts without a screen can start while an erase is unfinished. Building a graph then creates the
     *  stores and keys again that the erase deletes, so the wait comes before the first graph. */
    @Test
    fun backgroundWorkWaitsForAnUnfinishedEraseBeforeAnyGraph() {
        val sources = (mainSources() + sourcesUnder("src/gms/java")).toList()
        val entry = Regex(""":\s*(CoroutineWorker|PushService|FirebaseMessagingService|ContentProvider)\(""")
        val entries = sources.filter { entry.containsMatchIn(it.readText()) }.map { it.relativePath.substringAfterLast('/') }
        assertEquals(
            listOf(
                "DeviceContactSyncWorker.kt", "EnrollmentStateWorker.kt", "EphemeralAttachmentProvider.kt",
                "KyPostFirebaseMessagingService.kt", "KyPostUnifiedPushService.kt", "PullWorker.kt",
            ),
            entries.sorted(),
            "a new entry point needs the same wait",
        )
        for (name in entries + "PushReceiver.kt") {
            val file = sources.single { it.relativePath.endsWith("/$name") }.readText()
            // From the entry point on: what stands above it is called by screens.
            val code = file.substring(entry.find(file)?.range?.first ?: 0)
            val graph = Regex("""\w+Runtime\.graph\(""").find(code)?.range?.first ?: continue
            val wait = listOf("SecurityWipe.awaitOpen(", "SecurityWipe.wipeOwed(").map(code::indexOf).filter { it >= 0 }.minOrNull()
            assertTrue(wait != null && wait < graph, "$name builds a graph before it knows that no erase is unfinished")
        }
    }

    @Test
    fun jvmTestedCodeDoesNotUseTheStubbedAndroidApisThatFailSilently() {
        val testPaths = sourcesUnder(TEST_ROOT).map { it.relativePath }.toSet()
        val offenders = mainSources().filter { it.relativePath.removeSuffix(".kt") + "Test.kt" in testPaths }
            .flatMap { file ->
                IMPORT.findAll(file.readText()).map { it.groupValues[1] }
                    .filter { imported -> SILENTLY_STUBBED.any { imported == it || imported.startsWith("$it.") } }
                    .map { "${file.path}: import $it" }
                    .toList()
            }
        assertEquals(
            emptyList(), offenders,
            "These return defaults rather than throwing under isReturnDefaultValues.",
        )
    }

    @Test
    fun broadCatchesInSuspendingFilesAddressCancellation() {
        val offenders = mainSources().filter { file ->
            val text = file.readText()
            "suspend fun" in text &&
                BROAD_CATCH.containsMatchIn(text) &&
                "CancellationException" !in text
        }.map { it.path }
        assertEquals(
            emptyList(), offenders,
            "catch (e: Exception) swallows CancellationException. Rethrow it, or say why this file need not.",
        )
    }

    /** A statement wedged onto the same line as the brace that opens its function. Sixteen of these
     *  existed across every Activity in the app — the residue of a mechanical refactor nobody read
     *  afterwards. There is no formatter on the build (adding one means regenerating the pinned
     *  dependency-verification metadata, which CI deliberately refuses), so this is the check. */
    @Test
    fun noStatementHidesOnAFunctionsOpeningBraceLine() {
        val offenders = mainSources().flatMap { file ->
            file.readText().lineSequence().withIndex()
                .filter { (_, line) -> STATEMENT_ON_BRACE_LINE.containsMatchIn(line) }
                .map { (index, line) -> "${file.path}:${index + 1}: ${line.trim().take(80)}" }
                .toList()
        }
        assertEquals(
            emptyList(), offenders,
            "Put the statement on its own line. A refactor left 16 of these and no formatter caught it.",
        )
    }

    /** Every write in the security package uses `commit()`, and every one of them says why. The
     *  exception that mattered was the ledger row that makes an out-of-sandbox attachment
     *  wipeable: it used `apply()`, in a file whose own comment stated the rule. */
    @Test
    fun securityPackageWritesArePersistedSynchronously() {
        val offenders = mainSources()
            .filter { "/security/" in it.relativePath || it.relativePath.startsWith("security/") }
            .flatMap { file ->
                file.readText().lineSequence().withIndex()
                    .filter { (_, line) -> ASYNC_PREFS_WRITE.containsMatchIn(line) }
                    .map { (index, line) -> "${file.path}:${index + 1}: ${line.trim().take(80)}" }
                    .toList()
            }
        assertEquals(
            emptyList(), offenders,
            "Use commit(): an async flush that has not landed when the process dies loses the write.",
        )
    }

    /** docs/STRONG-CRYPTO.md's TLS row holds only while every connection descends from
     *  `basePairingClient`. A second client or a raw socket would skip the key floor. */
    @Test
    fun everyNetworkClientIsBuiltInOnePlace() {
        val transports = Regex("""OkHttpClient\.Builder\(|OkHttpClient\(\)|HttpURLConnection|openConnection\(|openStream\(|SSLSocketFactory\.getDefault|SocketFactory\.getDefault|\bSocket\(|SSLContext\.getInstance""")
        val offenders = mainSources()
            .filter { it.relativePath !in setOf("org/kysecurity/mail/PairingAuthHeaders.kt", "org/kysecurity/mail/security/StrongTls.kt") }
            .filter { transports.containsMatchIn(it.readText()) }
            .map { it.path }
        assertEquals(emptyList(), offenders, "Build clients with pairingHttpClient(), never directly.")
    }

    /** Account data goes only by the user's own act, a security wipe, an account replacement they
     *  confirmed, or `AccountAccess`'s confirmed revocation. A screen or client that reads a refusal
     *  must not delete anything itself. */
    @Test
    fun accountDataIsDeletedOnlyFromTheKnownPlaces() {
        val deletion = Regex("""\.(clearPairing|unpairDevice|resetPairingCredential|wipeAndResetApp)\(|MailVault\.forget\(""")
        val callers = mainSources().filter { deletion.containsMatchIn(it.readText()) }
            .map { it.relativePath.removePrefix("org/kysecurity/mail/") }.sorted()
        assertEquals(
            listOf(
                "contacts/HostedContactsUi.kt",
                "push/PushHomeViewModel.kt",
                "push/PushPairingActivity.kt",
                "push/PushRepository.kt",
                "push/PushRuntime.kt",
                "push/PushSyncCoordinator.kt",
                "security/SecurityGraph.kt",
                "security/SecurityWipe.kt",
            ),
            callers,
        )
        // The address book may drop only a key the phone's own Keystore can no longer open.
        val book = mainSources().single { it.relativePath.endsWith("HostedContactsUi.kt") }.readText()
        assertEquals(1, deletion.findAll(book).count())
        assertTrue("MailVault.forget()" in book.substringAfter("catch (_: MailKeyLost)").substringBefore("catch (e: BookResponse)"))
    }

    /** `deriveKeys` throws when the Keystore pepper cannot be read, and every PIN path has to abort
     *  on that rather than die: a Keystore fault is not a wrong PIN. `changePin` was the one caller
     *  that skipped it, so an unreadable Keystore killed the process in the middle of the staged
     *  write the PIN change exists to survive. */
    @Test
    fun credentialDerivationsHandleAnUnavailableKeystore() {
        val offenders = mainSources()
            .filterNot { it.relativePath.substringAfterLast('/') in RAW_DERIVE_KEYS_OWNERS }
            .flatMap { file ->
                file.readText().lineSequence().withIndex()
                    .filter { (_, line) -> RAW_DERIVE_KEYS.containsMatchIn(line) }
                    .map { (index, line) -> "${file.path}:${index + 1}: ${line.trim().take(80)}" }
                    .toList()
            }
        assertEquals(
            emptyList(), offenders,
            "Use CredentialCipher.deriveKeysOrNull and abort on null. See PepperUnavailableException.",
        )
    }

    /** The user's biometric setting is checked in one place, so every biometric unlock must
     *  read the sealed keys through it. */
    @Test
    fun biometricUnlocksGoThroughTheSettingGate() {
        val offenders = mainSources()
            .filterNot { it.relativePath.substringAfterLast('/') in PREPARE_UNLOCK_OWNERS }
            .flatMap { file ->
                file.readText().lineSequence().withIndex()
                    .filter { (_, line) -> PREPARE_UNLOCK.containsMatchIn(line) }
                    .map { (index, line) -> "${file.path}:${index + 1}: ${line.trim().take(80)}" }
                    .toList()
            }
        assertEquals(emptyList(), offenders, "Use AppLockManager.biometricUnlockOnOffer().")
    }

    /** Google Play's prominent disclosure: the contacts prompt follows only the dialog saying the
     *  contacts are uploaded, so no screen may reach the request around it. */
    @Test
    fun contactsPermissionIsRequestedOnlyBehindTheDisclosure() {
        val offenders = mainSources()
            .filterNot { it.relativePath.endsWith(CONTACTS_ENABLER) }
            .filter { CONTACTS_REQUEST.containsMatchIn(it.readText()) }
            .map { it.path }
        assertEquals(emptyList(), offenders, "Ask through DeviceContactSyncEnabler.askToEnable.")

        val enabler = mainSources().single { it.relativePath.endsWith(CONTACTS_ENABLER) }.readText()
        assertTrue("private fun checkAndEnable(" in enabler, "the request must stay private to the enabler")
        val calls = Regex("""(?<!fun )checkAndEnable\(\)""").findAll(enabler).map { it.range.first }.toList()
        val continueButton = enabler.indexOf(".setPositiveButton(R.string.contact_sync_intro_positive)")
        assertTrue(
            continueButton >= 0 && calls.size == 1 && calls.single() - continueButton in 0..120,
            "only the disclosure's Agree button may request the permission",
        )
        assertTrue("agree(destination); onContinue(checkAndEnable())" in enabler, "Agree records consent before enabling")
        assertTrue("R.string.contacts_access_disclosure" in enabler, "every path shows the disclosure text")

        // It names the app, so it lives in the brand template (see app/build.gradle.kts BrandStrings).
        val strings = listOf(File("src/main/brand-strings.xml"), File("app/src/main/brand-strings.xml"))
            .first { it.isFile }.readText()
        val disclosure = Regex("""<string name="contacts_access_disclosure">(.*)</string>""").find(strings)?.groupValues?.get(1)
        assertNotNull(disclosure)
        // Play: what is sent, where (the server, by address) and why, with an explicit Agree.
        assertTrue("upload them to your {kypost} server at %1\$s" in disclosure && "Agree" in disclosure, disclosure)
        // App Store and Play: how the server uses uploaded contacts and how long it keeps them.
        assertTrue("How they are used:" in disclosure && "How long:" in disclosure, disclosure)
    }

    /** A dialog is its own window, so it needs [org.kysecurity.mail.security.showSecurely]. */
    @Test
    fun alertDialogBuildersAreShownSecurely() {
        val offenders = mainSources().flatMap { file ->
            val text = file.readText()
            ALERT_DIALOG_BUILDER.findAll(text)
                .filter { ".show()" in chainSkeleton(text, it.range.first) }
                .map { "${file.path}:${text.substring(0, it.range.first).count { c -> c == '\n' } + 1}" }
                .toList()
        }
        assertEquals(emptyList(), offenders, "Use .create().showSecurely(), not the builder's .show().")
    }

    /** The call chain starting at [start] with bracketed contents dropped, so a `.show()` inside a
     *  button lambda (a Toast) is not read as the dialog's own. Ends at a line not starting `.`. */
    private fun chainSkeleton(text: String, start: Int): String {
        val out = StringBuilder()
        var depth = 0
        var i = start
        while (i < text.length) {
            val c = text[i]
            when (c) {
                '(', '{', '[' -> {
                    if (depth == 0) out.append(c)
                    depth++
                }
                ')', '}', ']' -> {
                    depth--
                    if (depth < 0) break
                    if (depth == 0) out.append(c)
                }
                '\n' -> if (depth == 0 && !text.substring(i + 1).trimStart().startsWith('.')) break
                else -> if (depth == 0 && !c.isWhitespace()) out.append(c)
            }
            i++
        }
        return out.toString()
    }

    @Test
    fun composeCallsThePlaintextDraftTransportOnlyForAServerHeldKey() {
        val compose = mainSources().single { it.relativePath.endsWith("/ComposeActivity.kt") }.readText()
        val save = compose.substringAfter("private fun saveDraft()").substringBefore("private fun renderDraftSaveOutcome")
        assertEquals(2, compose.split(".saveDraft(").size, "one plaintext draft call, in saveDraft()")
        assertEquals(true, ".saveDraft(" in save.substringAfter("if (!clientSideAccount) {"), "plaintext only for a server-held key")
        assertEquals(true, "draftSaveAllowed()" in save.substringBefore(".saveDraft("), "the sign/encrypt gate runs first")
        val targetResolution = compose.substringAfter("private fun handOffToWebmail()")
            .substringBefore("private fun confirmHandoff")
        assertEquals(false, "exportHtml" in targetResolution, "Resolve custody before exporting a draft")
    }

    /** Fonts ship in the APK. A provider font ties our process to Play services: when GMS
     *  restarts, as it does on a module update, Android kills every app holding its font
     *  provider, composer and all (CI run 47581415174). */
    @Test
    fun noFontComesFromAProvider() {
        val src = listOf(File("src"), File("app/src")).first { it.isDirectory }
        val offenders = src.walkTopDown()
            .filter { it.isFile && it.extension == "xml" && "fontProvider" in it.readText() }
            .map { it.invariantPath() }
            .toList()
        assertEquals(emptyList(), offenders, "Bundle the .ttf in res/font instead.")
    }

    private class Source(val path: String, val relativePath: String, private val file: File) {
        fun readText(): String = file.readText()
    }

    private fun mainSources(): List<Source> = sourcesUnder(MAIN_ROOT)

    private fun sourcesUnder(root: String): List<Source> {
        val dir = listOf(File(root), File("app/$root")).firstOrNull { it.isDirectory }
        // Loud, not vacuous. A silently empty tree would make both tests above pass forever, which
        // is the failure mode this whole file exists to stop.
        assertNotNull(dir, "Could not locate $root from ${File(".").absolutePath}")
        return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }
            .map { Source(it.path, it.relativeTo(dir).invariantPath(), it) }
            .toList()
    }

    private fun File.invariantPath(): String = path.replace(File.separatorChar, '/')

    private class DataClass(val name: String, val parameters: String, private val body: String) {
        fun declaresOwnEquality(): Boolean =
            body.contains("override fun equals") && body.contains("override fun hashCode")

        fun declaresOwnToString(): Boolean = body.contains("override fun toString")

        fun parameterNames(): List<String> {
            val names = mutableListOf<String>()
            var depth = 0
            var atTopLevelStart = true
            var index = 0
            while (index < parameters.length) {
                when (parameters[index]) {
                    '(', '<', '[' -> depth++
                    ')', '>', ']' -> depth--
                    ',' -> if (depth == 0) atTopLevelStart = true
                }
                if (depth == 0 && atTopLevelStart) {
                    val match = PROPERTY_DECL.find(parameters, index)
                    if (match != null && match.range.first <= index + LOOKAHEAD_CHARS) {
                        names += match.groupValues[1]
                        atTopLevelStart = false
                        index = match.range.last
                        continue
                    }
                }
                index++
            }
            return names
        }
    }

    private fun dataClassesIn(source: String): List<DataClass> =
        DATA_CLASS_HEADER.findAll(source).mapNotNull { match ->
            val open = match.range.last
            var depth = 0
            var i = open
            while (i < source.length) {
                when (source[i]) {
                    '(' -> depth++
                    ')' -> if (--depth == 0) break
                }
                i++
            }
            if (i >= source.length) return@mapNotNull null
            DataClass(
                name = match.groupValues[1],
                parameters = source.substring(open + 1, i),
                body = source.substring(i, minOf(source.length, i + BODY_SCAN_CHARS)),
            )
        }.toList()

    private companion object {
        val PUSH_RECEIVING_SERVICES = setOf(
            "KyPostFirebaseMessagingService.kt",
            "KyPostUnifiedPushService.kt",
        )

        /** Either payload parser named directly by a push-receiving service. */
        val PARSER_CALLED_DIRECTLY = Regex("""(MfaChallengePayloadParser|PushPayloadParser)\s*\.\s*parse""")

        /** May derive raw: the declaration itself, and the manager whose every entry point already
         *  catches [org.kysecurity.mail.security.PepperUnavailableException]. */
        val RAW_DERIVE_KEYS_OWNERS = setOf("CredentialCipher.kt", "AppLockManager.kt")

        /** `deriveKeysOrNull(` does not match: `OrNull` sits where the paren must be. */
        val RAW_DERIVE_KEYS = Regex("""CredentialCipher\s*\.\s*deriveKeys\s*\(""")

        val PREPARE_UNLOCK_OWNERS = setOf("AppLockManager.kt", "BiometricUnlockVault.kt", "CredentialEnvelope.kt")
        val PREPARE_UNLOCK = Regex("""\.\s*prepareUnlock\s*\(""")

        const val MAIN_ROOT = "src/main/java"
        const val TEST_ROOT = "src/test/java"

        /** How far past a class header to look for equality overrides; generous on purpose. */
        const val BODY_SCAN_CHARS = 1200

        /** How far past a top-level comma a `val` may sit and still be that parameter's — covers
         *  annotations and modifiers (`@SerialName("x") val ...`, `internal val ...`). */
        const val LOOKAHEAD_CHARS = 200

        /** `) {   stmt` — a function body opening and its first statement on one line. Two or more
         *  spaces, so a legitimate one-line body and `{ it.y }` lambdas are not hits. */
        val STATEMENT_ON_BRACE_LINE = Regex("""\bfun\s+[^\n]*\)\s*(?::[^\n{]*)?\{ {2,}\S""")

        /** SharedPreferences writes that may not have landed when the process dies. */
        val ASYNC_PREFS_WRITE = Regex("""\.edit\(\)[^\n]*\.apply\(\)|^\s*\.apply\(\)\s*$""")

        val ALERT_DIALOG_BUILDER = Regex("""\bAlertDialog\.Builder\(""")

        const val CONTACTS_ENABLER = "contacts/device/DeviceContactSyncEnabler.kt"

        /** The enabler's request, or a permission array naming a contacts permission. */
        val CONTACTS_REQUEST = Regex("""checkAndEnable\(|arrayOf\([^)]*_CONTACTS""")

        val DATA_CLASS_HEADER = Regex("""\bdata class\s+(\w+)\s*\(""")
        val PROPERTY_DECL = Regex("""\bval\s+(\w+)\s*:""")

        /** Types whose generated `equals`/`hashCode` are identity-based, not structural. */
        val PARAM_IS_KEY_MATERIAL =
            Regex(""":\s*(ByteArray|CharArray|SecretKeySpec|SecretKey)\b""")

        /** Names meaning "holds a secret or plaintext"; `publicKey` is deliberately absent. */
        val SENSITIVE_PROPERTY_NAMES = setOf(
            "plaintext", "body", "html", "plain", "preview", "protectedSubject", "protectedFrom", "fromName", "encryptedPayload",
            "secret", "deviceSecret", "pairingToken", "passphrase",
            "privateKey", "armoredPrivateKey", "bytes",
        )
        // `pin` is absent on purpose: the only `pin` property is an SPKI hash of a public cert.
        val IMPORT = Regex("""^import\s+([\w.]+)""", RegexOption.MULTILINE)
        val SILENTLY_STUBBED = listOf("android.util.Base64", "org.json")
        val BROAD_CATCH = Regex("""catch\s*\(\s*\w+\s*:\s*(Exception|Throwable)\s*\)""")
    }
}
