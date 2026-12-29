package org.kysecurity.mail

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Per-brand branding comes from the vendored ky-ui configs (`brand/`): Krotri ships on Play,
 *  GitHub, and our own F-Droid repo; Ky ships on GitHub and in the main F-Droid repo. Never type display names as literals. */
class BrandTest {

    private val isKrotri = BuildConfig.FLAVOR_brand == "krotri"

    private fun file(path: String): File =
        listOf(File(path), File("app/$path"), File("../$path")).firstOrNull { it.exists() }
            ?: error("Could not locate $path from ${File(".").absolutePath}")

    private fun json(path: String): JsonObject = Json.parseToJsonElement(file(path).readText()).jsonObject
    private fun JsonObject.obj(vararg keys: String): JsonObject = keys.fold(this) { o, k -> o.getValue(k).jsonObject }
    private fun JsonObject.str(key: String): String = getValue(key).jsonPrimitive.content

    private val kySource = json("brand/brand.json")
    private val kyBuild = json("brand/brand-build.json")
    private val krotriSource = json("brand/brand-krotri.json")
    private val krotriBuild = json("brand/brand-build-krotri.json")
    private val activeBuild = if (isKrotri) krotriBuild else kyBuild

    private fun native(build: JsonObject, product: String, key: String) =
        build.obj("products", product, "native").str(key)

    /** Every old/Ky product name from brand-krotri.json, as a whole word. */
    private val legacy = Regex(
        krotriSource.obj("products").values.flatMap { p -> p.jsonObject.getValue("legacy").jsonArray.map { it.jsonPrimitive.content } }
            .distinct().joinToString("|", """\b(?:""", """)\b""") { Regex.escape(it) },
    )

    @Test
    fun buildConfigCarriesTheChannelBrandProfile() {
        assertTrue(
            BuildConfig.FLAVOR in setOf("krotriPlay", "krotriGithub", "krotriFdroid", "kyGithub", "kyFdroid"),
            "unexpected flavor combination: ${BuildConfig.FLAVOR}",
        )
        assertEquals(BuildConfig.FLAVOR_brand, BuildConfig.BRAND_PROFILE)
        if (isKrotri) {
            assertTrue(BuildConfig.FLAVOR_channel in setOf("play", "github", "fdroid"))
        } else {
            assertTrue(BuildConfig.FLAVOR_channel in setOf("github", "fdroid"))
        }
        assertEquals(if (isKrotri) "krotri" else "ky", BuildConfig.BRAND_PROFILE)
        assertEquals(native(activeBuild, "kypost", "name"), BuildConfig.BRAND_NAME)
        assertEquals(native(activeBuild, "kyidentity", "name"), BuildConfig.BRAND_ACCOUNT_NAME)
        assertEquals(native(activeBuild, "kycalendar", "name"), BuildConfig.BRAND_CALENDAR_NAME)
        assertEquals(native(activeBuild, "kydrive", "name"), BuildConfig.BRAND_DRIVE_NAME)
        assertEquals(activeBuild.obj("strings").str("operatorLine"), BuildConfig.OPERATOR_LINE)
        assertEquals(activeBuild.obj("strings").str("encryptedMailSubject"), BuildConfig.ENCRYPTED_MAIL_SUBJECT)
        assertEquals(if (isKrotri) "heather-pair" else "busnes-pair", BuildConfig.DEFAULT_THEME_PAIR)
    }

    @Test
    fun onlyKrotriBuildsHaveTheServerAndEulaBuiltIn() {
        val built = listOf(
            BuildConfig.HOSTED_SERVER,
            BuildConfig.REVIEW_PAIR_URL,
            BuildConfig.REVIEW_APP_ORIGIN,
            BuildConfig.EULA_URL,
            BuildConfig.PRIVACY_URL,
        )
        if (isKrotri) {
            assertEquals(
                listOf(
                    "https://mail.krotri.app",
                    "https://id.demo.krotri.app/review/pair",
                    "https://mail.demo.krotri.app",
                    "https://krotri.com/eula.html",
                    "https://krotri.com/privacy.html",
                ),
                built,
            )
        } else {
            assertEquals(listOf("", "", "", "", "https://busnes.app/privacy.html"), built)
        }
    }

    @Test
    fun nonPlayNeverShowsKrotriAndPlayNeverShowsKyProductNames() {
        val kyProductNames = Regex("""\b(KyPost|KyDrive|KyCalendar|KyNotes|KyMessages|KyVault|KyIdentity|KySignOn|KyVerify|KyAuth)\b""")
        val krotri = Regex("""\bKrotri\b""", RegexOption.IGNORE_CASE)
        val zentri = Regex("""\bZentri\b|zentri\.me""", RegexOption.IGNORE_CASE)
        val launcherLabel = native(activeBuild, "kypost", "launcherLabel")
        val themeNames = THEME_PAIRS.map { it.name }
        val displayValues = listOf(
            BuildConfig.BRAND_NAME,
            BuildConfig.BRAND_ACCOUNT_NAME,
            BuildConfig.BRAND_CALENDAR_NAME,
            BuildConfig.BRAND_DRIVE_NAME,
            BuildConfig.OPERATOR_LINE,
            BuildConfig.ENCRYPTED_MAIL_SUBJECT,
            launcherLabel,
        ) + themeNames

        displayValues.forEach { value ->
            assertFalse(zentri.containsMatchIn(value), "leftover Zentri in '$value'")
        }

        if (isKrotri) {
            assertEquals("Krotri Mail", BuildConfig.BRAND_NAME)
            assertEquals("Mail", launcherLabel)
            assertEquals("Krotri Account", BuildConfig.BRAND_ACCOUNT_NAME)
            assertEquals("Krotri, built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            assertFalse(BuildConfig.OPERATOR_LINE.contains("trade name", ignoreCase = true))
            assertEquals("[Encrypted] Email sent by Krotri Mail", BuildConfig.ENCRYPTED_MAIL_SUBJECT)
            displayValues.forEach { value ->
                assertFalse(kyProductNames.containsMatchIn(value), "Krotri flavor (${BuildConfig.FLAVOR}) must not show Ky product name in '$value'")
            }
            assertTrue("Heather" in themeNames, "Krotri offers Heather")
            assertFalse("Busnes" in themeNames, "Krotri does not offer Busnes")
        } else {
            assertEquals("KyPost", BuildConfig.BRAND_NAME)
            assertEquals("KyPost", launcherLabel)
            assertEquals("KyIdentity", BuildConfig.BRAND_ACCOUNT_NAME)
            assertEquals("Built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            assertEquals("[Encrypted] Email Sent by KyPost", BuildConfig.ENCRYPTED_MAIL_SUBJECT)
            displayValues.forEach { value ->
                assertFalse(krotri.containsMatchIn(value), "Ky flavor (${BuildConfig.FLAVOR}) must not show Krotri in '$value'")
            }
            assertTrue("Busnes" in themeNames, "Ky offers Busnes")
            assertFalse("Heather" in themeNames, "Ky does not offer Heather")
        }
    }

    /** Both brand-build files are generated from their brand source files; a hand edit shows here. */
    @Test
    fun theGeneratedConfigsMatchTheirSources() {
        listOf(kySource to kyBuild, krotriSource to krotriBuild).forEach { (source, build) ->
            assertEquals(source.obj("strings"), build.obj("strings"))
            source.obj("products").forEach { (id, product) ->
                assertEquals(product.jsonObject.str("name"), native(build, id, "name"), id)
                assertEquals(product.jsonObject.str("launcherLabel"), native(build, id, "launcherLabel"), id)
                assertEquals(product.jsonObject.str("name"), build.obj("products", id, "store").str("title"), id)
            }
        }
    }

    @Test
    fun resourcesTypeNoProductName() {
        val strings = file("src/main/res/values/strings.xml").readText().withoutXmlComments()
        assertTrue(legacy.find(strings) == null, "old product name in strings.xml: ${legacy.find(strings)?.value}")
        assertTrue("Zentri" !in strings && "Krotri" !in strings, "a string naming a product belongs in src/main/brand-strings.xml, as a {token}")

        val template = file("src/main/brand-strings.xml").readText().withoutXmlComments()
        assertTrue(legacy.find(template) == null, "old product name in brand-strings.xml: ${legacy.find(template)?.value}")
        assertTrue("Zentri" !in template && "Krotri" !in template, "brand-strings.xml names products by {token}, not by name")
        val known = activeBuild.obj("products").keys.flatMap { listOf(it, "$it.launcher") } + listOf("channel", "operatorLine")
        val tokens = Regex("""\{([\w.-]+)\}""").findAll(template).map { it.groupValues[1] }.toSet()
        assertEquals(emptySet(), tokens - known.toSet(), "unknown tokens")
    }

    /** fastlane/metadata/android/en-US is consumed by F-Droid, so it ships the Ky brand. */
    @Test
    fun fdroidStoreListingUsesKyBrand() {
        val dir = "fastlane/metadata/android/en-US"
        val title = file("$dir/title.txt").readText().trim()
        val short = file("$dir/short_description.txt").readText().trim()
        val full = file("$dir/full_description.txt").readText().trim()
        assertEquals(kyBuild.obj("products", "kypost", "store").str("title"), title)
        assertTrue(title.length <= 30 && short.length <= 80 && full.length <= 4000, "listing over store limits")
        val forbidden = Regex("""\b(Krotri|Zentri)\b|zentri\.me""", RegexOption.IGNORE_CASE)
        listOf(title, short, full).forEach { text ->
            assertFalse(forbidden.containsMatchIn(text), "F-Droid metadata must not mention Krotri or Zentri")
        }
    }

    /** check-brand's rule for source files: old/brand product names in string literals, comments skipped. */
    @Test
    fun kotlinStringLiteralsNameNoOldProduct() {
        val roots = listOf("main", "krotri", "ky", "play", "gms", "fdroid", "github").map { file("src").resolve("$it/java") }.filter { it.isDirectory }
        val forbidden = Regex("""\b(KyPost|KyDrive|KyCalendar|KyNotes|KyMessages|KyVault|KyIdentity|KySignOn|KyVerify|KyAuth|Krotri|Zentri)\b|zentri\.me""")
        val found = roots.flatMap { root ->
            root.walkTopDown().filter { it.extension == "kt" }.flatMap { kt ->
                val path = kt.relativeTo(root).invariantSeparatorsPath
                kt.readLines().withIndex()
                    .filterNot { (_, line) -> line.trimStart().let { it.startsWith("//") || it.startsWith("*") || it.startsWith("/*") } }
                    .flatMap { (i, line) -> LITERAL.findAll(line).map { "$path:${i + 1}: ${it.value}" } }
                    .filter { hit -> forbidden.containsMatchIn(hit.substringAfter(": ")) }
                    .filterNot { hit -> ALLOWED.any { (p, text) -> hit.startsWith("$p:") && text in hit } }
            }.toList()
        }
        assertEquals(emptyList(), found, "use BuildConfig.BRAND_* or a string resource")
    }

    private fun String.withoutXmlComments() = replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")

    private companion object {
        val LITERAL = Regex(""""(?:[^"\\]|\\.)*"""")

        /** path to text in the literal: each one stays Ky on purpose. */
        val ALLOWED = listOf(
            "org/kysecurity/mail/contacts/device/DeviceContactAccount.kt" to "\"KyPost\"", // contacts account identity
            "org/kysecurity/mail/mail/CalendarInvite.kt" to "PRODID:-//KyPost//Android//EN", // iCalendar product id
            "org/kysecurity/mail/pgp/PgpMimeWriter.kt" to "Email Sent by KyPost", // recognises old mail
            "org/kysecurity/mail/pgp/PgpMimeWriter.kt" to "X-KyPost-Classical-Recipients", // protocol header, the same as webmail's
            "org/kysecurity/mail/pgp/PgpMimeReader.kt" to "X-KyPost-", // protocol headers that webmail writes
            "org/kysecurity/mail/mail/RelayMailSource.kt" to "KyPost Server", // the server's own name
            "org/kysecurity/mail/mail/MailRepository.kt" to "KyPost Server", // the server's own name
        )
    }
}
