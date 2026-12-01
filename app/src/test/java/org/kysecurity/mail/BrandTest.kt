package org.kysecurity.mail

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Display names come from the vendored ky-ui config (`brand/`), never from typed literals. */
class BrandTest {

    private fun file(path: String): File =
        listOf(File(path), File("app/$path"), File("../$path")).firstOrNull { it.exists() }
            ?: error("Could not locate $path from ${File(".").absolutePath}")

    private fun json(path: String): JsonObject = Json.parseToJsonElement(file(path).readText()).jsonObject
    private fun JsonObject.obj(vararg keys: String): JsonObject = keys.fold(this) { o, k -> o.getValue(k).jsonObject }
    private fun JsonObject.str(key: String): String = getValue(key).jsonPrimitive.content

    private val build = json("brand/brand-build.json")
    private val source = json("brand/brand.json")
    private fun native(product: String, key: String) = build.obj("products", product, "native").str(key)

    /** Every old product name in brand.json, as a whole word. */
    private val legacy = Regex(
        source.obj("products").values.flatMap { p -> p.jsonObject.getValue("legacy").jsonArray.map { it.jsonPrimitive.content } }
            .distinct().joinToString("|", """\b(?:""", """)\b""") { Regex.escape(it) },
    )

    @Test
    fun buildConfigCarriesTheVendoredNames() {
        assertEquals(native("kypost", "name"), BuildConfig.BRAND_NAME)
        assertEquals(native("kyidentity", "name"), BuildConfig.BRAND_ACCOUNT_NAME)
        assertEquals(native("kycalendar", "name"), BuildConfig.BRAND_CALENDAR_NAME)
        assertEquals(build.obj("strings").str("encryptedMailSubject"), BuildConfig.ENCRYPTED_MAIL_SUBJECT)
        // The owner's wording (1 Dec 2026), pinned so a config refresh that changes it is seen.
        assertEquals("Zentri.me Mail", BuildConfig.BRAND_NAME)
        assertEquals("Mail", native("kypost", "launcherLabel"))
        assertEquals("[Encrypted] Email sent by Zentri.me Mail", BuildConfig.ENCRYPTED_MAIL_SUBJECT)
    }

    /** brand-build.json is generated from brand.json; a hand edit to one of them shows here. */
    @Test
    fun theGeneratedConfigMatchesItsSource() {
        assertEquals(source.obj("strings"), build.obj("strings"))
        source.obj("products").forEach { (id, product) ->
            assertEquals(product.jsonObject.str("name"), native(id, "name"), id)
            assertEquals(product.jsonObject.str("launcherLabel"), native(id, "launcherLabel"), id)
            assertEquals(product.jsonObject.str("name"), build.obj("products", id, "store").str("title"), id)
        }
    }

    @Test
    fun resourcesTypeNoProductName() {
        val strings = file("src/main/res/values/strings.xml").readText().withoutXmlComments()
        assertTrue(legacy.find(strings) == null, "old product name in strings.xml: ${legacy.find(strings)?.value}")
        assertTrue("Zentri" !in strings, "a string naming a product belongs in src/main/brand-strings.xml, as a {token}")

        val template = file("src/main/brand-strings.xml").readText().withoutXmlComments()
        assertTrue(legacy.find(template) == null, "old product name in brand-strings.xml: ${legacy.find(template)?.value}")
        assertTrue("Zentri" !in template, "brand-strings.xml names products by {token}, not by name")
        val known = build.obj("products").keys.flatMap { listOf(it, "$it.launcher") } + "channel"
        val tokens = Regex("""\{([\w.-]+)\}""").findAll(template).map { it.groupValues[1] }.toSet()
        assertEquals(emptySet(), tokens - known.toSet(), "unknown tokens")
    }

    @Test
    fun storeListingUsesTheBrand() {
        val dir = "fastlane/metadata/android/en-US"
        val title = file("$dir/title.txt").readText().trim()
        val short = file("$dir/short_description.txt").readText().trim()
        val full = file("$dir/full_description.txt").readText().trim()
        assertEquals(build.obj("products", "kypost", "store").str("title"), title)
        // Google Play's limits.
        assertTrue(title.length <= 30 && short.length <= 80 && full.length <= 4000, "listing over Play's limits")
        listOf(title, short, full).forEach { text ->
            // The self-hosted server keeps its Ky name.
            val old = legacy.find(text.replace(SELF_HOSTED_SERVER, ""))
            assertTrue(old == null, "old product name in the store listing: ${old?.value}")
        }
    }

    /** check-brand's rule for source files: old names in string literals, comments skipped. */
    @Test
    fun kotlinStringLiteralsNameNoOldProduct() {
        val roots = listOf("main", "play", "gms", "fdroid", "github").map { file("src").resolve("$it/java") }.filter { it.isDirectory }
        val found = roots.flatMap { root ->
            root.walkTopDown().filter { it.extension == "kt" }.flatMap { kt ->
                val path = kt.relativeTo(root).invariantSeparatorsPath
                kt.readLines().withIndex()
                    .filterNot { (_, line) -> line.trimStart().let { it.startsWith("//") || it.startsWith("*") || it.startsWith("/*") } }
                    .flatMap { (i, line) -> LITERAL.findAll(line).map { "$path:${i + 1}: ${it.value}" } }
                    .filter { hit -> legacy.containsMatchIn(hit.substringAfter(": ")) }
                    .filterNot { hit -> ALLOWED.any { (p, text) -> hit.startsWith("$p:") && text in hit } }
            }.toList()
        }
        assertEquals(emptyList(), found, "use BuildConfig.BRAND_* or a string resource")
    }

    private fun String.withoutXmlComments() = replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")

    private companion object {
        val SELF_HOSTED_SERVER = Regex("""\bKyPost servers?\b""")
        val LITERAL = Regex(""""(?:[^"\\]|\\.)*"""")

        /** path to text in the literal: each one stays Ky on purpose. */
        val ALLOWED = listOf(
            "org/kysecurity/mail/contacts/device/DeviceContactAccount.kt" to "\"KyPost\"", // contacts account identity
            "org/kysecurity/mail/mail/CalendarInvite.kt" to "PRODID:-//KyPost//Android//EN", // iCalendar product id
            "org/kysecurity/mail/pgp/PgpMimeWriter.kt" to "Email Sent by KyPost", // recognises old mail
            "org/kysecurity/mail/mail/RelayMailSource.kt" to "KyPost Server", // the server's own name
            "org/kysecurity/mail/mail/MailRepository.kt" to "KyPost Server", // the server's own name
            // In-flight PR #337 owns this file; rename its text after that merges.
            "org/kysecurity/mail/mail/MailSource.kt" to "KyPost on the web",
        )
    }
}
