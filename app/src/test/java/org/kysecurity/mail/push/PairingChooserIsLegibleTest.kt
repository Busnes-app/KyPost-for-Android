package org.kysecurity.mail.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Two installed channels both claim `kypost://native-pair`, so Android shows a chooser — on the
 *  pairing deep link, which is the first thing a new user touches.
 *
 *  Per-flavor `applicationId`s cannot fix that, and per-flavor URI schemes are ruled out: the
 *  server builds the pairing link as a literal `kypost://native-pair?...`, the phishing scanner
 *  matches that exact string to catch a takeover link in received mail, and the HTML sanitizer
 *  allowlists it by name. A flavor listening on `kypost-fdroid://` would not match the QR the
 *  server emits, and — worse — would not be caught by the scanner.
 *
 *  So the chooser stays and is made legible instead: each channel carries its own app name, and
 *  the chooser shows it. That works today only because of two facts that nothing else asserts,
 *  and both are one edit away from silently reverting to three identical "KyPost" rows:
 *
 *   1. the exported forwarder declares no `android:label`, so it inherits the application's; and
 *   2. each flavor's `app_name` is distinct (its channel suffix).
 *
 *  Neither would fail a build. Hence this test. */
class PairingChooserIsLegibleTest {

    private fun repoFile(path: String): File =
        listOf(File(path), File("app/$path")).firstOrNull { it.exists() }
            ?: error("Could not locate $path from ${File(".").absolutePath}")

    /** `ResolveInfo.loadLabel()` prefers the ACTIVITY's label and only falls back to the
     *  application's. A label here — even a well-meaning "Pair device" — would be identical
     *  across all three channels and put the chooser back where it started. */
    @Test
    fun theExportedPairingForwarderDeclaresNoLabelOfItsOwn() {
        val manifest = repoFile("src/main/AndroidManifest.xml").readText()
        val activity = ACTIVITY_BLOCK.find(manifest)?.value
        requireNotNull(activity) { "PushPairingLinkActivity is not declared in src/main/AndroidManifest.xml" }

        assertNull(
            "PushPairingLinkActivity declares android:label, so the kypost:// chooser shows the " +
                "same text for every channel. Remove it and let the per-flavor app_name through.",
            LABEL.find(activity)?.value,
        )
    }

    /** The application label is what the forwarder inherits, so it has to be the resource each
     *  channel renders with its own suffix rather than a literal. */
    @Test
    fun theApplicationLabelIsTheOverridableResource() {
        val manifest = repoFile("src/main/AndroidManifest.xml").readText()

        assertTrue(
            "<application> must carry android:label=\"@string/app_name\" — that is the string " +
                "each channel renders with its suffix to make the chooser legible.",
            manifest.contains("""android:label="@string/app_name""""),
        )
    }

    /** app_name is the brand name plus the channel's suffix (BrandStrings in app/build.gradle.kts).
     *  play keeps the plain name; the other two must differ from it and from each other, or the
     *  chooser names two channels the same thing. BrandLabelsTest checks the installed labels. */
    @Test
    fun everyChannelHasItsOwnNameInTheChooser() {
        val template = repoFile("src/main/brand-strings.xml").readText()
        assertEquals("{kypost}{channel}", APP_NAME.find(template)?.groupValues?.get(1))

        val line = repoFile("build.gradle.kts").readLines().single { it.startsWith("val channelLabelSuffix = ") }
        val suffixes = SUFFIX.findAll(line).associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(setOf("play", "github", "fdroid"), suffixes.keys)
        assertEquals("", suffixes["play"])
        assertEquals("Two channels share a chooser label: $suffixes", 3, suffixes.values.toSet().size)
    }

    private companion object {
        val APP_NAME = Regex("""<string name="app_name"[^>]*>([^<]*)</string>""")
        val SUFFIX = Regex(""""(\w+)" to "([^"]*)"""")
        val ACTIVITY_BLOCK = Regex("""<activity[^>]*PushPairingLinkActivity.*?</activity>""", RegexOption.DOT_MATCHES_ALL)
        val LABEL = Regex("""android:label\s*=""")
    }
}
