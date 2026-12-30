package org.kysecurity.mail

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class OutboundFilesTest {

    private val rule = OutboundFiles(localDomains = listOf("Example.test"), allowed = true)

    @Test
    fun withoutARuleOrWithoutFilesNothingIsRefused() {
        assertNull(fileRefusal(null, listOf("bob@outside.test"), 2))
        assertNull(fileRefusal(rule, listOf("bob@outside.test"), 0))
        assertNull(fileRefusal(rule.copy(allowed = false), listOf("bob@outside.test"), 0))
    }

    @Test
    fun filesGoToTheOrganizationsOwnDomainsOnly() {
        assertNull(fileRefusal(rule, listOf("ann@example.TEST"), 2))
        assertEquals(
            FileRefusal.Outside(listOf("bob@outside.test", "eve@sub.example.test")),
            fileRefusal(rule, listOf("ann@example.test", "bob@outside.test", "eve@sub.example.test"), 1),
        )
        assertEquals(FileRefusal.Outside(listOf("a@example.test")), fileRefusal(OutboundFiles(allowed = true), listOf("a@example.test"), 1))
    }

    @Test
    fun outsideMailBeforeAPaymentIsPartOfTheAnswer() {
        val granted = rule.copy(granted = true)
        assertNull(fileRefusal(granted, listOf("ann@example.test"), 1))
        assertEquals(FileRefusal.Outside(listOf("bob@outside.test"), granted = true), fileRefusal(granted, listOf("bob@outside.test"), 1))
        assertEquals(FileRefusal.NotYet, fileRefusal(granted.copy(allowed = false), listOf("bob@outside.test"), 1))
    }

    @Test
    fun beforeFilesAreAllowedNobodyGetsOne() {
        assertEquals(FileRefusal.NotYet, fileRefusal(rule.copy(allowed = false), listOf("ann@example.test"), 1))
    }

    @Test
    fun aPictureInTheTextIsAFile() {
        assertEquals(1, filesInText("""<p>Hi</p><img alt="x" src="data:image/png;base64,AAAA">"""))
        assertEquals(2, filesInText("""<img src=" DA&#10;TA:image/png,A"><a href="&#100;ata:text/plain,x">y</a>"""))
        assertEquals(1, filesInText("""<div style="background:url(data:image/png;base64,AA)">x</div>"""))
        assertEquals(1, filesInText("""<style>p { background: url("data:image/png,A") }</style>"""))
        assertEquals(1, filesInText("""<img srcset="a.png 1x, data:image/png,A 2x">"""))
        assertEquals(1, filesInText("<svg><image xlink:href=\"data:image/png,A\"/></svg>"))
    }

    /** The server's own cases, copied unchanged from KyPost-Server `testdata/files-in-text.json`. */
    @Test
    fun theServersCasesCountTheSame() {
        val cases = Json.parseToJsonElement(javaClass.getResource("/kypost-server/files-in-text.json")!!.readText()).jsonObject
        for ((group, expected) in mapOf("files" to 1, "none" to 0)) {
            val entries = cases.getValue(group).jsonObject
            assertTrue(entries.isNotEmpty())
            entries.forEach { (name, html) -> assertEquals(expected, filesInText(html.jsonPrimitive.content), name) }
        }
    }

    @Test
    fun wordsAreNotFiles() {
        assertEquals(0, filesInText("<p>data: is a word, &amp; so is this</p>"))
        assertEquals(0, filesInText("""<img alt="data: 1" title="data:x" src="https://example.test/data:x">"""))
        assertEquals(0, filesInText(""))
    }
}
