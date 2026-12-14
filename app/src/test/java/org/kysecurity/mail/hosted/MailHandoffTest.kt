package org.kysecurity.mail.hosted

import java.util.Base64
import kotlinx.serialization.json.*
import kotlin.test.*
import org.junit.Test

class MailHandoffTest {
    private val vectors = Json.parseToJsonElement(requireNotNull(javaClass.getResource("/hosted/handoff.json")).readText()).jsonObject

    @Test fun canonicalWebTranscripts() {
        for (v in vectors.getValue("canonical_transcripts").jsonArray.map { it.jsonObject }) {
            val bytes = canonicalTranscript(v.getValue("parts").jsonArray)
            assertEquals(v.string("expected_utf8_hex"), bytes.joinToString("") { "%02x".format(it) })
        }
        assertFails { canonicalTranscript(buildJsonArray { add("\uD800") }) }
    }

    @Test fun opensIdentityHandoffsAndRejectsTampering() {
        for (v in vectors.getValue("handoff_xwing").jsonArray.map { it.jsonObject }) {
            fun open(name: String) = openHandoff(Base64.getUrlDecoder().decode(v.string("seed")),
                v.getValue("binding").jsonObject, v.string("keyring_version"), v.getValue("key_version").jsonPrimitive.int,
                Base64.getUrlDecoder().decode(v.string(name)))
            assertEquals(v.string("subkey"), b64url(open("sealed")))
            assertFails { open("tampered_sealed") }
        }
    }
}
