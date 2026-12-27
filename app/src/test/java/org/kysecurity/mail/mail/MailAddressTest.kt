package org.kysecurity.mail.mail

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The cases the server and webmail run too. Domains with other letters need Android's own IDNA:
 *  MailAddressDeviceTest runs every case. */
class MailAddressTest {
    private val cases = Json.parseToJsonElement(
        requireNotNull(javaClass.getResource("/kypost-server/recipient-addresses.json")).readText(),
    ).jsonObject

    private fun String.plainDomain() = substringAfterLast('@').all { it.code < 128 }

    @Test
    fun aRecipientHasOneForm() {
        val accepted = cases.getValue("accepted").jsonArray.map { it.jsonArray.map { value -> value.jsonPrimitive.content } }
            .filter { (entry, _) -> entry.plainDomain() }
        assertTrue(accepted.size > 10)
        for ((entry, address) in accepted) {
            assertEquals(entry, address, mailAddress(entry))
            assertEquals(address, mailAddress(address))
            assertEquals(entry, address.substringAfter('@'), mailDomain(entry))
        }
    }

    @Test
    fun anythingElseIsNoAddress() {
        val refused = cases.getValue("refused").jsonArray.map { it.jsonPrimitive.content }.filter { it.plainDomain() }
        assertTrue(refused.size > 10)
        for (entry in refused) assertEquals(entry, "", mailAddress(entry))
    }

    @Test
    fun saysWhatIsWrong() {
        val faults = mapOf(
            "b\u00f6b@outside.test" to AddressFault.LETTERS,
            "Bob <\u30dc\u30d6@outside.test>" to AddressFault.LETTERS,
            "bob@[192.0.2.1]" to AddressFault.IP_ADDRESS,
            "bob@192.0.2.1" to AddressFault.IP_ADDRESS,
            "bob@outside.test eve" to AddressFault.FORM,
            "b\u00fccher" to AddressFault.FORM,
        )
        for ((entry, fault) in faults) {
            assertEquals(entry, "", mailAddress(entry))
            assertEquals(entry, fault, addressFault(entry))
        }
    }
}
