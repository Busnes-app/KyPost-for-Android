package org.kysecurity.mail.mail

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Every shared case, with the phone's own IDNA and regular expressions. */
@RunWith(AndroidJUnit4::class)
class MailAddressDeviceTest {
    @Test
    fun aRecipientHasTheFormTheServerAndWebmailGiveIt() {
        val cases = Json.parseToJsonElement(
            requireNotNull(javaClass.classLoader!!.getResourceAsStream("kypost-server/recipient-addresses.json"))
                .use { it.readBytes().decodeToString() },
        ).jsonObject
        for (case in cases.getValue("accepted").jsonArray) {
            val (entry, address) = case.jsonArray.map { it.jsonPrimitive.content }
            assertEquals(entry, address, mailAddress(entry))
        }
        for (case in cases.getValue("refused").jsonArray + cases.getValue("unconvertible").jsonArray) {
            assertEquals(case.jsonPrimitive.content, "", mailAddress(case.jsonPrimitive.content))
        }
    }
}
