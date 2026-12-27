package org.kysecurity.mail.pgp

import android.content.ContextWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.kysecurity.mail.HEADER_DEVICE_ID
import org.kysecurity.mail.HEADER_DEVICE_SECRET
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.ThrowingCallFactory
import org.kysecurity.mail.testing.response
import java.io.IOException

class AddressKeyClientTest {
    private fun fetch(body: String, code: Int = 200) = runBlocking {
        AddressKeyClient(FakeCallFactory { response(it, body, code) }).fetch("https://mail.example.test", "device", "secret")
    }

    @Test fun asksAsThePairedPhone() = runBlocking {
        val calls = FakeCallFactory { response(it, """{"addressSecret":"AB","records":[]}""", 200) }
        assertEquals(emptyList<AddressRecordDto>(), AddressKeyClient(calls).fetch("https://mail.example.test", "device", "secret"))
        val request = calls.requests.single()
        assertEquals("GET", request.method)
        assertEquals("https://mail.example.test/api/addresses/keys", request.url.toString())
        assertEquals("device", request.header(HEADER_DEVICE_ID))
        assertEquals("secret", request.header(HEADER_DEVICE_SECRET))
    }

    /** One record of a later version must not cost the others. */
    @Test fun readsRecordsOfEveryVersion() {
        val records = fetch("""{"records":[{"version":"v2","address":"a@example.test","v4":[1],"more":{}},{"version":3}]}""")
        assertEquals(2, records?.size)
        assertEquals(listOf(AddressRecord("v2", "a@example.test"), null), records?.map(::readAddressRecord))
    }

    @Test fun aServerWithoutTheRouteHasNoSuchKeys() {
        assertEquals(emptyList<AddressRecordDto>(), fetch("not found", 404))
    }

    /** What was asked with the pairing of an account that was left says nothing about the next one. */
    @Test fun anAnswerForAnAccountThatWasLeftIsNone() = runBlocking {
        val store = AddressKeyStore(ContextWrapper(null))
        assertEquals(emptyList<AddressRecordDto>(), PairedAddressKeyList(store, EnrollmentTurn()) { emptyList() }.fetch())
        val list = PairedAddressKeyList(store, EnrollmentTurn()) { emptyList<AddressRecordDto>().also { EnrollmentTurn.erase { } } }
        assertNull(list.fetch())
        list.keep("[]") // Would fail on this store if it wrote.
    }

    @Test fun anythingElseIsNoAnswer() {
        assertNull(fetch("""{"records":[]}""", 401))
        assertNull(fetch("""{"records":[]}""", 503))
        assertNull(fetch("<html>"))
        assertNull(fetch("{}"))
        assertNull(fetch("""{"records":null}"""))
        assertNull(runBlocking { AddressKeyClient(ThrowingCallFactory(IOException())).fetch("https://mail.example.test", "d", "s") })
    }
}
