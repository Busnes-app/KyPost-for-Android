package org.kysecurity.mail

import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PairingAuthHeadersTest {

    @Test
    fun onlyARequestThatAsksForItWaitsLonger() {
        fun waits(slow: Boolean): List<Int> {
            var seen = emptyList<Int>()
            val request = Request.Builder().url("https://relay.example.com/x")
                .apply { if (slow) tag(SlowReply::class.java, SlowReply) }.build()
            okhttp3.OkHttpClient.Builder().addInterceptor(SlowReplyInterceptor).addInterceptor { chain ->
                seen = listOf(chain.readTimeoutMillis(), chain.writeTimeoutMillis())
                throw java.io.IOException("seen")
            }.build().runCatching { newCall(request).execute() }
            return seen
        }
        assertEquals(listOf(10_000, 10_000), waits(slow = false))
        assertEquals(listOf(90_000, 90_000), waits(slow = true))
        val used = pairingHttpClient(PinPosture.TofuWindow).interceptors
        assertEquals(1, used.count { it === SlowReplyInterceptor })
    }

    @Test
    fun pairingAuthHeaders_setsBothHeadersOnTheRequest() {
        val request = Request.Builder()
            .url("https://relay.example.com/api/inbox".toHttpUrl())
            .get()
            .pairingAuthHeaders("device-1", "secret-1")
            .build()

        assertEquals("device-1", request.header(HEADER_DEVICE_ID))
        assertEquals("secret-1", request.header(HEADER_DEVICE_SECRET))
    }

    @Test
    fun pairingAuthHeaders_doesNotAddQueryParams() {
        val request = Request.Builder()
            .url("https://relay.example.com/api/inbox".toHttpUrl())
            .get()
            .pairingAuthHeaders("device-1", "secret-1")
            .build()

        assertNull(request.url.queryParameter("device"))
        assertNull(request.url.queryParameter("secret"))
    }
}
