package org.kysecurity.mail.hosted

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import org.kysecurity.mail.LinkPin
import org.kysecurity.mail.testing.FakeCallFactory
import org.kysecurity.mail.testing.response
import org.kysecurity.mail.testing.testTlsHandshake

class HostedTransportTest {
    /** A first sign-in has no stored pin yet, so the token names the certificate of the call that brought it. */
    @Test
    fun theSetupTokenGoesOnlyOverTheCertificateSeenBefore() = runBlocking {
        val calls = FakeCallFactory { response(it, "{}", 200, tlsHandshake = testTlsHandshake) }
        val transport = HostedTransport(calls, "https://mail.krotri.app")

        transport.post("/api/auth/native/oidc/exchange", buildJsonObject {})
        transport.post("/api/auth/sso/keyring-binding", buildJsonObject {}, "setup")

        val seen = requireNotNull(transport.observed)
        assertNull(calls.requests[0].tag(LinkPin::class.java))
        assertEquals(LinkPin("mail.krotri.app", seen.spkiSha256.single()), calls.requests[1].tag(LinkPin::class.java))
    }
}
