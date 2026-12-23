package org.kysecurity.mail.hosted

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import java.security.cert.Certificate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.CipherSuite
import okhttp3.Handshake
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.TlsVersion
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.data.HostedBook
import org.kysecurity.mail.pgp.xwingKeyPair
import org.kysecurity.mail.push.CHANNEL_TRANSPORT
import org.kysecurity.mail.push.ChannelTeardown
import org.kysecurity.mail.push.PairingData
import org.kysecurity.mail.push.PushReceiver
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.security.SecurityWipe

/** Browser sign-in on a phone that can't reach Firebase, after another account was removed. The whole way from the
 *  callback to the stored account, with a stand-in for the server and without the unlock prompt. */
@RunWith(AndroidJUnit4::class)
class HostedSignInOldAccountTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repo get() = PushRuntime.graph(context).repository
    private val origin = "https://mail.staging.krotri.app"
    private val issuer = "https://id.staging.krotri.app"
    private val asked = mutableListOf<String>()

    @Before
    fun start(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        PushRuntime.invalidate()
        clean()
        ChannelTeardown.forTest = { false } // Firebase is away
        repo.savePairing(PairingData(
            subscriberId = "old", serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
            pairingToken = "token", deviceId = "device", deviceSecret = "secret", pairedAtEpochMs = 1L,
        ))
    }

    @After
    fun clean(): Unit = runBlocking {
        ChannelTeardown.forTest = null
        repo.clearPairing(routesDealtWith = true)
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE).edit().clear().commit()
        DataRuntime.graph(context).database.hostedBookDao().forget()
    }

    @Test
    fun goesThroughWhenTheServerWasTold() = goesThrough(serverTold = true)

    /** That server may be gone for good, and Google never reached again: nobody is locked out for it. */
    @Test
    fun goesThroughWhenTheServerWasNotTold() = goesThrough(serverTold = false)

    private fun goesThrough(serverTold: Boolean): Unit = runBlocking {
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = serverTold)
        assertEquals("nothing is left over, so this proves nothing", setOf(CHANNEL_TRANSPORT), SecurityWipe.transportsOwed(context))
        signIn()
        assertEquals("new", repo.pairingForAuthenticatedCall()?.subscriberId)

        PushReceiver.receive(context, CHANNEL_TRANSPORT, CoroutineScope(Dispatchers.IO)) {
            mapOf("messageId" to "m1", "senderName" to "Old Sender", "emailSubject" to "Old subject")
        }
        Thread.sleep(500)
        val state = repo.state.first()
        assertTrue("a push of the old account is kept", state.history.isEmpty())
        assertNull(state.lastPushReceivedAtEpochMs)
    }

    /** What the old account left on the phone would be the next one's. */
    @Test
    fun isRefusedBeforeTheCodeIsSpentWhileAnEraseIsUnfinished(): Unit = runBlocking {
        repo.unpairDevice(PushRuntime.graph(context).deregisterClient, serverRemovedIt = true)
        assertTrue(SecurityWipe.markOwed(context))
        assertTrue(runCatching { signIn() }.isFailure)
        assertEquals(emptyList<String>(), asked)
        assertNull(repo.pairingForAuthenticatedCall())
    }

    private suspend fun signIn() {
        val flow = MailHandoff(origin, issuer, "mail", ProcessState.generation())
        val start = flow.start()
        val redirect = "$origin/auth/android/callback"
        flow.authorize(buildJsonObject {
            put("state", "s1")
            put("authorize_url", "$issuer/authorize?state=s1&client_id=mail&redirect_uri=$redirect&keyring_pk=${flow.pk}" +
                "&code_challenge=${start.string("code_challenge")}&code_challenge_method=S256&nonce=n1")
        })
        val generation = "00000000-0000-4000-8000-000000000001"
        val binding = buildJsonObject {
            put("handoff_expected", true); put("keyring_pk", flow.pk); put("issuer", issuer); put("org_id", "org")
            put("user_id", "user"); put("client_id", "mail"); put("code", "c1"); put("redirect_uri", redirect); put("nonce", "n1")
        }
        val exchanged = buildJsonObject {
            put("handoffExpected", true); put("orgId", "org"); put("setupToken", "setup")
            put("subscriberId", "new"); put("deviceId", "device-2"); put("deviceSecret", "secret-2")
        }
        val raw = "$redirect?state=s1&code=c1#kh_pk=xwing:1&kh_rv=$generation&kh_kv=1&kh=${b64url(seal(flow.seed, binding, generation))}"
        val replies = mapOf("/api/auth/native/oidc/exchange" to exchanged, "/api/auth/sso/keyring-binding" to binding)
        HostedCompletion.complete(context, flow, raw, server(replies), { false }) { pair, scope, _ ->
            HostedBook(subscriber = pair.subscriberId, device = pair.deviceId!!, scope = scope.encode(), iv = ByteArray(12), wrapped = ByteArray(48))
        }
    }

    /** The other half of [openHandoff], as the identity server does it. */
    private fun seal(seed: ByteArray, binding: JsonObject, generation: String): ByteArray {
        val aad = canonicalTranscript(buildJsonArray {
            add("ky-keyring/1"); add("handoff-xwing/2")
            for (name in listOf("issuer", "org_id", "user_id")) add(binding.string(name))
            add(generation); add(binding.string("client_id")); add(1)
            for (name in listOf("code", "redirect_uri", "keyring_pk", "nonce")) add(binding.string(name))
        })
        val info = "kyidentity/keyring-handoff/2\u0000".toByteArray() + aad
        val sender = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
            .setupBaseS(xwingKeyPair(seed).public, info)
        return byteArrayOf(1) + sender.encapsulation + sender.seal(aad, ByteArray(32) { 7 })
    }

    private fun server(replies: Map<String, JsonObject>): OkHttpClient {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val certificate: Certificate = store.getCertificate(store.aliases().nextElement())
        return OkHttpClient.Builder().addInterceptor { chain ->
            val path = chain.request().url.encodedPath
            asked += path
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .handshake(Handshake.get(TlsVersion.TLS_1_3, CipherSuite.TLS_AES_128_GCM_SHA256, listOf(certificate), emptyList()))
                .body(replies.getValue(path).toString().toResponseBody()).build()
        }.build()
    }
}
