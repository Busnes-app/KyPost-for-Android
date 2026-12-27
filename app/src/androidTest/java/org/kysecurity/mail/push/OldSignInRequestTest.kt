package org.kysecurity.mail.push

import android.content.Context
import android.content.Intent
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.security.AppRestart
import org.kysecurity.mail.security.SecurityWipe

/** A sign-in request ends with its account: approved afterwards, it sends nothing. */
@RunWith(AndroidJUnit4::class)
class OldSignInRequestTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val graph get() = PushRuntime.graph(context)
    private val asked = CopyOnWriteArrayList<String>()
    private val request = MfaChallengePayload(
        challengeId = "request-of-the-old-account", matchDigits = "12", decoyDigits = listOf("34", "56"),
    )

    private fun pairing(sub: String) = PairingData(
        subscriberId = sub, serverUrl = "https://127.0.0.1:1", registrationUrl = "https://127.0.0.1:1/register",
        pairingToken = "token", deviceId = "device-$sub", deviceSecret = "secret", pairedAtEpochMs = 1L,
    )

    @Before
    fun start(): Unit = runBlocking {
        SecurityWipe.startupVerdict.await()
        ChannelTeardown.forTest = { true }
        PushRuntime.callFactoryForTest = OkHttpClient.Builder().addInterceptor { chain ->
            val path = chain.request().url.encodedPath
            if ("/mfa/" in path) asked += path
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("ok")
                .body("""{"ok":true}""".toResponseBody("application/json".toMediaType())).build()
        }.build()
        AppRestart.invalidateGraphs()
        graph.repository.savePairing(pairing("old"))
        graph.mfaChallengeTracker.markDelivered(request.challengeId)
    }

    @After
    fun clean(): Unit = runBlocking {
        graph.mfaChallengeTracker.clearAll()
        graph.repository.clearPairing(routesDealtWith = true)
        context.getSharedPreferences("org.kysecurity.mail.wipe_state", Context.MODE_PRIVATE).edit().clear().commit()
        PushRuntime.callFactoryForTest = null
        ChannelTeardown.forTest = null
        PushRuntime.invalidate()
    }

    private suspend fun accountGoes() {
        graph.repository.unpairDevice(graph.deregisterClient, serverRemovedIt = true)
        // As if it had been left behind.
        graph.mfaChallengeTracker.markDelivered(request.challengeId)
    }

    @Test
    fun whileItsAccountIsThereItIsAnswered(): Unit = runBlocking {
        assertTrue(MfaResponder.respond(context, request, ProcessState.generation(), approve = true, matchDigits = "12"))
        assertEquals(1, asked.size)
    }

    @Test
    fun withoutAnAccountNothingIsSent(): Unit = runBlocking {
        accountGoes()
        MfaResponder.respond(context, request, ProcessState.generation(), approve = true, matchDigits = "12")
        assertEquals(emptyList<String>(), asked)
    }

    /** The screen was open when the account went, and another account came before the answer. */
    @Test
    fun anOpenRequestIsNotAnsweredForTheNextAccount(): Unit = runBlocking {
        val open = Intent(context, MfaApprovalActivity::class.java)
            .putExtra(PushNotificationDispatcher.EXTRA_MFA_CHALLENGE_ID, request.challengeId)
            .putExtra(PushNotificationDispatcher.EXTRA_MFA_MATCH_DIGITS, request.matchDigits)
            .putExtra(PushNotificationDispatcher.EXTRA_MFA_DECOY_DIGITS, request.decoyDigits.toTypedArray())
        ActivityScenario.launch<MfaApprovalActivity>(open).use { scenario ->
            lateinit var screen: MfaApprovalActivity
            scenario.onActivity { screen = it }
            accountGoes()
            graph.repository.savePairing(pairing("new"))
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertTrue("the screen is gone, so this proves nothing", !screen.isDestroyed)
                MfaApprovalActivity::class.java.getDeclaredField("authenticated").apply { isAccessible = true }.set(screen, true)
                MfaApprovalActivity::class.java.getDeclaredMethod("resolve", Boolean::class.java, String::class.java)
                    .apply { isAccessible = true }.invoke(screen, true, "12")
            }
            Thread.sleep(2_000)
            assertTrue("the request can still be answered", screen.isFinishing || screen.isDestroyed)
        }
        assertEquals(emptyList<String>(), asked)
    }
}
