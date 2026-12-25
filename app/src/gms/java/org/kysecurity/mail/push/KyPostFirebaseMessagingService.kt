package org.kysecurity.mail.push

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.kysecurity.mail.security.SecurityWipe

private const val TAG = "KyPostFcm"

class KyPostFirebaseMessagingService : FirebaseMessagingService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        PushNotificationDispatcher.ensureChannel(this)
        PushNotificationDispatcher.ensureMfaChannel(this)
    }

    override fun onNewToken(token: String) {
        serviceScope.launch {
            // Registration MINTS A NEW DEVICE SECRET — never re-arm a device whose wipe is unfinished.
            if (!SecurityWipe.awaitOpen(applicationContext)) {
                android.util.Log.e(TAG, "Refusing to re-register: a wipe is not finished")
                return@launch
            }
            PushRuntime.graph(applicationContext).syncCoordinator.syncProvidedToken(token)
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        PushReceiver.receive(applicationContext, CHANNEL_TRANSPORT, serviceScope) { message.data }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }
}

