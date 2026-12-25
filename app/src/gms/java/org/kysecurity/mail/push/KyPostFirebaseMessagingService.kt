package org.kysecurity.mail.push

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.launch
import org.kysecurity.mail.KyPostApp
import org.kysecurity.mail.security.SecurityWipe

private const val TAG = "KyPostFcm"

class KyPostFirebaseMessagingService : FirebaseMessagingService() {
    /** The app's, because Firebase ends this service as soon as a callback returns, and a new token comes once. */
    private val scope get() = (applicationContext as KyPostApp).appScope

    override fun onCreate() {
        super.onCreate()
        PushNotificationDispatcher.ensureChannel(this)
        PushNotificationDispatcher.ensureMfaChannel(this)
    }

    override fun onNewToken(token: String) {
        scope.launch {
            // Registration MINTS A NEW DEVICE SECRET — never re-arm a device whose wipe is unfinished.
            if (!SecurityWipe.awaitOpen(applicationContext)) {
                android.util.Log.e(TAG, "Refusing to re-register: a wipe is not finished")
                return@launch
            }
            PushRuntime.graph(applicationContext).syncCoordinator.syncProvidedToken(token)
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        PushReceiver.receive(applicationContext, CHANNEL_TRANSPORT, scope) { message.data }
    }
}

