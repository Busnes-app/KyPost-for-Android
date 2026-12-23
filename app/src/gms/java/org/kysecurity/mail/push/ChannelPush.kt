package org.kysecurity.mail.push

import android.content.Context
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailabilityLight
import com.google.firebase.installations.FirebaseInstallations
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.tasks.await

/** Firebase Cloud Messaging, for the `play` channel.
 *
 *  Compiled only into play — see the `src/gms/java` srcDir wiring in `app/build.gradle.kts`.
 *  The fdroid flavor gets `src/fdroid`'s implementation of the same name instead. */
object ChannelPush : ChannelPushTransport {

    /** No transport named, so the server derives `fcm` from `platform` exactly as it always has.
     *  Naming it here would be equally correct and would change the wire format for every
     *  existing install, for nothing. */
    override suspend fun registrationCredential(
        context: Context,
        store: PushStore,
    ): PushRegistrationCredential? =
        runCatching { FirebaseMessaging.getInstance().token.await() }
            .getOrNull()
            ?.let { PushRegistrationCredential(token = it) }

    override suspend fun tearDown(context: Context): Boolean {
        // Without Google Play services on the phone nothing receives for Firebase, and nothing can delete
        // the token either. Only when they are missing: switched off, they may come back and deliver.
        val tokenGone = runCatching { FirebaseMessaging.getInstance().deleteToken().await() }
            .onFailure { android.util.Log.e("ChannelPush", "Could not delete the Firebase token", it) }
            .isSuccess || GoogleApiAvailabilityLight.getInstance()
            .isGooglePlayServicesAvailable(context) == ConnectionResult.SERVICE_MISSING
        // Rotating the messaging token leaves the Firebase installation and its stable Fid in
        // place, which keeps the device linkable across an unpair and a later re-pair. It delivers
        // nothing, so failing here is only logged.
        runCatching { FirebaseInstallations.getInstance().delete().await() }
            .onFailure { android.util.Log.e("ChannelPush", "Could not delete the Firebase installation; this device may stay linkable", it) }
        return tokenGone
    }

    /** Firebase is always available on these builds, so a UnifiedPush failure has somewhere to go. */
    override val canReplaceUnifiedPush: Boolean = true

    override fun firebaseAvailable(context: Context): Boolean =
        GoogleApiAvailabilityLight.getInstance().isGooglePlayServicesAvailable(context) == ConnectionResult.SUCCESS
}
