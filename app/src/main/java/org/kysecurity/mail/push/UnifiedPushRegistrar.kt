package org.kysecurity.mail.push

import android.app.Activity
import android.content.Context
import androidx.appcompat.app.AlertDialog
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.ResolvedDistributor
import org.kysecurity.mail.security.showSecurely

/** Drives UnifiedPush distributor selection; the library shows its own picker when ambiguous. */
object UnifiedPushRegistrar {
    private const val DEFAULT_INSTANCE = "default"

    /** Whether any UnifiedPush distributor app is installed. */
    fun distributorInstalled(context: Context): Boolean =
        UnifiedPush.resolveDefaultDistributor(context) != ResolvedDistributor.NoneAvailable

    /** [onResult] reports selection only; the endpoint arrives later via onNewEndpoint. */
    fun beginRegistration(activity: Activity, onResult: (success: Boolean, error: String?) -> Unit) {
        when (UnifiedPush.resolveDefaultDistributor(activity)) {
            is ResolvedDistributor.Found -> confirmAndRegister(activity, onResult)
            ResolvedDistributor.NoneAvailable -> onResult(
                false,
                "No UnifiedPush distributor installed (install ntfy or another distributor app first)",
            )
            ResolvedDistributor.ToSelect -> {
                AlertDialog.Builder(activity)
                    .setTitle("UnifiedPush")
                    .setMessage("Choose which app should deliver your push notifications.")
                    .setPositiveButton(android.R.string.ok) { _, _ -> confirmAndRegister(activity, onResult) }
                    .setNegativeButton(android.R.string.cancel) { _, _ -> onResult(false, null) }
                    .create()
                    .showSecurely()
            }
        }
    }

    private fun confirmAndRegister(activity: Activity, onResult: (success: Boolean, error: String?) -> Unit) {
        UnifiedPush.tryUseCurrentOrDefaultDistributor(activity) { success ->
            if (success) {
                UnifiedPush.register(activity, DEFAULT_INSTANCE)
            }
            onResult(success, if (success) null else "No distributor was selected")
        }
    }

    /** A new endpoint from the same distributor; it arrives via onNewEndpoint. The old one can deliver
     *  nothing from here on: the library drops what comes for a registration it doesn't know. */
    fun renew(context: Context) {
        val distributor = UnifiedPush.getSavedDistributor(context)
        unregister(context) // forgets the distributor with its last registration
        distributor ?: return
        UnifiedPush.saveDistributor(context, distributor)
        UnifiedPush.register(context, DEFAULT_INSTANCE)
    }

    /** Reverts to FCM: unregisters from the distributor, freeing this app's slot with it. */
    fun unregister(context: Context) {
        UnifiedPush.unregister(context, DEFAULT_INSTANCE)
        org.kysecurity.mail.security.SecurityWipe.transportCut(context, UNIFIED_PUSH_TRANSPORT)
    }
}
