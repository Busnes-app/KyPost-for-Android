package org.kysecurity.mail.push

import androidx.activity.ComponentActivity
import androidx.appcompat.app.AlertDialog
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine
import org.kysecurity.mail.R
import org.kysecurity.mail.security.showSecurely

/** ZXing requests camera access on launch, after the user confirms the notice. */
object ChannelQrScanner : QrScannerFactory {

    fun confirm(activity: ComponentActivity, scan: () -> Unit) {
        AlertDialog.Builder(activity)
            .setTitle(R.string.qr_camera_title)
            .setMessage(R.string.qr_camera_notice)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.qr_camera_continue) { _, _ -> scan() }
            .create()
            .showSecurely()
    }

    override fun create(activity: ComponentActivity): QrScanner {
        // Registered here, in onCreate, because the framework refuses registerForActivityResult
        // once the activity is STARTED. See QrScannerFactory.
        var pending: ((String) -> Unit)? = null
        val launcher = activity.registerForActivityResult(ScanContract()) { result ->
            // contents is null when the user backed out; "" is the documented dismissal value.
            val resume = pending
            pending = null
            resume?.invoke(result.contents.orEmpty())
        }

        return QrScanner {
            suspendCancellableCoroutine { continuation ->
                pending = { text -> if (continuation.isActive) continuation.resume(text) }
                // Dropped rather than left dangling: without this the callback would resume a
                // continuation the caller has already abandoned.
                continuation.invokeOnCancellation { pending = null }
                launcher.launch(
                    ScanOptions()
                        .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                        .setBeepEnabled(false)
                        // The pairing QR and the PGP key QR are both shown on a laptop screen in
                        // front of the user; a torch prompt is noise on both.
                        .setOrientationLocked(false),
                )
            }
        }
    }
}
