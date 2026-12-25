package org.kysecurity.mail.security

import android.app.Activity
import android.widget.Toast
import org.kysecurity.mail.R

/** Route every result through here; no screen outside this file may test for Success. */
fun Activity.resolvePinAttempt(result: UnlockAttemptResult): Boolean = when (result) {
    is UnlockAttemptResult.Success -> true
    is UnlockAttemptResult.Rejected -> false
    is UnlockAttemptResult.LockedAgain -> false
    is UnlockAttemptResult.VerifierUnavailable -> {
        // Not a wrong PIN, and it does not advance the wipe threshold.
        Toast.makeText(applicationContext, R.string.security_verifier_unavailable, Toast.LENGTH_LONG).show()
        false
    }
    // The erase screen says it, and the process ends with the wipe.
    is UnlockAttemptResult.Wiped, is UnlockAttemptResult.WipeFailed -> false
}
