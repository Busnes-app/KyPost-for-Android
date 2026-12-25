package org.kysecurity.mail

import android.os.Bundle
import androidx.test.runner.AndroidJUnitRunner
import org.kysecurity.mail.security.PhoneReset

/** A wipe ends in Android's reset of the app, and with it the process the tests run in. So here Android refuses, the
 *  app erases by hand and the process goes on. `scripts/ci-erase.sh` runs the real one, with [OUTSIDE]. */
class KyPostTestRunner : AndroidJUnitRunner() {
    // Before the app itself starts: it may go on with a wipe at once.
    override fun onCreate(arguments: Bundle) {
        if (arguments.getString(OUTSIDE) == null) {
            PhoneReset.clear = { false }
            // The next process would have mail work again.
            PhoneReset.endProcess = { MailBackgroundExecutor.resume() }
        }
        super.onCreate(arguments)
    }

    companion object {
        /** Where [org.kysecurity.mail.push.EraseFromOutsideTest] stops the erase. */
        const val OUTSIDE = "eraseStopsAt"
    }
}
