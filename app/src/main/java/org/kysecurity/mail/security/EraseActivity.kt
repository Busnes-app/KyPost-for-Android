package org.kysecurity.mail.security

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.mail.KyPostApp
import org.kysecurity.mail.MainActivity
import org.kysecurity.mail.R
import org.kysecurity.mail.applyThemeToActivity

/** The only screen while [SecurityWipe] erases this app. It opens no store and builds no graph. The app closes when
 *  the wipe is through, so what has to be said is said here. */
class EraseActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.applySecureFlag()
        window.applyOverlayProtection()
        setContentView(R.layout.activity_erase)
        applyThemeToActivity(this)
        findViewById<TextView>(R.id.eraseText).setText(
            when (SecurityWipe.eraseReason(this)) {
                EraseReason.ACCOUNT_REMOVED -> R.string.erase_account_removed
                EraseReason.WRONG_PINS -> R.string.erase_wrong_pins
                EraseReason.OTHER -> R.string.erase_other
            },
        )
        val files = findViewById<TextView>(R.id.eraseFilesLeft)
        val ok = findViewById<Button>(R.id.btnEraseOk)
        ok.setOnClickListener { EraseScreen.read.value = true }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                EraseScreen.filesLeft.collect { left ->
                    files.text = resources.getQuantityString(R.plurals.security_stranded_downloads_message, left, left)
                    files.visibility = if (left > 0) View.VISIBLE else View.GONE
                    ok.visibility = files.visibility
                }
            }
        }
        // Usually it is running already. Not this screen's scope: it must go on when the user leaves.
        (application as KyPostApp).appScope.launch { SecurityWipe.finishOwed(applicationContext) }
        lifecycleScope.launch {
            SecurityWipe.startupVerdict.await()
            // Opened from an old intent, or the wipe gave up: the start screen says that.
            if (!SecurityWipe.wipeOwed(this@EraseActivity) || SecurityWipe.abandonedWipe(this@EraseActivity) != null) {
                startActivity(Intent(this@EraseActivity, MainActivity::class.java))
                finish()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        EraseScreen.shownAt.compareAndSet(null, SystemClock.elapsedRealtime())
    }

    override fun onStop() {
        super.onStop()
        // Nobody is looking any more, so the reset waits for nobody.
        if (!isChangingConfigurations) EraseScreen.read.value = true
    }
}

/** What [EraseActivity] and the wipe tell each other. */
internal object EraseScreen {
    private const val OPEN_MS = 2_000L
    private const val READ_MS = 4_000L
    private const val CONFIRM_MS = 60_000L

    /** On the clock that goes on while the phone sleeps. */
    val shownAt = MutableStateFlow<Long?>(null)
    val filesLeft = MutableStateFlow(0)

    /** Confirmed, or left. */
    val read = MutableStateFlow(false)

    /** Closes every screen of the account, and opens this one if the app is in use. */
    suspend fun replaceScreens(context: Context) = withContext(Dispatchers.Main) {
        filesLeft.value = 0
        read.value = false
        RemovedAccountCover.close()
        if (ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            open(context)
            opening = true
        }
    }

    @Volatile
    private var opening = false

    fun open(context: Context) = context.startActivity(
        Intent(context, EraseActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK),
    )

    /** A moment to read it; a file that is left in Downloads has to be confirmed. Nothing on the phone can be read
     *  by then. */
    suspend fun awaitRead() {
        if (opening && shownAt.value == null) withTimeoutOrNull(OPEN_MS) { shownAt.first { it != null } }
        val since = shownAt.value ?: return
        val time = if (filesLeft.value > 0) CONFIRM_MS else READ_MS - (SystemClock.elapsedRealtime() - since)
        withTimeoutOrNull(time) { read.first { it } }
    }

    @androidx.annotation.VisibleForTesting
    fun reset() {
        shownAt.value = null
        filesLeft.value = 0
        read.value = false
        opening = false
    }
}
