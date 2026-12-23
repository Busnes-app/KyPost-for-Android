package org.kysecurity.mail.security

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.addCallback
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.kysecurity.mail.BuildConfig
import org.kysecurity.mail.MainActivity
import org.kysecurity.mail.R
import org.kysecurity.mail.applyPrimaryButtonTheme
import org.kysecurity.mail.applyThemeToActivity
import org.kysecurity.mail.applyTopInsetWithHeader
import org.kysecurity.mail.hosted.HostedSignIn
import org.kysecurity.mail.push.PauseReason
import org.kysecurity.mail.push.PushPairingActivity
import org.kysecurity.mail.push.PushRuntime

/** Stands in front of every screen while [org.kysecurity.mail.push.AccountAccess] is paused, says
 *  why, and leaves by itself once access is back. */
class PausedActivity : LockedActivity() {
    override val openWhilePaused = true

    private lateinit var retry: Button
    private var checking: Job? = null

    override fun onCreateUnlocked(savedInstanceState: Bundle?) {
        setContentView(R.layout.activity_paused)
        setTitle(R.string.access_paused_title)
        applyTopInsetWithHeader(this, findViewById(R.id.pausedRoot))
        retry = findViewById(R.id.btnPausedRetry)
        retry.setOnClickListener { check() }
        findViewById<Button>(R.id.btnPausedSignIn).setOnClickListener { HostedSignIn.begin(this) }
        findViewById<Button>(R.id.btnPausedPairing).setOnClickListener {
            startActivity(Intent(this, PushPairingActivity::class.java))
        }
        // Back would uncover the screen behind; leave the app instead.
        onBackPressedDispatcher.addCallback(this) { moveTaskToBack(true) }
        applyThemeToActivity(this)
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                PushRuntime.graph(this@PausedActivity).access.state.collect { state ->
                    state.pause?.let(::show) ?: leave()
                }
            }
        }
    }

    override fun onStartUnlocked() = check()

    override fun onResume() {
        super.onResume()
        if (redirectedToUnlock) return
        applyThemeToActivity(this)
        applyPrimaryButtonTheme(this, retry)
    }

    private fun show(reason: PauseReason) {
        findViewById<TextView>(R.id.pausedMessage).setText(
            when (reason) {
                PauseReason.OUTAGE -> R.string.access_paused_outage
                PauseReason.SIGN_IN -> R.string.access_paused_sign_in
                PauseReason.ORG_INACTIVE -> R.string.access_paused_org_inactive
                PauseReason.REVOKED -> R.string.access_paused_revoked
            },
        )
        // Signing in again changes nothing about an outage or an inactive organization.
        val hosted = BuildConfig.HOSTED_SERVER.isNotEmpty() &&
            (reason == PauseReason.SIGN_IN || reason == PauseReason.REVOKED)
        findViewById<Button>(R.id.btnPausedSignIn).visibility = if (hosted) View.VISIBLE else View.GONE
    }

    private fun check() {
        if (checking?.isActive == true) return
        val status = findViewById<TextView>(R.id.pausedStatus)
        checking = lifecycleScope.launch {
            retry.isEnabled = false
            status.setText(R.string.access_paused_checking)
            try {
                PushRuntime.graph(this@PausedActivity).access.recheck()
            } finally {
                retry.isEnabled = true
            }
            status.setText(R.string.access_paused_unchanged)
        }
    }

    private fun leave() {
        // Alone when the app was opened while paused: there is no screen behind to return to.
        if (isTaskRoot) startActivity(Intent(this, MainActivity::class.java))
        finish()
    }
}
