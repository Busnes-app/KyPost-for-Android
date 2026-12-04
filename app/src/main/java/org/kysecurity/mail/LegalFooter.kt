package org.kysecurity.mail

import android.content.Intent
import android.graphics.Color
import android.view.View
import android.widget.TextView
import android.widget.Toast
import androidx.core.net.toUri
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Wires layout/legal_footer once: EULA and Privacy Policy open in the browser (Ky builds hide
 * them), and the footer sits on the navigation bar, which the screens' roots do not pad for.
 */
fun bindLegalFooter(footer: View) {
    val links = footer.findViewById<View>(R.id.legal_links)
    if (BuildConfig.EULA_URL.isEmpty()) {
        links.visibility = View.GONE
    } else {
        footer.findViewById<View>(R.id.legal_eula).setOnClickListener { openInBrowser(it, BuildConfig.EULA_URL) }
        footer.findViewById<View>(R.id.legal_privacy).setOnClickListener { openInBrowser(it, BuildConfig.PRIVACY_URL) }
    }
    val bottom = footer.paddingBottom
    ViewCompat.setOnApplyWindowInsetsListener(footer) { view, insets ->
        view.setPadding(view.paddingLeft, view.paddingTop, view.paddingRight, bottom + insets.getInsets(WindowInsetsCompat.Type.navigationBars()).bottom)
        insets
    }
    ViewCompat.requestApplyInsets(footer)
}

/** Repaints the footer in the stored theme; call on every resume, as the theme may have changed. */
fun paintLegalFooter(footer: View) {
    val palette = getStoredThemePalette(footer.context)
    val accent = Color.parseColor(palette.accent)
    footer.findViewById<TextView>(R.id.legal_eula).setTextColor(accent)
    footer.findViewById<TextView>(R.id.legal_privacy).setTextColor(accent)
    footer.findViewById<TextView>(R.id.legal_operator_line).setTextColor(Color.parseColor(palette.ink))
}

/** A fixed https page, handed to whichever browser the user has. */
private fun openInBrowser(view: View, url: String) {
    runCatching {
        view.context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
    }.onFailure {
        Toast.makeText(view.context, R.string.email_link_no_handler, Toast.LENGTH_SHORT).show()
    }
}
