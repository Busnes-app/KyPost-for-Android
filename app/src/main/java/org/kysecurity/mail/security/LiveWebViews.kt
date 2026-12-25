package org.kysecurity.mail.security

import android.view.ViewGroup
import android.webkit.WebView

/** The WebViews that show mail. Every screen with one adds it, so that a wipe can end them before it clears
 *  what WebView stored: one that is still open writes files again. Main thread only. */
internal object LiveWebViews {
    private val views: MutableSet<WebView> = java.util.Collections.newSetFromMap(java.util.WeakHashMap())

    /** Whether WebView was loaded in this process. */
    @Volatile
    var used = false
        private set

    fun add(view: WebView) {
        used = true
        views += view
    }

    fun endAll() {
        views.toList().forEach { view ->
            view.stopLoading()
            view.clearCache(true)
            (view.parent as? ViewGroup)?.removeView(view)
            view.destroy()
        }
        views.clear()
    }
}
