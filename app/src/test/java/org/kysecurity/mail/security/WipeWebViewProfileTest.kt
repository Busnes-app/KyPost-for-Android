package org.kysecurity.mail.security

import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** The `webViewState` wipe step. A resumed wipe failed it on every launch, because clearing
 *  WebView through its statics loads Chromium, which recreates the profile under the delete. */
class WipeWebViewProfileTest {
    @get:Rule val temp = TemporaryFolder()

    private fun plantedProfile(): File = temp.newFolder("app_webview").also {
        File(it, "Default").mkdirs()
        File(it, "Default/Cookies").writeText("host-level record")
    }

    @Test
    fun aColdStartDeletesTheProfileWithoutTouchingWebView() = runBlocking {
        val profile = plantedProfile()
        SecurityWipe.clearWebViewProfile(profile, clearLiveWebView = null)
        assertFalse(profile.exists())
    }

    @Test
    fun aLiveWebViewIsClearedBeforeItsProfileIsDeleted() = runBlocking {
        val profile = plantedProfile()
        val order = mutableListOf<String>()
        SecurityWipe.clearWebViewProfile(profile) { order += if (profile.exists()) "live-before-delete" else "late" }
        assertEquals(listOf("live-before-delete"), order)
        assertFalse(profile.exists())
    }

    /** What a running WebView writes once more goes too. */
    @Test
    fun aFileWrittenAfterTheClearIsDeletedAsWell() = runBlocking {
        val profile = plantedProfile()
        val late = launch(kotlinx.coroutines.Dispatchers.IO) {
            repeat(5) {
                File(profile, "Default").mkdirs()
                runCatching { File(profile, "Default/late").writeText("again") }
                kotlinx.coroutines.delay(100)
            }
        }
        while (!File(profile, "Default/late").exists()) kotlinx.coroutines.delay(5)
        SecurityWipe.clearWebViewProfile(profile) {}
        late.cancelAndJoin()
    }

    /** Whatever its age: a file that stays leaves the wipe unfinished. */
    @Test
    fun aFileThatStaysFailsTheStep() = runBlocking {
        val profile = plantedProfile()
        val locked = File(profile, "Default")
        assertTrue(locked.setWritable(false))
        org.junit.Assume.assumeFalse("root deletes it anyway", File(locked, "probe").runCatching { createNewFile() }.getOrDefault(false))
        try {
            File(locked, "Cookies").setLastModified(System.currentTimeMillis() + 60_000)
            for (live in listOf<(suspend () -> Unit)?>(null, {})) {
                assertThrows(java.io.IOException::class.java) { runBlocking { SecurityWipe.clearWebViewProfile(profile, live) } }
            }
        } finally {
            locked.setWritable(true)
        }
    }
}
