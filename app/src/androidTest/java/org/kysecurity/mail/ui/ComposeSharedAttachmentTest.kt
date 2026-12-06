package org.kysecurity.mail.ui

import android.content.Intent
import android.net.Uri
import android.os.StrictMode
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.R
import org.kysecurity.mail.security.EphemeralAttachmentBytes
import java.io.File

/** Shared streams are processed in order, so the last (accepted) chip means the rest were seen. */
@RunWith(AndroidJUnit4::class)
class ComposeSharedAttachmentTest {

    @Test
    fun sharedStreamsFromThisAppAreRefused() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val testContext = instrumentation.context
        assertNotEquals("provider fixture must belong to another package", context.packageName, testContext.packageName)

        val privateFile = File(context.filesDir, "shared-attachment-check.txt").apply { writeText("private") }
        val ownProviderUri = EphemeralAttachmentBytes.register(byteArrayOf(1, 2, 3), "text/plain", "own.txt")
        assertNotNull(ownProviderUri)
        val foreignUri = TestForeignAttachmentProvider.textUri(testContext, FOREIGN_NAME)
        val vmPolicy = StrictMode.getVmPolicy()
        try {
            // A file: extra would otherwise be refused by StrictMode before it reaches compose.
            StrictMode.setVmPolicy(StrictMode.VmPolicy.Builder().build())
            val intent = Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                type = "text/plain"
                putParcelableArrayListExtra(
                    Intent.EXTRA_STREAM,
                    arrayListOf(
                        Uri.fromFile(privateFile),
                        ownProviderUri,
                        ownProviderUri!!.buildUpon().encodedAuthority("0@${ownProviderUri.authority}").build(),
                        foreignUri,
                    ),
                )
                setClass(context, ComposeActivity::class.java)
            }

            ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
                assertEquals(listOf(FOREIGN_NAME), awaitChipNames(scenario, FOREIGN_NAME))
            }
        } finally {
            StrictMode.setVmPolicy(vmPolicy)
            privateFile.delete()
        }
    }

    /** A foreign URI passes the URI checks; the descriptor its provider returns still names one of
     *  this app's private files. The reader must refuse it on the resolved path. */
    @Test
    fun aForeignUriWhoseDescriptorIsPrivateIsRefusedByTheReader() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val testContext = instrumentation.context
        val privateFile = File(context.filesDir, "descriptor-check.txt").apply { writeText("private") }
        val disguised = TestForeignAttachmentProvider.textUri(testContext, DISGUISED_NAME)
        val sentinel = TestForeignAttachmentProvider.textUri(testContext, FOREIGN_NAME)
        ComposeActivity.openDescriptorForTest = { uri ->
            if (uri != disguised) {
                null
            } else {
                android.content.res.AssetFileDescriptor(
                    android.os.ParcelFileDescriptor.open(privateFile, android.os.ParcelFileDescriptor.MODE_READ_ONLY),
                    0,
                    android.content.res.AssetFileDescriptor.UNKNOWN_LENGTH,
                )
            }
        }
        try {
            val intent = Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                type = "text/plain"
                putParcelableArrayListExtra(Intent.EXTRA_STREAM, arrayListOf(disguised, sentinel))
                setClass(context, ComposeActivity::class.java)
            }

            // Streams are read in order, so the sentinel's chip means the disguised one was decided.
            ActivityScenario.launch<ComposeActivity>(intent).use { scenario ->
                assertEquals(listOf(FOREIGN_NAME), awaitChipNames(scenario, FOREIGN_NAME))
            }
        } finally {
            ComposeActivity.openDescriptorForTest = null
            privateFile.delete()
        }
    }

    private fun awaitChipNames(scenario: ActivityScenario<ComposeActivity>, expected: String): List<String> {
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        var names = emptyList<String>()
        while (System.currentTimeMillis() < deadline) {
            scenario.onActivity { activity ->
                val chips = activity.findViewById<ChipGroup>(R.id.composeAttachmentsCard)
                names = (0 until chips.childCount).map { (chips.getChildAt(it) as Chip).text.toString() }
            }
            if (expected in names) return names
            Thread.sleep(POLL_MS)
        }
        throw AssertionError("the foreign attachment never arrived; chips: $names")
    }

    private companion object {
        const val FOREIGN_NAME = "kypost-shared-attachment-check.txt"
        const val DISGUISED_NAME = "kypost-descriptor-check.txt"
        const val TIMEOUT_MS = 15_000L
        const val POLL_MS = 200L
    }
}
