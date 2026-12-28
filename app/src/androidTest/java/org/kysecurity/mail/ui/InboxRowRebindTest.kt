package org.kysecurity.mail.ui

import android.graphics.Paint
import android.graphics.Typeface
import android.view.View
import android.widget.FrameLayout
import android.widget.TextView
import androidx.lifecycle.Lifecycle
import androidx.recyclerview.widget.RecyclerView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.Email
import org.kysecurity.mail.EmailAdapter
import org.kysecurity.mail.InboxActivity
import org.kysecurity.mail.KeywordSettings
import org.kysecurity.mail.KeywordTabs
import org.kysecurity.mail.R
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.pgp.EnrollmentSession
import org.kysecurity.mail.pgp.HeaderKey
import org.kysecurity.mail.pgp.ListHeader
import org.kysecurity.mail.pgp.ListHeaders

@RunWith(AndroidJUnit4::class)
class InboxRowRebindTest {

    /** The database stays with the suite; only the mail graph the Activity built is released. */
    @After
    fun releaseTheMailGraph() {
        MailRuntime.invalidate()
    }

    private val keywordSettings =
        KeywordSettings(InstrumentationRegistry.getInstrumentation().targetContext)

    @Before
    fun showTheKeyword() {
        keywordSettings.rememberKeywords(setOf(KEYWORD))
        keywordSettings.setKeywordVisible(KEYWORD, true)
    }

    @After
    fun hideTheKeyword() {
        keywordSettings.setKeywordVisible(KEYWORD, false)
    }

    private fun email(status: String) = Email(
        id = "1", subject = "Subject", sender = "sender@example.com", preview = "",
        status = status, keywords = setOf(KEYWORD), folder = FOLDER,
    )

    /** setTypeface(current, NORMAL) keeps an already-bold typeface, so a recycled row stayed bold. */
    @Test
    fun aRowReboundAsReadIsNotBold() {
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val adapter = EmailAdapter(listOf(email("unread")))
                val holder = adapter.onCreateViewHolder(FrameLayout(activity), 0)
                val subject = holder.itemView.findViewById<TextView>(R.id.textViewSubject)

                adapter.onBindViewHolder(holder, 0)
                assertTrue(subject.typeface.isBold)

                adapter.updateEmails(listOf(email("read")))
                adapter.onBindViewHolder(holder, 0)
                assertFalse(subject.typeface.isBold)
            }
        }
    }

    /** Space Grotesk is a downloadable font: AppCompat swaps it in after the row is inflated, and
     *  later binds must keep it. MONOSPACE stands in for the delivered face; widths tell faces apart. */
    @Test
    fun aFontDeliveredAfterInflationSurvivesRebinding() {
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val adapter = EmailAdapter(listOf(email("unread")))
                val holder = adapter.onCreateViewHolder(FrameLayout(activity), 0)
                val subject = holder.itemView.findViewById<TextView>(R.id.textViewSubject)
                adapter.onBindViewHolder(holder, 0)

                subject.typeface = Typeface.MONOSPACE // what font delivery does
                adapter.updateEmails(listOf(email("read")))
                adapter.onBindViewHolder(holder, 0)
                assertFalse(subject.typeface.isBold)
                assertEquals(widthIn(Typeface.MONOSPACE, subject), widthIn(subject.typeface, subject), 0.01f)

                adapter.updateEmails(listOf(email("unread")))
                adapter.onBindViewHolder(holder, 0)
                assertTrue(subject.typeface.isBold)
                assertEquals(widthIn(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD), subject), widthIn(subject.typeface, subject), 0.01f)
            }
        }
    }

    /** A decrypted subject is only painted: what a tap or an action gets is the row as stored. */
    @Test
    fun aRowPaintsWhatIsShownAndHandsOverWhatIsStored() {
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                var clicked: Email? = null
                val adapter = EmailAdapter(
                    listOf(email("read")),
                    onEmailClick = { clicked = it.email },
                    shown = { it.copy(subject = "Decrypted", sender = "Bob <sender@example.com>") },
                )
                val holder = adapter.onCreateViewHolder(FrameLayout(activity), 0)
                adapter.onBindViewHolder(holder, 0)

                assertEquals("Decrypted", holder.itemView.findViewById<TextView>(R.id.textViewSubject).text.toString())
                assertTrue(holder.itemView.contentDescription.contains("Decrypted"))
                assertEquals(listOf("Subject"), adapter.currentEmails().map(Email::subject))
                holder.itemView.performClick()
                assertEquals("Subject", clicked?.subject)
            }
        }
    }

    /** A stopped screen binds nothing, so the text must leave its views when the key goes. */
    @Test
    fun aLockTakesDecryptedTextOutOfAStoppedInbox() {
        val account = MailAccount("rebind", "https://relay.example.test")
        val row = email("read").copy(sender = "Outer <bob@example.com>", pgpEncrypted = true, atUtc = "2026-12-28T10:00:00Z")
        val key = HeaderKey(account, FOLDER, row.id, row.atUtc, row.sender)
        assertTrue(ListHeaders.put(key, ListHeader("Decrypted", "Robert"), EnrollmentSession.epoch))
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setFolderForTest(FOLDER, KeywordTabs.ALL)
                activity.setShownAccountForTest(account)
                activity.setEmailsForTest(listOf(row))
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            lateinit var item: View
            fun painted() = listOf(R.id.textViewSubject, R.id.textViewSender)
                .joinToString { item.findViewById<TextView>(it).text } + item.contentDescription
            scenario.onActivity { activity ->
                item = activity.findViewById<RecyclerView>(R.id.recyclerViewInbox).getChildAt(0)
                assertTrue(painted(), painted().contains("Decrypted") && painted().contains("Robert"))
            }

            scenario.moveToState(Lifecycle.State.CREATED)
            EnrollmentSession.clear()
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertFalse(painted(), painted().contains("Decrypted") || painted().contains("Robert"))
            }
            scenario.moveToState(Lifecycle.State.RESUMED)
        }
    }

    private fun widthIn(face: Typeface, like: TextView): Float =
        Paint(like.paint).apply { typeface = face }.measureText("iiiiWWWW")

    @Test
    fun aTabWhoseMailWasReadIsNotBold() {
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setFolderForTest(FOLDER, KeywordTabs.ALL)
                activity.applyRefreshedEmails(FOLDER, listOf(email("unread")), isFinal = true, errorMessage = null)
                val chip = activity.findViewById<ChipGroup>(R.id.keywordChipGroup)
                    .let { group -> (0 until group.childCount).map { group.getChildAt(it) as Chip } }
                    .first { it.tag == KEYWORD }
                assertTrue(chip.typeface.isBold)

                activity.applyRefreshedEmails(FOLDER, listOf(email("read")), isFinal = true, errorMessage = null)
                assertFalse(chip.typeface.isBold)
            }
        }
    }

    /** The theme is unchanged across a resume (a change recreates), so nothing needs rebinding. */
    @Test
    fun resumingDoesNotRebindEveryRow() {
        ActivityScenario.launch(InboxActivity::class.java).use { scenario ->
            var fullRebinds = 0
            scenario.onActivity { activity ->
                activity.setFolderForTest(FOLDER, KeywordTabs.ALL)
                activity.setEmailsForTest(listOf(email("read")))
                activity.findViewById<RecyclerView>(R.id.recyclerViewInbox).adapter!!
                    .registerAdapterDataObserver(object : RecyclerView.AdapterDataObserver() {
                        override fun onChanged() { fullRebinds++ }
                    })
            }

            scenario.moveToState(Lifecycle.State.STARTED)
            scenario.moveToState(Lifecycle.State.RESUMED)

            scenario.onActivity { assertEquals(0, fullRebinds) }
        }
    }

    private companion object {
        const val KEYWORD = "RebindTest"
        const val FOLDER = "Archive/RebindTest"
    }
}
