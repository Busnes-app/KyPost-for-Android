package org.kysecurity.mail.ui

import android.view.KeyEvent
import android.view.ViewGroup
import android.view.inputmethod.CompletionInfo
import android.widget.AutoCompleteTextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CompletableDeferred
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.ComposeActivity
import org.kysecurity.mail.ComposeDraftCache
import org.kysecurity.mail.R
import org.kysecurity.mail.RecipientInputView
import org.kysecurity.mail.afterSplash
import org.kysecurity.mail.contacts.RecipientCandidate
import org.kysecurity.mail.contacts.stillMatching
import org.kysecurity.mail.mail.MailRuntime

/** What a keyboard and a tap take while the suggestions are open. */
@RunWith(AndroidJUnit4::class)
class RecipientSuggestionTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val people = listOf(
        RecipientCandidate("1", "Ann Example", "ann@example.com"),
        RecipientCandidate("2", "Joanna Example", "joanna@example.com"),
    )

    /** Set, the search waits for it, so the screen stays between two answers. */
    @Volatile private var hold: CompletableDeferred<Unit>? = null
    private lateinit var input: RecipientInputView
    private lateinit var field: AutoCompleteTextView

    @Before
    @After
    fun reset() {
        hold?.complete(Unit)
        ComposeDraftCache.take()
        MailRuntime.invalidate()
    }

    private fun onField(block: ActivityScenario<ComposeActivity>.() -> Unit) {
        ActivityScenario.launch<ComposeActivity>(ComposeActivity.internalIntent(instrumentation.targetContext)).afterSplash().use { scenario ->
            scenario.onActivity {
                input = RecipientInputView(it)
                it.addContentView(input, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
                input.configure({ query ->
                    hold?.await()
                    stillMatching(people, query)
                })
                field = input.findViewById(R.id.recipientInputField)
                field.requestFocus()
            }
            scenario.block()
        }
    }

    private fun ActivityScenario<ComposeActivity>.type(text: String, suggestions: Int) {
        onActivity { field.setText(text) }
        val deadline = System.nanoTime() + 10_000_000_000L
        var open = false
        while (!open) {
            assertTrue("timed out waiting for the suggestions", System.nanoTime() < deadline)
            Thread.sleep(50)
            onActivity { open = field.isPopupShowing && field.adapter.count == suggestions }
        }
    }

    private fun press(vararg keys: Int) = keys.forEach {
        field.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, it))
        field.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_UP, it))
    }

    @Test
    fun enterAndTabTakeTheTypedAddress() = onField {
        type("ann@example.co", suggestions = 1)
        onActivity {
            press(KeyEvent.KEYCODE_ENTER)
            assertEquals(listOf("ann@example.co"), input.recipientEmails())
        }
        type("anna@example.co", suggestions = 1)
        onActivity {
            press(KeyEvent.KEYCODE_TAB)
            assertEquals(listOf("ann@example.co", "anna@example.co"), input.recipientEmails())
            assertFalse(field.isPopupShowing)
        }
    }

    @Test
    fun withoutAnAddressOrAChoiceNobodyIsAdded() = onField {
        type("ann", suggestions = 2)
        onActivity {
            press(KeyEvent.KEYCODE_ENTER)
            // Down and back up again chooses nobody either.
            press(KeyEvent.KEYCODE_DPAD_DOWN, KeyEvent.KEYCODE_DPAD_UP, KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_TAB)
            assertEquals(emptyList<String>(), input.recipientEmails())
            assertEquals("ann", field.text.toString())
        }
    }

    @Test
    fun theArrowKeysChooseASuggestion() = onField {
        type("ann@example.co", suggestions = 1)
        onActivity {
            press(KeyEvent.KEYCODE_DPAD_DOWN, KeyEvent.KEYCODE_ENTER)
            assertEquals(listOf("ann@example.com"), input.recipientEmails())
        }
        type("ann", suggestions = 2)
        onActivity {
            press(KeyEvent.KEYCODE_DPAD_DOWN, KeyEvent.KEYCODE_DPAD_DOWN, KeyEvent.KEYCODE_TAB)
            assertEquals(listOf("ann@example.com", "joanna@example.com"), input.recipientEmails())
        }
    }

    @Test
    fun aTapTakesTheSuggestion() = onField {
        type("ann", suggestions = 2)
        // What a tap on the second row calls.
        onActivity { field.onCommitCompletion(CompletionInfo(1, 1, null)) }
        onActivity {
            assertEquals(listOf("joanna@example.com"), input.recipientEmails())
            assertEquals("", field.text.toString())
        }
    }

    @Test
    fun whileTheNextSearchRunsOnlyMatchingSuggestionsStay() = onField {
        type("ann", suggestions = 2)
        hold = CompletableDeferred()
        onActivity {
            press(KeyEvent.KEYCODE_DPAD_DOWN)
            field.setText("joann")
            assertEquals(1, field.adapter.count)
            assertEquals(people[1], field.adapter.getItem(0))
            // The choice was made for the text before.
            press(KeyEvent.KEYCODE_ENTER)
            assertEquals(emptyList<String>(), input.recipientEmails())
            field.setText("joann@")
            assertEquals(0, field.adapter.count)
            assertFalse(field.isPopupShowing)
        }
    }
}
