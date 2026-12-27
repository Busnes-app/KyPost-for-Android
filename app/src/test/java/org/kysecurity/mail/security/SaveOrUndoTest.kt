package org.kysecurity.mail.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.testing.MapPrefs
import kotlin.concurrent.thread

class SaveOrUndoTest {
    private fun MapPrefs.saveNewPin() = saveOrUndo(listOf("pin", "salt"), edit().putString("pin", "new").putString("salt", "new"))

    @Test
    fun theResultSaysWhatIsOnDisk() {
        for ((commits, expected) in listOf(
            listOf(true, true) to SaveResult.SAVED,
            listOf(true, false, true) to SaveResult.UNDONE,
            listOf(true, false, false) to SaveResult.UNCERTAIN,
        )) {
            val left = ArrayDeque(commits)
            val prefs = MapPrefs { left.removeFirst() }
            prefs.edit().putString("pin", "old").commit()

            assertEquals(expected, prefs.saveNewPin())

            val saved = expected == SaveResult.SAVED
            assertEquals("$expected", if (saved) "new" else "old", prefs.getString("pin", null))
            assertEquals("$expected: a key that was not there goes again", saved, prefs.contains("salt"))
            assertEquals("$expected", if (saved) "new" else "old", prefs.disk["pin"])
        }
    }

    /** The other write would take the PIN that failed to the disk, if it came before the undo. */
    @Test
    fun anotherWriteWaitsUntilTheFailedOneIsUndone() {
        var other: Thread? = null
        var commits = 0
        lateinit var prefs: MapPrefs
        prefs = MapPrefs {
            when (++commits) {
                2 -> {
                    other = thread { prefs.edit().putString("attempts", "1").commitInTurn() }
                    other!!.join(300)
                    assertTrue("it did not wait", other!!.isAlive)
                    false
                }
                3 -> false
                else -> true
            }
        }
        prefs.edit().putString("pin", "old").commit()

        assertEquals(SaveResult.UNCERTAIN, prefs.saveNewPin())
        other!!.join(5_000)

        assertFalse(other!!.isAlive)
        assertEquals(mapOf("pin" to "old", "attempts" to "1"), prefs.disk)
    }
}
