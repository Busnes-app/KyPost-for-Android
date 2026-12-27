package org.kysecurity.mail.security

import android.content.SharedPreferences

/** What became of a write. Both UNDONE and UNCERTAIN have the previous values in memory. */
enum class SaveResult {
    SAVED,
    UNDONE,

    /** Putting the previous values back was not saved either, so the disk may hold the new ones. */
    UNCERTAIN,
}

/** Every write to the app-lock and the pairing file holds this. A failed commit is still in memory
 *  until it is undone, and another write in between would take it to the disk. */
private val preferenceWrites = Any()

internal fun SharedPreferences.Editor.commitInTurn(): Boolean = synchronized(preferenceWrites) { commit() }

internal fun SharedPreferences.Editor.applyInTurn() = synchronized(preferenceWrites) { apply() }

/** Commits [editor], and if that fails puts [keys], all that it touches, back as they were. */
internal fun SharedPreferences.saveOrUndo(keys: List<String>, editor: SharedPreferences.Editor): SaveResult =
    synchronized(preferenceWrites) {
        val before = all
        if (editor.commit()) return SaveResult.SAVED
        val undo = edit()
        for (key in keys) {
            when (val value = before[key]) {
                is String -> undo.putString(key, value)
                is Long -> undo.putLong(key, value)
                is Int -> undo.putInt(key, value)
                is Boolean -> undo.putBoolean(key, value)
                is Set<*> -> undo.putStringSet(key, value.filterIsInstance<String>().toSet())
                else -> undo.remove(key)
            }
        }
        if (undo.commit()) SaveResult.UNDONE else SaveResult.UNCERTAIN
    }

/** [saveOrUndo] for callers to whom only "on disk" matters. */
internal fun SharedPreferences.commitOrUndo(keys: List<String>, editor: SharedPreferences.Editor): Boolean =
    saveOrUndo(keys, editor) == SaveResult.SAVED
