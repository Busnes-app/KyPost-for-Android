package org.kysecurity.mail.security

import android.content.SharedPreferences

/** False when [editor] is not on disk. A commit that failed still changed the copy in memory, and
 *  the next one would write it: [keys], all that [editor] touches, are put back as they were. */
internal fun SharedPreferences.commitOrUndo(keys: List<String>, editor: SharedPreferences.Editor): Boolean {
    val before = all
    if (editor.commit()) return true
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
    undo.commit()
    return false
}
