package org.kysecurity.mail

import android.content.Context
import java.io.File

/** Runs [body] while no commit to the preference file [name] reaches the disk. */
inline fun whileNothingCanBeSaved(context: Context, name: String, body: () -> Unit) {
    val file = File(context.dataDir, "shared_prefs/$name.xml")
    val backup = File(file.path + ".bak")
    // No commit can replace a directory with something in it.
    val held = file.readBytes()
    backup.writeText("")
    file.delete()
    file.mkdirs()
    File(file, "held").writeText("x")
    try {
        body()
    } finally {
        file.deleteRecursively()
        backup.delete()
        file.writeBytes(held)
    }
}
