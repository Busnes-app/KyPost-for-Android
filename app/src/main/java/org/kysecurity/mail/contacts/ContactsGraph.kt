package org.kysecurity.mail.contacts

import android.content.Context
import org.kysecurity.mail.SingletonGraph
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pinnedPairingCallFactory

class ContactsGraph(context: Context) {
    private val appContext = context.applicationContext
    private val database = DataRuntime.graph(appContext).database

    // Shared by both clients: contact/group sync sends the same deviceSecret credential as mail.
    private val pinnedCallFactory = pinnedPairingCallFactory(appContext)

    val repository = ContactSyncRepository(
        db = database,
        client = ContactSyncClient(callFactory = pinnedCallFactory),
        cursorStore = ContactCursorStore(appContext, database),
        pairingProvider = { PushRuntime.graph(appContext).repository.pairingForAuthenticatedCall() },
        ownerStore = PushRuntime.graph(appContext).repository,
        storedServerUrl = { PushRuntime.graph(appContext).repository.pairedServerUrl() },
    )
    val coordinator = ContactSyncCoordinator(repository)

    /** Never report a local-only change as saved to a hosted account. */
    internal suspend fun allowLegacyEdit(): Boolean {
        if (!repository.requiresEncryptedBook()) return true
        return explainRefusal()
    }

    internal suspend fun commitLegacyEdit(write: suspend () -> Unit): Boolean = try {
        write()
        true
    } catch (_: ContactWriteRefused) {
        explainRefusal()
    }

    private suspend fun explainRefusal(): Boolean {
        val message = contactRefusalMessageRes(repository.bookAccess())
        android.widget.Toast.makeText(
            appContext, message, android.widget.Toast.LENGTH_LONG,
        ).show()
        return false
    }

    val groupSyncRepository = GroupSyncRepository(
        db = database,
        client = GroupsSyncClient(callFactory = pinnedCallFactory),
        pairingProvider = { PushRuntime.graph(appContext).repository.pairingForAuthenticatedCall() },
    )
}

object ContactsRuntime {
    private val holder = SingletonGraph(::ContactsGraph)

    fun graph(context: Context): ContactsGraph = holder.get(context)

    fun invalidate() = holder.invalidate()
}

internal fun contactRefusalMessageRes(access: ContactBookAccess): Int = when (access) {
    ContactBookAccess.UNPAIRED -> org.kysecurity.mail.R.string.connection_mode_relay_not_paired
    ContactBookAccess.HOSTED, ContactBookAccess.LEGACY -> org.kysecurity.mail.R.string.contacts_encrypted_book_pending
}
