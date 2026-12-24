package org.kysecurity.mail.contacts

import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import kotlin.coroutines.resume
import kotlinx.coroutines.*
import kotlinx.serialization.json.*
import org.kysecurity.mail.ProcessState
import org.kysecurity.mail.R
import org.kysecurity.mail.data.DataRuntime
import org.kysecurity.mail.hosted.*
import org.kysecurity.mail.push.*
import org.kysecurity.mail.security.SecurityRuntime

/** Only the visible address book can ask the system to release a subkey. */
internal class HostedContactsUi(private val activity: ContactsListActivity) {
    private var running: Job? = null
    private val freshness = BookFreshness()

    private val refused = RefusedSignIn()

    fun stop() { running?.cancel() }

    fun refresh(automatic: Boolean) {
        if (running?.isActive == true) return
        running = activity.lifecycleScope.launch {
            val graph = PushRuntime.graph(activity)
            val pair = graph.repository.pairingForAuthenticatedCall() ?: return@launch
            val db = DataRuntime.graph(activity).database
            val dao = db.hostedBookDao()
            val record = dao.read()
            if (record == null || record.device != pair.deviceId || record.subscriber != pair.subscriberId ||
                record.wrapped.isEmpty()) {
                // A QR-paired phone never received the key; say so rather than fail silently.
                activity.showBookSignIn(true)
                if (!automatic) HostedSignIn.begin(activity)
                return@launch
            }
            if (!automatic && refused.covers(record.wrapped)) {
                HostedSignIn.begin(activity)
                return@launch
            }
            activity.showBookSignIn(false)
            if (automatic && freshness.isFresh(record.device, android.os.SystemClock.elapsedRealtime()) &&
                db.pendingContactChangeDao().getAllPending().isEmpty()) return@launch
            val session = ProcessState.generation()
            fun active() = activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) &&
                ProcessState.isCurrent(session) && !SecurityRuntime.graph(activity).appLockManager.isLockedNow()
            try {
                check(active())
                val key = MailVault.open(activity, record) ?: return@launch
                try {
                    val repo = ContactsRuntime.graph(activity).repository
                    val remote = HostedTransport(pinnedPairingCallFactory(activity), pair.serverUrl)
                    val complete = HostedBookSync(db, repo, graph.repository::pairingForAuthenticatedCall,
                        graph.repository::contactsOwner, remote.origin, remote::book, ::active).run(record, key, ::resolve)
                    if (complete) {
                        refused.clear()
                        freshness.synced(record.device, android.os.SystemClock.elapsedRealtime())
                        if (!automatic) message(R.string.contacts_sync_success)
                    }
                } finally { key.fill(0) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: MailKeyLost) {
                // The wrapped book key can never open again; ask for the sign-in that rewraps it.
                if (ProcessState.isCurrent(session)) {
                    MailVault.forget()
                    dao.save(record.copy(wrapped = byteArrayOf()))
                    activity.showBookSignIn(true)
                }
                message(R.string.contacts_book_sign_in_needed)
            } catch (e: BookResponse) {
                when {
                    e.status == 409 && e.reason == "web_migration_required" -> message(R.string.book_migrate)
                    e.status == 401 -> message(
                        BookUnauthorized(
                            eraseIfRevoked = { graph.revokedAccount.eraseIfRevoked(pair, session) },
                            endSession = {
                                graph.syncCoordinator.withRegistrationsHeld {
                                    if (ProcessState.isCurrent(session) && graph.repository.pairingForAuthenticatedCall()?.deviceId == record.device) {
                                        graph.repository.resetPairingCredential()
                                    }
                                }
                            },
                            askForSignIn = {
                                refused.note(record.wrapped)
                                activity.showBookSignIn(true)
                            },
                        ).handle(e.reason),
                    )
                    else -> message(R.string.book_failed)
                }
            } catch (_: Exception) {
                message(R.string.book_failed)
            }
        }
    }

    private fun message(id: Int) = Toast.makeText(activity, id, Toast.LENGTH_LONG).show()

    private suspend fun resolve(versions: ContactVersions) = suspendCancellableCoroutine<ContactChoice> { answer ->
        fun summary(row: JsonObject?): String {
            if (row == null) return activity.getString(R.string.book_deleted)
            return row.entries.filter { it.key !in listOf("uid", "pgpKey", "pgpKeyV6") &&
                (it.key == "fn" || versions.phone?.get(it.key) != versions.web?.get(it.key)) }
                .joinToString("\n") { (field, value) -> "$field  " + (if (value is JsonPrimitive) value.content else value.toString()).take(300) }
        }
        fun choose(result: ContactChoice) { if (answer.isActive) answer.resume(result) }
        val message = activity.getString(R.string.book_versions, summary(versions.phone), summary(versions.web))
        val notice = if (versions.deletedGroups.isEmpty()) "" else "\n\n" + activity.getString(R.string.book_deleted_groups)
        val dialog = AlertDialog.Builder(activity)
            .setTitle(R.string.book_conflict)
            .setMessage(message + notice)
            .setPositiveButton(R.string.book_phone) { _, _ -> choose(ContactChoice.KEEP_PHONE) }
            .setNegativeButton(R.string.book_web) { _, _ -> choose(ContactChoice.KEEP_WEB) }
            .setNeutralButton(R.string.book_later) { _, _ -> choose(ContactChoice.DECIDE_LATER) }
            .setOnCancelListener { choose(ContactChoice.DECIDE_LATER) }
            .create()
        dialog.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        dialog.show()
        answer.invokeOnCancellation { activity.runOnUiThread { dialog.dismiss() } }
    }
}

/** What a `401` for the address book leads to. Only [eraseIfRevoked] may delete anything, the key included. */
internal class BookUnauthorized(
    /** Asks the two other endpoints first; false if they don't both confirm. */
    private val eraseIfRevoked: suspend () -> Boolean,
    private val endSession: suspend () -> Unit,
    private val askForSignIn: () -> Unit,
) {
    /** The message for the person. */
    suspend fun handle(reason: String?): Int = when (reason) {
        "device_revoked" -> if (eraseIfRevoked()) R.string.account_removed_title else R.string.book_failed
        "session_expired" -> {
            endSession()
            R.string.contacts_sync_unauthorized
        }
        else -> {
            askForSignIn()
            R.string.contacts_book_sign_in_needed
        }
    }
}

/**
 * The sign-in the server refused without saying that the phone was removed; its data and key stay.
 * Known by its wrapped key: the device ID can be the same after a new sign-in, the wrapped key never is.
 */
internal class RefusedSignIn {
    private var wrapped: ByteArray? = null

    fun note(wrapped: ByteArray) { this.wrapped = wrapped }

    fun covers(wrapped: ByteArray) = this.wrapped?.contentEquals(wrapped) == true

    fun clear() { wrapped = null }
}

// Avoid another unlock prompt on short foreground transitions after a successful sync.
internal class BookFreshness {
    private var device: String? = null
    private var completedAt = 0L

    fun synced(device: String, now: Long) {
        this.device = device
        completedAt = now
    }

    fun isFresh(device: String, now: Long) = this.device == device && now - completedAt in 0L until 30_000L
}
