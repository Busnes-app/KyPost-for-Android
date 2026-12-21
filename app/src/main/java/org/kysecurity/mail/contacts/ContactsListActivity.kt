package org.kysecurity.mail.contacts

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.TextView
import android.widget.Toast
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.WorkManager
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.google.android.material.navigation.NavigationBarView
import org.kysecurity.mail.R
import org.kysecurity.mail.StatusTone
import org.kysecurity.mail.applyEmptyStateBackground
import org.kysecurity.mail.applyKyPostTopBar
import org.kysecurity.mail.applyPrimaryNavigationInsets
import org.kysecurity.mail.applyPrimaryNavigationTheme
import org.kysecurity.mail.applyStatusText
import org.kysecurity.mail.applyThemeToActivity
import org.kysecurity.mail.getStoredThemePalette
import org.kysecurity.mail.applyTopInsetWithHeader
import org.kysecurity.mail.contacts.device.DeviceContactAccount
import org.kysecurity.mail.contacts.device.DeviceContactsRuntime
import org.kysecurity.mail.contacts.device.DeviceContactSyncEnabler
import org.kysecurity.mail.contacts.device.DeviceContactSyncScheduler
import org.kysecurity.mail.contacts.device.PendingAccountSetup
import org.kysecurity.mail.data.ContactEntity
import org.kysecurity.mail.pgp.hasPgpIdentity
import org.kysecurity.mail.setupPrimaryNavigation
import org.kysecurity.mail.showThemed
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import org.kysecurity.mail.security.LockedActivity
import java.io.IOException

class ContactsListActivity : LockedActivity() {

    private lateinit var recyclerView: RecyclerView
    private lateinit var emptyText: View
    private lateinit var syncBanner: View
    private lateinit var syncStatusText: TextView
    private lateinit var syncRetry: View
    private lateinit var bottomNav: NavigationBarView
    private lateinit var adapter: ContactAdapter
    private var pickMode: Boolean = false
    private var pendingScrollPosition: Int = 0
    private val contactPermissionLauncher: androidx.activity.result.ActivityResultLauncher<Array<String>> = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestMultiplePermissions(),
    ) { permissions ->
        setupPermissionRequested = false
        val allGranted = permissions.all { it.value }
        if (!allGranted) {
            Toast.makeText(this, R.string.contacts_device_sync_permission_denied, Toast.LENGTH_SHORT).show()
            return@registerForActivityResult
        }
        syncEnabler.enableAfterPermissionGrant()
    }
    private val syncEnabler = DeviceContactSyncEnabler(
        activity = this,
        permissionLauncher = contactPermissionLauncher,
        setupToken = { setupToken.takeIf { accountSetup } },
        onEnabled = {
            invalidateOptionsMenu()
            if (accountSetup) finish()
        },
    )
    // The system picker grants this one document; no storage permission.
    private val importLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !redirectedToUnlock) importVCard(uri)
    }

    private val accountSetup: Boolean by lazy { intent.getBooleanExtra(EXTRA_ACCOUNT_SETUP, false) }
    // 0 is never issued, so a screen opened without a token answers no request.
    private val setupToken: Long by lazy { intent.getLongExtra(EXTRA_SETUP_TOKEN, 0L) }

    /** The contacts-access disclosure, while shown. */
    @androidx.annotation.VisibleForTesting
    internal var consentDialog: androidx.appcompat.app.AlertDialog? = null

    /** Account setup: the user confirmed and the permission request is still out. */
    private var setupPermissionRequested = false


    override fun onCreateUnlocked(savedInstanceState: Bundle?) {
        pendingScrollPosition = savedInstanceState?.getInt(STATE_SCROLL, 0) ?: 0
        try {
            pickMode = intent.getBooleanExtra(EXTRA_PICK_MODE, false)
            setContentView(R.layout.activity_contacts_list)
            applyThemeToActivity(this)
            applyTopInsetWithHeader(this, findViewById(R.id.contactsContent))
            applyKyPostTopBar(this, getString(if (pickMode) R.string.contacts_pick_title else R.string.contacts_title))

            recyclerView = findViewById(R.id.recyclerViewContacts)
            emptyText = findViewById(R.id.contactsEmptyText)
            syncBanner = findViewById(R.id.contactsSyncBanner)
            syncStatusText = findViewById(R.id.contactsSyncStatusText)
            syncRetry = findViewById(R.id.contactsSyncRetry)
            syncRetry.setOnClickListener { syncAndReport() }
            bottomNav = findViewById(R.id.bottomNavigation)
            if (pickMode) {
                bottomNav.visibility = View.GONE
            } else {
                applyPrimaryNavigationInsets(this, bottomNav)
                setupPrimaryNavigation(this, bottomNav, R.id.nav_contacts)
                applyPrimaryNavigationTheme(this, bottomNav)
            }
            val addButton = findViewById<FloatingActionButton>(R.id.btnAddContact)

            adapter = ContactAdapter { contact ->
                if (pickMode) {
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_RESULT_UID, contact.uid))
                    finish()
                } else {
                    startActivity(
                        Intent(this, ContactDetailActivity::class.java)
                            .putExtra(ContactDetailActivity.EXTRA_UID, contact.uid),
                    )
                }
            }
            recyclerView.layoutManager = LinearLayoutManager(this)
            recyclerView.adapter = adapter

            // No "create new contact" branch in pick mode — the user backs out and uses the
            // normal add-contact flow, then re-invokes the picker.
            if (pickMode) {
                addButton.visibility = View.GONE
            } else {
                addButton.setOnClickListener {
                    startActivity(Intent(this, ContactEditActivity::class.java))
                }
            }
        } catch (e: Exception) {
            android.util.Log.e("ContactsListActivity", "onCreate crashed", e)
            finish()
            return
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                try {
                    ContactsRuntime.graph(this@ContactsListActivity).repository.observeContacts().collect { contacts ->
                        render(contacts)
                    }
                } catch (e: Exception) {
                    if (e !is kotlinx.coroutines.CancellationException) {
                        android.util.Log.e("ContactsListActivity", "Error observing contacts", e)
                        Toast.makeText(this@ContactsListActivity, "Error loading contacts", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
        if (!pickMode) {
            lifecycleScope.launch {
                repeatOnLifecycle(Lifecycle.State.STARTED) {
                    ContactsRuntime.graph(this@ContactsListActivity).repository.observeSyncStatus()
                        .collect(::renderSyncStatus)
                }
            }
        }

        // Opened for an "Add account" request: turning device sync on is how the account is added,
        // and only the user can do that. Progress is saved on its own, so a recreated screen picks
        // up where it was rather than starting over or forgetting the request.
        if (accountSetup && PendingAccountSetup.isCurrent(setupToken)) {
            setupPermissionRequested = savedInstanceState?.getBoolean(STATE_SETUP_PERMISSION) == true
            val graph = DeviceContactsRuntime.graph(this)
            when {
                // Nothing new would be enabled: answer with the account that is already there.
                graph.settings.isEnabled() && graph.accountManager.accountExists() -> {
                    PendingAccountSetup.complete(setupToken, DeviceContactAccount.ACCOUNT_NAME)
                    finish()
                }
                // A permission request still outstanding answers itself; anything else asks again.
                !setupPermissionRequested -> askToEnableForSetup()
            }
        }
    }

    /** Explicit consent for an add-account request, which any app can make through AccountManager:
     *  until the user confirms, nothing is enabled and nothing reaches the contacts provider. */
    private fun askToEnableForSetup() {
        lifecycleScope.launch {
            // Nothing to name and nowhere to send: the request is answered with a cancel.
            val destination = syncEnabler.pairedDestination() ?: return@launch finish()
            if (isFinishing || isDestroyed) return@launch
            consentDialog = syncEnabler.askToEnable(
                destination,
                lead = R.string.contacts_account_setup_message,
                onDecline = {
                    consentDialog = null
                    finish()
                },
                onContinue = { requested ->
                    consentDialog = null
                    setupPermissionRequested = requested
                },
            )
        }
    }

    private fun askToEnable() {
        lifecycleScope.launch {
            val destination = syncEnabler.pairedDestination() ?: return@launch
            if (isFinishing || isDestroyed) return@launch
            consentDialog = syncEnabler.askToEnable(destination, onDecline = { consentDialog = null }, onContinue = { consentDialog = null })
        }
    }

    /** Leaving the add-account flow without turning sync on answers the waiting caller with a
     *  cancel. Not on a recreate, nor on the lock redirect, which keeps the request for after
     *  unlock (see MainActivity). */
    override fun onDestroy() {
        consentDialog?.dismiss()
        consentDialog = null
        super.onDestroy()
        if (accountSetup && isFinishing && !redirectedToUnlock) PendingAccountSetup.cancel(setupToken)
        // The lock redirect closed this screen: MainActivity resumes this request, once, after unlock.
        if (accountSetup && redirectedToUnlock) PendingAccountSetup.markInterrupted(setupToken)
    }

    private val encryptedContacts by lazy { HostedContactsUi(this) }
    private var lastSyncStatus: ContactSyncStatus = ContactSyncStatus.Idle
    private var bookSignInNeeded = false

    /** No address book key on this device: sync can only start after a Krotri Account sign-in. */
    internal fun showBookSignIn(needed: Boolean) {
        if (bookSignInNeeded == needed) return
        bookSignInNeeded = needed
        renderSyncStatus(lastSyncStatus)
    }

    override fun onStartUnlocked() {
        if (!pickMode && !accountSetup) lifecycleScope.launch {
            if (ContactsRuntime.graph(this@ContactsListActivity).repository.bookAccess() == ContactBookAccess.HOSTED) {
                encryptedContacts.refresh(automatic = true)
            }
        }
        // Observer only lives while the Contacts UI is visible — registering it globally caused
        // sync feedback loops. syncNowAsync() no-ops internally when device sync is disabled.
        val graph = DeviceContactsRuntime.graph(this)
        if (graph.settings.isEnabled()) {
            graph.observer.register()
            graph.coordinator.syncNowAsync()
        }

        if (!pickMode) {
            // On every resume, so a PGP identity set up on the web app shows without a re-sync.
            lifecycleScope.launch {
                adapter.selfHasPgpIdentity = hasPgpIdentity(this@ContactsListActivity)
            }
            // Contacts held for another account sync nowhere until this is answered.
            KeptContactsPrompt.showIfNeeded(this)
        }
    }

    override fun onStop() {
        encryptedContacts.stop()
        super.onStop()
        if (redirectedToUnlock) return
        DeviceContactsRuntime.graph(this).observer.unregister()
    }

    override fun onResume() {
        super.onResume()
        if (redirectedToUnlock) return
        applyThemeToActivity(this)
        applyKyPostTopBar(this, getString(if (pickMode) R.string.contacts_pick_title else R.string.contacts_title))
        if (!pickMode) applyPrimaryNavigationTheme(this, bottomNav)
        applyEmptyStateBackground(this, emptyText)
        adapter.notifyDataSetChanged()
    }

    private fun render(contacts: List<ContactEntity>) {
        adapter.updateContacts(contacts)
        emptyText.visibility = if (contacts.isEmpty()) View.VISIBLE else View.GONE
        if (pendingScrollPosition > 0 && adapter.itemCount > 0) {
            val target = pendingScrollPosition.coerceAtMost(adapter.itemCount - 1)
            pendingScrollPosition = 0
            if (target >= 0) recyclerView.scrollToPosition(target)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (redirectedToUnlock) return
        // A position, not a contact. No names, addresses or numbers reach this Bundle.
        val layoutManager = recyclerView.layoutManager as? LinearLayoutManager
        val visible = layoutManager?.findFirstVisibleItemPosition() ?: 0
        outState.putInt(STATE_SCROLL, if (pendingScrollPosition > 0) pendingScrollPosition else visible)
        outState.putBoolean(STATE_SETUP_PERMISSION, setupPermissionRequested)
    }

    @androidx.annotation.VisibleForTesting
    internal fun setPendingScrollForTest(position: Int) { pendingScrollPosition = position }

    @androidx.annotation.VisibleForTesting
    internal fun pendingScrollForTest(): Int = pendingScrollPosition

    override fun onCreateOptionsMenu(menu: Menu?): Boolean {
        if (redirectedToUnlock) return false
        // Pick mode is a lightweight contact-selection surface for other flows (e.g. PGP QR key
        // exchange) — no dedupe/refresh/device-sync affordances there, just pick-or-back-out.
        if (pickMode) return false
        menu?.add(0, MENU_REFRESH, 0, R.string.contacts_refresh)
        menu?.add(0, MENU_DEVICE_SYNC, 0, R.string.contacts_device_sync_enable)
        menu?.add(0, MENU_IMPORT_ACCOUNTS, 0, R.string.contacts_import_menu)
        menu?.add(0, MENU_DEDUPE, 0, R.string.contacts_dedupe)
        menu?.add(0, MENU_EXPORT, 0, R.string.contacts_export_vcard)
        menu?.add(0, MENU_IMPORT, 0, R.string.contacts_vcard_import_menu)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onPrepareOptionsMenu(menu: Menu?): Boolean {
        if (redirectedToUnlock) return false
        val deviceSyncItem = menu?.findItem(MENU_DEVICE_SYNC)
        if (deviceSyncItem != null) {
            try {
                val isEnabled = DeviceContactsRuntime.graph(this).settings.isEnabled()
                deviceSyncItem.title = getString(
                    if (isEnabled) R.string.contacts_device_sync_disable else R.string.contacts_device_sync_enable,
                )
                menu.findItem(MENU_IMPORT_ACCOUNTS)?.isVisible = isEnabled
            } catch (e: Exception) {
                android.util.Log.e("ContactsListActivity", "Error getting device sync status", e)
                deviceSyncItem.title = getString(R.string.contacts_device_sync_enable)
            }
        }
        return super.onPrepareOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            MENU_REFRESH -> {
                syncAndReport()
                true
            }
            MENU_DEVICE_SYNC -> {
                val graph = DeviceContactsRuntime.graph(this)
                if (graph.settings.isEnabled()) {
                    syncEnabler.revoke(onRevoked = ::invalidateOptionsMenu)
                } else {
                    askToEnable()
                }
                true
            }
            MENU_IMPORT_ACCOUNTS -> {
                showImportAccounts()
                true
            }
            MENU_DEDUPE -> {
                lifecycleScope.launch {
                    val repository = ContactsRuntime.graph(this@ContactsListActivity).repository
                    val message = when (val outcome = repository.dedupe()) {
                        is ContactDedupeOutcome.Success -> {
                            repository.sync()
                            if (outcome.report.mergedCount == 0) {
                                getString(R.string.contacts_dedupe_none)
                            } else {
                                resources.getQuantityString(
                                    R.plurals.contacts_dedupe_result,
                                    outcome.report.mergedCount,
                                    outcome.report.mergedCount,
                                )
                            }
                        }
                        ContactDedupeOutcome.NotPaired -> getString(R.string.connection_mode_relay_not_paired)
                        ContactDedupeOutcome.Unauthorized -> getString(R.string.contacts_sync_unauthorized)
                        is ContactDedupeOutcome.ServiceUnavailable -> outcome.message
                        is ContactDedupeOutcome.Retry -> outcome.message
                    }
                    Toast.makeText(this@ContactsListActivity, message, Toast.LENGTH_SHORT).show()
                }
                true
            }
            MENU_EXPORT -> {
                lifecycleScope.launch {
                    val contacts = ContactsRuntime.graph(this@ContactsListActivity).repository.observeContacts().first()
                    shareContactsAsVCard(this@ContactsListActivity, contacts.map { it.toDto() }, getString(R.string.contacts_title))
                }
                true
            }
            MENU_IMPORT -> {
                importLauncher.launch(VCARD_PICKER_TYPES)
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    /** Per-account consent: importing uploads those contacts to the server, so nothing is checked
     *  until the user checks it. */
    /** The accounts import can choose from; replaced in tests to stand in for the provider. */
    @androidx.annotation.VisibleForTesting
    internal var foreignAccounts: suspend () -> List<org.kysecurity.mail.contacts.device.DeviceAccount> =
        { DeviceContactsRuntime.graph(this).repository.foreignContactAccounts() }

    @androidx.annotation.VisibleForTesting
    internal fun showImportAccounts() {
        val graph = DeviceContactsRuntime.graph(this)
        // Permission can be revoked in Android settings while sync stays on: ask again instead of
        // querying a provider that will refuse. Enabling is idempotent once it is granted.
        val canRead = androidx.core.content.ContextCompat.checkSelfPermission(this, android.Manifest.permission.READ_CONTACTS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        if (!canRead) {
            askToEnable()
            return
        }
        lifecycleScope.launch {
            // Cancellation is not a SecurityException, so it still propagates.
            val accounts = try {
                foreignAccounts()
            } catch (e: SecurityException) {
                Toast.makeText(this@ContactsListActivity, R.string.contacts_device_sync_permission_denied, Toast.LENGTH_LONG).show()
                askToEnable()
                return@launch
            }
            if (accounts.isEmpty()) {
                Toast.makeText(this@ContactsListActivity, R.string.contacts_import_none, Toast.LENGTH_LONG).show()
                return@launch
            }
            // Consent belongs to this pairing; a different server or account starts with none.
            val destination = ContactsRuntime.graph(this@ContactsListActivity).repository.destination()
            if (destination == null) {
                Toast.makeText(this@ContactsListActivity, R.string.connection_mode_relay_not_paired, Toast.LENGTH_LONG).show()
                return@launch
            }
            val chosen = graph.settings.importAccounts(destination).toMutableSet()
            importAccountsDialog(accounts, chosen) {
                lifecycleScope.launch {
                    graph.settings.setImportAccounts(destination, chosen)
                    graph.coordinator.syncNowAsync()
                }
            }
        }
    }

    /** One checkbox per account, ticked for those in [chosen], which tracks the ticks. Shown
     *  through [showThemed]: the native dialog in the active palette (STYLE_GUIDE §3, §6). */
    @androidx.annotation.VisibleForTesting
    internal fun importAccountsDialog(
        accounts: List<org.kysecurity.mail.contacts.device.DeviceAccount>,
        chosen: MutableSet<String>,
        onSave: () -> Unit,
    ): androidx.appcompat.app.AlertDialog {
        val accent = android.graphics.Color.parseColor(getStoredThemePalette(this).accent)
        val padding = (16 * resources.displayMetrics.density).toInt()
        val container = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            setPadding(padding, padding, padding, 0)
            addView(android.widget.TextView(context).apply { setText(R.string.contacts_import_message) })
            for (account in accounts) {
                addView(
                    android.widget.CheckBox(context).apply {
                        text = account.name?.let { "$it (${account.type})" }
                            ?: getString(R.string.contacts_import_local_account)
                        buttonTintList = android.content.res.ColorStateList.valueOf(accent)
                        isChecked = account.key in chosen
                        setOnCheckedChangeListener { _, checked ->
                            if (checked) chosen += account.key else chosen -= account.key
                        }
                    },
                )
            }
        }
        return androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.contacts_import_title)
            .setView(android.widget.ScrollView(this).apply { addView(container) })
            .setPositiveButton(R.string.contacts_import_save) { _, _ -> onSave() }
            .setNegativeButton(R.string.cancel, null)
            .showThemed()
    }

    // User-triggered, so — unlike the silent foreground/post-edit auto-sync — this one reports its
    // outcome back, matching the error table in Mobile_Contact_Sync.md.
    private fun syncAndReport() {
        lifecycleScope.launch {
            val repo = ContactsRuntime.graph(this@ContactsListActivity).repository
            if (repo.bookAccess() == ContactBookAccess.HOSTED) {
                encryptedContacts.refresh(automatic = false)
                return@launch
            }
            val outcome = repo.sync()
            Toast.makeText(this@ContactsListActivity, syncOutcomeText(outcome), Toast.LENGTH_SHORT).show()
        }
    }

    private fun syncOutcomeText(outcome: ContactSyncOutcome): String = when (outcome) {
        ContactSyncOutcome.Success -> getString(R.string.contacts_sync_success)
        ContactSyncOutcome.NotPaired -> getString(R.string.connection_mode_relay_not_paired)
        ContactSyncOutcome.AwaitingAccountChoice -> getString(R.string.contacts_sync_awaiting_choice)
        ContactSyncOutcome.Unauthorized -> getString(R.string.contacts_sync_unauthorized)
        is ContactSyncOutcome.ServiceUnavailable -> outcome.message
        is ContactSyncOutcome.Retry -> outcome.message
    }

    private fun renderSyncStatus(status: ContactSyncStatus) {
        lastSyncStatus = status
        if (bookSignInNeeded) {
            // Retry runs syncAndReport, which starts the sign-in that delivers the key.
            syncBanner.visibility = View.VISIBLE
            syncRetry.visibility = View.VISIBLE
            applyStatusText(this, syncStatusText, StatusTone.WARNING)
            syncStatusText.setText(R.string.contacts_book_sign_in_needed)
            return
        }
        syncBanner.visibility = if (status == ContactSyncStatus.Idle) View.GONE else View.VISIBLE
        syncRetry.visibility = if (status is ContactSyncStatus.Stuck) View.VISIBLE else View.GONE
        applyStatusText(this, syncStatusText, if (status is ContactSyncStatus.Stuck) StatusTone.WARNING else StatusTone.NEUTRAL)
        syncStatusText.text = when (status) {
            ContactSyncStatus.Idle -> ""
            is ContactSyncStatus.Waiting ->
                resources.getQuantityString(R.plurals.contacts_sync_waiting, status.pending, status.pending)
            is ContactSyncStatus.Stuck -> {
                val title = if (status.pending > 0) {
                    resources.getQuantityString(R.plurals.contacts_sync_stuck_waiting, status.pending, status.pending)
                } else {
                    getString(R.string.contacts_sync_stuck)
                }
                // Server-supplied text: first line only, bounded.
                val reason = status.reason?.let { syncOutcomeText(it).trim().lineSequence().first().take(200) }
                "$title\n${reason ?: getString(R.string.contacts_sync_stuck_no_reason)}"
            }
        }
    }

    private fun importVCard(uri: Uri) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openInputStream(uri)?.use(::readVCardImport)
                } catch (_: IOException) {
                    null
                } catch (_: SecurityException) {
                    null
                }
            }
            when (result) {
                null -> Toast.makeText(this@ContactsListActivity, R.string.contacts_vcard_import_unreadable, Toast.LENGTH_LONG).show()
                is VCardImport.Refused ->
                    Toast.makeText(this@ContactsListActivity, importRefusalText(result.reason), Toast.LENGTH_LONG).show()
                is VCardImport.Parsed -> confirmImport(result)
            }
        }
    }

    private fun importRefusalText(reason: VCardImport.Refusal): String = when (reason) {
        VCardImport.Refusal.TOO_LARGE -> getString(R.string.contacts_vcard_import_too_large, MAX_VCARD_IMPORT_BYTES / 1024)
        VCardImport.Refusal.NOT_UTF8 -> getString(R.string.contacts_vcard_import_not_utf8)
        VCardImport.Refusal.MALFORMED -> getString(R.string.contacts_vcard_import_malformed)
        VCardImport.Refusal.UNSUPPORTED_VERSION -> getString(R.string.contacts_vcard_import_unsupported_version)
        VCardImport.Refusal.TOO_MANY_CONTACTS -> getString(R.string.contacts_vcard_import_too_many_contacts, MAX_VCARD_IMPORT_CONTACTS)
        VCardImport.Refusal.TOO_MANY_VALUES -> getString(R.string.contacts_vcard_import_too_many_values, MAX_VCARD_VALUES_PER_FIELD)
        VCardImport.Refusal.EMPTY -> getString(R.string.contacts_vcard_import_empty)
    }

    /** Names come from the file: one line each, bounded, plain text. */
    private fun confirmImport(result: VCardImport.Parsed) {
        val count = result.contacts.size
        val message = buildString {
            append(resources.getQuantityString(R.plurals.contacts_vcard_import_message, count, count))
            result.contacts.take(IMPORT_PREVIEW_NAMES).forEach { append("\n• ").append(it.fn.lineSequence().first().take(80)) }
            val rest = count - IMPORT_PREVIEW_NAMES
            if (rest > 0) append("\n").append(resources.getQuantityString(R.plurals.contacts_vcard_import_more, rest, rest))
            if (result.skipped > 0) {
                append("\n\n").append(resources.getQuantityString(R.plurals.contacts_vcard_import_skipped, result.skipped, result.skipped))
            }
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.contacts_vcard_import_title)
            .setMessage(message)
            .setPositiveButton(R.string.contacts_vcard_import_positive) { _, _ ->
                lifecycleScope.launch {
                    val graph = ContactsRuntime.graph(this@ContactsListActivity)
                    var imported = false
                    val allowed = graph.commitLegacyEdit { imported = graph.repository.queueImport(result.contacts) }
                    if (!allowed) return@launch
                    if (!imported) {
                        Toast.makeText(this@ContactsListActivity, R.string.contacts_vcard_import_outbox_busy, Toast.LENGTH_LONG).show()
                        return@launch
                    }
                    graph.coordinator.syncNowAsync()
                    DeviceContactsRuntime.graph(this@ContactsListActivity).coordinator.syncNowAsync()
                    Toast.makeText(
                        this@ContactsListActivity,
                        resources.getQuantityString(R.plurals.contacts_vcard_import_done, count, count),
                        Toast.LENGTH_SHORT,
                    ).show()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showThemed()
    }

    companion object {
        private const val MENU_REFRESH = 0
        @androidx.annotation.VisibleForTesting
        internal const val MENU_DEVICE_SYNC = 1
        private const val MENU_DEDUPE = 2
        private const val MENU_IMPORT_ACCOUNTS = 3
        private const val MENU_EXPORT = 4
        private const val MENU_IMPORT = 5
        private const val IMPORT_PREVIEW_NAMES = 10

        /** Pickers label .vcf files inconsistently. */
        private val VCARD_PICKER_TYPES = arrayOf(VCARD_MIME_TYPE, "text/x-vcard", "text/directory")

        /** When true, a tap returns the uid via [EXTRA_RESULT_UID] instead of opening the editor. */
        const val EXTRA_PICK_MODE = "pick_mode"

        /** Opened by the contacts account's "Add account"; see [PendingAccountSetup]. */
        const val EXTRA_ACCOUNT_SETUP = "account_setup"
        private const val EXTRA_SETUP_TOKEN = "account_setup_token"

        /** The setup screen for the request [token] names; null opens it with no request to answer. */
        fun setupIntent(context: android.content.Context, token: Long?): Intent =
            Intent(context, ContactsListActivity::class.java)
                .putExtra(EXTRA_ACCOUNT_SETUP, true)
                .apply { if (token != null) putExtra(EXTRA_SETUP_TOKEN, token) }
        const val EXTRA_RESULT_UID = "result_uid"

        private const val STATE_SCROLL = "contacts_scroll"
        private const val STATE_SETUP_PERMISSION = "account_setup_permission_requested"
    }
}
