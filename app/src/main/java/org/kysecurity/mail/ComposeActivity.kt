package org.kysecurity.mail

import android.content.ContentResolver
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.system.Os
import android.text.TextUtils
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.addCallback
import androidx.appcompat.app.AlertDialog
import androidx.core.content.IntentCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.navigation.NavigationBarView
import com.infomaniak.lib.richhtmleditor.RichHtmlEditorWebView
import org.kysecurity.mail.contacts.AddressBookSheet
import org.kysecurity.mail.contacts.RecipientCandidate
import org.kysecurity.mail.contacts.RecipientField
import org.kysecurity.mail.contacts.toRecipientCandidateOrNull
import org.kysecurity.mail.data.DataRuntime
import androidx.core.view.isVisible
import org.kysecurity.mail.mail.AddressFault
import org.kysecurity.mail.mail.addressFault
import org.kysecurity.mail.mail.KEY_LOOKUP_LIMIT_MESSAGE
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.mailAccount
import org.kysecurity.mail.mail.isSameMessageAs
import org.kysecurity.mail.mail.MAX_SEND_DELAY_SECONDS
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailRuntime
import org.kysecurity.mail.mail.MailSendOutcome
import org.kysecurity.mail.mail.OutgoingAttachment
import org.kysecurity.mail.mail.plusBase
import org.kysecurity.mail.mail.SCHEDULED_CLAIMED_MESSAGE
import org.kysecurity.mail.mail.userFacingMessage
import org.kysecurity.mail.pgp.CheckedRecipients
import org.kysecurity.mail.pgp.ClientEncryptedDraftSaver
import org.kysecurity.mail.pgp.DraftEncryption
import org.kysecurity.mail.pgp.HostedCheck
import org.kysecurity.mail.pgp.HostedSendStep
import org.kysecurity.mail.pgp.hostedSendStep
import org.kysecurity.mail.pgp.DraftSaveOutcome
import org.kysecurity.mail.pgp.DraftHandoffMode
import org.kysecurity.mail.pgp.AndroidVaultOpener
import org.kysecurity.mail.pgp.ClientEncryptedSender
import org.kysecurity.mail.pgp.ClientEncryptedTransport
import org.kysecurity.mail.pgp.clientSendOutcome
import org.kysecurity.mail.pgp.ClientSendOutcome
import org.kysecurity.mail.pgp.PgpComposeState
import org.kysecurity.mail.pgp.RecipientResolveClient
import org.kysecurity.mail.pgp.RoomLocalSignerKeys
import org.kysecurity.mail.pgp.openWebmail
import org.kysecurity.mail.pgp.webmailDraftsUrl
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pinnedPairingCallFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import android.os.SystemClock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import org.kysecurity.mail.security.LockedActivity
import org.kysecurity.mail.security.showSecurely

class ComposeActivity : LockedActivity() {

    private lateinit var toInput: RecipientInputView
    private lateinit var ccInput: RecipientInputView
    private lateinit var bccInput: RecipientInputView
    private lateinit var subjectField: EditText
    private lateinit var bodyEditor: RichHtmlEditorWebView
    private lateinit var bodyPlaceholder: android.view.View
    /** Whether the editor's DOM is empty, read from its own export; null until the first read.
     *  Not the editor's isEmptyFlow: it posts each page report as its own coroutine on
     *  Dispatchers.Default, so the "empty" sent as the page loads can land after the "not empty"
     *  of the prefill, and the flag then stays wrong (queue run 47108953212). Its reports only
     *  trigger a read here. */
    private val bodyEmpty = MutableStateFlow<Boolean?>(null)
    private lateinit var attachButton: Chip
    private lateinit var attachmentChips: ChipGroup
    private lateinit var boldChip: Chip
    private lateinit var italicChip: Chip
    private lateinit var underlineChip: Chip
    private lateinit var linkChip: Chip
    private lateinit var dividers: List<android.view.View>
    private lateinit var ccRows: List<android.view.View>
    private lateinit var sendOffNotice: android.view.View
    private lateinit var rootView: android.view.View
    private lateinit var bottomNav: NavigationBarView
    private lateinit var pgpChips: ChipGroup
    private lateinit var encryptChip: Chip
    private lateinit var signChip: Chip
    private lateinit var webmailChip: Chip
    private lateinit var keylessWarning: android.widget.TextView
    private val pgpController by lazy { pgpControllerForTest ?: ComposePgpController.from(this) }
    private var sendMenuItem: MenuItem? = null
    private var scheduleMenuItem: MenuItem? = null
    private var saveDraftMenuItem: MenuItem? = null

    /** Key held only by the user and this device not enrolled: Send is withdrawn while it holds. */
    private var handoffOnlyAccount = false

    /** False until a bootstrap answer reaches [applyPgpComposeState]; nothing is sent before
     *  custody is known. A failed bootstrap leaves it false (see [resolveCustody]). */
    private var custodyKnown = false
    private var custodyJob: Job? = null

    /** Cc and Bcc are folded behind the To row's chevron until asked for or holding an address. */
    private var ccBccOpened = false

    /** True when the encryption happens on this device and the send goes to `/api/mail/send-pgp`
     *  rather than `/api/mail/send`. From [PgpComposeState.clientSide]. */
    private var clientSideAccount = false

    /** The unlock and encryption ahead of a client-encrypted relay call; guards a double-tap. */
    private var sendJob: Job? = null
    private var handoffJob: Job? = null
    private val handoffOpener by lazy { AndroidVaultOpener(this) }
    private var handoffBusy = false
    private var handoffAttempt = 0L

    /** The relay call this screen is waiting on, possibly started by the instance a rotation replaced. */
    private var sending: ComposeSend.InFlight<*>? = null

    /** The address to send from; blank is the account default. A reply sets it to where the
     *  message was delivered, or leaves it blank with [fromRequired]: then Send and Save draft wait
     *  for the user's pick, and nothing ever fills in the primary. */
    private var composeFrom = ""
    private var fromRequired = false
    /** The primary mailbox's addresses, the From choices; null until loaded. */
    private var ownAddresses: org.kysecurity.mail.mail.OwnAddresses? = null
    /** The From this screen opened or was restored with, if it is a masked address: known before
     *  [ownAddresses] is. */
    private var openedMaskedFrom: String? = null
    /** The account can sign here; [renderSign] still hides Sign for a masked From. */
    private var canSign = false
    private lateinit var fromRow: View
    private lateinit var fromValue: android.widget.TextView
    /** The user's Send delay in seconds, read as this screen opens; 0 when unknown or Off. */
    private lateinit var sendDelay: kotlinx.coroutines.Deferred<Int>
    @Volatile private var knownSendDelay = 0

    /** Sent and held for the Send delay: the screen stays, Send off, offering Cancel until release. */
    private var held: ComposeSend.Held? = null
    private var heldBar: com.google.android.material.snackbar.Snackbar? = null
    private var cancelingHeld = false
    private val heldTick = object : Runnable {
        override fun run() = renderHeld()
    }
    private val mainHandler = Handler(Looper.getMainLooper())

    /** The editor exports its HTML asynchronously, and a configuration change destroys this
     *  Activity before the callback can land — while the replacement reads [ComposeDraftCache] in
     *  `onCreate`, so a draft that arrives later is already too late. [onStop] therefore has to
     *  *already hold* the body, which is what this mirror is for. */
    private var mirroredBodyHtml: String = ""

    /** The signature a blank composition opened with; null for any other. A body that still reads
     *  as just that is not content: cached, it hijacked the next Reply. */
    private var openedSignature: String? = null

    /** The signature this composition was given, whatever the setting says by now. */
    private var insertedSignature = ""

    /** A masked From was chosen, and the signature in the text is not out or looked at yet.
     *  Nothing is sent, saved or handed off until it is. */
    private var signatureToGo = false

    /** Opened from Drafts, where another app may have put a signature in, and [ownAddresses] has not
     *  told yet whether its From is masked. Send waits for that. */
    private var draftUnchecked = false
    private var checkTextDialog: AlertDialog? = null

    /** What [ComposeDraftCache] handed this instance on the way in, so a test can assert that a
     *  teardown did not throw the draft away. Holds no plaintext the cache did not already hold. */
    @androidx.annotation.VisibleForTesting
    internal var restoredDraftForTest: CachedDraft? = null
        private set

    @androidx.annotation.VisibleForTesting
    internal fun mirroredBodyHtmlForTest(): String = mirroredBodyHtml

    @androidx.annotation.VisibleForTesting
    internal fun discardPromptCountForTest(): Int = discardPromptCount

    /** Null in production. Called when a send is committed, before the editor's export. */
    @androidx.annotation.VisibleForTesting
    internal var sendObserverForTest: (() -> Unit)? = null

    /** Null in production. Stands in for the editor's own report, which arrives from its page. */
    @androidx.annotation.VisibleForTesting
    internal var bodyEmptyForTest: Boolean? = null

    @androidx.annotation.VisibleForTesting
    internal fun scheduleOfferedForTest(): Boolean = scheduleMenuItem?.isVisible == true

    @androidx.annotation.VisibleForTesting
    internal fun saveDraftOfferedForTest(): Boolean = saveDraftMenuItem?.isVisible == true

    @androidx.annotation.VisibleForTesting
    internal fun sourceDraftForTest(): ReplyRef? = sourceDraft

    @androidx.annotation.VisibleForTesting
    internal fun applyPgpComposeStateForTest(state: PgpComposeState) = applyPgpComposeState(state)

    @androidx.annotation.VisibleForTesting
    internal fun bodyReadyForTest(): Boolean = bodyEmpty.value == false

    /** The editor's own flag after a late "empty" report, as the race leaves it. */
    @androidx.annotation.VisibleForTesting
    internal fun reportStaleEmptyBodyForTest() = bodyEditor.evaluateJavascript("window.editor.onEmptyBodyChanges(true)", null)

    @androidx.annotation.VisibleForTesting
    internal fun editorFlagSaysEmptyForTest(): Boolean = bodyEditor.isEmptyFlow.value == true

    @androidx.annotation.VisibleForTesting
    internal fun bodyPlaceholderShownForTest(): Boolean = bodyPlaceholder.isVisible

    @androidx.annotation.VisibleForTesting
    internal fun sendForTest() = sendEmail(named = namedReadable)

    @androidx.annotation.VisibleForTesting
    internal fun readableNamedForTest(): Boolean = namedReadable.isNotEmpty()

    @androidx.annotation.VisibleForTesting
    internal fun applyHostedCheckForTest(check: HostedCheck) = applyHostedCheck(check)

    @androidx.annotation.VisibleForTesting
    internal fun sendEnabledForTest(): Boolean? = sendMenuItem?.isEnabled

    @androidx.annotation.VisibleForTesting
    internal fun saveDraftForTest() = saveDraft()

    /** True once a custody lookup has finished, either way. */
    @androidx.annotation.VisibleForTesting
    internal fun custodySettledForTest(): Boolean = custodyJob?.isCompleted == true

    /** Exactly what "Send without a subject?" runs when confirmed. */
    @androidx.annotation.VisibleForTesting
    internal fun confirmSendWithoutSubjectForTest() = sendEmail(allowEmptySubject = true, named = namedReadable)

    @androidx.annotation.VisibleForTesting
    internal fun scheduleForTest() = askWhenToSend()

    /** The message Send let through, whatever became of it then. */
    @androidx.annotation.VisibleForTesting
    internal fun sentDraftForTest(): MailDraft? = sentDraft

    @androidx.annotation.VisibleForTesting
    internal fun activeDialogForTest(): AlertDialog? = activeDialog

    @androidx.annotation.VisibleForTesting
    internal fun isSendingForTest(): Boolean = sending != null

    @androidx.annotation.VisibleForTesting
    internal fun addAttachmentsForTest(uris: List<Uri>): Job = addAttachments(uris)

    @androidx.annotation.VisibleForTesting
    internal fun attachmentBytesForTest(): Long = attachments.sumOf { it.size.toLong() }

    private val bodyMirror = object : Runnable {
        override fun run() {
            bodyEditor.exportHtml { mirroredBodyHtml = it; bodyEmpty.value = it.isEmpty() }
            mainHandler.postDelayed(this, BODY_MIRROR_INTERVAL_MS)
        }
    }
    private val attachments = mutableListOf<OutgoingAttachment>()
    private val attachmentLock = Mutex()

    /** The in-flight preflight; cancelled so a late result cannot re-show a dismissed warning. */
    private var preflightJob: Job? = null

    /** A hosted server: someone has a key there, so Encrypt is on and can't be switched off. */
    private var encryptLocked = false

    /** Encrypt as the user left it, for when nobody needs it any more. */
    private var encryptBeforeLock = false

    /** Who the screen has said gets a readable copy, in lower case. */
    private var namedReadable: Set<String> = emptySet()

    /** From the tap on Send or Send later until [sendJob] or [sending] takes over, or the send stops.
     *  Nothing else may start a send, a save or a handoff meanwhile. */
    private var sendStarting = false

    /** [lockEncrypt] is moving the chip, for a check whose answer already covers it. */
    private var lockMovesEncrypt = false

    /** What the hosted check at Send allowed was an encrypted message. */
    private var mustStayEncrypted = false

    /** Somebody in that message gets only what this phone encrypts. */
    private var mustEncryptHere = false

    /** [PgpComposeState.readableDrafts]. */
    private var readableDrafts = false

    /** The draft as sent, so the post-409 re-send reuses it byte-for-byte with one flag flipped. */
    private var sentDraft: MailDraft? = null

    /** Set when a send of this message got no answer: it may have gone, so the next Send asks first. */
    private var unanswered: MailOutcome.SendUnanswered? = null

    /** The message this composition answers; null for a new message or once the user chose to
     *  send it unthreaded. */
    private var replyTo: ReplyRef? = null
    /** The draft this screen is editing; see [deleteSourceDraft]. */
    private var sourceDraft: ReplyRef? = null

    /** The session [sentDraft] was composed in; its pickup re-send must come from the same one. */
    private var sentSession = 0L

    /** Set once the relay confirms delivery, so [onStop] does not re-cache a message that has
     *  already been sent — which would otherwise reappear as a "restored draft" next time. */
    private var sendSucceeded = false

    /** The currently shown pickup-fallback/webmail-handoff dialog, if any — dismissed in
     *  [onDestroy] so it does not outlive the Activity's window. */
    private var activeDialog: AlertDialog? = null

    /** Its own field: the PGP and handoff dialogs own [activeDialog], and a back press must not
     *  orphan one of those mid-flight. */
    private var discardDialog: AlertDialog? = null
    private var discardPending = false
    private var discardPromptCount = 0

    /** Encrypt/Sign as a restored draft left them, until [applyRestoredPgpToggles] can apply them. */
    private var restoredPgpToggles: Pair<Boolean, Boolean>? = null

    /** The draft restore and [applyPgpComposeState] land in either order; the second applies. */
    private var pgpChipListenersReady = false

    private fun applyRestoredPgpToggles() {
        if (!pgpChipListenersReady) return
        val (encrypt, sign) = restoredPgpToggles ?: return
        restoredPgpToggles = null
        // Encrypt first: signChip's listener turns Encrypt on by itself on a client-custody account.
        encryptChip.isChecked = encrypt
        signChip.isChecked = sign
    }

    private val pickAttachments = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris -> if (!uris.isNullOrEmpty()) addAttachments(uris) }

    /** The session and account this composition was opened in. An unpair and re-pair can happen
     *  while it sits behind other screens; its Send would then go out under the next account, and
     *  a recreation (rotation, process death) rebuilds it from the old account's Intent. Both are
     *  kept in the saved state so a recreated screen is still the same composition. */
    private var openedSession = 0L
    private var openedAccount: String? = null

    private suspend fun pairedAccountKey(): String? =
        PushRuntime.graph(this).repository.state.first().pairing?.let { "${it.serverUrl}\n${it.subscriberId}" }

    override fun onCreateUnlocked(savedInstanceState: Bundle?) {
        // The generation only means something in the process that saved it.
        val sameProcess = savedInstanceState?.getInt(STATE_OPENED_PID, -1) == android.os.Process.myPid()
        openedSession = if (sameProcess) savedInstanceState!!.getLong(STATE_OPENED_SESSION) else ProcessState.generation()
        openedAccount = savedInstanceState?.getString(STATE_OPENED_ACCOUNT)
        if (savedInstanceState == null) lifecycleScope.launch { openedAccount = pairedAccountKey() }
        setContentView(R.layout.activity_compose)
        applyThemeToActivity(this)

        // Resolved by id, not by cast: the rail layouts (activity_compose_wide and
        // activity_compose_rail) use a different root element than the phone layout.
        rootView = findViewById(R.id.composeRoot)
        // Keeps the composition out of the saved-state Bundle, which system_server owns.
        rootView.isSaveFromParentEnabled = false
        bottomNav = findViewById(R.id.bottomNavigation)
        applyComposeInsets(findViewById<View?>(R.id.composeContent) ?: rootView)
        applyPrimaryNavigationInsets(this, bottomNav)
        setupPrimaryNavigation(this, bottomNav, R.id.nav_compose)
        applyPrimaryNavigationTheme(this, bottomNav)
        applyKyPostTopBar(this, getString(R.string.nav_compose))

        subjectField = findViewById(R.id.composeSubjectField)
        bodyEditor = findViewById(R.id.composeBodyEditor)
        // blockNetworkLoads: without it, pressing Reply fetched every remote image the sender embedded.
        bodyEditor.settings.apply {
            blockNetworkLoads = true
            allowContentAccess = false
            allowFileAccess = false
        }
        bodyPlaceholder = findViewById(R.id.composeBodyPlaceholder)
        attachButton = findViewById(R.id.composeAttachButton)
        attachmentChips = findViewById(R.id.composeAttachmentsCard)
        boldChip = findViewById(R.id.composeBold)
        italicChip = findViewById(R.id.composeItalic)
        underlineChip = findViewById(R.id.composeUnderline)
        linkChip = findViewById(R.id.composeLink)
        fromRow = findViewById(R.id.composeFromRow)
        fromValue = findViewById(R.id.composeFromValue)
        fromValue.setOnClickListener { pickFrom() }
        dividers = listOf(
            findViewById(R.id.composeFromDivider),
            findViewById(R.id.composeDetailsDivider1),
            findViewById(R.id.composeDetailsDivider2),
            findViewById(R.id.composeDetailsDivider3),
            findViewById(R.id.composeSubjectDivider),
            findViewById(R.id.composeFormatBarDivider),
        )
        sendOffNotice = findViewById(R.id.composeSendOffNotice)
        findViewById<View>(R.id.composeSendOffRetry).setOnClickListener { resolveCustody() }
        // While held the message is already on its way: leaving lets it go, nothing to discard.
        onBackPressedDispatcher.addCallback(this) {
            when (ComposeSend.onBack(held != null, cancelingHeld)) {
                ComposeSend.Back.DISCARD -> confirmDiscard()
                ComposeSend.Back.LEAVE_HELD -> leaveHeld()
                ComposeSend.Back.WAIT -> Unit
            }
        }

        pgpChips = findViewById(R.id.composePgpChips)
        encryptChip = findViewById(R.id.composeEncryptChip)
        signChip = findViewById(R.id.composeSignChip)
        webmailChip = findViewById(R.id.composeWebmailChip)
        keylessWarning = findViewById(R.id.composeKeylessWarning)
        applyWarningCalloutTheme(this, keylessWarning)

        toInput = findViewById(R.id.composeToInput)
        ccInput = findViewById(R.id.composeCcInput)
        bccInput = findViewById(R.id.composeBccInput)
        ccRows = listOf<View>(
            ccInput,
            findViewById(R.id.composeDetailsDivider2),
            bccInput,
            findViewById(R.id.composeDetailsDivider3),
        )
        ccBccOpened = savedInstanceState?.getBoolean(STATE_CC_BCC_OPENED) == true
        toInput.setLabel(getString(R.string.email_to))
        ccInput.setLabel(getString(R.string.email_cc))
        bccInput.setLabel(getString(R.string.email_bcc))

        val contactDao = DataRuntime.graph(this).database.contactDao()
        val searchContacts: suspend (String) -> List<RecipientCandidate> = { query ->
            contactDao.search(query).mapNotNull { it.toRecipientCandidateOrNull() }
        }
        toInput.configure(searchContacts, onOpenAddressBook = ::openAddressBook)
        ccInput.configure(searchContacts)
        bccInput.configure(searchContacts)

        // Asks a self-hosted server only while Encrypt is on; an empty recipient list asks nobody.
        val onRecipientsChanged = { if (pgpChipListenersReady) runPreflight() }
        toInput.onRecipientsChanged = onRecipientsChanged
        // An address in Cc or Bcc keeps both rows open: a hidden recipient is one sent to unseen.
        ccInput.onRecipientsChanged = { onRecipientsChanged(); renderCcBcc() }
        bccInput.onRecipientsChanged = { onRecipientsChanged(); renderCcBcc() }

        // A draft the app lock destroyed wins over an internal Reply/Forward prefill.
        ComposeDraftCache.opened(System.identityHashCode(this))
        val restored = ComposeDraftCache.takeOnOpen(
            newExternalRequest = intent.isExternalComposeIntent() && savedInstanceState == null,
        )
        // Taken either way, so a token cannot linger for a later composition.
        val handedOff = ReplyThreadHandoff.take(intent.getStringExtra(EXTRA_REPLY_TOKEN))
        replyTo = if (restored != null) restored.replyTo else handedOff.takeUnless { intent.isExternalComposeIntent() }
        sourceDraft = restored?.sourceDraft
        if (intent.component?.className == INTERNAL_COMPOSE && intent.getBooleanExtra(EXTRA_FROM_MASKED, false)) {
            openedMaskedFrom = intent.getStringExtra(EXTRA_FROM)
        }
        restoredDraftForTest = restored
        restored?.let {
            composeFrom = it.from
            fromRequired = it.fromRequired
            if (it.fromMasked) openedMaskedFrom = it.from
            insertedSignature = it.signature
            signatureToGo = it.signatureToGo
            draftUnchecked = it.draftUnchecked
            unanswered = it.unanswered
        }
        if (restored != null) {
            subjectField.setText(restored.subject)
            toInput.setInitialRecipients(restored.to)
            ccInput.setInitialRecipients(restored.cc)
            bccInput.setInitialRecipients(restored.bcc)
            attachments.addAll(restored.attachments)
            renderAttachmentChips()
            // onStop can precede the editor's first asynchronous export.
            mirroredBodyHtml = restored.bodyHtml
            bodyEditor.setHtml(restored.bodyHtml)
            // Deferred rather than set directly: the chips' listeners are installed by
            // applyPgpComposeState, and re-checking Encrypt has to re-run the keyless preflight.
            restoredPgpToggles = restored.encrypt to restored.sign
            applyRestoredPgpToggles()
            // The restored draft already carries its own attachments; a handoff left over from an
            // abandoned forward must not be merged into it.
            ForwardAttachmentHandoff.clear()
            Toast.makeText(this, R.string.compose_draft_restored, Toast.LENGTH_SHORT).show()
        } else {
            val internal = intent.component?.className == INTERNAL_COMPOSE
            val prefill = parseComposeIntent(intent, internal, ::plainTextToHtml)
            val prefilledHtml = prefill.bodyHtml
            sourceDraft = prefill.sourceDraft
            fromRequired = prefill.fromRequired
            composeFrom = if (prefill.fromRequired) "" else prefill.from
            draftUnchecked = sourceDraft != null && composeFrom.isNotBlank()
            // Not above text another app asked to send, nor again on a draft that already has one.
            // A restored draft (the branch above) never gets one either. A signature usually names
            // its author: none for a masked address, or while the From is still to be chosen.
            val signature = if (prefill.fromMasked || prefill.fromRequired) "" else MailSignature.read(this).textFor(prefill.kind)
            val bodyHtml = if ((intent.isExternalComposeIntent() && prefilledHtml.isNotBlank()) || sourceDraft != null) {
                prefilledHtml
            } else {
                insertedSignature = signature
                withSignature(prefilledHtml, signature)
            }
            subjectField.setText(prefill.subject)
            toInput.setInitialRecipients(prefill.to)
            ccInput.setInitialRecipients(prefill.cc)
            bccInput.setInitialRecipients(prefill.bcc)
            mirroredBodyHtml = bodyHtml
            bodyEditor.setHtml(bodyHtml)
            if (prefilledHtml.isBlank() && sourceDraft == null) openedSignature = signature

            // A forward's attachments, handed over out-of-band because they are far too large for
            // an Intent extra — see [ForwardAttachmentHandoff].
            // Always taken so a leftover never outlives this screen; used only by in-app launches.
            val forwarded = ForwardAttachmentHandoff.take().takeIf { internal }.orEmpty()
            if (forwarded.isNotEmpty()) {
                // Re-checked HERE, not only in addAttachment: that guard covers files the user
                // picks, and a forward walked straight past it with attachment sizes the relay
                // chose. The producer bounds these too; this is the boundary that must hold.
                var held = 0L
                val accepted = forwarded.takeWhile { held += it.size; held <= MAX_ATTACHMENT_BYTES }
                if (accepted.size < forwarded.size) {
                    Toast.makeText(
                        this,
                        resources.getQuantityString(
                            R.plurals.forward_attachments_too_large,
                            forwarded.size - accepted.size,
                            forwarded.size - accepted.size,
                        ),
                        Toast.LENGTH_LONG,
                    ).show()
                }
                attachments.addAll(accepted)
                renderAttachmentChips()
            }
            // A draft whose files did not all arrive (the cap above, or a process restart that
            // emptied the handoff) is not replaced: deleting it would lose them.
            if (sourceDraft != null && attachments.size < prefill.sourceDraftAttachments) {
                sourceDraft = null
                Toast.makeText(this, R.string.edit_draft_kept, Toast.LENGTH_LONG).show()
            }

            // Handle attachments from sharing intents
            val streamUris = when (intent.action) {
                Intent.ACTION_SEND -> {
                    IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)?.let { listOf(it) }
                }
                Intent.ACTION_SEND_MULTIPLE -> {
                    IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                }
                else -> null
            }
            if (streamUris != null) {
                addAttachments(streamUris)
            }
        }

        // After the recipients: with the account's state cached this runs at once, and looks them up.
        resolveCustody()

        val appForDelay = applicationContext
        sendDelay = lifecycleScope.async(Dispatchers.IO) {
            ((MailRuntime.graph(appForDelay).repository.sendDelaySeconds() as? MailOutcome.Success)?.value ?: 0)
                .also { knownSendDelay = it }
        }
        // A held send belongs to the draft just restored; a new composition only lets it go.
        ComposeSend.held()?.let { hold -> if (restored != null) resumeHeld(hold) else ComposeSend.clearHold(hold) }

        // A send still in flight belongs to the draft just restored (a rotation, or the lock
        // tearing the screen down): adopt it rather than offer Send again. A new composition
        // must not inherit an unrelated send's result.
        ComposeSend.current()?.let { inFlight ->
            if (restored != null) awaitSend(inFlight) else ComposeSend.clear(inFlight)
        }

        boldChip.setOnClickListener { bodyEditor.toggleBold() }
        italicChip.setOnClickListener { bodyEditor.toggleItalic() }
        underlineChip.setOnClickListener { bodyEditor.toggleUnderline() }
        linkChip.setOnClickListener {
            if (linkChip.isChecked) {
                bodyEditor.unlink()
            } else {
                showCreateLinkDialog()
            }
        }

        lifecycleScope.launch {
            bodyEditor.editorStatusesFlow.collect { statuses ->
                boldChip.isChecked = statuses.isBold
                italicChip.isChecked = statuses.isItalic
                underlineChip.isChecked = statuses.isUnderlined
                linkChip.isChecked = statuses.isLinkSelected
            }
        }
        bodyEditor.isEmptyFlow
            .onEach { if (it != null) bodyEditor.exportHtml { html -> bodyEmpty.value = html.isEmpty() } }
            .launchIn(lifecycleScope)
        bodyEmpty
            .onEach { isEmpty ->
                bodyPlaceholder.visibility =
                    if (composeBodyEmpty(null, isEmpty, mirroredBodyHtml)) android.view.View.VISIBLE else android.view.View.GONE
            }
            .launchIn(lifecycleScope)

        attachButton.setOnClickListener {
            lifecycleScope.launch {
                if (custodyKnown && pgpController.filesNotAllowedYet()) {
                    explainFileRefusal(FileRefusal.NotYet)
                } else {
                    pickAttachments.launch(arrayOf("*/*"))
                }
            }
        }
        renderFrom()
        dropSignature()
        if (fromRow.isVisible) lifecycleScope.launch {
            if (loadOwnAddresses(quiet = true) != null && !isFinishing && !isDestroyed) dropSignature()
        }
        renderCcBcc()
        applyComposeTheme()
    }

    private fun renderFrom() {
        val shown = fromRequired || composeFrom.isNotBlank()
        fromRow.isVisible = shown
        findViewById<View>(R.id.composeFromDivider).isVisible = shown
        fromValue.text = composeFrom.ifBlank { getString(R.string.compose_from_choose) }
        renderSign()
    }

    private fun fromIsMasked(): Boolean = composeFrom.isNotBlank() &&
        (ownAddresses?.isMasked(composeFrom) ?: composeFrom.equals(openedMaskedFrom, ignoreCase = true))

    /** Hidden, Sign counts as off; the choice comes back with an ordinary From. */
    private fun renderSign() {
        val hides = canSign && fromIsMasked()
        if (hides && signChip.isVisible && signChip.isChecked) {
            Toast.makeText(this, R.string.compose_from_masked_unsigned, Toast.LENGTH_LONG).show()
        }
        signChip.isVisible = canSign && !hides
        saveDraftMenuItem?.isVisible = draftSaveAllowed()
    }

    /** A From this account can't send from (an address since paused or deleted) must be chosen
     *  again. An account without native mailboxes keeps its own. */
    private fun keepOrAskFrom(own: org.kysecurity.mail.mail.OwnAddresses) {
        // Never under a send: what it reads must not turn into the default. [fromChosen] asks again.
        if (sendUnderWay()) return
        if (!fromStillOurs(composeFrom, own)) {
            composeFrom = ""
            fromRequired = true
        }
        if (draftUnchecked && fromIsMasked()) signatureToGo = true
        draftUnchecked = false
    }

    /** Null on failure; the picker then says why and asks again on the next tap. */
    private suspend fun loadOwnAddresses(quiet: Boolean = false): org.kysecurity.mail.mail.OwnAddresses? {
        ownAddresses?.let { return it }
        val app = applicationContext
        val outcome = withContext(Dispatchers.IO) { MailRuntime.graph(app).repository.ownAddresses() }
        if (outcome !is MailOutcome.Success) {
            if (!quiet && !isFinishing && !isDestroyed) {
                Toast.makeText(this, getString(R.string.compose_from_unavailable, outcome.userFacingMessage().orEmpty()), Toast.LENGTH_LONG).show()
            }
            return null
        }
        ownAddresses = outcome.value
        keepOrAskFrom(outcome.value)
        if (!isFinishing && !isDestroyed) renderFrom()
        return outcome.value
    }

    /** The mailbox's addresses, plus the reply's tagged one (`you+tag@`) when it is one of them. */
    private fun pickFrom() {
        if (sendUnderWay()) return
        lifecycleScope.launch {
            val own = loadOwnAddresses()?.addresses ?: return@launch
            if (isFinishing || isDestroyed) return@launch
            val lowered = own.map { it.lowercase() }
            val tagged = composeFrom.takeIf {
                it.isNotBlank() && it.lowercase() !in lowered && plusBase(it.lowercase()) in lowered
            }
            val choices = own + listOfNotNull(tagged)
            // Nothing to pick: the account default is the From, and Send no longer waits.
            if (choices.isEmpty()) {
                fromRequired = false
                renderFrom()
                return@launch
            }
            activeDialog = AlertDialog.Builder(this@ComposeActivity)
                .setTitle(R.string.compose_from_title)
                .setSingleChoiceItems(choices.toTypedArray(), choices.indexOfFirst { it.equals(composeFrom, ignoreCase = true) }) { dialog, which ->
                    dialog.dismiss()
                    useFrom(choices[which])
                }
                .setNegativeButton(android.R.string.cancel, null)
                .create()
                .showSecurely()
        }
    }

    private fun useFrom(address: String) {
        // A send under way reads the From and the text after its checks: neither changes meanwhile.
        if (sendUnderWay()) return
        val wasMasked = fromIsMasked()
        composeFrom = address
        fromRequired = false
        renderFrom()
        signatureToGo = fromIsMasked() && (signatureToGo || !wasMasked)
        dropSignature()
    }

    /** Takes out the signature this app put in. Any other text is the user's to look at. Send waits
     *  for either. */
    private fun dropSignature() {
        if (!signatureToGo || sendUnderWay()) return
        startSend()
        bodyEditor.exportHtml { html ->
            // Blank against the mirror: the editor may not hold the text yet. The next tap asks again.
            if (!isFinishing && !isDestroyed && (html.isNotBlank() || mirroredBodyHtml.isBlank())) {
                val (without, review) = takeSignatureOut(html, insertedSignature, MailSignature.read(this).text)
                if (without != html) {
                    mirroredBodyHtml = without
                    bodyEmpty.value = without.isEmpty()
                    bodyEditor.setHtml(without)
                }
                if (review) askToCheckText() else signatureToGo = false
            }
            stopSend()
        }
    }

    private fun askToCheckText() {
        if (checkTextDialog?.isShowing == true) return
        checkTextDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_from_check_text_title)
            .setMessage(R.string.compose_from_check_text)
            .setCancelable(false)
            .setPositiveButton(android.R.string.ok) { _, _ -> signatureToGo = false }
            .create()
        activeDialog = checkTextDialog
        activeDialog?.showSecurely()
    }

    /** False, with the picker open, while this composition still has to choose its From. [again] runs
     *  once the addresses are loaded, if an opened draft had to wait for them; a failure says why. */
    private fun fromChosen(again: () -> Unit): Boolean {
        if (draftUnchecked && ownAddresses == null) {
            lifecycleScope.launch { if (loadOwnAddresses() != null && !isFinishing && !isDestroyed) again() }
            return false
        }
        ownAddresses?.let(::keepOrAskFrom)
        renderFrom()
        if (!fromPickPending(fromRequired, composeFrom, ownAddresses?.addresses)) {
            // The tap that finds it unsettled settles it; the next one goes on.
            dropSignature()
            return !signatureToGo
        }
        Toast.makeText(this, R.string.compose_from_required, Toast.LENGTH_LONG).show()
        pickFrom()
        return false
    }

    /** Shows Cc and Bcc when asked for or when either holds an address (a reply-all, a restored
     *  draft); the chevron folds them away only while both are empty. */
    private fun renderCcBcc() {
        val holdsAddresses = ccInput.recipientEmails().isNotEmpty() || bccInput.recipientEmails().isNotEmpty()
        val shown = ccBccOpened || holdsAddresses
        ccRows.forEach { it.visibility = if (shown) View.VISIBLE else View.GONE }
        toInput.setExpandToggle(shown = !holdsAddresses, expanded = shown) {
            ccBccOpened = !ccBccOpened
            renderCcBcc()
            if (ccBccOpened) ccInput.requestFocus()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_CC_BCC_OPENED, ccBccOpened)
        outState.putLong(STATE_OPENED_SESSION, openedSession)
        outState.putInt(STATE_OPENED_PID, android.os.Process.myPid())
        openedAccount?.let { outState.putString(STATE_OPENED_ACCOUNT, it) }
    }

    /** Pads for the system bars and the keyboard, so the format bar rides on the keyboard. The top
     *  inset already includes the top bar: it overlays the content, and AppCompat adds its height
     *  to the insets the content receives. The bottom bar steps aside
     *  while the keyboard is up, as Gmail's compose has none; the rail stays. */
    private fun applyComposeInsets(content: View) {
        ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
            val top = insets.getInsets(WindowInsetsCompat.Type.systemBars()).top
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime()).bottom
            view.setPadding(view.paddingLeft, top, view.paddingRight, ime)
            if (bottomNav is BottomNavigationView) bottomNav.visibility = if (ime > 0) View.GONE else View.VISIBLE
            insets
        }
        requestInsets(content)
    }

    /** The session ended (account purge) while this screen was stopped: its composition belonged
     *  to that account, and the purge already reset its cached draft and send. */
    override fun onStartUnlocked() {
        if (!ProcessState.isCurrent(openedSession)) {
            finish()
            return
        }
        // Across process death only the account can tell: another one is paired now. Unpaired is
        // not another account: Reconnect (keep mail) clears the pairing and keeps this composition.
        val expected = openedAccount ?: return
        lifecycleScope.launch {
            val current = pairedAccountKey()
            if (current != null && current != expected && !isFinishing) finish()
        }
    }

    override fun onResume() {
        super.onResume()
        if (redirectedToUnlock) return
        applyThemeToActivity(this)
        applyKyPostTopBar(this, getString(R.string.nav_compose))
        applyPrimaryNavigationTheme(this, bottomNav)
        applyComposeTheme()
        applySendMenuItemTheme()
        applyEditorThemeCss()
        toInput.applyTheme()
        ccInput.applyTheme()
        bccInput.applyTheme()
        // post, not postDelayed: the first mirror has to exist before the first teardown can.
        mainHandler.removeCallbacks(bodyMirror)
        mainHandler.post(bodyMirror)
        // Coming back (e.g. after reconnecting) is a natural moment to retry a failed lookup.
        if (!custodyKnown) resolveCustody()
    }

    /** Couldn't-check is not "no identity": a failed bootstrap keeps custody unknown, so Send stays
     *  blocked, and offers a retry. Only a real answer reaches [applyPgpComposeState]. */
    private fun resolveCustody() {
        if (custodyKnown || custodyJob?.isActive == true) return
        sendOffNotice.visibility = View.GONE
        custodyJob = lifecycleScope.launch {
            val state = pgpController.composeState()
            if (state != null) {
                applyPgpComposeState(state)
            } else {
                applySendAvailability()
                // In place, not a snackbar: it holds until a retry succeeds, so it is a state.
                sendOffNotice.visibility = View.VISIBLE
            }
        }
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        if (redirectedToUnlock) return false
        val item = menu.add(0, MENU_SEND, 0, R.string.compose_send)
        item.setIcon(R.drawable.ic_send)
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS)
        sendMenuItem = item
        scheduleMenuItem = menu.add(0, MENU_SCHEDULE, 1, R.string.compose_schedule)
            .setShowAsActionFlags(MenuItem.SHOW_AS_ACTION_NEVER)
        saveDraftMenuItem = menu.add(0, MENU_SAVE_DRAFT, 2, R.string.compose_save_draft)
            .setShowAsActionFlags(MenuItem.SHOW_AS_ACTION_NEVER)
        applySendMenuItemTheme()
        // The menu is created after the bootstrap may already have answered, so the availability
        // decision has to be re-applied here as well as when the state arrives.
        applySendAvailability()
        return super.onCreateOptionsMenu(menu)
    }

    /** Withdraws Send on an account this app cannot encrypt for. See [applyPgpComposeState]. */
    private fun applySendAvailability() {
        sendMenuItem?.isVisible = !handoffOnlyAccount
        sendMenuItem?.isEnabled = custodyKnown && !handoffOnlyAccount && !handoffBusy && !sendStarting && sending == null && held == null
        // Only where this device holds the key: the fallback copy for Drafts is encrypted here.
        scheduleMenuItem?.isVisible = clientSideAccount && !handoffOnlyAccount
        scheduleMenuItem?.isEnabled = sendMenuItem?.isEnabled == true
        saveDraftMenuItem?.isVisible = draftSaveAllowed()
        saveDraftMenuItem?.isEnabled = sendMenuItem?.isEnabled == true
        applySendMenuItemTheme()
    }

    /** Client custody encrypts its draft here. A server-held key saves through the plaintext
     *  `/api/mail/draft`, as the web app does, so a composition marked to sign or encrypt never
     *  goes that way (owner Q4 A), and nothing does on a hosted server. */
    private fun draftSaveAllowed(): Boolean = !handoffOnlyAccount &&
        (clientSideAccount || (custodyKnown && readableDrafts && !markedToSignOrEncrypt()))

    private fun markedToSignOrEncrypt(): Boolean =
        (signChip.isChecked && signChip.visibility == View.VISIBLE) ||
            (encryptChip.isChecked && encryptChip.visibility == View.VISIBLE)

    /** The one custody gate. Every path to the relay asks it, at the moment it would send, because
     *  custody can resolve while a prompt is open. Hidden chips mean both flags false, so letting a
     *  handoff-only account through is a cleartext send. */
    private fun custodyPermitsSend(): Boolean {
        if (custodyKnown && !handoffOnlyAccount) return true
        val message = if (custodyKnown) R.string.compose_send_needs_webmail else R.string.compose_send_custody_pending
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        applySendAvailability()
        resolveCustody()
        return false
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            MENU_SEND -> {
                sendEmail(named = namedReadable)
                true
            }
            MENU_SCHEDULE -> {
                askWhenToSend()
                true
            }
            MENU_SAVE_DRAFT -> {
                saveDraft()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    /** Enabled Send is the accent; disabled is faint `ink`, so off reads as off at a glance. */
    private fun applySendMenuItemTheme() {
        val item = sendMenuItem ?: return
        val palette = getStoredThemePalette(this)
        val tint = if (item.isEnabled) Color.parseColor(palette.accent) else withAlpha(Color.parseColor(palette.ink), 0.38f)
        item.icon?.mutate()?.setTint(tint)
    }

    private fun openAddressBook() {
        AddressBookSheet { candidate, field ->
            val target = when (field) {
                RecipientField.TO -> toInput
                RecipientField.CC -> ccInput
                RecipientField.BCC -> bccInput
            }
            target.addRecipient(candidate.email, candidate.name)
        }.show(supportFragmentManager, AddressBookSheet.TAG)
    }

    /** One page: [applyThemeToActivity] paints every container `panel`, so clear them back to the
     *  page `bg` and draw only hairlines between rows. The nav and the notice keep their own. */
    private fun applyComposeTheme() {
        val palette = getStoredThemePalette(this)
        rootView.setBackgroundColor(Color.parseColor(palette.bg))
        clearContainerBackgrounds(rootView)
        listOf(boldChip, italicChip, underlineChip, linkChip, attachButton).forEach { applyFormatChipTheme(this, it) }
        listOf(encryptChip, signChip, webmailChip).forEach { applyPillChipTheme(this, it) }
        applyBorderlessFieldTheme(this, subjectField)
        val line = Color.parseColor(palette.line)
        dividers.forEach { it.setBackgroundColor(line) }
        val ink = Color.parseColor(palette.ink)
        findViewById<android.widget.TextView>(R.id.composeSubjectLabel).setTextColor(ink)
        findViewById<android.widget.TextView>(R.id.composeFromLabel).setTextColor(ink)
        fromValue.setTextColor(Color.parseColor(palette.inkStrong))
        (bodyPlaceholder as android.widget.TextView).setTextColor(ink)
        applyWarningNoticeTheme(
            this,
            sendOffNotice,
            findViewById(R.id.composeSendOffIcon),
            findViewById<android.widget.TextView>(R.id.composeSendOffText).apply { text = sendOffText() },
            findViewById(R.id.composeSendOffRetry),
        )
    }

    /** "Send is off" in bold, then why: the state is a word, not just a colour. */
    private fun sendOffText(): CharSequence {
        val word = getString(R.string.compose_send_off)
        return android.text.SpannableStringBuilder(word)
            .apply { setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD), 0, word.length, 0) }
            .append(". ")
            .append(getString(R.string.compose_custody_check_failed))
    }

    private fun clearContainerBackgrounds(view: View) {
        if (view === bottomNav || view === sendOffNotice || view !is android.view.ViewGroup) return
        if (view !== rootView) view.background = null
        for (i in 0 until view.childCount) clearContainerBackgrounds(view.getChildAt(i))
    }

    /** Views only — the rule itself is [org.kysecurity.mail.pgp.pgpComposeStateOf], unit-tested. */
    private fun applyPgpComposeState(state: PgpComposeState) {
        encryptChip.visibility = if (state.canEncrypt) View.VISIBLE else View.GONE
        canSign = state.canSign
        webmailChip.visibility = if (state.handoffToWebmail) View.VISIBLE else View.GONE
        // Unenrolled client-custody: hidden chips send both flags false, a silent cleartext downgrade.
        handoffOnlyAccount = state.handoffToWebmail
        clientSideAccount = state.clientSide
        readableDrafts = state.readableDrafts
        custodyKnown = true
        renderSign()
        applySendAvailability()
        pgpChips.visibility =
            if (state.canEncrypt || state.canSign || state.handoffToWebmail) View.VISIBLE else View.GONE

        encryptChip.setOnCheckedChangeListener { _, checked ->
            if (checked) {
                if (!lockMovesEncrypt) runPreflight()
            } else {
                // Cancels the earlier one: a stale result must never overwrite the newer state. On a
                // hosted server it then says who gets a readable copy.
                hideKeylessWarning()
                if (!lockMovesEncrypt) runPreflight()
                // Sign-only is impossible: the relay accepts multipart/encrypted and rejects multipart/signed.
                // ponytail: lift this once the relay accepts a multipart/signed delivery — needs a
                // server change first.
                if (clientSideAccount) signChip.isChecked = false
            }
            // Visibility only: re-enabling here would offer Send again while an export is pending.
            saveDraftMenuItem?.isVisible = draftSaveAllowed()
        }
        signChip.setOnCheckedChangeListener { _, checked ->
            if (checked && clientSideAccount && !encryptChip.isChecked) encryptChip.isChecked = true
            // Which of a recipient's keys can be used depends on it.
            if (!lockMovesEncrypt) runPreflight()
            saveDraftMenuItem?.isVisible = draftSaveAllowed()
        }
        webmailChip.setOnClickListener { handOffToWebmail() }

        // Last, so a restored draft's toggles go through the listeners above rather than around
        // them: checking Encrypt re-runs the preflight, and the two chips stay coupled.
        pgpChipListenersReady = true
        applyRestoredPgpToggles()
        runPreflight()
    }

    /** Cancels any running preflight first, so a slow earlier check cannot clobber a newer one. */
    private fun runPreflight() {
        val addresses = splitAddresses(
            toInput.commaJoinedRecipients(),
            ccInput.commaJoinedRecipients(),
            bccInput.commaJoinedRecipients(),
        )
        preflightJob?.cancel()
        // What was said about other recipients is never left standing for these.
        namedReadable = emptySet()
        // Not Main.immediate: a lookup that answers at once would finish inside the caller, which may
        // be Send adding a typed address, and before this job is the one the next change cancels.
        preflightJob = lifecycleScope.launch(Dispatchers.Main) {
            val hosted = pgpController.hostedCheck(addresses, signIsOn()).check
            if (hosted != HostedCheck.NotHosted) {
                applyHostedCheck(hosted)
                return@launch
            }
            if (!encryptChip.isChecked) {
                hideKeylessWarning()
                return@launch
            }
            val keyless = pgpController.keylessRecipients(addresses, signIsOn())
            if (keyless.isEmpty()) {
                hideKeylessWarning()
            } else {
                keylessWarning.text =
                    getString(R.string.compose_pgp_no_key_on_file, keyless.joinToString(", "))
                keylessWarning.visibility = View.VISIBLE
            }
        }
    }

    /** Views only; the rule is [hostedSendStep], unit-tested. */
    private fun applyHostedCheck(check: HostedCheck) {
        // Only this answer names anybody, and only while it is on screen.
        namedReadable = emptySet()
        val known = check as? HostedCheck.Known
        // A failed lookup changes nothing here; Send asks again and stops if it can't tell.
        if (known != null) lockEncrypt(known.mustEncrypt.isNotEmpty() && canEncryptHere())
        val text = when {
            check is HostedCheck.NotAddresses -> badAddressText(check.entries)
            known == null -> unknownText(check)
            known.refused.isNotEmpty() -> hostedNoKeyText(known.refused)
            (if (encryptIsOn()) known.readable else known.readableIfPlain).isEmpty() -> null
            encryptLocked -> getString(R.string.compose_hosted_mixed, known.readable.joinToString(", "))
            encryptChip.isChecked -> getString(R.string.compose_pgp_no_key_on_file, known.readable.joinToString(", "))
            else -> {
                namedReadable = known.readableIfPlain.map { it.lowercase() }.toSet()
                listOf(R.string.compose_hosted_readable to known.readable, R.string.compose_hosted_readable_choice to known.withKey)
                    .filter { (_, people) -> people.isNotEmpty() }
                    .joinToString("\n\n") { (text, people) -> getString(text, people.joinToString(", ")) }
            }
        }
        if (text == null) return hideKeylessWarning()
        keylessWarning.text = text
        keylessWarning.visibility = View.VISIBLE
    }

    private fun unknownText(check: HostedCheck): String = when (check) {
        HostedCheck.LookupLimit -> KEY_LOOKUP_LIMIT_MESSAGE
        HostedCheck.TooMany -> getString(R.string.compose_hosted_too_many)
        else -> getString(R.string.compose_hosted_unknown)
    }

    private fun hostedNoKeyText(addresses: List<String>): String =
        getString(R.string.compose_hosted_no_key, addresses.joinToString(", "))

    private fun badAddressText(entries: List<String>): String = entries.joinToString("\n\n") {
        getString(
            when (addressFault(it)) {
                AddressFault.IP_ADDRESS -> R.string.compose_hosted_address_ip
                AddressFault.LETTERS -> R.string.compose_hosted_address_letters
                AddressFault.FORM -> R.string.compose_hosted_address_form
            },
            it,
        )
    }

    private fun canEncryptHere(): Boolean = clientSideAccount && encryptChip.visibility == View.VISIBLE

    private fun lockEncrypt(lock: Boolean) {
        if (lock == encryptLocked) return
        if (lock) encryptBeforeLock = encryptChip.isChecked
        encryptLocked = lock
        encryptChip.isEnabled = !lock
        lockMovesEncrypt = true
        encryptChip.isChecked = lock || encryptBeforeLock
        lockMovesEncrypt = false
    }

    private fun hideKeylessWarning() {
        keylessWarning.visibility = View.GONE
    }

    /** Also sets a min-height: the editor reports document height back as the WebView's height.
     *  No margin and a 16px top pad, matching composeBodyPlaceholder, so the body starts in line
     *  with the header labels. */
    private fun applyEditorThemeCss() {
        val palette = getStoredThemePalette(this)
        val css = """
            html, body {
                min-height: 500px;
            }
            body {
                margin: 0;
                padding: 16px 0;
                background-color: ${palette.bg};
                color: ${palette.inkStrong};
                caret-color: ${palette.accent};
                font-family: sans-serif;
                font-size: 16px;
                line-height: 1.5;
            }
            a { color: ${palette.accent}; }
        """.trimIndent()
        bodyEditor.addCss(css, id = "kypost-compose-theme")
    }

    private fun showCreateLinkDialog() {
        val padding = (16 * resources.displayMetrics.density).toInt()
        val urlField = EditText(this).apply {
            noPersonalizedLearning()
            hint = getString(R.string.compose_link_dialog_url_hint)
        }
        val textField = EditText(this).apply {
            noPersonalizedLearning()
            hint = getString(R.string.compose_link_dialog_text_hint)
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, 0)
            addView(urlField)
            addView(textField)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.compose_link_dialog_title)
            .setView(container)
            .setPositiveButton(R.string.compose_link_dialog_add) { _, _ ->
                val url = urlField.text.toString().trim()
                if (url.isNotBlank()) bodyEditor.createLink(textField.text.toString().trim(), url)
            }
            .setNegativeButton(R.string.cancel, null)
            .create()
            .showSecurely()
    }

    private fun plainTextToHtml(text: String): String {
        if (text.isEmpty()) return ""
        return TextUtils.htmlEncode(text).replace("\n", "<br>")
    }

    /** One [attachmentLock] covers every call: computing the remaining budget, reading the file and
     *  adding it happen as one step, so concurrent picks are checked against each other's bytes. */
    private fun addAttachments(uris: List<Uri>): Job = lifecycleScope.launch {
        attachmentLock.withLock {
            for (uri in uris) {
                if (isFinishing || isDestroyed) return@launch
                addAttachment(uri)
            }
        }
    }

    /** Reads on IO and enforces the 25 MB cap from the declared size, before the bytes are heap. */
    private suspend fun addAttachment(uri: Uri) {
        val resolver = contentResolver
        val budget = MAX_ATTACHMENT_BYTES - attachments.sumOf { it.size.toLong() }

        val picked = withContext(Dispatchers.IO) {
            var name = "attachment"
            var declaredSize = -1L
            if (!isForeignContentUri(uri)) return@withContext PickedAttachment.Unreadable(name)
            runCatching {
                resolver.query(uri, null, null, null, null)?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (nameIdx >= 0 && !cursor.isNull(nameIdx)) name = cursor.getString(nameIdx)
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) declaredSize = cursor.getLong(sizeIdx)
                    }
                }
            }
            // Refuse on the advertised size first, so an oversized file is never opened at all.
            if (declaredSize > budget) return@withContext PickedAttachment.TooLarge(name)

            val bytes = try {
                (openDescriptorForTest?.invoke(uri) ?: resolver.openAssetFileDescriptor(uri, "r"))?.use { afd ->
                    // The provider is foreign, but the file it hands back may still be ours.
                    val path = Os.readlink("/proc/self/fd/${afd.parcelFileDescriptor.fd}")
                    if (isUnderAny(path, appPrivateDirs())) return@withContext PickedAttachment.Unreadable(name)
                    afd.createInputStream().use { readAtMost(it, budget, declaredSize) }
                }
            } catch (e: AttachmentTooLargeException) {
                // The provider under-reported, or omitted, OpenableColumns.SIZE.
                android.util.Log.i(TAG, "Picked attachment exceeded the remaining budget", e)
                return@withContext PickedAttachment.TooLarge(name)
            } catch (e: kotlinx.coroutines.CancellationException) {
                // Inside withContext: rethrow so the broad catch below cannot swallow a cancellation.
                throw e
            } catch (e: Exception) {
                android.util.Log.w(TAG, "Could not read the picked attachment", e)
                return@withContext PickedAttachment.Unreadable(name)
            } ?: return@withContext PickedAttachment.Unreadable(name)

            PickedAttachment.Ready(
                // Decoded bytes, not base64: the encode happens once at the wire boundary rather
                // than being retained for the life of this screen. See [OutgoingAttachment].
                OutgoingAttachment(
                    name = name,
                    mimeType = resolver.getType(uri) ?: "application/octet-stream",
                    bytes = bytes,
                ),
            )
        }

        if (isFinishing || isDestroyed) return
        when (picked) {
            is PickedAttachment.Ready -> {
                attachments.add(picked.attachment)
                renderAttachmentChips()
            }
            is PickedAttachment.TooLarge ->
                Toast.makeText(this, getString(R.string.compose_attachments_too_large), Toast.LENGTH_LONG).show()
            is PickedAttachment.Unreadable ->
                Toast.makeText(this, getString(R.string.compose_attachment_unreadable, picked.name), Toast.LENGTH_SHORT).show()
        }
    }

    /** Attachments come from other apps' providers only, never `file:` or this app's own. */
    private fun isForeignContentUri(uri: Uri): Boolean {
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) return false
        // ContentResolver also accepts `userId@authority`; strip it as it does.
        val authority = uri.authority?.substringAfterLast('@') ?: return false
        // Null is an invisible foreign provider; only this package's own are refused.
        return packageManager.resolveContentProvider(authority, 0)?.packageName != packageName
    }

    private fun appPrivateDirs(): List<String> =
        listOf(applicationInfo.dataDir, applicationInfo.deviceProtectedDataDir)
            .flatMap { listOf(it, File(it).canonicalPath) }
            .distinct()

    /** Outcome of reading one picked document — named rather than a nullable pair so the three
     *  cases stay distinguishable at the call site. */
    private sealed class PickedAttachment {
        data class Ready(val attachment: OutgoingAttachment) : PickedAttachment()
        data class TooLarge(val name: String) : PickedAttachment()
        data class Unreadable(val name: String) : PickedAttachment()
    }

    private fun renderAttachmentChips() {
        attachmentChips.removeAllViews()
        attachmentChips.visibility = if (attachments.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE
        attachments.forEach { attachment ->
            val chip = Chip(this).apply {
                text = attachment.name
                isCloseIconVisible = true
                setOnCloseIconClickListener {
                    attachments.remove(attachment)
                    renderAttachmentChips()
                }
            }
            applyPillChipTheme(this, chip)
            attachmentChips.addView(chip)
        }
    }

    /** Asks the relay first: one older than KyPost-Server #388 ignores sendAt and sends at once. */
    private fun askWhenToSend() {
        if (sendUnderWay() || sendMenuItem?.isEnabled != true) return
        // At this tap: a check can name somebody behind the picker.
        val named = namedReadable
        startSend()
        lifecycleScope.launch {
            val supported = try {
                withContext(Dispatchers.IO) { MailRuntime.graph(this@ComposeActivity).repository.listScheduled() }
            } finally {
                stopSend()
            }
            if (isFinishing || isDestroyed) return@launch
            if (supported !is MailOutcome.Success) {
                supported.userFacingMessage()?.let { Toast.makeText(this@ComposeActivity, it, Toast.LENGTH_LONG).show() }
                return@launch
            }
            // Five minutes' margin: the server needs one, and the unlock prompt comes first.
            pickWhen(this@ComposeActivity, R.string.compose_schedule_title, Duration.ofMinutes(5), Duration.ofDays(365)) {
                sendEmail(sendAt = it, named = named)
            }
        }
    }

    /** Every field, not the first failure only: each valid address still becomes a chip. */
    private fun commitTypedRecipients(): Boolean =
        listOf(toInput, ccInput, bccInput).map { it.commitTypedEmail() }.all { it }

    private fun sendUnderWay(): Boolean = handoffBusy || sending != null || sendStarting || sendJob?.isActive == true

    private fun startSend() {
        sendStarting = true
        applySendAvailability()
    }

    /** The send stopped, or [sendJob] or [sending] has it now. */
    private fun stopSend() {
        sendStarting = false
        if (!isFinishing && !isDestroyed && sendJob?.isActive != true) applySendAvailability()
    }

    /** [named]: who was named before the tap that began this, so it is read before the typed address
     *  becomes a chip, and before any question that follows the tap. No default: each caller says. A
     *  check that starts then, or this send's own, may name more; they wait for the next tap. */
    private fun sendEmail(
        allowEmptySubject: Boolean = false,
        sendAt: Instant? = null,
        named: Set<String>,
        /** Sent before with the user's word on pickup links, which holds for that message only. */
        confirmed: MailDraft? = null,
        /** The user was asked already whether to send again after one without an answer. */
        sendAgain: Boolean = false,
    ) {
        if (sendUnderWay()) return
        if (!custodyPermitsSend()) return
        if (!fromChosen { sendEmail(allowEmptySubject, sendAt, named, confirmed, sendAgain) }) return
        unanswered?.let { if (!sendAgain) return tellUnanswered(it) { sendEmail(allowEmptySubject, sendAt, named, confirmed, sendAgain = true) } }
        if (!commitTypedRecipients()) return
        if (sendAt != null) {
            // Server-held keys get no scheduling: the copy for Drafts must be encrypted here.
            if (!clientSideAccount) return
            if (attachments.sumOf { it.size.toLong() } > MemoryBudget.SCHEDULED_ATTACHMENT_BYTES) {
                Toast.makeText(this, R.string.compose_schedule_too_large, Toast.LENGTH_LONG).show()
                return
            }
        }
        val to = toInput.commaJoinedRecipients()
        val cc = ccInput.commaJoinedRecipients()
        val bcc = bccInput.commaJoinedRecipients()
        val subject = subjectField.text.toString().trim()
        val isBodyEmpty = composeBodyEmpty(bodyEmptyForTest, bodyEmpty.value, mirroredBodyHtml)

        when (sendReadiness(to, subject, isBodyEmpty, allowEmptySubject)) {
            SendReadiness.READY -> Unit
            SendReadiness.INCOMPLETE -> {
                Toast.makeText(this, R.string.compose_fill_all_fields, Toast.LENGTH_SHORT).show()
                return
            }
            SendReadiness.CONFIRM_EMPTY_SUBJECT -> {
                confirmEmptySubject(sendAt, named, sendAgain)
                return
            }
        }

        startSend()
        sendObserverForTest?.invoke()
        // The composition's own session, not the current one: a screen that outlived its account
        // (still STARTED in split screen, say) is refused by ComposeSend instead of sending as the next.
        val session = openedSession

        val asked = listOf(to, cc, bcc)
        lifecycleScope.launch {
            var leaving = false
            try {
                // Null: it stops. The user has been told why, unless the recipients changed meanwhile:
                // the answer is about other people then, and Send stays offered.
                val checked = hostedServerPermitsSend(splitAddresses(to, cc, bcc), named) {
                    asked == listOf(toInput, ccInput, bccInput).map { it.commaJoinedRecipients() }
                } ?: return@launch
                // On a hosted server the message goes to exactly what was looked up.
                val field = { text: String -> if (checked.check == HostedCheck.NotHosted) text else oneFormOf(text) }
                leaving = true
                exportAndSend(session) { html, delayed ->
                    MailDraft(
                        to = field(to), cc = field(cc), bcc = field(bcc), subject = subject, body = html, mode = "html",
                        attachments = attachments.toList(),
                        sign = signIsOn(),
                        encrypt = encryptIsOn(),
                        replyToMessageId = replyTo?.messageId,
                        replyToMailbox = replyTo?.mailbox,
                        sendAt = sendAt,
                        from = composeFrom,
                        // A chosen time is never delayed more.
                        sendDelay = delayed && sendAt == null,
                        account = checked.account,
                    ).let {
                        // Never on for a first attempt, only after the user confirmed the dialog naming
                        // the addresses, and nothing was changed since.
                        it.copy(allowPickupFallback = confirmed?.allowPickupFallback == true && confirmed.isSameMessageAs(it))
                    }
                }
            } finally {
                if (!leaving) stopSend()
            }
        }
    }

    private fun signIsOn(): Boolean = signChip.isChecked && signChip.visibility == View.VISIBLE

    private fun encryptIsOn(): Boolean = encryptChip.isChecked && encryptChip.visibility == View.VISIBLE

    /** A hosted server takes mail to its own addresses only encrypted. Asked for exactly the
     *  recipients of this send; [named] were told before the tap to get a readable copy. The answer
     *  that lets it go, or null once the user has been told why it stops, or in silence when it is
     *  not about the recipients on screen any more ([unchanged]): it must not touch the screen then. */
    private suspend fun hostedServerPermitsSend(
        addresses: List<String>,
        named: Set<String>,
        unchanged: () -> Boolean,
    ): CheckedRecipients? {
        val checked = pgpController.hostedCheck(addresses, signIsOn())
        if (isFinishing || isDestroyed || !unchanged()) return null
        val check = checked.check
        if (check is HostedCheck.Known) {
            // The answer is newer than any preflight still running.
            preflightJob?.cancel()
            applyHostedCheck(check)
        }
        // Read after the answer is applied, which can turn Encrypt on or back off.
        var step = hostedSendStep(check, encryptIsOn(), canEncryptHere(), named)
        if (step == HostedSendStep.ENCRYPT) {
            encryptChip.isChecked = true
            step = hostedSendStep(check, encryptIsOn(), canEncrypt = encryptIsOn(), named)
        }
        mustEncryptHere = (check as? HostedCheck.Known)?.mustEncrypt?.isNotEmpty() == true
        mustStayEncrypted = check != HostedCheck.NotHosted && encryptIsOn()
        when (step) {
            HostedSendStep.GO -> return checked
            HostedSendStep.BAD_ADDRESS -> explainEncryptionRequired(
                getString(R.string.compose_hosted_nothing_sent, badAddressText((check as HostedCheck.NotAddresses).entries)),
                webmailHelps = false,
            )
            // A toast cuts the two longer sentences short.
            HostedSendStep.STOP_UNKNOWN -> if (check == HostedCheck.Unknown) {
                Toast.makeText(this, unknownText(check), Toast.LENGTH_LONG).show()
            } else {
                explainEncryptionRequired(unknownText(check), webmailHelps = false)
            }
            HostedSendStep.NAME_READABLE ->
                Toast.makeText(this, R.string.compose_hosted_readable_stop, Toast.LENGTH_LONG).show()
            HostedSendStep.NO_KEY -> explainEncryptionRequired(
                getString(R.string.compose_hosted_nothing_sent, hostedNoKeyText((check as HostedCheck.Known).refused)),
                webmailHelps = false,
            )
            HostedSendStep.WEBMAIL, HostedSendStep.ENCRYPT ->
                explainEncryptionRequired(getString(R.string.compose_hosted_needs_webmail), webmailHelps = true)
        }
        return null
    }

    /** Nothing was sent, and the composition stays. */
    private fun explainEncryptionRequired(message: String, webmailHelps: Boolean) {
        val dialog = AlertDialog.Builder(this).setTitle(R.string.compose_hosted_title).setMessage(message)
        if (webmailHelps) {
            dialog.setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.compose_pgp_no_key_webmail) { _, _ -> handOffToWebmail() }
        } else {
            dialog.setPositiveButton(android.R.string.ok, null)
        }
        activeDialog = dialog.create()
        activeDialog?.showSecurely()
    }

    /** The server's own refusal, on either send route. */
    private fun explainEncryptionRequired(refused: MailOutcome.EncryptionRequired) {
        applySendAvailability()
        if (refused.noKey.isNotEmpty()) {
            explainEncryptionRequired(
                getString(R.string.compose_hosted_nothing_sent, hostedNoKeyText(refused.noKey)),
                webmailHelps = false,
            )
        } else {
            explainEncryptionRequired(refused.userFacingMessage().orEmpty(), webmailHelps = true)
        }
    }

    /** [sendStarting] holds until the dispatch has taken over. [draft] gets the body and whether the
     *  user's Send delay is on. */
    private fun exportAndSend(session: Long, draft: (html: String, delayed: Boolean) -> MailDraft) {
        bodyEditor.exportHtml { html -> lifecycleScope.launch {
            try {
                // Normally read long before Send.
                val delayed = sendDelay.await() > 0
                // exportHtml's main-looper callback can fire after onDestroy.
                if (isFinishing || isDestroyed) return@launch
                val message = draft(html, delayed)
                val custody = clientSideAccount
                // Before anything is encrypted: after that, the server can't see the files.
                val refusal = withContext(Dispatchers.Default) {
                    pgpController.fileRefusal(splitAddresses(message.to, message.cc, message.bcc), message.attachments.size + filesInText(html))
                }
                if (isFinishing || isDestroyed) return@launch
                if (refusal != null) return@launch explainFileRefusal(refusal)
                // Asked again: custody can resolve, or change, between the tap and here.
                if (!custodyPermitsSend() || clientSideAccount != custody) return@launch
                // Encrypt went off since the hosted check: that check allowed an encrypted message only.
                if (mustStayEncrypted && !message.encrypt) return@launch
                // Or the account turned out to be one this phone can't encrypt for.
                if (mustEncryptHere && !canEncryptHere()) return@launch
                dispatch(message, session)
            } finally {
                stopSend()
            }
        } }
    }

    private fun dispatch(draft: MailDraft, session: Long) {
        sentDraft = draft
        sentSession = session
        // A client-custody account encrypts here, not on the relay; both chips unchecked is deliberate.
        // Held or scheduled, its plain send carries the copy for Drafts, encrypted here.
        when {
            clientSideAccount && (draft.sign || draft.encrypt) -> dispatchClientSend(draft, session)
            draft.sendAt != null || (clientSideAccount && draft.sendDelay) -> dispatchScheduledPlainSend(draft, session)
            else -> dispatchSend(draft, session)
        }
    }

    /** The web app's words. */
    private fun explainFileRefusal(refusal: FileRefusal) {
        val message = when (refusal) {
            FileRefusal.NotYet -> getString(R.string.compose_files_not_yet)
            is FileRefusal.Outside -> refusal.addresses.joinToString(", ").let { outside ->
                if (refusal.granted) getString(R.string.compose_files_outside_granted, outside)
                else getString(R.string.compose_files_outside, outside, BuildConfig.BRAND_DRIVE_NAME)
            }
        }
        // FLAG_SECURE: it names recipients.
        activeDialog = AlertDialog.Builder(this)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .create()
            .showSecurely()
    }

    /** Mail without a subject is legal and sometimes meant; ask rather than refuse. */
    private fun confirmEmptySubject(sendAt: Instant?, named: Set<String>, sendAgain: Boolean) {
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_empty_subject_title)
            .setNegativeButton(R.string.compose_empty_subject_add) { _, _ -> subjectField.requestFocus() }
            .setPositiveButton(R.string.compose_empty_subject_send) { _, _ -> sendEmail(allowEmptySubject = true, sendAt = sendAt, named = named, sendAgain = sendAgain) }
            .showThemed()
    }

    /** Sender built on IO (Keystore), crypto on Default (Bouncy Castle); the prompt hops to Main.
     *  The unlock prompt is bound to this screen, so only the relay call goes to [ComposeSend]. */
    private fun dispatchClientSend(draft: MailDraft, session: Long) {
        if (sendJob?.isActive == true) return
        if (!custodyPermitsSend()) return
        sendMenuItem?.isEnabled = false
        val app = application as KyPostApp
        val relay = ClientEncryptedTransport { message ->
            // On Main, so a teardown cannot fall between the start and its adoption.
            withContext(Dispatchers.Main) {
                ComposeSend.start(app.appScope, draft, session, ComposeSend.Kind.CLIENT_SEND) { _, onCall ->
                    MailRuntime.graph(app).repository.sendClientEncrypted(message.copy(account = draft.account), onCall)
                }.also(::awaitSend)
            }.outcome.await()
        }
        sendJob = lifecycleScope.launch {
            val sender = withContext(Dispatchers.IO) { clientSender(relay, draft.account) }
            val outcome = if (sender == null) {
                null
            } else {
                withContext(Dispatchers.Default) { sender.send(draft, sign = draft.sign, sendAt = draft.sendAt) }
            }
            // The unlock and the crypto can outlive the Activity: LockedActivity.onStart finishes
            // this screen outright if the app lock engages mid-send. Same guard dispatchSend uses.
            if (isFinishing || isDestroyed) return@launch
            when (outcome) {
                null -> {
                    applySendAvailability()
                    Toast.makeText(this@ComposeActivity, R.string.compose_pgp_not_paired, Toast.LENGTH_LONG).show()
                }
                // The relay's answer: awaitSend renders it, here or in the screen a rotation made.
                is ClientSendOutcome.Sent, is ClientSendOutcome.SendFailed -> Unit
                else -> renderClientSendOutcome(outcome)
            }
        }
    }

    /** After a send without an answer, and with [sendAgain] before the next one. */
    private fun tellUnanswered(outcome: MailOutcome.SendUnanswered, sendAgain: (() -> Unit)? = null) {
        unanswered = outcome
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_unanswered_title)
            .setMessage(if (outcome.held) R.string.compose_unanswered_held_body else R.string.compose_unanswered_body)
            .apply {
                if (sendAgain == null) {
                    setPositiveButton(android.R.string.ok, null)
                } else {
                    setNegativeButton(android.R.string.cancel, null)
                    setPositiveButton(R.string.compose_unanswered_again) { _, _ -> sendAgain() }
                }
            }
            .create()
            .showSecurely()
    }

    /** One branch per [ClientSendOutcome]; the rule itself is unit-tested in ClientEncryptedSenderTest. */
    private fun renderClientSendOutcome(outcome: ClientSendOutcome) {
        when (outcome) {
            is ClientSendOutcome.Sent if outcome.heldId != null -> startHeld(outcome.heldId, outcome.scheduledAt)
            is ClientSendOutcome.Sent -> {
                deleteSourceDraft()
                val message = outcome.scheduledAt?.let(::scheduledMessage)
                    ?: outcome.warning.ifBlank { getString(R.string.compose_send_success) }
                val length = if (outcome.warning.isBlank()) Toast.LENGTH_SHORT else Toast.LENGTH_LONG
                Toast.makeText(this, message, length).show()
                sendSucceeded = true
                ComposeDraftCache.clear(System.identityHashCode(this))
                finish()
            }
            // The user dismissed their own prompt. Not an error, and nothing to say — the screen
            // simply goes back to offering Send.
            is ClientSendOutcome.Cancelled -> applySendAvailability()
            is ClientSendOutcome.KeyChanged -> {
                applySendAvailability()
                warnKeyChanged(outcome.addresses)
            }
            is ClientSendOutcome.KeysMissing -> {
                applySendAvailability()
                explainMissingKeys(outcome.addresses)
            }
            is ClientSendOutcome.SendFailed if outcome.outcome is MailOutcome.EncryptionRequired ->
                explainEncryptionRequired(outcome.outcome)
            is ClientSendOutcome.SendFailed if outcome.outcome is MailOutcome.SendUnanswered -> {
                applySendAvailability()
                tellUnanswered(outcome.outcome)
            }
            is ClientSendOutcome.SendFailed if outcome.outcome is MailOutcome.ReplyThreadingRefused -> {
                applySendAvailability()
                confirmUnthreadedSend(outcome.outcome.message)
            }
            else -> {
                applySendAvailability()
                Toast.makeText(this, clientSendMessage(outcome), Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun clientSendMessage(outcome: ClientSendOutcome): String = when (outcome) {
        is ClientSendOutcome.NotEnrolled -> getString(R.string.compose_pgp_not_enrolled)
        is ClientSendOutcome.NoSecureLockScreen -> getString(R.string.compose_pgp_no_lock_screen)
        is ClientSendOutcome.UnsealFailed -> getString(R.string.compose_pgp_unseal_failed, outcome.message)
        is ClientSendOutcome.NotClientProtected -> getString(R.string.compose_pgp_not_client_protected)
        is ClientSendOutcome.NoAccountAddress -> getString(R.string.compose_pgp_no_account_address)
        is ClientSendOutcome.AccountKeyUnconfirmed -> getString(R.string.compose_pgp_key_unconfirmed)
        is ClientSendOutcome.KeyNotTheAccounts -> getString(R.string.compose_pgp_key_not_the_accounts)
        is ClientSendOutcome.TooManyRecipients -> outcome.message
        is ClientSendOutcome.ResolveFailed -> getString(R.string.compose_pgp_resolve_failed, outcome.message)
        is ClientSendOutcome.RecipientKeyRevoked ->
            getString(R.string.compose_pgp_key_revoked, outcome.addresses.joinToString(", "))
        is ClientSendOutcome.EncryptFailed -> getString(R.string.compose_pgp_encrypt_failed, outcome.message)
        is ClientSendOutcome.SendFailed -> outcome.outcome.userFacingMessage().orEmpty()
        else -> getString(R.string.compose_pgp_encrypt_failed, "")
    }

    /** Never merged into the missing-key case: rotation and interception look identical. */
    private fun warnKeyChanged(addresses: List<String>) {
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_pgp_key_changed_title)
            .setMessage(getString(R.string.compose_pgp_key_changed_body, addresses.joinToString(", ")))
            .setPositiveButton(android.R.string.ok, null)
            // FLAG_SECURE on the dialog's own window: the Activity's flag does not cover a separate window.
            .create()
            .showSecurely()
    }

    /** No pickup fallback here: the server-side one stores plaintext, which this exists to prevent. */
    private fun explainMissingKeys(addresses: List<String>) {
        if (encryptLocked) {
            val mixed = getString(R.string.compose_hosted_mixed, addresses.joinToString(", "))
            return explainEncryptionRequired(getString(R.string.compose_hosted_nothing_sent, mixed), webmailHelps = true)
        }
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_pgp_no_key_title)
            .setMessage(getString(R.string.compose_pgp_no_key_body, addresses.joinToString(", ")))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compose_pgp_no_key_webmail) { _, _ -> handOffToWebmail() }
            .create()
            .showSecurely()
    }

    /** Null when the device is not paired as [account] or bootstrap never answered, so no From is known. */
    private suspend fun clientSender(transport: ClientEncryptedTransport, account: MailAccount?): ClientEncryptedSender? {
        val pairing = (pairingForTest ?: { PushRuntime.graph(this).repository.pairingForAuthenticatedCall() })() ?: return null
        if (pairing.mailAccount() != account) return null
        clientSenderForTest?.let { return it(transport) }
        val deviceId = pairing.deviceId ?: return null
        val deviceSecret = pairing.deviceSecret ?: return null
        // The chosen From goes on every delivery; the relay checks it is one of this account's.
        val address = composeFrom.ifBlank { pgpController.accountAddress() }
        if (address.isBlank()) return null
        val resolveClient = RecipientResolveClient(callFactory = pinnedPairingCallFactory(this))
        return ClientEncryptedSender(
            opener = AndroidVaultOpener(this),
            resolver = { question -> resolveClient.resolve(pairing.serverUrl, deviceId, deviceSecret, question) },
            // Load-bearing: without it the outgoing key is only whatever the relay says it is.
            localKeys = RoomLocalSignerKeys(applicationContext),
            transport = transport,
            accountAddress = address,
            accountKeys = pgpController::accountKeys,
        )
    }

    private suspend fun draftSaver() = ClientEncryptedDraftSaver(
        opener = handoffOpener,
        accountAddress = composeFrom.ifBlank { pgpController.accountAddress() },
        accountKeys = pgpController::accountKeys,
        sign = !fromIsMasked(),
    ) { encrypted ->
        // The composition's own session, as for a send: after a change of account nothing is saved.
        val app = application as KyPostApp
        ComposeSend.callOnce(app.appScope, openedSession) { onCall ->
            MailRuntime.graph(app).repository.saveClientEncryptedDraft(encrypted, onCall)
        }
    }

    /** Shared by the first attempt and the confirmed re-send, so the re-send cannot drift. */
    private fun dispatchSend(draft: MailDraft, session: Long) {
        // The pickup-fallback re-send arrives here without passing sendEmail.
        if (!custodyPermitsSend()) return
        // One /api/mail/send at a time: a double tap on a re-send dialog would otherwise send twice.
        // [sending] is set before this returns, so a second tap in the same main-loop turn sees it.
        if (sending != null) return
        val app = application as KyPostApp
        // The graph lookup inside: building it opens the database, which is not main-thread work.
        awaitSend(
            ComposeSend.start(app.appScope, draft, session) { d, onCall ->
                MailRuntime.graph(app).repository.send(d, d.account, onCall)
            },
        )
    }

    /** A plain scheduled or held send from a client-custody account: the relay sends the
     *  plaintext, as it would now, but the copy it returns to Drafts is encrypted here first. */
    private fun dispatchScheduledPlainSend(draft: MailDraft, session: Long) {
        if (sendJob?.isActive == true) return
        sendMenuItem?.isEnabled = false
        sendJob = lifecycleScope.launch {
            val saver = draftSaver()
            val result = saver.encrypt(draft, OffsetDateTime.now(ZoneOffset.UTC))
            if (isFinishing || isDestroyed) return@launch
            when (result) {
                is DraftEncryption.Ok -> dispatchSend(draft.copy(pgpDraft = result.draft.pgpDraft), session)
                is DraftEncryption.Refused -> {
                    applySendAvailability()
                    draftRefusalMessage(result.outcome)?.let { Toast.makeText(this@ComposeActivity, it, Toast.LENGTH_LONG).show() }
                }
            }
        }
    }

    /** Null for the user's own cancel, which needs no message. */
    private fun draftRefusalMessage(outcome: DraftSaveOutcome): String? = when (outcome) {
        DraftSaveOutcome.Cancelled -> null
        DraftSaveOutcome.NotEnrolled -> getString(R.string.compose_pgp_not_enrolled)
        DraftSaveOutcome.NoSecureLockScreen -> getString(R.string.compose_pgp_no_lock_screen)
        DraftSaveOutcome.NoAccountAddress -> getString(R.string.compose_pgp_no_account_address)
        DraftSaveOutcome.NoRecipient -> getString(R.string.compose_handoff_needs_recipient)
        DraftSaveOutcome.UnsealFailed -> getString(R.string.compose_pgp_unseal_failed, "")
        DraftSaveOutcome.AccountKeyUnconfirmed -> getString(R.string.compose_pgp_key_unconfirmed)
        DraftSaveOutcome.KeyNotTheAccounts -> getString(R.string.compose_pgp_key_not_the_accounts)
        is DraftSaveOutcome.SaveFailed -> outcome.outcome.userFacingMessage()
        else -> getString(R.string.compose_pgp_encrypt_failed, "")
    }

    /** Saves to Drafts and leaves the screen: encrypted here to the account's own key on client
     *  custody, as plaintext through the relay on a server-held key. */
    private fun saveDraft() {
        if (sendUnderWay() || sendMenuItem?.isEnabled != true) return
        if (!custodyPermitsSend() || !draftSaveAllowed()) return
        // As on the web: a draft is saved with the From it will send from, never a stand-in.
        if (!fromChosen(::saveDraft)) return
        // `/api/mail/draft` stores no From: such a draft would reopen as the primary address.
        if (!clientSideAccount && composeFrom.isNotBlank() && ownAddresses == null) {
            // Not loaded yet, or the quiet load failed: load, then ask again; a failure says why.
            lifecycleScope.launch { if (loadOwnAddresses() != null && !isFinishing && !isDestroyed) saveDraft() }
            return
        }
        if (!clientSideAccount && !plainDraftKeepsFrom(composeFrom, ownAddresses?.addresses)) {
            Toast.makeText(this, R.string.compose_from_not_kept_in_draft, Toast.LENGTH_LONG).show()
            return
        }
        if (!commitTypedRecipients()) return
        // As a send does: nothing else sends, saves or hands off until the save has taken over.
        startSend()
        val session = openedSession
        bodyEditor.exportHtml { html ->
            startDraftSave(html, session)
            stopSend()
        }
    }

    private fun startDraftSave(html: String, session: Long) {
        if (isFinishing || isDestroyed) return
        // Asked again, as sendEmail does: custody or the toggles can change before this callback.
        if (!custodyPermitsSend() || !draftSaveAllowed()) return
        val draft = MailDraft(
            to = toInput.commaJoinedRecipients(), cc = ccInput.commaJoinedRecipients(),
            bcc = bccInput.commaJoinedRecipients(), subject = subjectField.text.toString().trim(),
            body = html, mode = "html", attachments = attachments.toList(),
        )
        val app = application as KyPostApp
        if (!clientSideAccount) {
            awaitSend(
                ComposeSend.start(app.appScope, draft, session, ComposeSend.Kind.DRAFT_SAVE) { d, onCall ->
                    MailRuntime.graph(app).repository.saveDraft(d, onCall)
                },
            )
            return
        }
        sendJob = lifecycleScope.launch {
            val saver = draftSaver()
            // The unlock prompt is bound to this screen; the relay call outlives it, as a send does.
            when (val result = saver.encrypt(draft, OffsetDateTime.now(ZoneOffset.UTC))) {
                is DraftEncryption.Ok -> awaitSend(
                    ComposeSend.start(app.appScope, draft, session, ComposeSend.Kind.DRAFT_SAVE) { _, onCall ->
                        MailRuntime.graph(app).repository.saveClientEncryptedDraft(result.draft, onCall)
                    },
                )
                is DraftEncryption.Refused -> if (!isFinishing && !isDestroyed) renderDraftSaveOutcome(result.outcome)
            }
        }
    }

    private fun renderDraftSaveOutcome(outcome: DraftSaveOutcome) {
        if (outcome == DraftSaveOutcome.Saved) {
            deleteSourceDraft()
            sendSucceeded = true
            ComposeDraftCache.clear(System.identityHashCode(this))
            Toast.makeText(this, R.string.compose_draft_saved, Toast.LENGTH_SHORT).show()
            finish()
        } else {
            applySendAvailability()
            draftRefusalMessage(outcome)?.let { Toast.makeText(this, it, Toast.LENGTH_LONG).show() }
        }
    }

    /** Only once the replacement is saved, sent or scheduled. The relay cannot replace a draft, so
     *  this is the second half of an edit; if it fails the user has two copies, never none. */
    private fun deleteSourceDraft() {
        val source = sourceDraft ?: return
        sourceDraft = null
        val app = applicationContext
        // The composition's session: a reset before the task runs refuses it.
        val session = openedSession
        MailBackgroundExecutor.submitReporting(this, getString(R.string.compose_old_draft_delete)) {
            val repository = MailRuntime.graph(app).repository
            repository.delete(repository.beginRemoval(source.messageId, source.mailbox, session))
        }
    }

    /** The relay holds the message until the delay ends. Measured from now with the delay this
     *  screen read, not the server's clock; the server's time only stands in when it is unknown. */
    private fun startHeld(id: String, releaseAt: Instant?) {
        deleteSourceDraft()
        val seconds = knownSendDelay.takeIf { it > 0 }?.toLong()
            ?: releaseAt?.let { Duration.between(Instant.now(), it).seconds }?.coerceIn(1, MAX_SEND_DELAY_SECONDS.toLong())
            ?: MAX_SEND_DELAY_SECONDS.toLong()
        val hold = ComposeSend.Held(id, SystemClock.elapsedRealtime() + seconds * 1000)
        ComposeSend.hold(hold)
        resumeHeld(hold)
    }

    private fun resumeHeld(hold: ComposeSend.Held) {
        held = hold
        applySendAvailability()
        renderHeld()
    }

    /** "Sending in Ns · Cancel sending", ticking each second; at release the screen closes as sent. */
    private fun renderHeld() {
        mainHandler.removeCallbacks(heldTick)
        val hold = held ?: return
        if (isFinishing || isDestroyed) return
        val left = hold.releaseAtElapsedMs - SystemClock.elapsedRealtime()
        if (left <= 0 && !cancelingHeld) return released(hold)
        val text = if (cancelingHeld) getString(R.string.compose_canceling_sending)
        else getString(R.string.compose_sending_in, ((left + 999) / 1000).toInt())
        val bar = heldBar?.takeIf { it.isShown || it.isShownOrQueued }
            ?: com.google.android.material.snackbar.Snackbar.make(rootView, text, com.google.android.material.snackbar.Snackbar.LENGTH_INDEFINITE)
                .also { applySnackbarTheme(this, it) }
                .also { heldBar = it }
        bar.setText(text)
        bar.setAction(if (cancelingHeld) null else getString(R.string.compose_cancel_sending)) { cancelHeld() }
        if (!bar.isShownOrQueued) bar.show()
        if (!cancelingHeld) mainHandler.postDelayed(heldTick, ((left - 1) % 1000) + 1)
    }

    private fun released(hold: ComposeSend.Held) {
        ComposeSend.clearHold(hold)
        held = null
        heldBar?.dismiss()
        Toast.makeText(this, R.string.compose_send_success, Toast.LENGTH_SHORT).show()
        finishSent()
    }

    /** Back while held: the message goes at release as it would have; Compose closes now. */
    private fun leaveHeld() {
        held?.let(ComposeSend::clearHold)
        held = null
        mainHandler.removeCallbacks(heldTick)
        finishSent()
    }

    private fun finishSent() {
        sendSucceeded = true
        ComposeDraftCache.clear(System.identityHashCode(this))
        finish()
    }

    /** Returns the message to Drafts on the server and leaves this composition as it was, to edit
     *  and send again. Too late (409, release started) means it went. */
    private fun cancelHeld() {
        val hold = held ?: return
        if (cancelingHeld) return
        cancelingHeld = true
        // The tapped bar is dismissing itself; "Canceling sending…" gets a fresh one.
        heldBar = null
        renderHeld()
        val app = applicationContext
        // ponytail: screen-scoped; a rotation mid-request resumes the countdown without its answer.
        // Upgrade path: run the cancel in ComposeSend beside the hold it ends.
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) { MailRuntime.graph(app).repository.cancelScheduled(hold.id) }
            cancelingHeld = false
            if (isFinishing || isDestroyed || held != hold) return@launch
            when {
                outcome is MailOutcome.Success -> {
                    ComposeSend.clearHold(hold)
                    held = null
                    heldBar?.dismiss()
                    applySendAvailability()
                    val message = if (outcome.value.isBlank()) R.string.compose_sending_canceled else R.string.compose_sending_canceled_later
                    Toast.makeText(this@ComposeActivity, message, Toast.LENGTH_LONG).show()
                }
                outcome is MailOutcome.BadRequest && outcome.message == SCHEDULED_CLAIMED_MESSAGE -> {
                    ComposeSend.clearHold(hold)
                    held = null
                    heldBar?.dismiss()
                    Toast.makeText(this@ComposeActivity, R.string.compose_already_sent, Toast.LENGTH_LONG).show()
                    finishSent()
                }
                else -> {
                    val reason = outcome.userFacingMessage().orEmpty()
                    Toast.makeText(this@ComposeActivity, getString(R.string.compose_cancel_sending_failed, reason), Toast.LENGTH_LONG).show()
                    renderHeld()
                }
            }
        }
    }

    private fun scheduledMessage(at: Instant): String = getString(R.string.compose_scheduled_for, formatWhen(at))

    /** Renders [sending], whether this screen started it or the one a rotation replaced did. */
    private fun awaitSend(sending: ComposeSend.InFlight<*>) {
        this.sending = sending
        sentDraft = sending.draft
        sentSession = sending.session
        sendMenuItem?.isEnabled = false
        lifecycleScope.launch {
            sending.outcome.join()
            ComposeSend.clear(sending)
            this@ComposeActivity.sending = null
            // An AlertDialog on a finishing Activity throws.
            if (isFinishing || isDestroyed) return@launch
            // Cancelled by a session reset: there is no result to show.
            if (sending.outcome.isCancelled) {
                applySendAvailability()
                return@launch
            }
            val outcome = sending.outcome.await()
            when (sending.kind) {
                ComposeSend.Kind.SEND -> renderSendOutcome(outcome)
                ComposeSend.Kind.CLIENT_SEND -> renderClientSendOutcome(clientSendOutcome(outcome))
                ComposeSend.Kind.DRAFT_SAVE -> renderDraftSaveOutcome(
                    if (outcome is MailOutcome.Success) DraftSaveOutcome.Saved else DraftSaveOutcome.SaveFailed(outcome),
                )
            }
        }
    }

    private fun renderSendOutcome(outcome: MailOutcome<*>) {
        when (outcome) {
            is MailOutcome.Success if (outcome.value as MailSendOutcome).heldId != null -> {
                val sent = outcome.value as MailSendOutcome
                startHeld(requireNotNull(sent.heldId), sent.scheduledAt)
            }
            is MailOutcome.Success -> {
                val sent = outcome.value as MailSendOutcome
                val warning = sent.warning
                // The send already succeeded: surface the warning as a notice, never as a failure or a retry.
                deleteSourceDraft()
                val message = sent.scheduledAt?.let(::scheduledMessage)
                    ?: warning.ifBlank { getString(R.string.compose_send_success) }
                val length = if (warning.isBlank()) Toast.LENGTH_SHORT else Toast.LENGTH_LONG
                Toast.makeText(this, message, length).show()
                sendSucceeded = true
                ComposeDraftCache.clear(System.identityHashCode(this))
                finish()
            }
            is MailOutcome.SendUnanswered -> {
                applySendAvailability()
                tellUnanswered(outcome)
            }
            is MailOutcome.PickupFallbackNeeded -> {
                applySendAvailability()
                confirmPickupFallback(outcome.keylessRecipients)
            }
            is MailOutcome.EncryptionRequired -> explainEncryptionRequired(outcome)
            is MailOutcome.ClientSideNeeded -> {
                applySendAvailability()
                handOffToWebmail()
            }
            is MailOutcome.ReplyThreadingRefused -> {
                applySendAvailability()
                confirmUnthreadedSend(outcome.message)
            }
            else -> {
                applySendAvailability()
                Toast.makeText(this, outcome.userFacingMessage(), Toast.LENGTH_LONG).show()
            }
        }
    }

    /** Nothing was delivered when this fires - the relay refuses before any SMTP. */
    private fun confirmPickupFallback(keylessRecipients: List<String>) {
        val draft = sentDraft ?: return
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_pickup_dialog_title)
            .setMessage(getString(R.string.compose_pickup_dialog_body, keylessRecipients.joinToString(", ")))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compose_pickup_dialog_confirm) { _, _ ->
                sendMenuItem?.isEnabled = false
                // The same draft, one flag flipped. Not rebuilt: no re-export of the editor HTML,
                // no re-encoded attachments, no second preflight.
                dispatchSend(draft.copy(allowPickupFallback = true), sentSession)
            }
            // FLAG_SECURE: this dialog names recipients and gates storing plaintext on the server.
            .create()
            .showSecurely()
    }

    /** Nothing was sent: the relay refuses a reply it cannot thread before any delivery. Re-sending
     *  is the user's call, never automatic, and only ever follows this refusal (not a timeout). */
    private fun confirmUnthreadedSend(reason: String) {
        val draft = sentDraft ?: return
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_unthreaded_title)
            .setMessage(getString(R.string.compose_unthreaded_body, reason))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compose_unthreaded_confirm) { _, _ ->
                replyTo = null
                // As a send of its own: the recipients are looked up again, and the same rule decides.
                sendEmail(
                    allowEmptySubject = true,
                    sendAt = draft.sendAt,
                    named = namedReadable,
                    confirmed = draft,
                    // That send had an answer: nothing went out.
                    sendAgain = true,
                )
            }
            .create()
            .showSecurely()
    }

    /** Resolve custody and the target before asking consent or exporting composition content. */
    private fun handOffToWebmail() {
        if (sendUnderWay()) return
        // The handoff saves a draft, which must carry the chosen From like any other.
        if (!fromChosen(::handOffToWebmail)) return
        handoffBusy = true
        handoffAttempt++
        webmailChip.isEnabled = false
        sendMenuItem?.isEnabled = false
        handoffJob = lifecycleScope.launch {
            val serverUrl = withContext(Dispatchers.IO) {
                PushRuntime.graph(this@ComposeActivity).repository.pairingForAuthenticatedCall()?.serverUrl
            }
            val url = serverUrl?.let { webmailDraftsUrl(it) }
            if (isFinishing || isDestroyed) return@launch
            if (serverUrl == null || url == null) {
                finishHandoffAttempt()
                Toast.makeText(this@ComposeActivity, R.string.compose_handoff_no_webmail, Toast.LENGTH_LONG).show()
                return@launch
            }
            val mode = pgpController.draftHandoffMode()
            if (isFinishing || isDestroyed) return@launch
            if (mode == DraftHandoffMode.REFUSE) {
                finishHandoffAttempt()
                Toast.makeText(this@ComposeActivity, R.string.compose_handoff_refused, Toast.LENGTH_LONG).show()
            } else {
                confirmHandoff(serverUrl, url, mode)
            }
        }
    }

    private fun confirmHandoff(serverUrl: String, url: String, mode: DraftHandoffMode) {
        var accepted = false
        activeDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_handoff_dialog_title)
            .setMessage(if (mode == DraftHandoffMode.ENCRYPT_AND_SAVE) R.string.compose_handoff_encrypted_body else R.string.compose_handoff_dialog_body)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compose_handoff_dialog_confirm) { _, _ ->
                accepted = true
                if (mode == DraftHandoffMode.ENCRYPT_AND_SAVE) saveEncryptedHandoff(serverUrl, url)
                else {
                    finishHandoffAttempt()
                    if (!openWebmail(this, serverUrl, url)) {
                        Toast.makeText(this, R.string.compose_handoff_no_handler, Toast.LENGTH_LONG).show()
                    }
                }
            }
            .setOnDismissListener { if (!accepted) finishHandoffAttempt() }
            .create().showSecurely()
    }

    private fun saveEncryptedHandoff(serverUrl: String, url: String) {
        // A modal keeps edits from being lost while the captured draft is saved. The system
        // unlock prompt has its own window; cancellation leaves all composer fields in place.
        activeDialog = AlertDialog.Builder(this)
            .setMessage(R.string.compose_handoff_saving)
            .setNegativeButton(android.R.string.cancel) { _, _ ->
                handoffJob?.cancel()
                handoffOpener.cancel()
                finishHandoffAttempt()
            }
            .setCancelable(false)
            .create().showSecurely()
        val to = toInput.commaJoinedRecipients()
        val cc = ccInput.commaJoinedRecipients()
        val bcc = bccInput.commaJoinedRecipients()
        val subject = subjectField.text.toString()
        val parts = attachments.toList()
        val attempt = handoffAttempt
        bodyEditor.exportHtml { html ->
            if (isFinishing || isDestroyed || !handoffBusy || attempt != handoffAttempt) return@exportHtml
            handoffJob = lifecycleScope.launch {
                // Re-probe after consent: a removed enrollment must never turn into a plaintext save.
                if (pgpController.draftHandoffMode() != DraftHandoffMode.ENCRYPT_AND_SAVE) {
                    completeDraftHandoff(DraftSaveOutcome.NotEnrolled) { false }
                    return@launch
                }
                val saver = draftSaver()
                val result = saver.save(MailDraft(to, cc, bcc, subject, html, "html", parts))
                if (isFinishing || isDestroyed) return@launch
                completeDraftHandoff(result) { openWebmail(this@ComposeActivity, serverUrl, url) }
            }
        }
    }

    private fun finishHandoffAttempt() {
        handoffBusy = false
        handoffAttempt++
        webmailChip.isEnabled = true
        applySendAvailability()
    }

    /** Kept internal so device tests exercise the real failure/browser/cache behavior. */
    internal fun completeDraftHandoff(outcome: DraftSaveOutcome, openTarget: () -> Boolean) {
        activeDialog?.dismiss()
        activeDialog = null
        finishHandoffAttempt()
        if (outcome == DraftSaveOutcome.Saved) {
            // ponytail: keep the local copy until the relay supports verified ciphertext readback;
            // an ordinary acknowledgement cannot justify automatic discard.
            if (!openTarget()) Toast.makeText(this, R.string.compose_handoff_no_handler, Toast.LENGTH_LONG).show()
        } else if (outcome != DraftSaveOutcome.Cancelled) {
            val message = when (outcome) {
                DraftSaveOutcome.NoRecipient -> getString(R.string.compose_handoff_needs_recipient)
                is DraftSaveOutcome.SaveFailed -> outcome.outcome.userFacingMessage().orEmpty()
                DraftSaveOutcome.AccountKeyUnconfirmed, DraftSaveOutcome.KeyNotTheAccounts -> draftRefusalMessage(outcome)
                else -> getString(R.string.compose_handoff_save_failed)
            }
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        }
    }

    /** `onStop`, not `onDestroy`: [bodyEditor]'s HTML export is async and needs a live WebView. */
    override fun onStop() {
        super.onStop()
        mainHandler.removeCallbacks(bodyMirror)
        // onCreate bailed before assigning any view: there is no composition to stash, and
        // touching the lateinit fields below would throw.
        if (redirectedToUnlock) return
        if (isFinishing) {
            mirroredBodyHtml = ""
            ComposeDraftCache.clear(System.identityHashCode(this))
            return
        }
        if (sendSucceeded) return
        val snapshot = currentDraft(mirroredBodyHtml)
        // Synchronously, from the mirror: everything after this line is best effort.
        ComposeDraftCache.save(snapshot, System.identityHashCode(this))
        // The upgrade to the very last keystrokes, when the export still lands in time. Still
        // guarded: once destroyed, the replacement Activity has already taken the draft, and
        // re-saving would put a stale copy back for whoever opens Compose next.
        bodyEditor.exportHtml { html ->
            if (isDestroyed) return@exportHtml
            ComposeDraftCache.save(snapshot.withBody(html), System.identityHashCode(this))
        }
    }

    /** Encrypt and Sign as this composition has them. While a restored draft's own wait for the account's
     *  custody, the chips still show their default, not what was chosen. */
    private fun pgpToggles(): Pair<Boolean, Boolean> =
        restoredPgpToggles ?: ((if (encryptLocked) encryptBeforeLock else encryptChip.isChecked) to signChip.isChecked)

    private fun currentDraft(bodyHtml: String): CachedDraft = CachedDraft(
        // Typed-but-unchipped addresses too, or a lock or rotation drops them.
        to = joinRecipients(toInput.commaJoinedRecipients(), toInput.typedAddress()),
        cc = joinRecipients(ccInput.commaJoinedRecipients(), ccInput.typedAddress()),
        bcc = joinRecipients(bccInput.commaJoinedRecipients(), bccInput.typedAddress()),
        subject = subjectField.text.toString(),
        bodyHtml = bodyHtml,
        attachments = attachments.toList(),
        encrypt = pgpToggles().first,
        sign = pgpToggles().second,
        replyTo = replyTo,
        sourceDraft = sourceDraft,
        from = composeFrom,
        fromRequired = fromRequired && composeFrom.isBlank(),
        fromMasked = fromIsMasked(),
        signature = insertedSignature,
        signatureToGo = signatureToGo,
        draftUnchecked = draftUnchecked,
        unanswered = unanswered,
    ).withBody(bodyHtml)

    /** An untouched blank composition is no draft, however much signature it carries. */
    private fun CachedDraft.withBody(html: String): CachedDraft {
        val rest = copy(bodyHtml = "")
        val signature = openedSignature
        return if (signature != null && !rest.hasContent() && isUntouchedSignatureBody(html, signature)) rest else copy(bodyHtml = html)
    }

    /** Back on a finishing Activity drops the draft in [onStop]; typed mail must not go in silence.
     *  The mirror decides first, as in [onStop]: the async export only upgrades a blank mirror, and
     *  an export that never lands prompts rather than finishes. A needless prompt costs one tap; a
     *  wrong finish costs the message. */
    private fun confirmDiscard() {
        if (discardPending || discardDialog?.isShowing == true) return
        if (currentDraft(mirroredBodyHtml).hasContent()) {
            showDiscardPrompt()
            return
        }
        discardPending = true
        mainHandler.postDelayed(discardFallback, DISCARD_EXPORT_TIMEOUT_MS)
        bodyEditor.exportHtml { html ->
            mainHandler.removeCallbacks(discardFallback)
            if (!discardPending) return@exportHtml
            discardPending = false
            if (isFinishing || isDestroyed) return@exportHtml
            if (currentDraft(html.ifBlank { mirroredBodyHtml }).hasContent()) showDiscardPrompt() else finish()
        }
    }

    private val discardFallback = Runnable {
        if (!discardPending) return@Runnable
        discardPending = false
        if (!isFinishing && !isDestroyed) showDiscardPrompt()
    }

    private fun showDiscardPrompt() {
        discardPromptCount++
        discardDialog = AlertDialog.Builder(this)
            .setTitle(R.string.compose_discard_title)
            .setMessage(R.string.compose_discard_body)
            .setNegativeButton(R.string.compose_discard_keep, null)
            .setPositiveButton(R.string.compose_discard_confirm) { _, _ -> finish() }
            // Exactly when the Save draft menu item is offered; it finishes the screen only once saved.
            .apply {
                if (saveDraftMenuItem?.let { it.isVisible && it.isEnabled } == true) {
                    setNeutralButton(R.string.compose_save_draft) { _, _ -> saveDraft() }
                }
            }
            .create().showSecurely()
    }

    override fun onDestroy() {
        if (handoffBusy) handoffOpener.cancel()
        mainHandler.removeCallbacks(heldTick)
        super.onDestroy()
        ComposeDraftCache.closed(System.identityHashCode(this))
        // Both hold message plaintext, and neither is reachable from InMemoryPlaintext.clearAll().
        // Whatever the cache needed is already in it by now — onStop saved synchronously.
        mirroredBodyHtml = ""
        restoredDraftForTest = null
        // Dismiss rather than leave a shown AlertDialog referencing a destroyed Activity's window.
        activeDialog?.dismiss()
        discardDialog?.dismiss()
        mainHandler.removeCallbacks(discardFallback)
    }

    companion object {
        /** Null in production. Replaces the bootstrap-backed controller for the next launch. */
        @androidx.annotation.VisibleForTesting
        @Volatile
        internal var pgpControllerForTest: ComposePgpController? = null

        /** The pairing an encrypted send reads, for a test that has none on the device. */
        @androidx.annotation.VisibleForTesting
        @Volatile
        internal var pairingForTest: (() -> org.kysecurity.mail.push.PairingData?)? = null

        /** Encrypts and sends for a test that has no key in the vault. */
        @androidx.annotation.VisibleForTesting
        @Volatile
        internal var clientSenderForTest: ((ClientEncryptedTransport) -> ClientEncryptedSender)? = null

        /** Null in production. Stands in for a provider's `openAssetFileDescriptor`; null falls through. */
        @androidx.annotation.VisibleForTesting
        @Volatile
        internal var openDescriptorForTest: ((Uri) -> android.content.res.AssetFileDescriptor?)? = null

        private const val STATE_CC_BCC_OPENED = "compose_cc_bcc_opened"
        private const val STATE_OPENED_SESSION = "compose_opened_session"
        private const val STATE_OPENED_PID = "compose_opened_pid"
        private const val STATE_OPENED_ACCOUNT = "compose_opened_account"

        const val EXTRA_TO = "compose_to"
        const val EXTRA_SUBJECT = "compose_subject"
        const val EXTRA_BODY = "compose_body"

        /** A ready-made HTML quote, for Reply/Forward of an HTML message. Kept separate from
         *  [EXTRA_BODY] because that one is plain text and gets html-escaped on the way in. */
        const val EXTRA_BODY_HTML = "compose_body_html"

        /** Non-exported alias in the manifest; the EXTRA_* above are read only through it. */
        private const val INTERNAL_COMPOSE = "org.kysecurity.mail.InternalComposeActivity"

        fun internalIntent(context: android.content.Context): Intent =
            Intent().setClassName(context, INTERNAL_COMPOSE)

        /** A [ReplyThreadHandoff] token, never the message id itself. */
        const val EXTRA_REPLY_TOKEN = "compose_reply_token"
        /** A [ComposeKind] name; decides whether the device signature goes in. */
        const val EXTRA_KIND = "compose_kind"
        /** In-app only, like the source draft: see [ComposePrefill.from]. */
        const val EXTRA_FROM = "compose_from"
        const val EXTRA_FROM_REQUIRED = "compose_from_required"
        const val EXTRA_FROM_MASKED = "compose_from_masked"
        const val EXTRA_CC = "compose_cc"
        const val EXTRA_BCC = "compose_bcc"
        const val EXTRA_SOURCE_DRAFT_ID = "compose_source_draft_id"
        const val EXTRA_SOURCE_DRAFT_FOLDER = "compose_source_draft_folder"
        const val EXTRA_SOURCE_DRAFT_ATTACHMENTS = "compose_source_draft_attachments"

        private const val TAG = "ComposeActivity"

        /** The mirror's cadence, and so the ceiling on how much typing a sudden teardown costs. */
        private const val BODY_MIRROR_INTERVAL_MS = 2_000L

        /** How long a back press waits for the editor's export before it prompts regardless. */
        private const val DISCARD_EXPORT_TIMEOUT_MS = 1_000L

        /** Mirror of the backend maxMailAttachmentBytes (25 MB total decoded). Named in
         *  [MemoryBudget] rather than here, because what this admits decides what a send costs —
         *  see `SEND_SCENARIO_PEAK_BYTES`. */
        private const val MAX_ATTACHMENT_BYTES = MemoryBudget.OUTBOUND_ATTACHMENT_BYTES
        private const val MENU_SEND = 1
        private const val MENU_SCHEDULE = 2
        private const val MENU_SAVE_DRAFT = 3
    }
}

/** Thrown by [readAtMost] so the caller can tell "this file is too big" apart from "this file could
 *  not be read", which a nullable return could not. */
internal class AttachmentTooLargeException : IOException("Attachment exceeds the remaining budget")

/** Copy buffer for [readAtMost]. Large enough that a 25 MB attachment is a few hundred reads, small
 *  enough that the refusal below happens long before the heap notices. */
private const val ATTACHMENT_COPY_BUFFER_BYTES = 64 * 1024

/** True when [path] is one of [dirs] or inside one. */
internal fun isUnderAny(path: String, dirs: List<String>): Boolean =
    dirs.any { path == it || path.startsWith("$it/") }

/** Reads [input] fully, or throws [AttachmentTooLargeException] past [limit] bytes. */
internal fun readAtMost(input: InputStream, limit: Long, expectedSize: Long = -1L): ByteArray {
    // Pre-sized to avoid ByteArrayOutputStream's doubling plus copy; clamped against over-reports.
    val initial = expectedSize.takeIf { it in 0..limit }?.toInt() ?: ATTACHMENT_COPY_BUFFER_BYTES
    val out = ByteArrayOutputStream(initial)
    val buffer = ByteArray(ATTACHMENT_COPY_BUFFER_BYTES)
    var total = 0L
    while (true) {
        val read = input.read(buffer)
        if (read == -1) return out.toByteArray()
        total += read
        if (total > limit) throw AttachmentTooLargeException()
        out.write(buffer, 0, read)
    }
}

internal enum class SendReadiness { READY, INCOMPLETE, CONFIRM_EMPTY_SUBJECT }

/** A plaintext draft (`/api/mail/draft`) is stored with the server's default From, the primary
 *  address, so it may carry no other. [own] is primary first; none (no native mailboxes) leaves
 *  the default as the only From; unknown refuses. */
internal fun plainDraftKeepsFrom(from: String, own: List<String>?): Boolean =
    from.isBlank() || own?.let { it.isEmpty() || it.first().equals(from, ignoreCase = true) } == true

/** Whether [from] may stay the From now that the mailbox's [own] addresses are known: blank is the
 *  default, and none at all (no native mailboxes) leaves nothing to compare with. */
internal fun fromStillOurs(from: String, own: org.kysecurity.mail.mail.OwnAddresses): Boolean =
    from.isBlank() || own.addresses.isEmpty() || own.has(from)

/** Whether Send, Save draft and the handoff still wait for the user's From pick. */
internal fun fromPickPending(required: Boolean, from: String, own: List<String>?): Boolean =
    // No address to pick (a relay without native mailboxes): the account default is the only From.
    required && from.isBlank() && own?.isEmpty() != true

/** Effective body-emptiness before the editor's first async export completes: once the editor
 *  has exported, its answer wins; before that (e.g. right after Activity recreation), the
 *  restored or prefilled mirror keeps a non-empty draft sendable. */
internal fun composeBodyEmpty(override: Boolean?, editorEmpty: Boolean?, mirroredHtml: String): Boolean =
    override ?: editorEmpty ?: mirroredHtml.isEmpty()

internal fun sendReadiness(to: String, subject: String, bodyEmpty: Boolean, allowEmptySubject: Boolean): SendReadiness =
    when {
        to.isBlank() || bodyEmpty -> SendReadiness.INCOMPLETE
        subject.isBlank() && !allowEmptySubject -> SendReadiness.CONFIRM_EMPTY_SUBJECT
        else -> SendReadiness.READY
    }
