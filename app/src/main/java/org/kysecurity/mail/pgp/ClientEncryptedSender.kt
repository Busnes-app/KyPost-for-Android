package org.kysecurity.mail.pgp

import org.kysecurity.mail.mail.ClientEncryptedDelivery
import org.kysecurity.mail.mail.ClientEncryptedMessage
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailSendOutcome
import java.time.OffsetDateTime
import java.time.ZoneOffset

/** Discovery found a key whose fingerprint does not match the one pinned to that contact. */
private const val TIER_KEY_CHANGED = "key_changed"

/** How often one send starts over because a contact's keys changed on this device meanwhile. */
private const val KEY_CHOICES = 3

/** The relay's caps (`maxClientCiphertextBytes`, `mailmsg.MaxInboundMessageBytes`): all copies of one send
 *  together, and one copy. */
private const val MAX_SEND_BYTES = 64L * 1024 * 1024
private const val MAX_COPY_BYTES = 25L * 1024 * 1024

/** How many attachment bytes a send of this many [copies] can carry; each repeats them in full. The same sum
 *  as webmail's `encryptedAttachmentBudget`: 16/9 of them reach the wire, and 1 MiB is for all the rest. */
internal fun encryptedAttachmentBudget(copies: Int): Long =
    (minOf(MAX_COPY_BYTES * 9 / 16, MAX_SEND_BYTES * 9 / (16L * copies.coerceAtLeast(1))) - 1024 * 1024).coerceAtLeast(0)

/** Every way a client-encrypted send can end. One per row of the compose screen's exit table. */
internal sealed class ClientSendOutcome {
    /** [scheduledAt] is set when the relay is holding it for later. */
    data class Sent(
        val sentSaved: Boolean,
        val warning: String,
        val scheduledAt: java.time.Instant? = null,
        /** Held for the Send delay; see [MailSendOutcome.heldId]. */
        val heldId: String? = null,
    ) : ClientSendOutcome()

    object Cancelled : ClientSendOutcome()
    object NotEnrolled : ClientSendOutcome()
    object NoSecureLockScreen : ClientSendOutcome()
    data class UnsealFailed(val message: String) : ClientSendOutcome()

    /** The account is not client-protected after all, so this is the wrong send path entirely. */
    object NotClientProtected : ClientSendOutcome()

    /** The account's current key could not be looked up, so the key held here could not be checked
     *  against it. Nothing was signed; trying again helps. */
    object AccountKeyUnconfirmed : ClientSendOutcome()

    /** The key held here is not the account's current key: set this device up again. */
    object KeyNotTheAccounts : ClientSendOutcome()

    /** No mail account configured, so no valid `From` can be built. */
    object NoAccountAddress : ClientSendOutcome()

    /** A pinned key's fingerprint no longer matches what discovery returned. Deliberately distinct
     *  from [KeysMissing] and checked before it — see the KDoc on the check itself. */
    data class KeyChanged(val addresses: List<String>) : ClientSendOutcome()

    /** Every key this device trusts for these recipients was revoked by its owner. Checked before
     *  the vault opens, and never answered by falling back to a synced key. */
    data class RecipientKeyRevoked(val addresses: List<String>) : ClientSendOutcome()

    data class KeysMissing(val addresses: List<String>) : ClientSendOutcome()
    data class TooManyRecipients(val message: String) : ClientSendOutcome()
    data class ResolveFailed(val message: String) : ClientSendOutcome()
    data class EncryptFailed(val message: String) : ClientSendOutcome()
    data class SendFailed(val outcome: MailOutcome<*>) : ClientSendOutcome()
}

/** Recipient key lookup, behind an interface so this orchestrator takes no dependency on OkHttp,
 *  pairing credentials or a `Context`. */
internal fun interface RecipientKeyResolver {
    suspend fun resolve(question: KeyQuestion): ResolveResult
}

/** The relay hop. Suspends so Compose can hand it to the app-scoped `ComposeSend`. */
internal fun interface ClientEncryptedTransport {
    suspend fun send(message: ClientEncryptedMessage): MailOutcome<MailSendOutcome>
}

/** The relay's answer to a client-encrypted send, for the sender and for a Compose that adopted it. */
internal fun clientSendOutcome(outcome: MailOutcome<*>): ClientSendOutcome =
    when (val sent = (outcome as? MailOutcome.Success)?.value) {
        is MailSendOutcome -> ClientSendOutcome.Sent(sent.sentSaved, sent.warning, sent.scheduledAt, sent.heldId)
        else -> ClientSendOutcome.SendFailed(outcome)
    }

/** Encrypts and signs one message on-device, then relays it. No Android imports, by contract. */
internal class ClientEncryptedSender(
    private val opener: VaultOpener,
    private val resolver: RecipientKeyResolver,
    private val transport: ClientEncryptedTransport,
    /** Keys this device pinned in person. The same lookup the read path gives strict precedence
     *  over the relay's; without it every outgoing key is whatever the relay chose to hand back.
     *  Deliberately not defaulted: a default here is a construction site that silently sends
     *  to the relay's key. */
    private val localKeys: LocalSignerKeyLookup,
    /** The address every delivery's `From` must carry, from `GET /api/pgp/bootstrap`'s
     *  `suggestedUserIDs[0]`. The relay compares each delivery's own header against it and answers
     *  403 on a mismatch. */
    private val accountAddress: String,
    /** The account's certificates as the server has them right now; null when that cannot be told. They
     *  can only refuse a key held here, or choose between two of them: nothing is encrypted to a key
     *  the server named as the account's. */
    private val accountKeys: suspend () -> AccountKeys?,
    private val now: () -> OffsetDateTime = { OffsetDateTime.now(ZoneOffset.UTC) },
    private val boundaryToken: () -> String = ::randomBoundaryToken,
) {

    /** A non-null [sendAt] schedules it: every delivery is dated then, as the relay requires, and a
     *  copy for Drafts rides along in case the scheduled send fails. [MailDraft.sendDelay] holds it
     *  for the Send delay, dated now and with the same copy, which a Cancel returns to Drafts. */
    suspend fun send(draft: MailDraft, sign: Boolean, sendAt: java.time.Instant? = null): ClientSendOutcome {
        val held = sendAt == null && draft.sendDelay
        val from = accountAddress.trim()
        if (from.isEmpty()) return ClientSendOutcome.NoAccountAddress

        val fields = splitRecipientFields(draft.to, draft.cc, draft.bcc)
        val addresses = fields.to + fields.cc + fields.bcc

        // Resolve BEFORE unlocking: a send that will be refused anyway must not cost a biometric prompt.
        var chosen = when (val result = recipientKeys(addresses, sign, acceptsV6 = true)) {
            is RecipientKeys.Ready -> result
            is RecipientKeys.Refused -> return result.outcome
        }

        // To and CC share one ciphertext per kind of key: one message can't carry both versions, and a
        // classical key in it would undo the post-quantum ones. Each BCC gets their own, so no BCC
        // recipient's key id appears in a packet another recipient can read.
        fun groupsFor(keys: Map<String, RecipientKey>) =
            (fields.to + fields.cc).groupBy { keys.getValue(it.lowercase()).profile }.values + fields.bcc.map { listOf(it) }

        /** The refusal when the attachments don't fit every copy, before the work and not as the relay's 413. */
        fun tooLarge(groups: Int): ClientSendOutcome? {
            val copies = groups + if (sendAt != null || held) 2 else 1
            val attached = draft.attachments.sumOf { it.bytes.size.toLong() }
            val budget = encryptedAttachmentBudget(copies)
            if (attached <= budget) return null
            return ClientSendOutcome.EncryptFailed(
                "the attachments are ${megabytes(attached)} together, and ${megabytes(budget)} fit in a message of $copies encrypted copies",
            )
        }
        // The keys can still change below, and with them the number of copies. Before the prompt only what no
        // choice of keys can fit is refused: To and CC in one copy.
        tooLarge(fields.bcc.size + if (fields.to.isEmpty() && fields.cc.isEmpty()) 0 else 1)?.let { return it }

        // The key held here must be the account's before it signs anything. Asked before the
        // prompt, which a refusal would make pointless.
        var account = accountKeys() ?: return ClientSendOutcome.AccountKeyUnconfirmed

        if (!EnrollmentSession.isHeld()) {
            when (val outcome = opener.open()) {
                is OpenOutcome.Opened -> Unit
                is OpenOutcome.Cancelled -> return ClientSendOutcome.Cancelled
                is OpenOutcome.NotEnrolled -> return ClientSendOutcome.NotEnrolled
                is OpenOutcome.NoSecureLockScreen -> return ClientSendOutcome.NoSecureLockScreen
                is OpenOutcome.Failed -> return ClientSendOutcome.UnsealFailed(outcome.message)
            }
            // Again: the account's key can change while the prompt is up.
            account = accountKeys() ?: return ClientSendOutcome.AccountKeyUnconfirmed
        }
        // The keys were chosen before anything was known of the vault. Without a v6 key in it, a signed message goes to
        // the recipients' v4 keys instead; when that can't be, this device lacks a key of the account.
        // And a contact sync can bring a revocation or another pin while the prompt is up or the relay answers. So
        // the last thing before encryption is to see that the choice still rests on what this device trusts.
        var choices = 1
        while (true) {
            if (sign && chosen.byAddress.values.any { it.profile.version == 6 } &&
                EnrollmentSession.withSigners { it[6] == null } == true
            ) {
                chosen = when (val result = recipientKeys(addresses, sign, acceptsV6 = false)) {
                    is RecipientKeys.Ready -> result
                    is RecipientKeys.Refused -> {
                        val forWantOfV6 = result.outcome is ClientSendOutcome.KeyChanged || result.outcome is ClientSendOutcome.KeysMissing
                        return if (forWantOfV6 && account.hasVersion(6)) ClientSendOutcome.KeyNotTheAccounts else result.outcome
                    }
                }
            }
            if (trustedKeys(addresses) == chosen.trusted) break
            if (choices++ == KEY_CHOICES) return ClientSendOutcome.EncryptFailed("a contact's keys are changing right now; try again")
            chosen = when (val result = recipientKeys(addresses, sign, acceptsV6 = true)) {
                is RecipientKeys.Ready -> result
                is RecipientKeys.Refused -> return result.outcome
            }
        }
        val keys = chosen.byAddress
        val groups = groupsFor(keys)
        tooLarge(groups.size)?.let { return it }

        // Built once and shared by every delivery, so no recipient can receive a subtly different
        // message from another. The Sent copy alone also names who was reached without post-quantum
        // encryption, Bcc included, so it is never what a recipient gets.
        fun content(classicalRecipients: List<String>) = buildProtectedContent(
            contentType = "${draft.mode.ifBlank { "html" }.asContentType()}; charset=utf-8",
            body = draft.body,
            subject = draft.subject,
            attachments = draft.attachments.map {
                OutgoingMimeAttachment(name = it.name, mimeType = it.mimeType, bytes = it.bytes)
            },
            boundaryToken = boundaryToken,
            classicalRecipients = classicalRecipients,
        ).toByteArray(Charsets.UTF_8)
        val protectedContent = content(emptyList())
        val classical = addresses.filterNot { keys.getValue(it.lowercase()).profile.postQuantum }.distinct()
        val sentContent = if (classical.isEmpty()) protectedContent else content(classical)

        val date = rfc5322Date(sendAt?.atOffset(ZoneOffset.UTC) ?: now())

        // Scoped to withSigners: the explicit active signers, never a historical member; null means the app locked meanwhile.
        val ciphertexts = EnrollmentSession.withSigners { signers ->
            val ownRing = signers.forOwnCopies(account) ?: return@withSigners EncryptedBundle.Failed(
                if (sign) "the signing key is unusable" else "could not derive this account's own key",
            )
            if (ownRing !in account) return@withSigners EncryptedBundle.NotTheAccounts
            val deliveries = groups.map { recipients ->
                val to = recipients.map { keys.getValue(it.lowercase()) }
                val profile = to.first().profile
                val version = profile.version
                val signer = if (sign) signers[version] else null
                if (sign && signer == null) {
                    // Another device of the account has the key, or no device has.
                    return@withSigners if (account.hasVersion(version)) EncryptedBundle.NotTheAccounts else EncryptedBundle.Failed(
                        "your account has no key that can sign for ${recipients.joinToString(", ")}. Turn Sign off to send it.",
                    )
                }
                if (signer != null && signer !in account) return@withSigners EncryptedBundle.NotTheAccounts
                when (val encrypted = PgpEncryptor.encrypt(protectedContent, to.map { it.armored }, signer, expected = profile)) {
                    is EncryptResult.Failed -> return@withSigners EncryptedBundle.Failed(encrypted.message)
                    is EncryptResult.Ok -> ClientEncryptedDelivery(
                        recipients = recipients,
                        ciphertext = wrapAsPgpMime(
                            envelope = OutgoingEnvelope(from = from, to = fields.to, cc = fields.cc, date = date),
                            armoredMessage = encrypted.armored,
                            boundaryToken = boundaryToken,
                        ),
                    )
                }
            }

            // Encrypted to the public half of the key we just unsealed, never to anything the server
            // supplied. A hostile server handing back "your" public key would otherwise get a readable
            // copy of every message sent, with nothing on screen looking any different.
            val ownKey = PgpEncryptor.ownPublicKey(ownRing)
                ?: return@withSigners EncryptedBundle.Failed("could not derive this account's own key")
            val sentCopy = when (val encrypted = PgpEncryptor.encrypt(sentContent, listOf(ownKey), ownRing.takeIf { sign }, expected = null)) {
                is EncryptResult.Failed -> return@withSigners EncryptedBundle.Failed(encrypted.message)
                is EncryptResult.Ok -> encrypted.armored
            }
            if (sendAt == null && !held) return@withSigners EncryptedBundle.Ok(deliveries, sentCopy)
            val draftCopy = encryptDraftCopy(ownRing, draft, fields, from, date, sign)
                ?: return@withSigners EncryptedBundle.Failed("could not encrypt the copy for Drafts")
            EncryptedBundle.Ok(deliveries, sentCopy, draftCopy)
        } ?: return ClientSendOutcome.NotEnrolled
        val bundle = when (ciphertexts) {
            is EncryptedBundle.Ok -> ciphertexts
            is EncryptedBundle.Failed -> return ClientSendOutcome.EncryptFailed(ciphertexts.message)
            is EncryptedBundle.NotTheAccounts -> return ClientSendOutcome.KeyNotTheAccounts
        }
        val (deliveries, sentCopyArmored, draftCopy) = bundle

        // Encrypting takes time too. This is the moment the send is decided on: what changes later comes after it.
        if (trustedKeys(addresses) != chosen.trusted) {
            return ClientSendOutcome.EncryptFailed("a contact's key changed just now; try again")
        }
        val outcome = transport.send(
            ClientEncryptedMessage(
                from = from,
                to = fields.to,
                cc = fields.cc,
                bcc = fields.bcc,
                deliveries = deliveries,
                sentCopy = wrapAsPgpMime(
                    envelope = OutgoingEnvelope(from = from, to = fields.to, cc = fields.cc, date = date),
                    armoredMessage = sentCopyArmored,
                    boundaryToken = boundaryToken,
                ),
                signed = sign,
                mode = draft.mode.ifBlank { "html" },
                materialGeneration = EnrollmentSession.withKeyring { it.materialGeneration },
                sendAt = sendAt,
                draftCopy = draftCopy,
                sendDelay = held,
                replyToMessageId = draft.replyToMessageId,
                replyToMailbox = draft.replyToMailbox,
            ),
        )
        return clientSendOutcome(outcome)
    }

    /** The key one recipient's copy is encrypted to, and how a message to it is written. */
    private class RecipientKey(val armored: String, val profile: KeyProfile)

    private sealed class RecipientKeys {
        /** [trusted]: what [trustedKeys] said when these were chosen. */
        class Ready(val byAddress: Map<String, RecipientKey>, val trusted: Map<String, List<LocalSignerKey>>) : RecipientKeys()
        class Refused(val outcome: ClientSendOutcome) : RecipientKeys()
    }

    /** The relay's keys by lowercase address, or why there are none. */
    private sealed class Asked {
        class Keys(val byAddress: Map<String, ResolvedRecipientKey>) : Asked()
        class Refused(val outcome: ClientSendOutcome) : Asked()
    }

    private suspend fun ask(question: KeyQuestion): Asked = when (val result = resolver.resolve(question)) {
        is ResolveResult.Success -> Asked.Keys(result.results.associateBy { it.address.lowercase() })
        is ResolveResult.NotClientProtected -> Asked.Refused(ClientSendOutcome.NotClientProtected)
        is ResolveResult.TooMany -> Asked.Refused(ClientSendOutcome.TooManyRecipients(result.message))
        is ResolveResult.Failed -> Asked.Refused(ClientSendOutcome.ResolveFailed(result.message))
    }

    /** The keys this device itself holds for [addresses] at one moment, by lowercase address. */
    private suspend fun trustedKeys(addresses: List<String>): Map<String, List<LocalSignerKey>> =
        localKeys.keysForAll(addresses).entries.associate { (address, keys) -> address.lowercase() to keys.filter { it.publicKey.isNotBlank() } }

    /** Asks for every recipient's key and checks each answer against this device's own pins. */
    private suspend fun recipientKeys(addresses: List<String>, sign: Boolean, acceptsV6: Boolean): RecipientKeys {
        // Read once, before the relay is asked: [send] compares it again right before it encrypts.
        val trustedKeys = trustedKeys(addresses)
        val byAddress = when (val asked = ask(KeyQuestion(addresses, sign, acceptsV6))) {
            is Asked.Keys -> asked.byAddress
            is Asked.Refused -> return RecipientKeys.Refused(asked.outcome)
        }

        // This device's own pins first: whatever the relay says about a key, a pin its owner
        // revoked is the reason the send cannot happen. Only pins: the synced fallback key of an
        // unpinned address is not "the key you verified".
        val revoked = addresses.filter { address ->
            val trusted = trustedKeys.getValue(address.lowercase())
            trusted.isNotEmpty() && trusted.all { it.pinned && isPrimaryRevoked(it.publicKey) }
        }
        if (revoked.isNotEmpty()) return RecipientKeys.Refused(ClientSendOutcome.RecipientKeyRevoked(revoked))

        // A broken pin outranks a missing key: key_changed can mean interception, so check it first.
        val changed = addresses.filter { byAddress[it.lowercase()]?.tier == TIER_KEY_CHANGED }
        if (changed.isNotEmpty()) return RecipientKeys.Refused(ClientSendOutcome.KeyChanged(changed))

        // The tier above is bookkeeping the relay controls; a pinned fingerprint is not.
        val pinned = applyPins(addresses, byAddress, trustedKeys, sign, acceptsV6)
        pinned.refused?.let { return RecipientKeys.Refused(it) }
        if (pinned.mismatched.isNotEmpty()) return RecipientKeys.Refused(ClientSendOutcome.KeyChanged(pinned.mismatched))

        val missing = addresses.filter {
            val key = pinned.byAddress[it.lowercase()]
            key == null || !key.usable || key.publicKey.isBlank()
        }
        // There is no pickup fallback on this path and there must not be: the server-side one works
        // by storing the plaintext, which is the thing client-side protection exists to prevent.
        if (missing.isNotEmpty()) return RecipientKeys.Refused(ClientSendOutcome.KeysMissing(missing))

        val ready = addresses.associate { address ->
            val armored = pinned.byAddress.getValue(address.lowercase()).publicKey
            val profile = PgpEncryptor.profileOf(armored)
                ?: return RecipientKeys.Refused(ClientSendOutcome.EncryptFailed("a recipient key is unusable"))
            address.lowercase() to RecipientKey(armored, profile)
        }
        return RecipientKeys.Ready(ready, trustedKeys)
    }

    /** Relay keys with pinned material substituted in, and the addresses whose pin disagreed. */
    private data class PinnedRecipientKeys(
        val byAddress: Map<String, ResolvedRecipientKey>,
        val mismatched: List<String>,
        /** The relay's answer about the older keys, when it gave none. */
        val refused: ClientSendOutcome? = null,
    )

    private class Pin(val fingerprint: String, val key: LocalSignerKey)

    /** Fingerprints are computed from the key bytes on both sides: the relay's `fingerprint` field
     *  is a claim beside the key with no cryptographic tie to it. A match encrypts to the PINNED
     *  bytes, not the relay's blob — matching fingerprints do not make the rest of a ring equal.
     *
     *  A contact pinned by their v4 key may since have a v6 key beside it, which no pin here can
     *  confirm. The relay is then asked for the v4 key too: only when that one still matches is the
     *  v6 key an addition and not a change. A pin made on this device or confirmed in person keeps
     *  its own key until the new one is verified; a merely synced one moves to v6. */
    private suspend fun applyPins(
        addresses: List<String>,
        byAddress: Map<String, ResolvedRecipientKey>,
        trustedKeys: Map<String, List<LocalSignerKey>>,
        sign: Boolean,
        acceptsV6: Boolean,
    ): PinnedRecipientKeys {
        val merged = byAddress.toMutableMap()
        val mismatched = mutableListOf<String>()
        val pinnedByV4 = linkedMapOf<String, List<Pin>>()
        for (address in addresses) {
            val lower = address.lowercase()
            val relayKey = merged[lower] ?: continue
            // A relay key that is already missing stays KeysMissing; it is not a changed key.
            if (!relayKey.usable || relayKey.publicKey.isBlank()) continue
            // "No pin recorded" and "a pin we hold and cannot verify" are opposite answers and must
            // not collapse. ContactMappers.toEntity stores a relay key verbatim even when compute()
            // rejects it, keeping the previous fingerprint, so keysFor CAN hand back a pin that will
            // not fingerprint — and treating that as never-pinned let a relay erase an in-person pin
            // by serving a broken key, then substitute any key it liked. A pin we cannot verify is
            // a refusal.
            val trusted = trustedKeys.getValue(lower)
            if (trusted.isEmpty()) continue
            // A revoked key is still the key this device trusts; it just may not be used.
            val recorded = trusted.filterNot { isPrimaryRevoked(it.publicKey) }
            val pins = recorded.mapNotNull { pin -> PgpFingerprint.compute(pin.publicKey)?.let { Pin(it, pin) } }
            // A relay key that will not fingerprint matches no pin, so it lands in `mismatched`.
            val relayFingerprint = PgpFingerprint.compute(relayKey.publicKey)
            val match = pins.firstOrNull { it.fingerprint == relayFingerprint }
            when {
                match != null -> merged[lower] = relayKey.copy(publicKey = match.key.publicKey)
                acceptsV6 && pins.isNotEmpty() && relayFingerprint != null && isV6Fingerprint(relayFingerprint) &&
                    pins.none { isV6Fingerprint(it.fingerprint) } -> pinnedByV4[address] = pins
                else -> mismatched += address
            }
        }
        if (pinnedByV4.isEmpty()) return PinnedRecipientKeys(merged, mismatched)

        val older = when (val asked = ask(KeyQuestion(pinnedByV4.keys.toList(), sign, acceptsV6 = false))) {
            is Asked.Keys -> asked.byAddress
            is Asked.Refused -> return PinnedRecipientKeys(merged, mismatched, asked.outcome)
        }
        for ((address, pins) in pinnedByV4) {
            val lower = address.lowercase()
            val olderKey = older[lower]?.takeIf { it.usable && it.tier != TIER_KEY_CHANGED }
            val olderFingerprint = olderKey?.let { PgpFingerprint.compute(it.publicKey) }
            val match = pins.firstOrNull { it.fingerprint == olderFingerprint }
            when {
                olderKey == null || match == null -> mismatched += address
                match.key.pinned || match.key.confirmed -> merged[lower] = olderKey.copy(publicKey = match.key.publicKey)
            }
        }
        return PinnedRecipientKeys(merged, mismatched)
    }

    private sealed class EncryptedBundle {
        data class Ok(
            val deliveries: List<ClientEncryptedDelivery>,
            val sentCopy: String,
            val draftCopy: String? = null,
        ) : EncryptedBundle()
        data class Failed(val message: String) : EncryptedBundle()
        object NotTheAccounts : EncryptedBundle()
    }

    private fun megabytes(bytes: Long): String = String.format(java.util.Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0))

    private fun String.asContentType(): String = if (equals("plain", ignoreCase = true)) "text/plain" else "text/html"
}
