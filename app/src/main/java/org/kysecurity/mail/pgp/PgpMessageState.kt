package org.kysecurity.mail.pgp

enum class PgpMessageState {
    /** No OpenPGP content: render normally. */
    NONE,

    /** Encrypted, and the server deliberately did not decrypt: the key is end-to-end held. */
    CLIENT_PROTECTED,

    /** Encrypted, and the server tried to decrypt and failed. There is a real error to show. */
    DECRYPT_FAILED,

    /** Encrypted, and the server decrypted it — surfaced so the user knows the server read it. */
    DECRYPTED_BY_SERVER,

    /** Encrypted, not cached: an absent body is not evidence of client-side protection. */
    BODY_UNAVAILABLE,
}

// Ordering matters: pgpDecryptError is checked before the body, which the server leaves empty.
fun pgpMessageStateOf(
    pgpEncrypted: Boolean,
    pgpDecryptError: String,
    hasBody: Boolean,
    /** True when the body could not be read at all (no cached row), as opposed to the server
     *  having delivered the message with no body. See [PgpMessageState.BODY_UNAVAILABLE]. */
    bodyUnavailable: Boolean = false,
): PgpMessageState = when {
    !pgpEncrypted -> PgpMessageState.NONE
    pgpDecryptError.isNotBlank() -> PgpMessageState.DECRYPT_FAILED
    hasBody -> PgpMessageState.DECRYPTED_BY_SERVER
    bodyUnavailable -> PgpMessageState.BODY_UNAVAILABLE
    else -> PgpMessageState.CLIENT_PROTECTED
}

/** Known encryption-origin downgrade determined locally from the decrypted root MIME. */
enum class MessageProtection {
    /** Sealed by the hosted service on arrival (`x-kypost-seal="arrival-v1"`). */
    ARRIVAL,
}

/** Classify only the root of a successfully opened ciphertext, never a nested part.
 *
 *  Recognizes only the hosted `x-kypost-seal="arrival-v1"` wrapper marker, which is a downgrade
 *  that never grants trust. Everything else returns `null` so the reader keeps the generic
 *  `"PGP: encrypted"` badge: local decryption proves encryption to this device and signature
 *  verification authenticates plaintext, neither of which proves whether the sender or an
 *  intermediary performed the encryption. */
fun classifyMessageProtection(rootContentType: String?): MessageProtection? {
    val parsed = rootContentType?.takeIf { it.isNotBlank() }?.let {
        runCatching { jakarta.mail.internet.ContentType(it) }.getOrNull()
    }
    val storedWrapper = parsed != null &&
        parsed.baseType.equals("multipart/mixed", ignoreCase = true) &&
        parsed.getParameter("protected-headers")?.trim()?.equals("v1", ignoreCase = true) == true &&
        parsed.getParameter("boundary")?.trim()?.startsWith("pgpmail-") == true
    if (storedWrapper && parsed.getParameter("x-kypost-seal")?.trim()?.equals("arrival-v1", ignoreCase = true) == true) {
        return MessageProtection.ARRIVAL
    }
    return null
}

/** The reader's encryption badge before this device has opened anything: "encrypted" only for what the
 *  server opened. What the server merely calls encrypted gets none; see [openedBadge]. */
@androidx.annotation.StringRes
fun pgpEncryptionBadgeOf(state: PgpMessageState): Int? = when (state) {
    PgpMessageState.DECRYPT_FAILED -> org.kysecurity.mail.R.string.email_pgp_badge_decrypt_failed
    PgpMessageState.DECRYPTED_BY_SERVER -> org.kysecurity.mail.R.string.email_pgp_badge_encrypted
    PgpMessageState.NONE, PgpMessageState.CLIENT_PROTECTED, PgpMessageState.BODY_UNAVAILABLE -> null
}

/** [label], and the [copies] or [protection] its details explain. */
internal data class OpenedBadge(
    @androidx.annotation.StringRes val label: Int,
    val protection: MessageProtection? = null,
    val copies: SentCopies? = null,
)

/** The badge of a message this device opened; null when it was not encrypted. Anybody can write the
 *  headers that record copies into a message of theirs, so they count only [inSent]. */
internal fun openedBadge(opened: ReadOutcome.Decrypted, inSent: Boolean): OpenedBadge? {
    if (!opened.wasEncrypted) return null
    val copies = opened.sentCopies.takeIf { inSent }
    return OpenedBadge(openedLabel(opened.protection, copies), opened.protection, copies)
}

/** What a Sent copy records about a readable copy comes first, then the arrival-sealed downgrade when
 *  marked, generic encrypted otherwise. */
@androidx.annotation.StringRes
private fun openedLabel(protection: MessageProtection?, copies: SentCopies?): Int = when {
    copies != null && copies.encrypted.any -> org.kysecurity.mail.R.string.email_pgp_badge_partly_encrypted
    copies != null -> org.kysecurity.mail.R.string.email_pgp_badge_not_end_to_end
    protection == MessageProtection.ARRIVAL -> org.kysecurity.mail.R.string.email_pgp_badge_encrypted_on_arrival
    else -> org.kysecurity.mail.R.string.email_pgp_badge_encrypted
}

/** An unwarmed encrypted message looks unencrypted on the wire (`pgpEncrypted` is `omitempty`). */
fun rendersNothing(state: PgpMessageState, body: String?, preview: String): Boolean =
    state == PgpMessageState.NONE && body.isNullOrBlank() && preview.isBlank()

/** VERIFIED_CONFIRMED, SIGNER_UNKNOWN and KEY_CHANGED come only from [signatureStateFor]. */
enum class PgpSignatureState {
    /** No opinion was expressed. Nothing to say. */
    NONE,

    /** Decrypted, with neither a packet signature nor a declared PGP/MIME signature wrapper.
     *  A statement about the message,
     *  never about the sender: no glyph stronger than "nothing to say". Only
     *  [EncryptedMessageReader] produces it; the inbox flags cannot tell it from [NONE]. */
    UNSIGNED,

    /** A signature was not checked, including malformed MIME declarations or policy-disabled algorithms. */
    UNCHECKED,

    /** Signed by a key bound to the sender, and the user confirmed that key out of band — by
     *  eyeballing the fingerprint or scanning a QR code. The only state that claims identity. */
    VERIFIED_CONFIRMED,

    /** Same key as last time (TOFU pin) — claims continuity, never identity. */
    VERIFIED_SEEN_BEFORE,

    /** Signed by no key we hold for this sender — not an accusation, the causes are alike. */
    SIGNER_UNKNOWN,

    /**
     * A key IS bound to this sender and it no longer matches its TOFU pin.
     */
    KEY_CHANGED,

    /** Signed, and it does **not** verify against the key bound to the sender. */
    INVALID,

    /** A good signature that names its intended recipients, none of them this device's key: a
     *  message signed for someone else, re-encrypted to us. Never positive. */
    FOR_ANOTHER_RECIPIENT,
}

/** A blank `pgpSignerFingerprint` means nothing was checked — never an accusation. */
fun pgpSignatureStateOf(
    pgpSigned: Boolean,
    pgpVerified: Boolean,
    pgpSignerFingerprint: String = "",
): PgpSignatureState = when {
    !pgpSigned -> PgpSignatureState.NONE
    // The relay's check, against a key this device never pinned: no continuity to claim.
    pgpVerified || pgpSignerFingerprint.isBlank() -> PgpSignatureState.SIGNER_UNKNOWN
    else -> PgpSignatureState.INVALID
}

/** [PgpMessageState.DECRYPTED_BY_SERVER] is deliberately unmarked: the row reads normally. */
fun pgpRowMarker(
    state: PgpMessageState,
    /** Outranks every readability marker; SIGNER_UNKNOWN deliberately does not mark. */
    signature: PgpSignatureState = PgpSignatureState.NONE,
): String? = when (signature) {
    // KEY_CHANGED is unreachable from pgpSignatureStateOf today; kept for a future local verdict.
    PgpSignatureState.INVALID, PgpSignatureState.KEY_CHANGED -> "⚠"
    else -> pgpReadabilityMarker(state)
}

private fun pgpReadabilityMarker(state: PgpMessageState): String? = when (state) {
    PgpMessageState.CLIENT_PROTECTED -> "🔒"
    PgpMessageState.DECRYPT_FAILED -> "⚠"
    // BODY_UNAVAILABLE is unmarked: we do not know which state applies, and a lock glyph would be
    // the very claim we cannot substantiate.
    PgpMessageState.NONE, PgpMessageState.DECRYPTED_BY_SERVER, PgpMessageState.BODY_UNAVAILABLE -> null
}
