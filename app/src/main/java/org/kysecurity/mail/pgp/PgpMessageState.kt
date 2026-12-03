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

/** How an encrypted message's protection started, determined locally from the decrypted root MIME. */
enum class MessageProtection {
    /** Sealed by the hosted service on arrival (`x-kypost-seal="arrival-v1"`). */
    ARRIVAL,

    /** Encrypted before arrival by the sender. */
    SENDER,
}

/** Classify only the root of a successfully opened ciphertext, never a nested part.
 *
 *  Arrival sealing is recognized from the hosted `x-kypost-seal="arrival-v1"` wrapper marker (a
 *  downgrade that never grants trust). Sender-side encryption requires independently authenticated
 *  evidence on this device (a verified inline OpenPGP signature against a locally pinned sender
 *  key) over a non-wrapper entity without an intact RFC 5322 `From` header; unsigned or unverified
 *  ciphertext stays `null` so the reader keeps the generic `"PGP: encrypted"` badge. */
fun classifyMessageProtection(
    rootContentType: String?,
    hasRootFromHeader: Boolean,
    verified: Boolean,
): MessageProtection? {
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
    if (verified && parsed != null && !storedWrapper && !hasRootFromHeader) {
        return MessageProtection.SENDER
    }
    return null
}

/** The reader's encryption badge, matching the web reader's two lock states when decrypted locally. Null: not encrypted. */
@androidx.annotation.StringRes
fun pgpEncryptionBadgeOf(state: PgpMessageState, protection: MessageProtection? = null): Int? = when {
    state == PgpMessageState.NONE -> null
    state == PgpMessageState.DECRYPT_FAILED -> org.kysecurity.mail.R.string.email_pgp_badge_decrypt_failed
    protection == MessageProtection.ARRIVAL -> org.kysecurity.mail.R.string.email_pgp_badge_encrypted_on_arrival
    protection == MessageProtection.SENDER -> org.kysecurity.mail.R.string.email_pgp_badge_encrypted_by_sender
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
