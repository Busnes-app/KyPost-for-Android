package org.kysecurity.mail.pgp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal sealed class KeyringImportOutcome {
    /** Validated, durably sealed, and installed as the session, in that order. Not installed when the
     *  app locked after the record was on disk: it is complete, and the next unlock reads it. */
    object Imported : KeyringImportOutcome()

    /** The exact bytes already sealed on this device; nothing was rewritten. */
    object Replayed : KeyringImportOutcome()

    /** Not a complete ring naming the committed active key. Nothing was touched. */
    object InvalidRing : KeyringImportOutcome()

    /** A different ring, or legacy material, is already sealed here. Replacement rules for
     *  conversion and retirement are a server contract that does not exist yet, so the previous
     *  record is kept and this one is dropped. */
    object RefusedIncomparable : KeyringImportOutcome()

    object Cancelled : KeyringImportOutcome()
    object NoSecureLockScreen : KeyringImportOutcome()
    data class Failed(val message: String) : KeyringImportOutcome()
}

/**
 * Local import of an authenticated v1/v2 keyring plaintext. No Android, no transport:
 * the caller has already opened the envelope, and nothing here acknowledges anything to a server.
 *
 * Order is the contract: validate the entire ring against [expectedActiveFingerprint] (the key
 * the AAD committed to) before the vault or session is touched; establish that replacing the
 * previous record is safe; seal and durably store the original bytes; only then install the
 * session from the bytes that were committed and call [onLocalComplete]. A future acknowledgement
 * runs from that callback and nowhere earlier. [KeyringImportOutcome.Replayed] is claimed only when
 * identical bytes are held and a keyring record is on disk. Every other exit leaves the previous record and
 * session exactly as they were.
 */
internal suspend fun importKeyring(
    plaintext: ByteArray,
    expectedActiveFingerprint: String,
    /** The delivered version (3, 5 or 6), which the acknowledgement must repeat to the server. */
    envelopeVersion: Int,
    previousVault: VaultOpener,
    /** The kind of the record on disk right now, read without authentication, or null when there
     *  is none. A held session is not proof of a sealed record: teardown and key invalidation
     *  remove the record without clearing the session. */
    sealedKind: () -> VaultRecordKind?,
    sealer: VaultSealer,
    /** The enrollment's turn: nothing is stored or held once its account was left. */
    turn: EnrollmentTurn,
    onLocalComplete: () -> Unit,
    /** The parsed ring against what the caller was told to expect (the server's delivery record).
     *  False is [KeyringImportOutcome.InvalidRing]: nothing is touched. */
    validate: (PgpKeyring) -> Boolean = { true },
): KeyringImportOutcome {
    val ring = parsePgpKeyring(plaintext, expectedActiveFingerprint) ?: return KeyringImportOutcome.InvalidRing
    if (!validate(ring)) return ring.dropWith(KeyringImportOutcome.InvalidRing)

    val previousHeld = EnrollmentSession.isHeld() || when (val opened = previousVault.open()) {
        OpenOutcome.Opened -> true
        OpenOutcome.NotEnrolled -> false
        OpenOutcome.Cancelled -> return ring.dropWith(KeyringImportOutcome.Cancelled)
        OpenOutcome.NoSecureLockScreen -> return ring.dropWith(KeyringImportOutcome.NoSecureLockScreen)
        is OpenOutcome.Failed -> return ring.dropWith(KeyringImportOutcome.Failed(opened.message))
    }
    // From here on, so a lock during the seal's prompt stores nothing and holds nothing.
    val lastStep = turn.lastStep()
    val ack = EnrollmentReport.Keyring(ring.materialGeneration, expectedActiveFingerprint.uppercase().filterNot { it.isWhitespace() }, envelopeVersion)
    if (previousHeld) {
        // Equal inventories or active keys prove nothing about certifications or revocations;
        // only the identical bytes are known to be the same ring.
        val identical = EnrollmentSession.withKeyring { it.original.contentEquals(ring.original) } ?: false
        if (!identical) return ring.dropWith(KeyringImportOutcome.RefusedIncomparable)
        when (sealedKind()) {
            // Durable already: nothing to write, and completion is idempotent.
            VaultRecordKind.KEYRING -> {
                // A dual-active v2 ring may arrive under its other active fingerprint or a new
                // transport version. Restating an old acknowledgement would be incorrect.
                // On IO: a turn waits for an erase in progress. A lock doesn't matter, no key is written.
                val remembered = withContext(Dispatchers.IO) { turn.take { sealer.rememberAcknowledgement(ack) } }
                    ?: return ring.dropWith(KeyringImportOutcome.Cancelled)
                if (!remembered) return ring.dropWith(KeyringImportOutcome.Failed("The acknowledgement could not be stored"))
                ring.wipe()
                onLocalComplete()
                return KeyringImportOutcome.Replayed
            }
            // The disk holds something else under this session; the disk decides.
            VaultRecordKind.LEGACY_ARMOR -> return ring.dropWith(KeyringImportOutcome.RefusedIncomparable)
            // Held in memory with no record behind it: seal it now, like a fresh import.
            null -> Unit
        }
    }

    return when (val sealed = sealer.seal(ring.original, VaultRecordKind.KEYRING, lastStep, ack)) {
        SealOutcome.Sealed -> {
            if (!withContext(Dispatchers.IO) { lastStep.hold { EnrollmentSession.putKeyring(ring) } }) {
                // Only a lock: the record is this account's and stays. Otherwise the erase took it.
                if (!turn.isCurrent()) return ring.dropWith(KeyringImportOutcome.Cancelled)
                ring.wipe()
            }
            onLocalComplete()
            KeyringImportOutcome.Imported
        }
        SealOutcome.Cancelled -> ring.dropWith(KeyringImportOutcome.Cancelled)
        SealOutcome.NoSecureLockScreen -> ring.dropWith(KeyringImportOutcome.NoSecureLockScreen)
        is SealOutcome.Failed -> ring.dropWith(KeyringImportOutcome.Failed(sealed.message))
    }
}

private fun PgpKeyring.dropWith(outcome: KeyringImportOutcome): KeyringImportOutcome {
    wipe()
    return outcome
}
