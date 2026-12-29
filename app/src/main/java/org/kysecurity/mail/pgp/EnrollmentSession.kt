package org.kysecurity.mail.pgp

import androidx.annotation.VisibleForTesting
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.kysecurity.mail.ProcessScopedState
import org.kysecurity.mail.ProcessState

/** The account's active signing rings, by OpenPGP version. */
internal class ActiveSigners(private val byVersion: Map<Int, PGPSecretKeyRing>) {
    operator fun get(version: Int): PGPSecretKeyRing? = byVersion[version]

    fun isEmpty(): Boolean = byVersion.isEmpty()
}

/**
 * Holds the opened material for one unlock session: either the legacy armored collection, as a
 * wipeable [CharArray], or one validated complete [PgpKeyring]. Consumers never see the raw
 * material; they get scoped access to the decryption keys or to the explicit active signer, and
 * the legacy armor only where the legacy merge needs it.
 */
internal object EnrollmentSession : ProcessScopedState {

    init { ProcessState.register(this) }

    private sealed class Held {
        class Legacy(val armor: CharArray) : Held()
        class Keyring(val ring: PgpKeyring) : Held()
    }

    @Volatile
    private var held: Held? = null

    /** Counts every clearing and replacement of the held key. An unlock takes it before it reads
     *  the record; see [installIfCurrent]. */
    @Volatile
    var epoch: Long = 0L
        private set

    override fun resetForNewSession() = clear()

    /** Clears first, so replacing a key does not strand the previous one in the heap. */
    @Synchronized
    fun put(armoredKey: CharArray) {
        clear()
        held = Held.Legacy(armoredKey.copyOf())
    }

    /** Decodes UTF-8 [plaintext] straight into the held [CharArray], never building a `String`. */
    fun putUtf8(plaintext: ByteArray) {
        val decoded = Charsets.UTF_8.decode(java.nio.ByteBuffer.wrap(plaintext))
        val chars = CharArray(decoded.remaining()).also { decoded.get(it) }
        try {
            put(chars)
        } finally {
            java.util.Arrays.fill(chars, ' ')
            if (decoded.hasArray()) java.util.Arrays.fill(decoded.array(), ' ')
        }
    }

    /** Takes ownership of a validated ring; [clear] wipes it. */
    @Synchronized
    fun putKeyring(ring: PgpKeyring) {
        clear()
        held = Held.Keyring(ring)
    }

    /** Runs [install] unless the key was cleared or replaced since [epoch] was read: an unlock
     *  that finishes after a lock, an unpair or a removal must not bring the key back. */
    @Synchronized
    fun installIfCurrent(epoch: Long, install: () -> Unit): Boolean =
        (this.epoch == epoch).also { if (it) install() }

    /** True while material is held, with no copy minted to answer it. */
    fun isHeld(): Boolean = held != null

    /**
     * Every private key that may decrypt, as a provider so legacy armor is parsed inside the
     * decryptor's own failure handling. A keyring yields all members: history is retained for old
     * mail, and a hidden recipient can only be found by trying them. The secret of the private
     * addresses is no such key: keys are calculated from it, see [AddressKeySearch].
     */
    fun <T> withDecryptionKeys(block: (() -> PGPSecretKeyRingCollection) -> T): T? = when (val h = held) {
        null -> null
        is Held.Legacy -> block {
            h.armor.useArmoredStream { PGPSecretKeyRingCollection(PGPUtil.getDecoderStream(it), BcKeyFingerprintCalculator()) }
        }
        is Held.Keyring -> block { PGPSecretKeyRingCollection(h.ring.members.filterNot { it.isAddressSecret }.map { it.ring }) }
    }

    /**
     * The ring this device shows as the account's: the explicit active member of a
     * keyring, or the first (current) ring of legacy armor. A null argument means no usable
     * signer, which callers must fail on; a historical member is never substituted.
     */
    fun <T> withSigner(block: (PGPSecretKeyRing?) -> T): T? = when (val h = held) {
        null -> null
        is Held.Legacy -> block(runCatching { h.armor.useArmoredStream(::orderedSecretKeyRings)?.firstOrNull() }.getOrNull())
        is Held.Keyring -> block(h.ring.active.ring)
    }

    /** Every ring that may sign, and that the account's own copies may be encrypted to: the active
     *  members of a keyring, or the first (current) ring of legacy armor. Never a historical one. */
    fun <T> withSigners(block: (ActiveSigners) -> T): T? = when (val h = held) {
        null -> null
        is Held.Legacy -> withSigner { ring -> block(ActiveSigners(listOfNotNull(ring).associateBy { it.publicKey.version })) }
        is Held.Keyring -> block(
            ActiveSigners(
                h.ring.members.filter { it.fingerprint in h.ring.activeFingerprints.values }
                    .associate { it.ring.publicKey.version to it.ring },
            ),
        )
    }

    /** Legacy armor only, for the legacy merge. Null when nothing or a keyring is held, so a
     *  keyring can never be fed to an armor parser. */
    fun <T> withLegacyArmor(block: (CharArray) -> T): T? = (held as? Held.Legacy)?.let { block(it.armor) }

    /** The held keyring only. Null when nothing or legacy armor is held. */
    fun <T> withKeyring(block: (PgpKeyring) -> T): T? = (held as? Held.Keyring)?.let { block(it.ring) }

    /** Test-only view of held legacy armor. Never call this from production code. */
    @VisibleForTesting
    fun peekForTest(): String? = (held as? Held.Legacy)?.let { String(it.armor) }

    @Synchronized
    fun clear() {
        // The key goes before the epoch moves: a read that sees the new epoch must not find the old key.
        val gone = held
        held = null
        epoch++
        // What the key opened for the message list goes with it.
        ListHeaders.forget()
        when (gone) {
            is Held.Legacy -> gone.armor.fill(' ')
            is Held.Keyring -> gone.ring.wipe()
            null -> Unit
        }
    }

    @VisibleForTesting
    fun backingArrayForTest(): CharArray = (held as Held.Legacy).armor
}

/** What an opened record becomes. Null means nothing was installed because the plaintext did not
 *  match its declared kind. [epoch] is [EnrollmentSession.epoch] from before the record was read;
 *  if the key was cleared since, the unlock came too late and counts as cancelled. */
internal fun installOpenedMaterial(kind: VaultRecordKind, plaintext: ByteArray, epoch: Long): OpenOutcome? {
    val installed = when (kind) {
        VaultRecordKind.LEGACY_ARMOR ->
            EnrollmentSession.installIfCurrent(epoch) { EnrollmentSession.putUtf8(plaintext) }
        VaultRecordKind.KEYRING -> {
            val ring = reopenPgpKeyring(plaintext) ?: return null
            EnrollmentSession.installIfCurrent(epoch) { EnrollmentSession.putKeyring(ring) }
                .also { if (!it) ring.wipe() }
        }
    }
    return if (installed) OpenOutcome.Opened else OpenOutcome.Cancelled
}
