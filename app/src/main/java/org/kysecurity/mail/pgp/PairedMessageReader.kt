package org.kysecurity.mail.pgp

import android.content.Context
import org.kysecurity.mail.MemoryBudget
import org.kysecurity.mail.mail.MailAccount
import org.kysecurity.mail.mail.mailAccount
import org.kysecurity.mail.push.PushRuntime
import org.kysecurity.mail.push.pinnedPairingCallFactory

/** Reads the paired account's messages. [payloads] asks its server; [reader] opens what it gave. */
internal class PairedMessages(
    val account: MailAccount,
    val payloads: PayloadSource,
    private val build: (PayloadSource) -> EncryptedMessageReader,
) {
    fun reader(from: PayloadSource = payloads): EncryptedMessageReader = build(from)
}

/** Null without a pairing. It reads the pairing credential from disk, so it must only ever run off
 *  Main. [turn] is taken before that read. [payloadBytes] and [plaintextBytes] bound one message. */
internal suspend fun pairedMessages(
    context: Context,
    opener: VaultOpener,
    turn: EnrollmentTurn,
    payloadBytes: Long = MemoryBudget.PGP_PAYLOAD_BYTES,
    plaintextBytes: Int = MAX_DECRYPTED_PLAINTEXT_BYTES,
): PairedMessages? {
    val app = context.applicationContext
    val pairing = PushRuntime.graph(app).repository.pairingForAuthenticatedCall() ?: return null
    val deviceId = pairing.deviceId ?: return null
    val deviceSecret = pairing.deviceSecret ?: return null
    val callFactory = pinnedPairingCallFactory(app)
    val client = PgpPayloadClient(callFactory, payloadBytes)
    val payloads = object : PayloadSource {
        override suspend fun fetch(mailbox: String, messageId: String) =
            client.fetch(pairing.serverUrl, deviceId, deviceSecret, mailbox, messageId)
    }
    val addressKeys = AddressKeySearch(
        PairedAddressKeyList(AddressKeyStore(app), turn) {
            AddressKeyClient(callFactory).fetch(pairing.serverUrl, deviceId, deviceSecret)
        },
    )
    return PairedMessages(pairing.mailAccount(), payloads) { source ->
        EncryptedMessageReader(
            // No wrapper: AndroidVaultOpener.open() owns its own dispatching. See VaultOpenerAndroid.kt.
            opener = opener,
            payloads = source,
            // Load-bearing: without it the signature verdict is only whatever the relay says it is.
            localSignerKeys = RoomLocalSignerKeys(app),
            refuseLegacy = org.kysecurity.mail.security.CryptoPolicySettings(app)::refuseLegacy,
            addressKeys = addressKeys,
            maxPlaintextBytes = plaintextBytes,
        )
    }
}
