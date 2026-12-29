package org.kysecurity.mail.pgp

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.kysecurity.mail.mail.ClientEncryptedMessage
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.MailSendOutcome
import java.io.ByteArrayOutputStream

internal class FakeRecipientKeyResolver(
    var result: ResolveResult = ResolveResult.Success(emptyList()),
) : RecipientKeyResolver {
    var calls = 0
    var lastAddresses: List<String> = emptyList()
    val questions = mutableListOf<KeyQuestion>()

    /** What the server says when asked without v6; the same answer unless a test sets it. */
    var withoutV6: ResolveResult? = null

    /** What happens elsewhere while the relay answers this question. */
    var during: (KeyQuestion) -> Unit = {}

    override suspend fun resolve(question: KeyQuestion): ResolveResult {
        during(question)
        calls++
        questions += question
        lastAddresses = question.addresses
        withoutV6?.let { if (!question.acceptsV6) return it }
        return result
    }
}

internal class FakeClientEncryptedTransport(
    var outcome: MailOutcome<MailSendOutcome> = MailOutcome.Success(MailSendOutcome(true, "")),
) : ClientEncryptedTransport {
    val sent = mutableListOf<ClientEncryptedMessage>()

    override suspend fun send(message: ClientEncryptedMessage): MailOutcome<MailSendOutcome> {
        sent += message
        return outcome
    }
}

/** Builds a [ResolveResult.Success] where every address resolves to [publicKey] and is usable. */
internal fun resolvedAll(
    addresses: List<String>,
    publicKey: String,
    tier: String = "contact-verified",
    usable: Boolean = true,
) = ResolveResult.Success(
    addresses.map {
        ResolvedRecipientKey(
            address = it,
            publicKey = publicKey,
            fingerprint = "",
            tier = tier,
            usable = usable,
        )
    },
)

/** Pulls the armored OpenPGP block out of a PGP/MIME delivery, the way a recipient's client does. */
internal fun armorOf(delivery: String): String {
    val end = "-----END PGP MESSAGE-----"
    return delivery.substring(delivery.indexOf("-----BEGIN PGP MESSAGE-----"), delivery.indexOf(end) + end.length)
}

/** Contact keys pinned on this device, keyed by exact address the way `RoomLocalSignerKeys` is. */
internal class FakePinnedKeys(
    var byAddress: Map<String, List<LocalSignerKey>> = emptyMap(),
) : LocalSignerKeyLookup {
    override suspend fun keysFor(address: String): List<LocalSignerKey> =
        byAddress[address.lowercase()].orEmpty()

    /** How often all of a message's keys were read together, and what happens elsewhere before each time. */
    var snapshots = 0
    var before: (Int) -> Unit = {}

    override suspend fun keysForAll(addresses: List<String>): Map<String, List<LocalSignerKey>> {
        before(++snapshots)
        return super.keysForAll(addresses)
    }
}

/** The same primary key with every subkey removed: it fingerprints identically but, the primary
 *  being ed25519, cannot encrypt anything — so a delivery only opens if the pinned bytes were used. */
internal fun strippedOfSubkeys(armoredPublicKey: String): String {
    val ring = JcaPGPObjectFactory(
        PGPUtil.getDecoderStream(armoredPublicKey.byteInputStream(Charsets.UTF_8)),
    ).nextObject() as PGPPublicKeyRing
    val stripped = ring.publicKeys.asSequence().filter { !it.isMasterKey }.toList()
        .fold(ring) { acc, subkey -> PGPPublicKeyRing.removePublicKey(acc, subkey) }
    val out = ByteArrayOutputStream()
    ArmoredOutputStream(out).use { it.write(stripped.encoded) }
    return out.toString(Charsets.UTF_8.name())
}

/** For tests that write a message without a sender, which has no expectation of its keys. */
internal fun PgpEncryptor.encrypt(
    plaintext: ByteArray,
    recipientPublicKeys: List<String>,
    signingRing: org.bouncycastle.openpgp.PGPSecretKeyRing?,
): EncryptResult = encrypt(plaintext, recipientPublicKeys, signingRing, expected = null)
