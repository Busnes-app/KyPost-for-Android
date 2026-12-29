package org.kysecurity.mail.pgp

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.mail.mail.ClientEncryptedMessage
import org.kysecurity.mail.mail.MailDraft
import org.kysecurity.mail.mail.MailOutcome
import org.kysecurity.mail.mail.OutgoingAttachment

private const val ALICE = "alice@example.invalid"
private const val BOB = "bob@example.invalid"
private const val CAROL = "carol@example.invalid"
private const val HEADER = "X-KyPost-Classical-Recipients"

/** Sending from an account with a v4 and a v6 key, to recipients with either. */
class PostQuantumSendTest {

    @After
    fun clearHeldKey() = EnrollmentSession.clear()

    private fun pub(name: String) = PgpKeyringV2Test.fixture("$name.pub.asc")
    private fun sec(name: String) = PgpKeyringV2Test.fixture("$name.sec.asc")
    private fun fingerprint(name: String) = requireNotNull(PgpFingerprint.compute(pub(name)))

    /** This account's certificates; the device holds [hold] of them as active. */
    private val both = AccountKeys(setOf(fingerprint("v4-pqc"), fingerprint("v6-pqc")), v6Ready = true)
    private val v4Only = AccountKeys(setOf(fingerprint("v4-pqc")))

    private fun hold(vararg versions: String) {
        val all = mapOf("v4" to PgpKeyringV2Test.v4Fingerprint, "v6" to PgpKeyringV2Test.v6Fingerprint)
        val active = all.filterKeys { it in versions }
        val bytes = PgpKeyringV2Test.ringV2(active).toString().toByteArray()
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(bytes, active.values.first())))
    }

    private fun revokedByOwner(name: String): String {
        val ring = requireNotNull(sec(name).toCharArray().useArmoredStream(::orderedSecretKeyRings)).first()
        return PinnedKeyRevocationMergeTest.revoked(ring, signer = ring)
    }

    private fun keys(vararg of: Pair<String, String>, tier: String = "contact-verified") = ResolveResult.Success(
        of.flatMap { (address, armored) -> resolvedAll(listOf(address), armored, tier).results },
    )

    private val transport = FakeClientEncryptedTransport()

    private fun send(
        resolver: FakeRecipientKeyResolver,
        account: AccountKeys? = both,
        pins: Map<String, List<LocalSignerKey>> = emptyMap(),
        opener: FakeVaultOpener = FakeVaultOpener(),
        to: String = ALICE,
        cc: String = "",
        bcc: String = "",
        sign: Boolean = true,
        sendAt: java.time.Instant? = null,
        attached: Int = 0,
        trusted: FakePinnedKeys = FakePinnedKeys(pins),
    ): ClientSendOutcome = runBlocking {
        val files = if (attached == 0) emptyList() else listOf(OutgoingAttachment("a.bin", "application/octet-stream", ByteArray(attached)))
        ClientEncryptedSender(opener, resolver, transport, trusted, "me@example.invalid", { account })
            .send(MailDraft(to = to, cc = cc, bcc = bcc, subject = "Subject", body = "<p>Body</p>", mode = "html", attachments = files), sign, sendAt)
    }

    private fun sent(outcome: ClientSendOutcome): ClientEncryptedMessage {
        assertTrue("expected Sent, got $outcome", outcome is ClientSendOutcome.Sent)
        return transport.sent.single()
    }

    /** The text of [wire] as the holder of [name] reads it, or null when that key can't open it. */
    private fun read(name: String, wire: String, signer: String? = null): String? {
        val opened = PgpDecryptor.decrypt(sec(name).toCharArray(), armorOf(wire), listOfNotNull(signer?.let(::pub)), refuseLegacy = true)
        if (opened !is DecryptResult.Ok) return null
        signer?.let { assertTrue("$name: signed by $it", opened.signature.valid) }
        return String(opened.plaintext)
    }

    @Test
    fun theQuestionSaysWhetherTheMessageIsSignedAndThatV6IsReadHere() {
        hold("v4", "v6")
        for (sign in listOf(true, false)) {
            val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc")))
            send(resolver, sign = sign)
            assertEquals(listOf(KeyQuestion(listOf(ALICE), sign, acceptsV6 = true)), resolver.questions)
        }
    }

    /** To and Cc split by kind of key, each part signed by the account's key of that version; a Bcc is alone. */
    @Test
    fun eachKindOfKeyGetsItsOwnCopySignedInItsVersion() {
        hold("v4", "v6")
        val message = sent(
            send(
                FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"), BOB to pub("v4"), CAROL to pub("v6-pqc"), "dave@example.invalid" to pub("v4"))),
                to = "$ALICE, $BOB", cc = CAROL, bcc = "dave@example.invalid",
            ),
        )

        assertEquals(listOf(listOf(ALICE, CAROL), listOf(BOB), listOf("dave@example.invalid")), message.deliveries.map { it.recipients })
        val (quantum, classical, blind) = message.deliveries.map { it.ciphertext }
        assertTrue(read("v6-pqc", quantum, signer = "v6-pqc")!!.contains("<p>Body</p>"))
        assertTrue(read("v4", classical, signer = "v4-pqc")!!.contains("<p>Body</p>"))
        assertTrue(read("v4", blind, signer = "v4-pqc")!!.contains("<p>Body</p>"))
        assertEquals("the post-quantum copy has no classical key in it", null, read("v4", quantum))
    }

    /** A classical key beside a post-quantum one of the same version would undo it. */
    @Test
    fun aClassicalV6KeyIsNotInThePostQuantumCopy() {
        hold("v4", "v6")
        val message = sent(send(FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"), BOB to pub("v6"))), to = "$ALICE, $BOB"))

        assertEquals(listOf(listOf(ALICE), listOf(BOB)), message.deliveries.map { it.recipients })
        assertEquals(null, read("v6", message.deliveries[0].ciphertext))
    }

    /** Bcc included, so only the account's own copy may say it. */
    @Test
    fun onlyTheSentCopyNamesWhoWasReachedWithoutPostQuantumEncryption() {
        hold("v4", "v6")
        val message = sent(send(FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"), BOB to pub("v4"))), bcc = BOB))

        assertTrue(read("v6-pqc", message.sentCopy, signer = "v6-pqc")!!.contains("$HEADER: $BOB\r\n"))
        assertFalse(read("v6-pqc", message.deliveries[0].ciphertext)!!.contains(HEADER))
        assertFalse(read("v4", message.deliveries[1].ciphertext)!!.contains(HEADER))
        assertFalse("nor outside the encryption", message.sentCopy.contains(HEADER))
    }

    @Test
    fun aFullyPostQuantumMessageHasNoSuchLine() {
        hold("v4", "v6")
        val message = sent(send(FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc")))))

        assertFalse(read("v6-pqc", message.sentCopy)!!.contains(HEADER))
    }

    /** Until every device of the account reads v6, its own copies stay on the v4 key. */
    @Test
    fun ownCopiesUseTheV6KeyOnceTheServerSaysEveryDeviceReadsIt() {
        for ((ready, reads, not) in listOf(Triple(true, "v6-pqc", "v4-pqc"), Triple(false, "v4-pqc", "v6-pqc"))) {
            transport.sent.clear()
            hold("v4", "v6")
            val message = sent(
                send(
                    FakeRecipientKeyResolver(keys(ALICE to pub("v4"))), account = both.copy(v6Ready = ready),
                    sendAt = java.time.Instant.parse("2030-01-01T10:00:00Z"),
                ),
            )
            for (copy in listOf(message.sentCopy, message.draftCopy!!)) {
                assertTrue("ready=$ready", read(reads, copy, signer = reads) != null)
                assertEquals("ready=$ready", null, read(not, copy))
            }
        }
    }

    /** The vault is opened after the keys are chosen; without a v6 key in it, v4 keys are asked for. */
    @Test
    fun aSignedMessageFromADeviceWithoutTheV6KeyGoesToTheV4Keys() {
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = keys(ALICE to pub("v4")) }
        val opener = FakeVaultOpener(keyToHold = null, during = { hold("v4") })

        val message = sent(send(resolver, opener = opener))

        assertEquals(listOf(true, false), resolver.questions.map { it.acceptsV6 })
        assertTrue(read("v4", message.deliveries.single().ciphertext, signer = "v4-pqc") != null)
    }

    @Test
    fun anUnsignedMessageNeedsNoV6KeyHere() {
        hold("v4")
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc")))

        val message = sent(send(resolver, account = v4Only, sign = false))

        assertEquals(1, resolver.calls)
        assertTrue(read("v6-pqc", message.deliveries.single().ciphertext) != null)
    }

    /** With no v4 key to fall back to, what is missing is the account's own v6 key on this device. */
    @Test
    fun aRecipientWithOnlyAV6KeyNeedsTheAccountsV6KeyHere() {
        for ((account, expected) in listOf(
            both to ClientSendOutcome.KeyNotTheAccounts,
            v4Only to ClientSendOutcome.KeysMissing(listOf(ALICE)),
        )) {
            hold("v4")
            val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = ResolveResult.Success(emptyList()) }
            assertEquals(expected, send(resolver, account = account))
        }
        assertTrue(transport.sent.isEmpty())
    }

    /** A server may still answer v6 when asked without it: refused, never sent unsigned. */
    @Test
    fun aV6KeyThatCannotBeSignedForSendsNothing() {
        for ((account, expected) in listOf(
            both to ClientSendOutcome.KeyNotTheAccounts,
            v4Only to ClientSendOutcome.EncryptFailed("your account has no key that can sign for $ALICE. Turn Sign off to send it."),
        )) {
            hold("v4")
            assertEquals(expected, send(FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))), account = account))
        }
        assertTrue(transport.sent.isEmpty())
    }

    /** Every held key a message uses is checked, not only the one for the account's own copies. */
    @Test
    fun aHeldKeyTheAccountNoLongerHasSignsNothing() {
        hold("v4", "v6")
        val replaced = AccountKeys(setOf(fingerprint("v4-pqc"), fingerprint("v6")))

        assertEquals(ClientSendOutcome.KeyNotTheAccounts, send(FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))), account = replaced))
        assertEquals(ClientSendOutcome.KeyNotTheAccounts, send(FakeRecipientKeyResolver(keys(ALICE to pub("v4"))), account = replaced.copy(v6Ready = true), sign = false))
        assertTrue(transport.sent.isEmpty())
    }

    /** [LocalSignerKey]s of a contact known by their v4 key, whose relay key is now a v6 one. */
    private fun pinned(name: String, confirmed: Boolean = false, pinned: Boolean = false) =
        mapOf(ALICE to listOf(LocalSignerKey(pub(name), confirmed = confirmed, pinned = pinned)))

    @Test
    fun aVerifiedV4KeyStaysInUseBesideANewV6Key() {
        for (pins in listOf(pinned("v4", confirmed = true), pinned("v4", pinned = true))) {
            transport.sent.clear()
            hold("v4", "v6")
            // Stripped: only the pinned bytes can be encrypted to.
            val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = keys(ALICE to strippedOfSubkeys(pub("v4"))) }

            val message = sent(send(resolver, pins = pins))

            assertEquals(listOf(true, false), resolver.questions.map { it.acceptsV6 })
            assertTrue(read("v4", message.deliveries.single().ciphertext, signer = "v4-pqc") != null)
        }
    }

    @Test
    fun aMerelySyncedV4KeyMovesToTheV6KeyBesideIt() {
        hold("v4", "v6")
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = keys(ALICE to pub("v4")) }

        val message = sent(send(resolver, pins = pinned("v4")))

        assertTrue(read("v6-pqc", message.deliveries.single().ciphertext, signer = "v6-pqc") != null)
    }

    /** A contact sync runs beside a send: what it changes while the prompt is up or the relay answers counts. */
    @Test
    fun aKeyRevokedOrReplacedWhileTheSendWaitsIsNotUsed() {
        val revoked = LocalSignerKey(revokedByOwner("v4"), confirmed = true, pinned = true)
        val other = LocalSignerKey(pub("v4-pqc"), confirmed = true, pinned = true)
        for ((now, expected) in listOf(
            revoked to ClientSendOutcome.RecipientKeyRevoked(listOf(ALICE)),
            other to ClientSendOutcome.KeyChanged(listOf(ALICE)),
        )) for (whilePrompted in listOf(true, false)) {
            EnrollmentSession.clear()
            if (!whilePrompted) hold("v4")
            val trusted = FakePinnedKeys(pinned("v4", confirmed = true, pinned = true))
            val change = { trusted.byAddress = mapOf(ALICE to listOf(now)) }
            val opener = FakeVaultOpener(keyToHold = null, during = { hold("v4"); change() })
            val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v4")))
            if (!whilePrompted) resolver.during = { change() }

            assertEquals(expected, send(resolver, account = v4Only, opener = opener, trusted = trusted))
            assertEquals(if (whilePrompted) 1 else 0, opener.opened)
        }
        assertTrue(transport.sent.isEmpty())
    }

    /** The same while the relay is asked for the older key. */
    @Test
    fun aKeyRevokedDuringTheSecondQuestionIsNotUsed() {
        hold("v4", "v6")
        val trusted = FakePinnedKeys(pinned("v4", confirmed = true, pinned = true))
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply {
            withoutV6 = keys(ALICE to pub("v4"))
            during = { if (!it.acceptsV6) trusted.byAddress = mapOf(ALICE to listOf(LocalSignerKey(revokedByOwner("v4"), confirmed = true, pinned = true))) }
        }

        assertEquals(ClientSendOutcome.RecipientKeyRevoked(listOf(ALICE)), send(resolver, trusted = trusted))
        assertTrue(transport.sent.isEmpty())
    }

    /** A key verified meanwhile is the one used, not a reason to fail. */
    @Test
    fun aKeyVerifiedWhileTheSendWaitsIsUsed() {
        val trusted = FakePinnedKeys(pinned("v4"))
        val opener = FakeVaultOpener(keyToHold = null, during = { hold("v4", "v6"); trusted.byAddress = pinned("v4", confirmed = true) })
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = keys(ALICE to pub("v4")) }

        val message = sent(send(resolver, opener = opener, trusted = trusted))

        assertTrue(read("v4", message.deliveries.single().ciphertext, signer = "v4-pqc") != null)
    }

    @Test
    fun keysThatNeverStopChangingSendNothing() {
        hold("v4", "v6")
        val trusted = FakePinnedKeys()
        var turn = 0
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply {
            withoutV6 = keys(ALICE to pub("v4"))
            during = { if (it.acceptsV6) trusted.byAddress = if (turn++ % 2 == 0) pinned("v4") else emptyMap() }
        }

        val outcome = send(resolver, trusted = trusted)

        assertTrue("$outcome", outcome is ClientSendOutcome.EncryptFailed)
        assertEquals(3, resolver.questions.count { it.acceptsV6 })
        assertTrue(transport.sent.isEmpty())
    }

    /** Read when the keys are chosen, before encryption, and once more when the message is ready to leave. */
    @Test
    fun aKeyThatChangesDuringEncryptionSendsNothing() {
        hold("v4")
        val trusted = FakePinnedKeys(pinned("v4", confirmed = true, pinned = true))
        trusted.before = { if (it == 3) trusted.byAddress = mapOf(ALICE to listOf(LocalSignerKey(revokedByOwner("v4"), confirmed = true, pinned = true))) }

        val outcome = send(FakeRecipientKeyResolver(keys(ALICE to pub("v4"))), account = v4Only, trusted = trusted)

        assertEquals(ClientSendOutcome.EncryptFailed("a contact's key changed just now; try again"), outcome)
        assertEquals(3, trusted.snapshots)
        assertTrue(transport.sent.isEmpty())
    }

    /** Every copy repeats the attachments, and the relay refuses a request over 64 MiB. */
    @Test
    fun attachmentsThatDoNotFitEveryCopyAreRefused() {
        // Webmail's figures for 1, 2, 3, 4 and 40 copies.
        assertEquals(
            listOf(13_697_024L, 13_697_024L, 11_534_336L, 8_388_608L, 0L),
            listOf(1, 2, 3, 4, 40).map(::encryptedAttachmentBudget),
        )
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"), "bob@example.invalid" to pub("v4"), "cy@example.invalid" to pub("v4-pqc")))
        val opener = FakeVaultOpener()

        // No choice of keys makes room for this one, so nobody is asked to unlock for it.
        assertEquals(
            ClientSendOutcome.EncryptFailed("the attachments are 13.1 MB together, and 13.1 MB fit in a message of 2 encrypted copies"),
            send(resolver, opener = opener, cc = "bob@example.invalid, cy@example.invalid", attached = 13_697_025),
        )
        assertEquals(0, opener.opened)

        hold("v4", "v6")
        assertEquals(
            ClientSendOutcome.EncryptFailed("the attachments are 8.0 MB together, and 8.0 MB fit in a message of 4 encrypted copies"),
            send(resolver, opener = opener, cc = "bob@example.invalid, cy@example.invalid", attached = 8_388_609),
        )
        assertTrue(transport.sent.isEmpty())
    }

    /** Without the v6 key here both are reached by v4, in one copy, which has room for more than two have. */
    @Test
    fun attachmentsAreMeasuredAgainstTheCopiesThatAreSent() {
        hold("v4")
        val bob = "bob@example.invalid"
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"), bob to pub("v4"))).apply {
            withoutV6 = keys(ALICE to pub("v4"), bob to pub("v4"))
        }

        val message = sent(send(resolver, account = v4Only, cc = bob, attached = 12 * 1024 * 1024))

        assertEquals(listOf(ALICE, bob), message.deliveries.single().recipients)
    }

    /** The v6 key is an addition only while the known v4 key is still there. */
    @Test
    fun aV6KeyInPlaceOfTheKnownV4KeyIsAChangedKey() {
        val gone = mapOf(
            "another v4 key" to keys(ALICE to pub("v4-pqc")),
            "still the v6 key" to keys(ALICE to pub("v6-pqc")),
            "no v4 key" to ResolveResult.Success(emptyList()),
            "marked as changed" to keys(ALICE to pub("v4"), tier = "key_changed"),
            "not usable" to resolvedAll(listOf(ALICE), pub("v4"), usable = false),
        )
        for ((what, answer) in gone) for (pins in listOf(pinned("v4", confirmed = true), pinned("v4"))) {
            hold("v4", "v6")
            val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = answer }
            assertEquals(what, ClientSendOutcome.KeyChanged(listOf(ALICE)), send(resolver, pins = pins))
        }
        assertTrue(transport.sent.isEmpty())
    }

    @Test
    fun noAnswerAboutTheV4KeySendsNothing() {
        hold("v4", "v6")
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = ResolveResult.Failed("offline") }

        assertEquals(ClientSendOutcome.ResolveFailed("offline"), send(resolver, pins = pinned("v4", confirmed = true)))
        assertTrue(transport.sent.isEmpty())
    }

    /** A known v6 key is compared like any other; the v4 question is only for contacts known by v4. */
    @Test
    fun anotherV6KeyThanTheKnownOneIsAChangedKey() {
        hold("v4", "v6")
        val resolver = FakeRecipientKeyResolver(keys(ALICE to pub("v6-pqc"))).apply { withoutV6 = keys(ALICE to pub("v4")) }
        val pins = mapOf(ALICE to listOf(LocalSignerKey(pub("v4"), confirmed = true), LocalSignerKey(pub("v6"), confirmed = true)))

        assertEquals(ClientSendOutcome.KeyChanged(listOf(ALICE)), send(resolver, pins = pins))
        assertEquals(1, resolver.calls)
    }

    @Test
    fun aDraftIsKeptUnderTheAccountsOwnKey() = runBlocking {
        for ((account, reads) in listOf(both to "v6-pqc", both.copy(v6Ready = false) to "v4-pqc")) {
            hold("v4", "v6")
            var saved = ""
            val outcome = ClientEncryptedDraftSaver(FakeVaultOpener(), "me@example.invalid", { account }) {
                saved = it.pgpDraft
                MailOutcome.Success(Unit)
            }.save(MailDraft(to = ALICE, cc = "", bcc = "", subject = "s", body = "Draft body", mode = "plain"))

            assertEquals(DraftSaveOutcome.Saved, outcome)
            assertTrue(read(reads, saved, signer = reads)!!.contains("Draft body"))
        }
    }

    @Test
    fun theAccountsKeysAreHashedHereFromTheServersAnswer() {
        val answer = PgpBootstrapResult.Success(
            hasIdentity = true, protection = "client", publicKey = pub("v4-pqc"), publicKeyV6 = pub("v6-pqc"), v6Ready = true,
        )
        assertEquals(both, accountKeysFromBootstrap(answer))
        assertEquals(v4Only, accountKeysFromBootstrap(answer.copy(publicKeyV6 = "", v6Ready = false)))
        assertEquals("one that can't be read leaves the whole answer untold", null, accountKeysFromBootstrap(answer.copy(publicKeyV6 = "broken")))
        assertEquals(null, accountKeysFromBootstrap(answer.copy(publicKey = "", publicKeyV6 = "")))
    }
}
