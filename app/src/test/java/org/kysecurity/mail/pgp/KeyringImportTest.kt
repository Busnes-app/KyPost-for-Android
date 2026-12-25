package org.kysecurity.mail.pgp

import org.kysecurity.mail.ProcessState
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The local import sequence, against fakes: validate, then replacement safety, then a durable
 *  seal, then the session, then completion. Nothing on any other path. */
class KeyringImportTest {

    private val fixture = SharedFixtures.keyring()
    private val ring = fixture["ring"]!!.jsonObject
    private val ringBytes = ring.toString().toByteArray(Charsets.UTF_8)
    private val active = ring["activeFingerprint"]!!.jsonPrimitive.content

    /** The same keys in the same generation, written differently: what changed can't be told. */
    private val otherRingBytes = JsonObject(ring - "format" + ("format" to ring.getValue("format"))).toString().toByteArray(Charsets.UTF_8)

    private val sealer = FakeVaultSealer()
    private val transport = FakeEnrollmentTransport()
    private val events = mutableListOf<String>()

    @After fun cleanup() = EnrollmentSession.clear()

    private fun opener(outcome: OpenOutcome, key: String? = null) = FakeVaultOpener(outcome, key)

    private suspend fun import(
        bytes: ByteArray = ringBytes,
        expected: String = active,
        opener: VaultOpener,
        sealed: VaultRecordKind? = null,
    ) = importKeyring(bytes, expected, ENVELOPE_VERSION_KEYRING, opener, { sealed }, sealer, EnrollmentTurn(), onLocalComplete = { events += "complete" })

    /** The account is left, or the app locks, while the seal's prompt is up. */
    @Test
    fun anImportThatEndsTooLateStoresAndHoldsNothing() = runBlocking {
        val tooLate = mapOf<String, () -> Unit>(
            "erased" to { EnrollmentTurn.erase { } },
            "unpaired" to { ProcessState.advanceGeneration() },
            "locked" to { EnrollmentSession.clear() },
        )
        for ((name, happens) in tooLate) {
            sealer.onSeal = happens
            assertEquals(name, KeyringImportOutcome.Cancelled, import(opener = opener(OpenOutcome.NotEnrolled)))
            assertEquals(name, 0, sealer.stored)
            assertFalse(name, EnrollmentSession.isHeld())
        }
        assertTrue(events.isEmpty())
    }

    /** Between the write and holding the key: the record is the teardown's to erase, and nothing is held. */
    @Test
    fun aKeyErasedRightAfterItWasStoredIsNotHeld() = runBlocking {
        val late = object : VaultSealer by sealer {
            override suspend fun seal(
                plaintext: ByteArray, kind: VaultRecordKind, turn: EnrollmentTurn, ack: EnrollmentReport.Keyring?,
            ) = sealer.seal(plaintext, kind, turn, ack).also { EnrollmentTurn.erase { } }
        }
        val outcome = importKeyring(ringBytes, active, ENVELOPE_VERSION_KEYRING, opener(OpenOutcome.NotEnrolled), { null },
            late, EnrollmentTurn(), onLocalComplete = { events += "complete" })

        assertEquals(KeyringImportOutcome.Cancelled, outcome)
        assertEquals(1, sealer.stored)
        assertFalse(EnrollmentSession.isHeld())
        assertTrue(events.isEmpty())
    }

    /** A lock between the write and holding the key: the record is complete and this account's, so the
     *  import is done, and nothing is held. */
    @Test
    fun aLockRightAfterTheStoreStillImports() = runBlocking {
        val late = object : VaultSealer by sealer {
            override suspend fun seal(
                plaintext: ByteArray, kind: VaultRecordKind, turn: EnrollmentTurn, ack: EnrollmentReport.Keyring?,
            ) = sealer.seal(plaintext, kind, turn, ack).also { EnrollmentSession.clear() }
        }
        val outcome = importKeyring(ringBytes, active, ENVELOPE_VERSION_KEYRING, opener(OpenOutcome.NotEnrolled), { null },
            late, EnrollmentTurn(), onLocalComplete = { events += "complete" })

        assertEquals(KeyringImportOutcome.Imported, outcome)
        assertEquals(1, sealer.stored)
        assertFalse(EnrollmentSession.isHeld())
        assertEquals(listOf("complete"), events)
    }

    /** The same for a ring that is on disk already. */
    @Test
    fun aLockDuringAReplayStillCompletes() = runBlocking {
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringBytes, active)))
        val outcome = importKeyring(ringBytes, active, ENVELOPE_VERSION_KEYRING, opener(OpenOutcome.Opened),
            { EnrollmentSession.clear(); VaultRecordKind.KEYRING }, sealer, EnrollmentTurn(), onLocalComplete = { events += "complete" })

        assertEquals(KeyringImportOutcome.Replayed, outcome)
        assertEquals(1, sealer.replayedAcks.size)
        assertFalse(EnrollmentSession.isHeld())
    }

    /** Teardown and key invalidation delete the record without clearing the session, so a held
     *  ring proves nothing about the disk; only a sealed keyring record makes a replay. */
    @Test
    fun aHeldRingWithNoRecordBehindItIsSealedNotReplayed() = runBlocking {
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringBytes, active)))
        sealer.onSeal = { events += "seal(held=${EnrollmentSession.isHeld()})" }

        val outcome = import(opener = opener(OpenOutcome.NotEnrolled), sealed = null)

        assertEquals(KeyringImportOutcome.Imported, outcome)
        assertEquals(listOf(VaultRecordKind.KEYRING), sealer.kinds)
        assertEquals(listOf("seal(held=true)", "complete"), events)
        assertArrayEquals(ringBytes, sealer.received.single())
    }

    @Test
    fun aHeldRingOverALegacyRecordIsRefused() = runBlocking {
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringBytes, active)))

        val outcome = import(opener = opener(OpenOutcome.NotEnrolled), sealed = VaultRecordKind.LEGACY_ARMOR)

        assertEquals(KeyringImportOutcome.RefusedIncomparable, outcome)
        assertTrue(sealer.received.isEmpty())
        assertTrue(events.isEmpty())
    }

    @Test
    fun aFreshImportSealsThenInstallsThenCompletes() = runBlocking {
        sealer.onSeal = { events += "seal(held=${EnrollmentSession.isHeld()})" }

        val outcome = import(opener = opener(OpenOutcome.NotEnrolled))

        assertEquals(KeyringImportOutcome.Imported, outcome)
        assertEquals(listOf("seal(held=false)", "complete"), events)
        assertEquals(listOf(VaultRecordKind.KEYRING), sealer.kinds)
        assertArrayEquals("the original bytes are what was sealed", ringBytes, sealer.received.single())
        assertEquals(active, EnrollmentSession.withKeyring { it.activeFingerprint })
        assertTrue("no acknowledgement of any kind", transport.reported.isEmpty() && transport.durableReports == 0)
    }

    @Test
    fun anInvalidRingTouchesNothing() = runBlocking {
        val previous = opener(OpenOutcome.NotEnrolled)

        assertEquals(KeyringImportOutcome.InvalidRing, import(expected = "A".repeat(40), opener = previous))
        assertEquals(KeyringImportOutcome.InvalidRing, import(bytes = "{}".toByteArray(), opener = previous))

        assertEquals("the vault was not even opened", 0, previous.opened)
        assertTrue(sealer.received.isEmpty())
        assertFalse(EnrollmentSession.isHeld())
        assertTrue(events.isEmpty())
    }

    @Test
    fun aFailedOrCancelledSealInstallsNothingAndCompletesNothing() = runBlocking {
        for (failure in listOf(SealOutcome.Failed("disk full"), SealOutcome.Cancelled, SealOutcome.NoSecureLockScreen)) {
            sealer.outcome = failure
            val outcome = import(opener = opener(OpenOutcome.NotEnrolled))
            assertEquals(failure.toString(), failure::class.simpleName, outcome::class.simpleName)
            assertFalse("no partial session install", EnrollmentSession.isHeld())
            assertTrue(events.isEmpty())
        }
        assertEquals(3, sealer.received.size)
    }

    @Test
    fun aPreviousVaultThatWillNotOpenIsNeverReplaced() = runBlocking {
        for (blocked in listOf(OpenOutcome.Cancelled, OpenOutcome.Failed("key invalidated"), OpenOutcome.NoSecureLockScreen)) {
            val outcome = import(opener = opener(blocked))
            assertEquals(blocked.toString(), blocked::class.simpleName, outcome::class.simpleName)
        }
        assertTrue("nothing sealed over an unopened record", sealer.received.isEmpty())
        assertFalse(EnrollmentSession.isHeld())
        assertTrue(events.isEmpty())
    }

    @Test
    fun theExactSameBytesReplayWithoutResealing() = runBlocking {
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringBytes, active)))

        val outcome = import(opener = opener(OpenOutcome.Opened), sealed = VaultRecordKind.KEYRING)

        assertEquals(KeyringImportOutcome.Replayed, outcome)
        assertTrue(sealer.received.isEmpty())
        assertEquals(listOf("complete"), events)
        assertNotNull(EnrollmentSession.withKeyring { it })
    }

    @Test
    fun aDifferentRingIsRefusedAndThePreviousOneKept() = runBlocking {
        EnrollmentSession.putKeyring(requireNotNull(parsePgpKeyring(ringBytes, active)))

        val outcome = import(bytes = otherRingBytes, opener = opener(OpenOutcome.Opened), sealed = VaultRecordKind.KEYRING)

        assertEquals(KeyringImportOutcome.RefusedIncomparable, outcome)
        assertTrue(sealer.received.isEmpty())
        assertTrue(events.isEmpty())
        assertEquals(2L, EnrollmentSession.withKeyring { it.materialGeneration })
    }

    @Test
    fun legacyArmorIsIncomparableAndKept() = runBlocking {
        val outcome = import(opener = opener(OpenOutcome.Opened, TestPgpPrivateKey.ARMORED_PRIVATE))

        assertEquals(KeyringImportOutcome.RefusedIncomparable, outcome)
        assertTrue(sealer.received.isEmpty())
        assertTrue(events.isEmpty())
        assertEquals(TestPgpPrivateKey.ARMORED_PRIVATE, EnrollmentSession.peekForTest())
        assertNull(EnrollmentSession.withKeyring { it })
    }
}
