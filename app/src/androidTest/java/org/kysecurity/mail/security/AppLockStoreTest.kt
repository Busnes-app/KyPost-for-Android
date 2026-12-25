package org.kysecurity.mail.security

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.mail.whileNothingCanBeSaved

@RunWith(AndroidJUnit4::class)
class AppLockStoreTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()

    @Before
    fun resetState() {
        AppLockStore(context).reset()
    }

    @Test
    fun setPin_thenVerifyPin_succeedsWithCorrectPin() {
        val store = AppLockStore(context)
        store.setPin("123456".toCharArray())
        assertTrue(store.verifyPin("123456".toCharArray()))
    }

    @Test
    fun aPinThatIsNotOnDiskLeavesThePreviousOne() {
        val store = AppLockStore(context)
        assertEquals(SaveResult.SAVED, store.setPin("482913".toCharArray()))

        whileNothingCanBeSaved(context, "app_lock_secure") {
            assertEquals("the undo fails too", SaveResult.UNCERTAIN, store.setPin("903471".toCharArray()))
        }

        assertTrue(store.verifyPin("482913".toCharArray()))
        assertFalse(store.verifyPin("903471".toCharArray()))
    }

    /** Whichever of the two files can't be written: the lock is off now and after a restart. */
    @Test
    fun aLockThatIsNotOnDiskStaysOff() {
        for (file in listOf("app_lock_secure", "app_lock_tripwire")) {
            val store = AppLockStore(context)
            assertEquals(SaveResult.SAVED, store.setPin("482913".toCharArray()))

            whileNothingCanBeSaved(context, file) {
                assertFalse(file, store.enableLock())
            }

            assertFalse(file, store.isLockEnabled())
            assertEquals("$file: nothing may look like tampering", TripwireState.NEVER_CONFIGURED, store.tripwireState())
            assertTrue("$file: and it can be turned on later", store.enableLock())
            assertTrue(store.isLockEnabled())
            assertEquals(TripwireState.CONFIGURED, store.tripwireState())
            store.reset()
        }
    }

    @Test
    fun aSettingThatIsNotOnDiskKeepsItsValue() {
        val store = AppLockStore(context)
        store.setBiometricEnabled(true)
        store.setWipeAfterAttempts(30)

        whileNothingCanBeSaved(context, "app_lock_secure") {
            assertFalse(store.setBiometricEnabled(false))
            assertFalse(store.setCredentialPinGateEnabled(true))
            assertFalse(store.setWipeAfterAttempts(10))
        }

        assertTrue(store.isBiometricEnabled())
        assertFalse(store.isCredentialPinGateEnabled())
        assertEquals(30, store.wipeAfterAttempts())
    }

    @Test
    fun verifyPin_fails_withWrongPin() {
        val store = AppLockStore(context)
        store.setPin("123456".toCharArray())
        assertFalse(store.verifyPin("000000".toCharArray()))
    }

    @Test
    fun lockEnabled_defaultsFalse_andPersistsWhenSet() {
        val store = AppLockStore(context)
        assertFalse(store.isLockEnabled())
        store.enableLock()
        assertTrue(AppLockStore(context).isLockEnabled())
    }

    @Test
    fun failedAttempts_incrementAndReset() {
        val store = AppLockStore(context)
        assertEquals(1, store.incrementFailedAttempts())
        assertEquals(2, store.incrementFailedAttempts())
        store.resetFailedAttempts()
        assertEquals(1, store.incrementFailedAttempts())
    }

    @Test
    fun reset_clearsPinAndLockState() {
        val store = AppLockStore(context)
        store.setPin("123456".toCharArray())
        store.enableLock()
        store.incrementFailedAttempts()

        store.reset()

        val fresh = AppLockStore(context)
        assertFalse(fresh.isLockEnabled())
        assertFalse(fresh.verifyPin("123456".toCharArray()))
        assertEquals(1, fresh.incrementFailedAttempts())
    }

    @Test
    fun tripwire_isUnsetUntilALockIsConfigured() {
        val store = AppLockStore(context)
        assertFalse(store.wasLockEnabled())
        assertEquals(false, store.tripwireBroken())
    }

    @Test
    fun tripwire_recordsThatALockExisted_andClearsWhenTheLockIsTurnedOff() {
        val store = AppLockStore(context)
        store.setPin("482913".toCharArray())
        store.enableLock()
        assertTrue(AppLockStore(context).wasLockEnabled())

        // reset() is the disarm path "Require Unlock to Open" calls, and now the only one.
        store.reset()
        assertFalse(AppLockStore(context).wasLockEnabled())
    }

    @Test
    fun tripwire_trips_whenTheEncryptedStateVanishesWhileALockWasConfigured() {
        val store = AppLockStore(context)
        store.setPin("482913".toCharArray())
        store.enableLock()

        // Simulates an attacker deleting the keyset (or OS-level key invalidation) to turn the
        // lock off. The old behaviour was to recreate the file empty and report "no lock
        // configured", opening straight into the inbox with every cached message still on disk.
        context.deleteSharedPreferences("app_lock_secure")

        val recovered = AppLockStore(context)
        assertFalse(recovered.isLockEnabled())
        assertEquals("deleting the encrypted store must be detectable", true, recovered.tripwireBroken())
    }

    @Test
    fun corruptedKeyset_doesNotCrash_andTripsTheTripwire() {
        val store = AppLockStore(context)
        store.setPin("482913".toCharArray())
        store.enableLock()

        val rawPrefs = context.getSharedPreferences("app_lock_secure", android.content.Context.MODE_PRIVATE)
        val valueKeysetKey = "__androidx_security_crypto_encrypted_prefs_value_keyset__"
        val originalKeyset = rawPrefs.getString(valueKeysetKey, null)
        assertTrue("expected an existing value keyset to corrupt", !originalKeyset.isNullOrEmpty())
        val corrupted = originalKeyset!!.toCharArray().also { chars ->
            // Flip a handful of chars mid-string so the keyset is still non-blank but its AEAD
            // ciphertext/tag no longer verifies against the real Keystore key.
            for (i in chars.indices step 7) chars[i] = if (chars[i] == 'A') 'B' else 'A'
        }.concatToString()
        rawPrefs.edit().putString(valueKeysetKey, corrupted).commit()

        // Must not throw despite the corrupted keyset (this line crashed before the fix).
        val recovered = AppLockStore(context)

        assertFalse("corrupted store should reset to unlocked, not stale/garbage data", recovered.isLockEnabled())

        // But "unlocked" alone is not an acceptable outcome: the tripwire is what turns this into
        // a wipe at startup rather than a free pass into the cached mailbox.
        assertEquals("a corrupted keyset must trip the tripwire", true, recovered.tripwireBroken())

        // The reset must leave a genuinely working store behind, not just a non-crashing shell.
        recovered.setPin("903471".toCharArray())
        assertTrue(AppLockStore(context).verifyPin("903471".toCharArray()))
        assertEquals("setting a new PIN clears the tripwire", false, AppLockStore(context).tripwireBroken())
    }

    /** Deleting both prefs files used to erase the lock silently; a Keystore alias now survives it. */
    @Test
    fun tripwire_trips_whenBothPreferenceFilesAreDeleted() {
        val store = AppLockStore(context)
        store.setPin("482913".toCharArray())
        store.enableLock()

        context.deleteSharedPreferences("app_lock_secure")
        context.deleteSharedPreferences("app_lock_tripwire")

        val recovered = AppLockStore(context)
        assertFalse(recovered.isLockEnabled())
        assertEquals("deleting both files must still be detectable", true, recovered.tripwireBroken())
    }

    /** A forged marker on a store that never had a lock has nothing to protect, so no wipe. */
    @Test
    fun tripwire_doesNotFireOnAForgedMarkerWhenNoLockWasEverConfigured() {
        // Nothing configured: no PIN, no lock, and crucially no Keystore alias.
        AppLockStore(context).reset()

        context.getSharedPreferences("app_lock_tripwire", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("lock_was_enabled", true)
            .putString("lock_was_enabled_mac", "Zm9yZ2Vk")
            .commit()

        assertEquals(
            "a forged marker with no Keystore key behind it must not arm a wipe",
            false,
            AppLockStore(context).tripwireBroken(),
        )
    }

    /** Turning the lock off must not leave the durable marker armed — otherwise the next launch
     *  reads "a lock was configured" over a store with no PIN hash and wipes. */
    @Test
    fun tripwire_isDisarmedWhenTheLockIsTurnedOff() {
        val store = AppLockStore(context)
        store.setPin("482913".toCharArray())
        store.enableLock()

        store.reset()

        val recovered = AppLockStore(context)
        assertFalse(recovered.wasLockEnabled())
        assertEquals(false, recovered.tripwireBroken())
    }

    /** The answer is kept in memory for the whole process, so every change must drop it. */
    @Test
    fun theKeptAnswerFollowsALockThatIsTurnedOnAndOff() {
        val store = AppLockStore(context)
        assertEquals(TripwireState.NEVER_CONFIGURED, store.tripwireState())

        store.setPin("482913".toCharArray())
        store.enableLock()
        assertEquals(TripwireState.CONFIGURED, AppLockStore(context).tripwireState())

        store.reset()
        assertEquals(TripwireState.NEVER_CONFIGURED, AppLockStore(context).tripwireState())
    }

    /** What decides about a wipe never comes from memory. */
    @Test
    fun theCheckAtTheStartReadsFromThePhone() {
        val store = AppLockStore(context)
        assertEquals(TripwireState.NEVER_CONFIGURED, store.tripwireState())
        // Behind the store's back: a key without its marker is what a deleted marker leaves.
        KeystoreTripwireKey.ensureExists()
        try {
            assertEquals("screens ask the kept answer", TripwireState.NEVER_CONFIGURED, store.tripwireState())
            assertEquals(true, store.tripwireBroken())
        } finally {
            store.reset()
        }
    }

    /** A silent salt overwrite left the device secret wrapped under a key nothing reproduces.
     *
     *  The loser of a race gets the winner's salt back rather than an exception: throwing here
     *  escaped AppLockManager's PIN paths, which catch only PepperUnavailableException. */
    @Test
    fun credentialSalt_neverOverwrites_andReturnsThePersistedOne() {
        val store = AppLockStore(context)
        val first = store.putCredentialSaltIfAbsent(ByteArray(16) { 1 })
        val second = store.putCredentialSaltIfAbsent(ByteArray(16) { 2 })

        assertTrue("the first mint must win", first.contentEquals(ByteArray(16) { 1 }))
        assertTrue("a later mint must return the persisted salt, not its candidate", second.contentEquals(first))
        assertTrue("and must not have overwritten it", store.credentialSalt()!!.contentEquals(first))
        // A separate instance must agree; the lock ordering them is companion-scoped, not per-field.
        assertTrue(AppLockStore(context).credentialSalt()!!.contentEquals(first))
    }
}
