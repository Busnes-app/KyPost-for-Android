package org.kysecurity.mail.push

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PushChoiceTest {

    @Test
    fun withoutFirebaseOrDistributorPairingIsRefused() {
        assertFalse(PushChoice(firebaseAvailable = false, unifiedPushReady = false).canPair)
    }

    @Test
    fun aDistributorEndpointAllowsPairingWithoutFirebase() {
        assertTrue(PushChoice(firebaseAvailable = false, unifiedPushReady = true).canPair)
    }

    @Test
    fun firebaseAloneAllowsPairing() {
        assertTrue(PushChoice(firebaseAvailable = true, unifiedPushReady = false).canPair)
    }

    @Test
    fun withoutFirebaseUnifiedPushIsTheSelectedTransport() {
        val choice = PushChoice(firebaseAvailable = false, unifiedPushReady = false)
        assertTrue(choice.showsUnifiedPush(registeredUnifiedPush = false))
    }

    @Test
    fun withFirebaseTheRegisteredTransportIsShown() {
        val choice = PushChoice(firebaseAvailable = true, unifiedPushReady = true)
        assertFalse(choice.showsUnifiedPush(registeredUnifiedPush = false))
        assertTrue(choice.showsUnifiedPush(registeredUnifiedPush = true))
    }

    @Test
    fun withoutFirebaseOrEndpointUnifiedPushStartsByItself() {
        assertTrue(PushChoice(firebaseAvailable = false, unifiedPushReady = false).autoRegistersUnifiedPush)
    }

    @Test
    fun noAutomaticRegistrationWhenFirebaseWorksOrAnEndpointExists() {
        assertFalse(PushChoice(firebaseAvailable = true, unifiedPushReady = false).autoRegistersUnifiedPush)
        assertFalse(PushChoice(firebaseAvailable = false, unifiedPushReady = true).autoRegistersUnifiedPush)
    }
}
