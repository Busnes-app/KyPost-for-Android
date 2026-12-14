package org.kysecurity.mail.push

/** What the pairing screen offers, given what can carry push on this phone.
 *
 *  [firebaseAvailable] is [ChannelPushTransport.firebaseAvailable]; [unifiedPushReady] means a
 *  distributor has already handed this app an endpoint. */
data class PushChoice(val firebaseAvailable: Boolean, val unifiedPushReady: Boolean) {

    /** Pairing registers a push credential; with neither transport it can only fail. */
    val canPair: Boolean get() = firebaseAvailable || unifiedPushReady

    /** Without Firebase the only way to pair is UnifiedPush, so the screen starts it unasked. */
    val autoRegistersUnifiedPush: Boolean get() = !firebaseAvailable && !unifiedPushReady

    /** UnifiedPush is shown selected when it is registered, and whenever Firebase cannot be. */
    fun showsUnifiedPush(registeredUnifiedPush: Boolean): Boolean = registeredUnifiedPush || !firebaseAvailable
}
