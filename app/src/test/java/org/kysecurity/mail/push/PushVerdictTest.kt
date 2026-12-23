package org.kysecurity.mail.push

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.mail.push.PushVerdict.DROP
import org.kysecurity.mail.push.PushVerdict.PULL
import org.kysecurity.mail.push.PushVerdict.TAKE

/** Every way a push arrives against every state of the phone. `OldAccountPushTest.everyPushInEveryState` reaches
 *  the states for real. */
class PushVerdictTest {
    /** Route, what the push names, what the pairing knows of its own ID. */
    private val arrivals = listOf(
        Triple(CHANNEL_TRANSPORT, null, "a"), Triple(CHANNEL_TRANSPORT, "", "a"), Triple(CHANNEL_TRANSPORT, "a", "a"),
        Triple(CHANNEL_TRANSPORT, "b", "a"), Triple(CHANNEL_TRANSPORT, "a", null),
        Triple(UNIFIED_PUSH_TRANSPORT, null, "a"), Triple(UNIFIED_PUSH_TRANSPORT, "a", "a"),
        Triple(UNIFIED_PUSH_TRANSPORT, "b", "a"), Triple(UNIFIED_PUSH_TRANSPORT, "a", null),
    )

    private fun row(paired: Boolean, routeOwed: Boolean, accountLeft: Boolean) = arrivals.map { (route, named, ours) ->
        pushVerdict(route, named, ours, paired, routeOwed, accountLeft)
    }

    @Test
    fun theFirstAccountOnThisPhone() = assertEquals(
        listOf(TAKE, TAKE, TAKE, DROP, TAKE, TAKE, TAKE, DROP, TAKE),
        row(paired = true, routeOwed = false, accountLeft = false),
    )

    @Test
    fun anotherAccountWasHereAndItsRouteIsCut() = assertEquals(
        listOf(PULL, PULL, TAKE, DROP, PULL, TAKE, TAKE, DROP, TAKE),
        row(paired = true, routeOwed = false, accountLeft = true),
    )

    @Test
    fun theRouteOfAnotherAccountIsOwed() {
        for (accountLeft in listOf(false, true)) assertEquals(
            listOf(PULL, PULL, PULL, DROP, PULL, PULL, PULL, DROP, PULL),
            row(paired = true, routeOwed = true, accountLeft = accountLeft),
        )
    }

    /** Also while one is being removed or replaced. */
    @Test
    fun noAccount() {
        for (routeOwed in listOf(false, true)) for (accountLeft in listOf(false, true)) assertEquals(
            arrivals.map { DROP }, row(paired = false, routeOwed = routeOwed, accountLeft = accountLeft),
        )
    }
}
