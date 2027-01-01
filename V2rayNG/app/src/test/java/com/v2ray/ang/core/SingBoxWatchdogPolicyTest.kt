package com.v2ray.ang.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SingBoxWatchdogPolicyTest {

    @Test
    fun firstDeathRestartsSecondGivesUp() {
        val policy = SingBoxWatchdogPolicy()
        assertEquals(SingBoxWatchdogPolicy.Action.RESTART, policy.onCoreDeath())
        assertEquals(SingBoxWatchdogPolicy.Action.GIVE_UP, policy.onCoreDeath())
        assertEquals(SingBoxWatchdogPolicy.Action.GIVE_UP, policy.onCoreDeath())
    }

    @Test
    fun restartBudgetIsSpentOnce() {
        val policy = SingBoxWatchdogPolicy()
        assertEquals(0, policy.restartsUsed())
        policy.onCoreDeath()
        assertEquals(1, policy.restartsUsed())
        policy.onCoreDeath()
        assertEquals(1, policy.restartsUsed())
    }

    @Test
    fun newSessionGetsFreshBudget() {
        val first = SingBoxWatchdogPolicy()
        first.onCoreDeath()
        assertEquals(SingBoxWatchdogPolicy.Action.GIVE_UP, first.onCoreDeath())

        val second = SingBoxWatchdogPolicy()
        assertEquals(SingBoxWatchdogPolicy.Action.RESTART, second.onCoreDeath())
    }

    @Test
    fun zeroBudgetGivesUpImmediately() {
        val policy = SingBoxWatchdogPolicy(maxRestarts = 0)
        assertEquals(SingBoxWatchdogPolicy.Action.GIVE_UP, policy.onCoreDeath())
    }
}
