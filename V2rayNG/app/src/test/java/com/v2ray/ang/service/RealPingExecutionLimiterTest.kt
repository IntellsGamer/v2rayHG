package com.v2ray.ang.service

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

class RealPingExecutionLimiterTest {

    @Test
    fun singBoxMeasurementsAreCappedWithUniqueSlots() {
        runBlocking {
            val active = AtomicInteger(0)
            val maxActive = AtomicInteger(0)
            val slotsInUse = java.util.Collections.synchronizedSet(mutableSetOf<Int>())
            val duplicateSlot = AtomicInteger(0)

            List(12) {
                async(Dispatchers.Default) {
                    RealPingExecutionLimiter.runSingBox { slot ->
                        if (!slotsInUse.add(slot)) duplicateSlot.incrementAndGet()
                        val current = active.incrementAndGet()
                        maxActive.accumulateAndGet(current, ::maxOf)
                        Thread.sleep(20)
                        active.decrementAndGet()
                        slotsInUse.remove(slot)
                    }
                }
            }.awaitAll()

            assertTrue(maxActive.get() <= RealPingExecutionLimiter.SING_BOX_MAX_CONCURRENT)
            assertEquals(0, duplicateSlot.get())
        }
    }
}
