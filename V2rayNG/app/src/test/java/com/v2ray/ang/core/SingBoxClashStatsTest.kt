package com.v2ray.ang.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class SingBoxClashStatsTest {

    @Test
    fun parsesClashConnectionsTotals() {
        val body = """{"downloadTotal":123456,"uploadTotal":7890,"connections":[{"id":"a"}]}"""
        assertEquals(
            SingBoxClashStats.Totals(downloadTotal = 123456L, uploadTotal = 7890L),
            SingBoxClashStats.parseConnections(body),
        )
    }

    @Test
    fun parsesNumericStringTotals() {
        val body = """{"downloadTotal":"42","uploadTotal":"7"}"""
        assertEquals(
            SingBoxClashStats.Totals(downloadTotal = 42L, uploadTotal = 7L),
            SingBoxClashStats.parseConnections(body),
        )
    }

    @Test
    fun rejectsUnexpectedShapes() {
        assertNull(SingBoxClashStats.parseConnections(null))
        assertNull(SingBoxClashStats.parseConnections(""))
        assertNull(SingBoxClashStats.parseConnections("not json"))
        assertNull(SingBoxClashStats.parseConnections("""[1,2,3]"""))
        assertNull(SingBoxClashStats.parseConnections("""{"downloadTotal":1}"""))
        assertNull(SingBoxClashStats.parseConnections("""{"uploadTotal":1}"""))
        assertNull(SingBoxClashStats.parseConnections("""{"downloadTotal":null,"uploadTotal":1}"""))
        assertNull(SingBoxClashStats.parseConnections("""{"downloadTotal":{},"uploadTotal":1}"""))
        assertNull(SingBoxClashStats.parseConnections("""{"downloadTotal":"x","uploadTotal":1}"""))
    }

    @Test
    fun negativeTotalsClampToZero() {
        val body = """{"downloadTotal":-5,"uploadTotal":-1}"""
        assertEquals(
            SingBoxClashStats.Totals(downloadTotal = 0L, uploadTotal = 0L),
            SingBoxClashStats.parseConnections(body),
        )
    }

    @Test
    fun deltaBetweenCumulativeReadings() {
        val previous = SingBoxClashStats.Totals(downloadTotal = 1000L, uploadTotal = 500L)
        val current = SingBoxClashStats.Totals(downloadTotal = 4000L, uploadTotal = 900L)
        assertEquals(
            SingBoxClashStats.Totals(downloadTotal = 3000L, uploadTotal = 400L),
            SingBoxClashStats.delta(current, previous),
        )
    }

    @Test
    fun firstReadingYieldsZeroDelta() {
        val current = SingBoxClashStats.Totals(downloadTotal = 4000L, uploadTotal = 900L)
        assertEquals(
            SingBoxClashStats.Totals(downloadTotal = 0L, uploadTotal = 0L),
            SingBoxClashStats.delta(current, null),
        )
    }

    @Test
    fun counterResetAfterCoreRestartYieldsCurrentValue() {
        val previous = SingBoxClashStats.Totals(downloadTotal = 999999L, uploadTotal = 8888L)
        val current = SingBoxClashStats.Totals(downloadTotal = 120L, uploadTotal = 30L)
        assertEquals(current, SingBoxClashStats.delta(current, previous))
    }

    @Test
    fun delayTimeoutPreferenceConversion() {
        assertEquals(12_000L, SingBoxDelay.timeoutMillis(0L))
        assertEquals(12_000L, SingBoxDelay.timeoutMillis(-3L))
        assertEquals(5_000L, SingBoxDelay.timeoutMillis(5L))
    }
}
