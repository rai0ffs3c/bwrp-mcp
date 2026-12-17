package bwrp.bridge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class HistoryWindowTest {
    /** A history of ids; counts passes and how many items each pass kept. */
    private class History(val ids: List<Long>) {
        val kept = mutableListOf<Int>()
        fun page(after: Long, limit: Int) = HistoryWindow.page(after, limit, { it }) { keep ->
            ids.filter(keep).also { kept += it.size }
        }
    }

    @Test
    fun contiguousIdsTakeOnePassThatKeepsOnlyThePage() {
        val h = History((1L..100_000L).shuffled())
        assertEquals((1L..500L).toList(), h.page(0, 500))
        assertEquals((99_501L..100_000L).toList(), h.page(99_500, 500))
        assertEquals(listOf(500, 500), h.kept) // the old code kept 100,000 and then 500
    }

    @Test
    fun deletedItemsWidenTheWindow() {
        val h = History((1L..10L).filter { it !in 3L..7L } + listOf(20L, 50L))
        assertEquals(listOf(1L, 2L, 8L), h.page(0, 3))
        assertEquals(listOf(9L, 10L, 20L), h.page(8, 3))
        assertEquals(listOf(50L), h.page(20, 5))
    }

    @Test
    fun theEndOfHistoryStopsWithoutWidening() {
        val h = History((1L..10L).toList())
        assertEquals(listOf(9L, 10L), h.page(8, 500))
        assertEquals(emptyList(), h.page(10, 500))
        assertEquals(listOf(2, 0), h.kept) // one pass each: nothing lies beyond the window
    }

    @Test
    fun aHugeGapIsCrossedInAFewPasses() {
        val h = History(listOf(1L, 2L, 1_000_000L))
        assertEquals(listOf(1_000_000L), h.page(2, 10))
        assertTrue(h.kept.size <= 12, "${h.kept.size} passes")
    }

    @Test
    fun cursorsNearLongMaxDoNotOverflow() {
        val h = History(listOf(Long.MAX_VALUE - 1, Long.MAX_VALUE))
        assertEquals(listOf(Long.MAX_VALUE), h.page(Long.MAX_VALUE - 1, 10))
    }
}
