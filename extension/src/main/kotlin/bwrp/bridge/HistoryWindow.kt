package bwrp.bridge

/**
 * One page of proxy history after a cursor, without materialising the rest of it.
 *
 * Montoya's history(filter) visits every item and returns the ones the filter keeps. Keeping
 * everything after the cursor and then taking the first [limit] made each page cost the whole
 * tail: a first sync of 100,000 items built about ten million entries over its 200 pages.
 * Burp's proxy ids grow by one per item, so a window of ids just past the cursor holds the
 * page. The window widens when items were deleted and stops widening once nothing lies
 * beyond it.
 */
object HistoryWindow {
    /**
     * Items with id > [afterId], ascending, at most [limit]. [scan] runs one history pass with
     * the given filter and returns what it kept.
     */
    fun <T> page(afterId: Long, limit: Int, id: (T) -> Long, scan: ((T) -> Boolean) -> List<T>): List<T> {
        require(limit > 0) { "limit must be positive" }
        var window = limit.toLong()
        while (true) {
            val hi = if (window >= Long.MAX_VALUE - afterId) Long.MAX_VALUE else afterId + window
            var beyond = false
            val kept = scan { item ->
                val i = id(item)
                if (i > hi) beyond = true
                i > afterId && i <= hi
            }
            if (kept.size >= limit || !beyond) return kept.sortedBy(id).take(limit)
            window = if (window > (Long.MAX_VALUE - afterId) / 4) Long.MAX_VALUE - afterId else window * 4
        }
    }
}
