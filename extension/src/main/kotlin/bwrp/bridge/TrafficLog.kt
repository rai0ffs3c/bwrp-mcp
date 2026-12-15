package bwrp.bridge

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentSkipListMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Records traffic from every Burp tool except Proxy (which Burp already keeps in its
 * history): Repeater, Intruder, Scanner, other extensions. Proxy history cannot show these
 * (failure B8 in the design doc).
 *
 * The log lives in memory for the life of the extension; the MCP server mirrors it, so a
 * Burp restart loses only what the server had not synced yet. Oldest entries are dropped
 * past [capacity], and the count is reported in /v1/meta.
 */
class TrafficLog(
    private val instanceId: String,
    private val capacity: Int = 20_000,
    private val clock: () -> Instant = Instant::now,
) : HttpHandler {

    private class Entry(
        val seq: Long,
        @Volatile var source: String,
        val time: String,
        val host: String,
        val port: Int,
        val secure: Boolean,
        val method: String,
        val path: String,
        val request: ByteArray,
    ) {
        @Volatile var response: ByteArray? = null
        @Volatile var status: Int? = null
        @Volatile var mime: String? = null
        @Volatile var complete = false
    }

    private val nextSeq = AtomicLong(0)
    private val entries = ConcurrentSkipListMap<Long, Entry>()
    private val pending = ConcurrentHashMap<Int, Entry>()
    private val dropped = AtomicLong(0)

    /** Set while this thread runs a bwrp send, so the handler can tag the request "bwrp". */
    private val ownFlag = ThreadLocal<Boolean>()
    private val ownIds = java.util.concurrent.atomic.AtomicInteger(0)
    private val ownSeq = ThreadLocal<Long?>()

    val maxSeq: Long get() = nextSeq.get()
    val droppedCount: Long get() = dropped.get()

    override fun handleHttpRequestToBeSent(request: HttpRequestToBeSent): RequestToBeSentAction {
        val tool = request.toolSource().toolType()
        if (tool != ToolType.PROXY) {
            val service = request.httpService()
            val own = ownFlag.get() == true
            val seq = onRequest(
                messageId = request.messageId(),
                source = if (own) OWN_SOURCE else sourceName(tool),
                host = service.host(),
                port = service.port(),
                secure = service.secure(),
                method = request.method(),
                path = request.path(),
                bytes = request.toByteArray().bytes,
            )
            if (own) ownSeq.set(seq)
        }
        return RequestToBeSentAction.continueWith(request)
    }

    override fun handleHttpResponseReceived(response: HttpResponseReceived): ResponseReceivedAction {
        if (response.toolSource().toolType() != ToolType.PROXY) {
            onResponse(response.messageId(), response.toByteArray().bytes, response.statusCode().toInt(), response.mimeType().name)
        }
        return ResponseReceivedAction.continueWith(response)
    }

    /** Montoya-free entry point, so tests need no Burp objects. */
    fun onRequest(messageId: Int, source: String, host: String, port: Int, secure: Boolean, method: String, path: String, bytes: ByteArray): Long {
        val e = Entry(nextSeq.incrementAndGet(), source, clock().toString(), host, port, secure, method, path, bytes)
        entries[e.seq] = e
        pending[messageId] = e
        while (entries.size > capacity) {
            val oldest = entries.pollFirstEntry() ?: break
            dropped.incrementAndGet()
            pending.values.remove(oldest.value)
        }
        return e.seq
    }

    /**
     * Runs a bwrp send. If Burp calls the HTTP handler on this thread, the handler has already
     * logged the request as "bwrp" and its seq is returned. Otherwise the caller records it
     * with [recordOwn].
     */
    fun <T> ownSend(block: () -> T): Pair<T, Long?> {
        ownFlag.set(true)
        ownSeq.set(null)
        try {
            return block() to ownSeq.get()
        } finally {
            ownFlag.remove()
            ownSeq.remove()
        }
    }

    /**
     * Records a bwrp send the handler did not tag (it ran on another thread). A matching
     * "extension" entry logged in the last minute is re-tagged instead of duplicated.
     */
    fun recordOwn(host: String, port: Int, secure: Boolean, method: String, path: String, request: ByteArray, response: ByteArray?, status: Int?, mime: String?): Long {
        val cutoff = clock().minusSeconds(60).toString()
        val twin = entries.descendingMap().values.firstOrNull {
            it.source == "extension" && it.time >= cutoff && it.host == host && it.port == port && it.request.contentEquals(request)
        }
        if (twin != null) {
            twin.source = OWN_SOURCE
            if (!twin.complete && response != null) {
                twin.response = response
                twin.status = status
                twin.mime = mime
                twin.complete = true
            }
            return twin.seq
        }
        val messageId = ownIds.decrementAndGet() // negative: never collides with Burp's ids
        val seq = onRequest(messageId, OWN_SOURCE, host, port, secure, method, path, request)
        pending.remove(messageId)
        entries[seq]?.let { e ->
            e.response = response
            e.status = status
            e.mime = mime
            e.complete = response != null
        }
        return seq
    }

    fun onResponse(messageId: Int, bytes: ByteArray, status: Int, mime: String?) {
        val e = pending.remove(messageId) ?: return
        e.response = bytes
        e.status = status
        e.mime = mime
        e.complete = true
    }

    /** Fills in the response of an entry if the response handler has not done so already. */
    fun complete(seq: Long, response: ByteArray?, status: Int?, mime: String?) {
        val e = entries[seq] ?: return
        if (!e.complete && response != null) {
            e.response = response
            e.status = status
            e.mime = mime
            e.complete = true
        }
    }

    fun after(afterSeq: Long, limit: Int): List<WireItem> =
        entries.tailMap(afterSeq, false).values.asSequence().take(limit).map(::wire).toList()

    fun item(seq: Long): WireItem? = entries[seq]?.let(::wire)

    private fun wire(e: Entry) = WireItem(
        id = "x:$instanceId.${e.seq}",
        cursor = e.seq,
        source = e.source,
        time = e.time,
        host = e.host,
        port = e.port,
        secure = e.secure,
        method = e.method,
        path = e.path,
        status = e.status,
        mime = e.mime,
        edited = false,
        complete = e.complete,
        request = ArrayMessage(e.request),
        response = e.response?.let(::ArrayMessage),
        notes = null,
        agent = if (e.source == OWN_SOURCE) Agent.LABEL else null,
    )

    companion object {
        const val OWN_SOURCE = "bwrp"

        fun sourceName(tool: ToolType): String = when (tool) {
            ToolType.REPEATER -> "repeater"
            ToolType.INTRUDER -> "intruder"
            ToolType.SCANNER -> "scanner"
            ToolType.EXTENSIONS -> "extension"
            else -> tool.name.lowercase()
        }
    }
}
