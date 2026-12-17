package bwrp.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.proxy.ProxyHistoryFilter
import burp.api.montoya.proxy.ProxyHttpRequestResponse

/** Wraps Burp's ByteArray so ranges are read with subArray() instead of copying the whole message. */
class MontoyaMessage(private val bytes: burp.api.montoya.core.ByteArray, override val bodyOffset: Int) : MessageBytes {
    override val length: Int get() = bytes.length()
    override fun slice(from: Int, to: Int): ByteArray = if (from == to) ByteArray(0) else bytes.subArray(from, to).bytes
}

fun versionString(api: MontoyaApi): String = api.burpSuite().version().toString()

/**
 * Reads Burp through Montoya. For proxy items the bridge sends what the server actually
 * saw: `finalRequest()` (after intercept edits) and `originalResponse()` (before any edits
 * on the way back). `edited` says whether either differs from what the browser had.
 */
class MontoyaSource(
    private val api: MontoyaApi,
    private val log: TrafficLog,
    private val instanceId: String,
    private val agent: () -> AgentConfig = { AgentConfig() },
    private val marks: AgentProxyHandler? = null,
    private val clock: () -> Long = System::currentTimeMillis,
) : HistorySource {

    /**
     * Burp rebuilds a whole message whenever it is touched: 4-5 s for an 800 MB response. A
     * deep scan or a slice reads one message in several ranges, so the last two messages read
     * are kept for [HOT_TTL_MS]. Only the reference is held, never a copy.
     */
    private class Hot(val message: MessageBytes, val at: Long)

    private val hot = object : LinkedHashMap<String, Hot>(4, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Hot>?) = size > 2
    }

    override fun message(id: String, part: String): MessageBytes? {
        val key = "$id/$part"
        synchronized(hot) {
            hot[key]?.takeIf { clock() - it.at < HOT_TTL_MS }?.let { return it.message }
        }
        val m = if (id.startsWith("p:")) {
            // Build only the part asked for; item() would also touch the other one.
            val n = id.removePrefix("p:").toIntOrNull() ?: return null
            val p = api.proxy().history(ProxyHistoryFilter { it.id() == n }).firstOrNull() ?: return null
            when (part) {
                "req" -> (p.finalRequest() ?: p.request()).let { MontoyaMessage(it.toByteArray(), it.bodyOffset()) }
                "resp" -> if (p.hasResponse()) (p.originalResponse() ?: p.response()).let { MontoyaMessage(it.toByteArray(), it.bodyOffset()) } else null
                else -> null
            }
        } else {
            item(id)?.message(part)
        } ?: return null
        synchronized(hot) { hot[key] = Hot(m, clock()) }
        return m
    }

    override fun meta(): BridgeMeta {
        // history() without a filter materialises every item (seconds on large projects);
        // a filter that keeps nothing visits them cheaply.
        var maxId = 0L
        api.proxy().history(ProxyHistoryFilter { maxId = maxOf(maxId, it.id().toLong()); false })
        return BridgeMeta(
            instanceId = instanceId,
            burpVersion = versionString(api),
            projectId = runCatching { api.project().id() }.getOrDefault(""),
            projectName = runCatching { api.project().name() }.getOrDefault(""),
            proxyMaxId = maxId,
            logMaxSeq = log.maxSeq,
            logDropped = log.droppedCount,
            agentPorts = agent().ports,
            agentMarked = marks?.marked ?: 0,
            agentColumn = agentColumn,
        )
    }

    override fun proxyAfter(afterId: Long, limit: Int): List<WireItem> =
        HistoryWindow.page(afterId, limit, { it.id().toLong() }) { keep -> api.proxy().history(ProxyHistoryFilter { keep(it) }) }
            .map(::wire)

    override fun logAfter(afterSeq: Long, limit: Int): List<WireItem> = log.after(afterSeq, limit)

    override fun item(id: String): WireItem? {
        if (id.startsWith("p:")) {
            val n = id.removePrefix("p:").toIntOrNull() ?: return null
            return api.proxy().history(ProxyHistoryFilter { it.id() == n }).firstOrNull()?.let(::wire)
        }
        if (id.startsWith("i:")) {
            val (key, n) = id.removePrefix("i:").split('.', limit = 2).let { it[0] to (it.getOrNull(1)?.toIntOrNull() ?: return null) }
            val issue = api.siteMap().issues().firstOrNull { issueKey(it) == key } ?: return null
            return MontoyaActions.evidenceItem(issue, key, n)
        }
        if (id.startsWith("x:$instanceId.")) {
            val seq = id.removePrefix("x:$instanceId.").toLongOrNull() ?: return null
            return log.item(seq)
        }
        return null
    }

    /** Set by the extension after it imports the column Bambda. */
    @Volatile var agentColumn: String = ""

    companion object {
        const val HOT_TTL_MS = 60_000L
    }

    private fun wire(p: ProxyHttpRequestResponse): WireItem {
        val service = p.httpService()
        val notes = p.annotations().notes()?.takeIf { it.isNotEmpty() }
        val request = p.finalRequest() ?: p.request()
        val response = if (p.hasResponse()) p.originalResponse() ?: p.response() else null
        return WireItem(
            id = "p:${p.id()}",
            cursor = p.id().toLong(),
            source = "proxy",
            time = p.time().toInstant().toString(),
            host = service.host(),
            port = service.port(),
            secure = service.secure(),
            method = request.method(),
            path = request.path(),
            status = response?.statusCode()?.toInt(),
            mime = if (p.hasResponse()) p.mimeType().name else null,
            edited = p.edited(),
            complete = p.hasResponse(),
            request = MontoyaMessage(request.toByteArray(), request.bodyOffset()),
            response = response?.let { MontoyaMessage(it.toByteArray(), it.bodyOffset()) },
            notes = notes,
            // Our note or the listener port only: the proxy handler's message ids are not
            // history ids, so matching them here labelled other people's requests.
            agent = if (Agent.ofHistory(agent(), notes, p.listenerPort())) Agent.LABEL else null,
        )
    }
}
