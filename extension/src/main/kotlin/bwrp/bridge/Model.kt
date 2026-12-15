package bwrp.bridge

import java.util.Base64

/** Raw bytes of one HTTP message, readable in ranges so huge bodies never get copied whole. */
interface MessageBytes {
    val length: Int
    /** Index of the first body byte (= head length including the blank line). */
    val bodyOffset: Int
    fun slice(from: Int, to: Int): ByteArray
}

class ArrayMessage(private val bytes: ByteArray) : MessageBytes {
    override val length: Int get() = bytes.size
    override val bodyOffset: Int = findBodyOffset(bytes)
    override fun slice(from: Int, to: Int): ByteArray = bytes.copyOfRange(from, to)
}

/** End of the head: after the first CRLFCRLF or LFLF, or the whole message if there is none. */
fun findBodyOffset(b: ByteArray): Int {
    for (i in 0 until b.size - 1) {
        if (b[i] == '\n'.code.toByte()) {
            if (b[i + 1] == '\n'.code.toByte()) return i + 2
            if (i + 2 < b.size && b[i + 1] == '\r'.code.toByte() && b[i + 2] == '\n'.code.toByte()) return i + 3
        }
    }
    return b.size
}

/**
 * One history item exactly as the bridge sends it. Bytes are never altered or truncated.
 * A message up to `inlineMax` bytes travels whole as base64. A larger one is *deferred*:
 * the wire carries its head (start line + headers) and its true length, and the body is
 * read in byte ranges from /v1/items/{id}/raw. Nothing is cut; the client always knows
 * what it has and what it still has to fetch.
 *
 * `cursor` orders items within their stream: Burp's proxy id for the proxy stream,
 * the traffic log's sequence number for the log stream.
 */
class WireItem(
    val id: String,
    val cursor: Long,
    val source: String,
    val time: String,
    val host: String,
    val port: Int,
    val secure: Boolean,
    val method: String,
    val path: String,
    val status: Int?,
    val mime: String?,
    val edited: Boolean,
    val complete: Boolean,
    val request: MessageBytes,
    val response: MessageBytes?,
    val notes: String?,
    /** "agent" when the AI agent sent it (agent listener port, or burp.send), else null. */
    val agent: String? = null,
) {
    fun message(part: String): MessageBytes? = when (part) {
        "req" -> request
        "resp" -> response
        else -> null
    }

    fun toJson(inlineMax: Int = DEFAULT_INLINE_MAX): String = Json.obj {
        field("id", id)
        field("cursor", cursor)
        field("source", source)
        field("time", time)
        field("host", host)
        field("port", port)
        field("secure", secure)
        field("method", method)
        field("path", path)
        field("status", status)
        field("mime", mime)
        field("edited", edited)
        field("complete", complete)
        message("req", request, inlineMax)
        message("resp", response, inlineMax)
        field("notes", notes)
        field("agent", agent)
    }

    private fun Json.Obj.message(prefix: String, m: MessageBytes?, inlineMax: Int) {
        val b64 = Base64.getEncoder()
        val deferred = m != null && m.length > inlineMax
        field("${prefix}_len", m?.length)
        field("${prefix}_body_offset", m?.bodyOffset)
        field("${prefix}_deferred", deferred)
        field("${prefix}_b64", if (m == null || deferred) null else b64.encodeToString(m.slice(0, m.length)))
        field("${prefix}_head_b64", if (m != null && deferred) b64.encodeToString(m.slice(0, m.bodyOffset)) else null)
    }

    companion object {
        const val DEFAULT_INLINE_MAX = 1 shl 20
    }
}

class BridgeMeta(
    val instanceId: String,
    val burpVersion: String,
    val projectId: String,
    val projectName: String,
    val proxyMaxId: Long,
    val logMaxSeq: Long,
    val logDropped: Long,
    val agentPorts: Set<Int> = emptySet(),
    /** Agent requests the proxy handler labelled since the extension loaded. */
    val agentMarked: Int = 0,
    /** What happened when the "Agent (Bwrp MCP)" column Bambda was imported. */
    val agentColumn: String = "",
) {
    fun toJson(): String = Json.obj {
        field("kind", "burp")
        field("api", 1)
        field("instance_id", instanceId)
        field("burp_version", burpVersion)
        field("project_id", projectId)
        field("project_name", projectName)
        field("proxy_max_id", proxyMaxId)
        field("log_max_seq", logMaxSeq)
        field("log_dropped", logDropped)
        raw("agent_ports", agentPorts.joinToString(",", "[", "]"))
        field("agent_marked", agentMarked)
        field("agent_column", agentColumn)
    }
}

/** Where the bridge reads Burp. Montoya in production, a fake in tests. */
interface HistorySource {
    fun meta(): BridgeMeta

    /** Proxy history items with Burp id > [afterId], ascending, at most [limit]. */
    fun proxyAfter(afterId: Long, limit: Int): List<WireItem>

    /** Traffic-log items (Repeater, Intruder, ...) with sequence > [afterSeq], ascending. */
    fun logAfter(afterSeq: Long, limit: Int): List<WireItem>

    /** One item by its wire id ("p:12" or "x:<instance>.<seq>"), or null. */
    fun item(id: String): WireItem?

    /** One message ("req" or "resp") of an item, for byte-range reads. */
    fun message(id: String, part: String): MessageBytes? = item(id)?.message(part)
}
