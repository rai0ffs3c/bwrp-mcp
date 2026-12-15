package bwrp.bridge

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Localhost HTTP API (design doc, "Burp extension (bridge)"):
 *
 *   GET /v1/meta
 *   GET /v1/history?stream=proxy|log&after=<cursor>&limit=<n>   NDJSON, one WireItem per line
 *   GET /v1/items/<id>
 *   GET /v1/items/<id>/raw?part=req|resp&offset=<n>&length=<n>      raw bytes of one message
 *
 * History and items take `inline_max` (bytes): larger messages are deferred, sent as head +
 * length, and read through /raw. History also takes `max_bytes`, a soft budget per reply.
 *
 * Every request needs `Authorization: Bearer <token>` and a Host header naming this exact
 * loopback address (blocks DNS rebinding from a browser tab). No filtering happens here:
 * the MCP server queries its own mirror.
 */
class BridgeServer(
    private val source: HistorySource,
    private val token: String,
    port: Int = 0,
    private val log: (String) -> Unit = {},
) {
    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0)
    private val executor: ExecutorService = Executors.newFixedThreadPool(4) { r -> Thread(r, "bwrp-bridge").apply { isDaemon = true } }

    val port: Int get() = server.address.port
    val url: String get() = "http://127.0.0.1:$port"

    init {
        server.createContext("/") { ex ->
            try {
                handle(ex)
            } catch (e: Exception) {
                log("bridge error on ${ex.requestURI}: $e")
                runCatching { send(ex, 500, Json.error("INTERNAL", e.toString())) }
            } finally {
                ex.close()
            }
        }
        server.executor = executor
    }

    fun start() = server.start()

    fun stop() {
        server.stop(0)
        executor.shutdownNow()
    }

    private fun handle(ex: HttpExchange) {
        val host = ex.requestHeaders.getFirst("Host")
        if (host != "127.0.0.1:$port" && host != "localhost:$port") {
            return send(ex, 403, Json.error("BAD_HOST", "Host header must be 127.0.0.1:$port"))
        }
        val auth = ex.requestHeaders.getFirst("Authorization") ?: ""
        if (!MessageDigest.isEqual(auth.toByteArray(UTF_8), "Bearer $token".toByteArray(UTF_8))) {
            return send(ex, 401, Json.error("UNAUTHORIZED", "missing or wrong bearer token"))
        }
        if (ex.requestMethod != "GET") {
            return send(ex, 405, Json.error("METHOD", "only GET is supported in api v1"))
        }
        val path = ex.requestURI.rawPath
        val q = query(ex.requestURI.rawQuery)
        when {
            path == "/v1/meta" -> send(ex, 200, source.meta().toJson())
            path == "/v1/history" -> history(ex, q)
            path.startsWith("/v1/items/") && path.endsWith("/raw") -> raw(ex, path, q)
            path.startsWith("/v1/items/") -> {
                val id = URLDecoder.decode(path.removePrefix("/v1/items/"), UTF_8)
                val item = source.item(id) ?: return send(ex, 404, Json.error("NOT_FOUND", "no item $id"))
                send(ex, 200, item.toJson(inlineMax(q)))
            }
            else -> send(ex, 404, Json.error("NOT_FOUND", "unknown endpoint $path"))
        }
    }

    private fun history(ex: HttpExchange, q: Map<String, String>) {
        val after = q["after"]?.toLongOrNull() ?: 0L
        val limit = (q["limit"]?.toIntOrNull() ?: 200).coerceIn(1, 1000)
        val items = when (q["stream"]) {
            "proxy" -> source.proxyAfter(after, limit)
            "log" -> source.logAfter(after, limit)
            else -> return send(ex, 400, Json.error("BAD_REQUEST", "stream must be proxy or log"))
        }
        val inlineMax = inlineMax(q)
        val budget = (q["max_bytes"]?.toLongOrNull() ?: DEFAULT_MAX_BYTES).coerceIn(1L shl 20, 256L shl 20)
        ex.responseHeaders.set("Content-Type", "application/x-ndjson")
        ex.sendResponseHeaders(200, 0)
        ex.responseBody.bufferedWriter(UTF_8).use { w ->
            var written = 0L
            for (item in items) {
                val line = item.toJson(inlineMax)
                w.write(line)
                w.write("\n")
                written += line.length + 1
                if (written >= budget) break // the client asks again from the last cursor it got
            }
        }
    }

    private fun raw(ex: HttpExchange, path: String, q: Map<String, String>) {
        val id = URLDecoder.decode(path.removePrefix("/v1/items/").removeSuffix("/raw"), UTF_8)
        val item = source.item(id) ?: return send(ex, 404, Json.error("NOT_FOUND", "no item $id"))
        val m = item.message(q["part"] ?: "") ?: return send(ex, 404, Json.error("NOT_FOUND", "item $id has no part ${q["part"]}"))
        val offset = (q["offset"]?.toLongOrNull() ?: 0L).coerceIn(0L, m.length.toLong()).toInt()
        val length = (q["length"]?.toLongOrNull() ?: MAX_RAW.toLong()).coerceIn(0L, MAX_RAW.toLong()).toInt()
        val end = minOf(m.length.toLong(), offset.toLong() + length).toInt()
        val bytes = m.slice(offset, end)
        ex.responseHeaders.set("Content-Type", "application/octet-stream")
        ex.responseHeaders.set("X-Bwrp-Total-Length", m.length.toString())
        ex.sendResponseHeaders(200, if (bytes.isEmpty()) -1 else bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun inlineMax(q: Map<String, String>): Int =
        (q["inline_max"]?.toLongOrNull() ?: WireItem.DEFAULT_INLINE_MAX.toLong()).coerceIn(0L, MAX_RAW.toLong()).toInt()

    companion object {
        const val DEFAULT_MAX_BYTES = 32L shl 20
        const val MAX_RAW = 64 shl 20
    }

    private fun send(ex: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(UTF_8)
        ex.responseHeaders.set("Content-Type", "application/json")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun query(raw: String?): Map<String, String> =
        raw?.split('&')?.filter { it.isNotEmpty() }?.associate { kv ->
            val i = kv.indexOf('=')
            if (i < 0) URLDecoder.decode(kv, UTF_8) to "" else URLDecoder.decode(kv.substring(0, i), UTF_8) to URLDecoder.decode(kv.substring(i + 1), UTF_8)
        } ?: emptyMap()
}
