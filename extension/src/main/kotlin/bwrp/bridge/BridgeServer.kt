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
 *   GET /v1/issues                                                  NDJSON, Scanner issues
 *   GET /v1/ws?after=<id>&limit=<n>                                 NDJSON, proxy WebSocket messages
 *   GET /v1/ws/<id>/raw?offset=<n>&length=<n>                       raw payload bytes
 *   GET /v1/collaborator/interactions?payload_id=<id>               NDJSON
 *   GET /v1/collaborator/health                                     can Burp resolve the polling host?
 *   POST /v1/collaborator/payload?custom_data=<s>
 *   POST /v1/send?host=&port=&secure=&mode=auto|h1|h2               body = raw request bytes
 *   POST /v1/repeater?host=&port=&secure=&name=                     body = raw request bytes
 *   GET /v1/config?kind=project|user&paths=a.b,c                    Burp's settings as JSON
 *   POST /v1/config?kind=project|user                               body = JSON fragment to apply
 *   POST /v1/scope/check                                            body = URLs, one per line; JSON booleans
 *   POST /v1/scope/include?url=  /  POST /v1/scope/exclude?url=
 *
 * /v1/send goes through [SendGate]: target scope, then a human approval in Burp. Settings and
 * scope changes go through [SettingsGate]: never code-loading settings, then a human approval.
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
    private val actions: ActionSink? = null,
    private val gate: SendGate? = null,
    private val settingsGate: SettingsGate? = null,
    private val log: (String) -> Unit = {},
    /** The tab's Enabled switch: when off, every call gets 503 BRIDGE_DOWN. */
    private val enabled: () -> Boolean = { true },
) {
    /** When the MCP server last called the bridge (authenticated), for the tab. */
    @Volatile var lastCall: java.time.Instant? = null
        private set

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0)
    private val executor: ExecutorService = Executors.newFixedThreadPool(4) { r -> Thread(r, "bwrp-mcp-bridge").apply { isDaemon = true } }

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
        if (!enabled()) {
            return send(ex, 503, Json.error("BRIDGE_DOWN", "Bwrp MCP is turned off in Burp (Bwrp MCP tab > Enabled)"))
        }
        lastCall = java.time.Instant.now()
        val path = ex.requestURI.rawPath
        val q = query(ex.requestURI.rawQuery)
        try {
            if (ex.requestMethod == "POST") return post(ex, path, q)
            if (ex.requestMethod != "GET") return send(ex, 405, Json.error("METHOD", "use GET or POST"))
            get(ex, path, q)
        } catch (e: ActionError) {
            send(ex, e.status, Json.error(e.code, e.message ?: e.code))
        } catch (e: IllegalArgumentException) {
            // Montoya rejects bad input this way (e.g. Collaborator custom data rules).
            send(ex, 400, Json.error("BAD_ARGUMENT", e.message ?: e.toString()))
        }
    }

    private fun get(ex: HttpExchange, path: String, q: Map<String, String>) {
        val actions = actions
        when {
            path == "/v1/issues" && actions != null -> ndjson(ex, actions.issues())
            path == "/v1/ws" && actions != null -> {
                val after = q["after"]?.toLongOrNull() ?: 0L
                val limit = (q["limit"]?.toIntOrNull() ?: 200).coerceIn(1, 1000)
                ndjson(ex, actions.wsAfter(after, limit, inlineMax(q)))
            }
            path.startsWith("/v1/ws/") && path.endsWith("/raw") && actions != null -> {
                val id = path.removePrefix("/v1/ws/").removeSuffix("/raw").toIntOrNull() ?: return send(ex, 400, Json.error("BAD_REQUEST", "bad ws id"))
                val offset = (q["offset"]?.toLongOrNull() ?: 0L).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
                val length = (q["length"]?.toLongOrNull() ?: MAX_RAW.toLong()).coerceIn(0L, MAX_RAW.toLong()).toInt()
                val bytes = actions.wsRaw(id, offset, length) ?: return send(ex, 404, Json.error("NOT_FOUND", "no ws message $id"))
                octets(ex, bytes, null)
            }
            path == "/v1/collaborator/interactions" && actions != null -> ndjson(ex, actions.collaboratorInteractions(q["payload_id"]))
            path == "/v1/collaborator/health" && actions != null -> send(ex, 200, actions.collaboratorHealth())
            path == "/v1/config" && actions != null -> send(ex, 200, actions.exportOptions(userKind(q), configPaths(q)))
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

    private fun post(ex: HttpExchange, path: String, q: Map<String, String>) {
        val actions = actions ?: return send(ex, 404, Json.error("NOT_FOUND", "actions are not enabled"))
        when (path) {
            "/v1/send" -> {
                val gate = gate ?: return send(ex, 404, Json.error("NOT_FOUND", "send is not enabled"))
                val item = gate.send(sendRequest(ex, q))
                send(ex, 200, item.toJson(inlineMax(q)))
            }
            "/v1/repeater" -> {
                actions.toRepeater(sendRequest(ex, q), q["name"]?.takeIf { it.isNotBlank() } ?: "bwrp")
                send(ex, 200, Json.obj { field("ok", true) })
            }
            "/v1/collaborator/payload" -> send(ex, 200, actions.collaboratorPayload(q["custom_data"]))
            "/v1/scope/check" -> {
                val urls = String(body(ex, MAX_SETTINGS), UTF_8).split('\n').map { it.trim() }.filter { it.isNotEmpty() }
                if (urls.size > MAX_SCOPE_URLS) throw ActionError(413, "TOO_LARGE", "check at most $MAX_SCOPE_URLS URLs per call")
                send(ex, 200, urls.joinToString(",", "[", "]") { actions.inScope(it).toString() })
            }
            "/v1/scope/include", "/v1/scope/exclude" -> {
                val gate = settingsGate ?: return send(ex, 404, Json.error("NOT_FOUND", "settings changes are not enabled"))
                val url = q["url"]?.takeIf { it.isNotBlank() } ?: throw ActionError(400, "BAD_REQUEST", "url is required")
                gate.scope(path.endsWith("include"), url)
                send(ex, 200, Json.obj { field("ok", true); field("in_scope", actions.inScope(url)) })
            }
            "/v1/config" -> {
                val gate = settingsGate ?: return send(ex, 404, Json.error("NOT_FOUND", "settings changes are not enabled"))
                gate.importOptions(userKind(q), String(body(ex, MAX_SETTINGS), UTF_8))
                send(ex, 200, Json.obj { field("ok", true) })
            }
            else -> send(ex, 404, Json.error("NOT_FOUND", "unknown endpoint POST $path"))
        }
    }

    private fun sendRequest(ex: HttpExchange, q: Map<String, String>): SendRequest {
        val body = ex.requestBody.readNBytes(MAX_RAW + 1)
        if (body.size > MAX_RAW) throw ActionError(413, "TOO_LARGE", "request bodies over $MAX_RAW bytes are refused")
        if (body.isEmpty()) throw ActionError(400, "BAD_REQUEST", "the POST body must be the raw HTTP request")
        val mode = when (q["mode"] ?: "auto") {
            "auto" -> null
            "h2" -> true
            "h1" -> false
            else -> throw ActionError(400, "BAD_REQUEST", "mode must be auto, h1 or h2")
        }
        return SendRequest(
            host = q["host"] ?: throw ActionError(400, "BAD_REQUEST", "host is required"),
            port = q["port"]?.toIntOrNull() ?: throw ActionError(400, "BAD_REQUEST", "port is required"),
            secure = q["secure"] == "true",
            http2 = mode,
            raw = body,
        )
    }

    private fun body(ex: HttpExchange, max: Int): ByteArray {
        val b = ex.requestBody.readNBytes(max + 1)
        if (b.size > max) throw ActionError(413, "TOO_LARGE", "request bodies over $max bytes are refused")
        return b
    }

    private fun userKind(q: Map<String, String>): Boolean = when (q["kind"] ?: "project") {
        "project" -> false
        "user" -> true
        else -> throw ActionError(400, "BAD_REQUEST", "kind must be project or user")
    }

    private fun configPaths(q: Map<String, String>): List<String> {
        val paths = (q["paths"] ?: "").split(',').map { it.trim() }.filter { it.isNotEmpty() }
        paths.firstOrNull { !CONFIG_PATH.matches(it) }?.let { throw ActionError(400, "BAD_ARGUMENT", "bad settings path \"$it\": use dot-separated keys such as target.scope") }
        return paths
    }

    private fun ndjson(ex: HttpExchange, lines: List<String>) {
        ex.responseHeaders.set("Content-Type", "application/x-ndjson")
        ex.sendResponseHeaders(200, 0)
        ex.responseBody.bufferedWriter(UTF_8).use { w -> lines.forEach { w.write(it); w.write("\n") } }
    }

    private fun octets(ex: HttpExchange, bytes: ByteArray, total: Int?) {
        ex.responseHeaders.set("Content-Type", "application/octet-stream")
        if (total != null) ex.responseHeaders.set("X-Bwrp-Total-Length", total.toString())
        ex.sendResponseHeaders(200, if (bytes.isEmpty()) -1 else bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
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
        val part = q["part"] ?: ""
        if (part != "req" && part != "resp") return send(ex, 400, Json.error("BAD_REQUEST", "part must be req or resp"))
        val m = source.message(id, part) ?: return send(ex, 404, Json.error("NOT_FOUND", "no $part for item $id"))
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
        const val MAX_SETTINGS = 8 shl 20
        const val MAX_SCOPE_URLS = 5000
        private val CONFIG_PATH = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)*$")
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
