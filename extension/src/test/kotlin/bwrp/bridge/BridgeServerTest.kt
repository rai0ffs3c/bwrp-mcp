package bwrp.bridge

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.time.Instant
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private class FakeSource(private val log: TrafficLog) : HistorySource {
    val proxy = (1..5).map { n ->
        val cookie = "a".repeat(4096)
        WireItem(
            id = "p:$n", cursor = n.toLong(), source = "proxy", time = "2026-12-10T14:49:0${n}Z",
            host = "account.example.com", port = 443, secure = true, method = "POST", path = "/proofs/DisableTfa",
            status = 200, mime = "JSON", edited = false, complete = true,
            request = ArrayMessage("POST /proofs/DisableTfa HTTP/1.1\r\nCookie: $cookie\r\nX-Canary: c$n\r\n\r\n{\"canary\":\"c$n\"}".toByteArray()),
            response = ArrayMessage(("HTTP/2 200\ndate: x\n\n" + if (n >= 4) "B".repeat(3_000_000) + "END" else "{}").toByteArray()), notes = null,
        )
    }

    override fun meta() = BridgeMeta("abcd1234", "test", "pid", "pname", proxy.size.toLong(), log.maxSeq, log.droppedCount)
    override fun proxyAfter(afterId: Long, limit: Int) = proxy.filter { it.cursor > afterId }.take(limit)
    override fun logAfter(afterSeq: Long, limit: Int) = log.after(afterSeq, limit)
    override fun item(id: String) = proxy.firstOrNull { it.id == id }
        ?: id.removePrefix("x:abcd1234.").toLongOrNull()?.let(log::item)
}

class BridgeServerTest {
    private val token = "t".repeat(64)
    private val log = TrafficLog("abcd1234", capacity = 3, clock = { Instant.parse("2026-12-10T15:00:00Z") })
    private val source = FakeSource(log)
    private lateinit var server: BridgeServer
    private val http = HttpClient.newHttpClient()

    @BeforeTest
    fun start() {
        server = BridgeServer(source, token)
        server.start()
    }

    @AfterTest
    fun stop() = server.stop()

    private fun get(path: String, auth: String? = "Bearer $token"): HttpResponse<String> {
        val b = HttpRequest.newBuilder(URI.create(server.url + path))
        if (auth != null) b.header("Authorization", auth)
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString())
    }

    @Test
    fun `rejects requests without the token`() {
        assertEquals(401, get("/v1/meta", auth = null).statusCode())
        assertEquals(401, get("/v1/meta", auth = "Bearer wrong").statusCode())
    }

    @Test
    fun `rejects foreign Host headers`() {
        // Raw socket: Java HTTP clients refuse to set a custom Host header.
        fun status(hostHeader: String): Int = java.net.Socket("127.0.0.1", server.port).use { s ->
            s.getOutputStream().write("GET /v1/meta HTTP/1.1\r\nHost: $hostHeader\r\nAuthorization: Bearer $token\r\nConnection: close\r\n\r\n".toByteArray())
            s.getInputStream().bufferedReader().readLine().split(" ")[1].toInt()
        }
        assertEquals(403, status("evil.example:${server.port}"))
        assertEquals(403, status("127.0.0.1.evil.example:${server.port}"))
        assertEquals(200, status("127.0.0.1:${server.port}"))
    }

    @Test
    fun `when turned off in the tab every call is BRIDGE_DOWN, and calls are timed`() {
        var on = true
        val s = BridgeServer(source, token, enabled = { on })
        s.start()
        try {
            fun meta() = http.send(HttpRequest.newBuilder(URI.create(s.url + "/v1/meta")).header("Authorization", "Bearer $token").build(), HttpResponse.BodyHandlers.ofString())
            kotlin.test.assertNull(s.lastCall)
            assertEquals(200, meta().statusCode())
            assertTrue(s.lastCall != null)
            on = false
            val r = meta()
            assertEquals(503, r.statusCode())
            assertContains(r.body(), "\"code\":\"BRIDGE_DOWN\"")
        } finally {
            s.stop()
        }
    }

    @Test
    fun `meta reports cursors`() {
        val r = get("/v1/meta")
        assertEquals(200, r.statusCode())
        assertContains(r.body(), "\"proxy_max_id\":5")
        assertContains(r.body(), "\"instance_id\":\"abcd1234\"")
    }

    @Test
    fun `history streams complete items after the cursor`() {
        val r = get("/v1/history?stream=proxy&after=2&limit=2")
        assertEquals("application/x-ndjson", r.headers().firstValue("Content-Type").get())
        val lines = r.body().trim().lines()
        assertEquals(2, lines.size)
        assertContains(lines[0], "\"id\":\"p:3\"")
        // The 4 KB cookie and the canary after it arrive byte-exact.
        val b64 = Regex("\"req_b64\":\"([^\"]+)\"").find(lines[0])!!.groupValues[1]
        val req = String(Base64.getDecoder().decode(b64))
        assertContains(req, "a".repeat(4096) + "\r\nX-Canary: c3")
        assertFalse(r.body().contains("truncated"))
    }

    @Test
    fun `large messages are deferred with head and length, then read by range`() {
        val line = get("/v1/history?stream=proxy&after=4").body().trim()
        assertContains(line, "\"resp_deferred\":true")
        assertContains(line, "\"resp_b64\":null")
        assertContains(line, "\"resp_len\":3000023")
        assertContains(line, "\"resp_body_offset\":20")
        val head = String(Base64.getDecoder().decode(Regex("\"resp_head_b64\":\"([^\"]+)\"").find(line)!!.groupValues[1]))
        assertEquals("HTTP/2 200\ndate: x\n\n", head)
        assertContains(line, "\"req_deferred\":false") // the 4 KB request stays inline

        val tail = http.send(
            HttpRequest.newBuilder(URI.create(server.url + "/v1/items/p:5/raw?part=resp&offset=3000017&length=100"))
                .header("Authorization", "Bearer $token").build(),
            HttpResponse.BodyHandlers.ofByteArray(),
        )
        assertEquals("BBBEND", String(tail.body()))
        assertEquals("3000023", tail.headers().firstValue("X-Bwrp-Total-Length").get())
        // A client may raise inline_max to get it whole.
        assertContains(get("/v1/items/p:5?inline_max=4000000").body(), "\"resp_deferred\":false")
    }

    @Test
    fun `history stops at the byte budget`() {
        // p:4 and p:5 carry 3 MB responses; with them inline, the 1 MiB budget ends the reply after p:4.
        val lines = get("/v1/history?stream=proxy&after=0&inline_max=4000000&max_bytes=1").body().trim().lines()
        assertEquals(4, lines.size)
        assertContains(lines.last(), "\"id\":\"p:4\"")
    }

    @Test
    fun `body offset finds CRLF and bare LF heads`() {
        assertEquals(5, findBodyOffset("A\r\n\r\nbody".toByteArray()))
        assertEquals(3, findBodyOffset("A\n\nbody".toByteArray()))
        assertEquals(4, findBodyOffset("ABCD".toByteArray()))
    }

    @Test
    fun `history rejects an unknown stream`() {
        assertEquals(400, get("/v1/history?stream=nope").statusCode())
    }

    @Test
    fun `items by id and 404`() {
        assertContains(get("/v1/items/p:4").body(), "\"cursor\":4")
        assertEquals(404, get("/v1/items/p:99").statusCode())
    }

    @Test
    fun `traffic log records non-proxy tools and pairs responses`() {
        log.onRequest(7, "repeater", "account.example.com", 443, true, "POST", "/proofs/DisableTfa", "POST /x HTTP/1.1\r\n\r\n".toByteArray())
        val pendingLine = get("/v1/history?stream=log&after=0").body().trim()
        assertContains(pendingLine, "\"complete\":false")
        log.onResponse(7, "HTTP/1.1 403 Forbidden\r\n\r\n".toByteArray(), 403, "JSON")
        val line = get("/v1/history?stream=log&after=0").body().trim()
        assertContains(line, "\"id\":\"x:abcd1234.1\"")
        assertContains(line, "\"source\":\"repeater\"")
        assertContains(line, "\"status\":403")
        assertContains(line, "\"complete\":true")
        assertContains(get("/v1/items/x:abcd1234.1").body(), "\"status\":403")
    }

    @Test
    fun `traffic log drops oldest past capacity and counts it`() {
        repeat(5) { log.onRequest(it, "intruder", "h", 443, true, "GET", "/$it", ByteArray(1)) }
        val lines = get("/v1/history?stream=log&after=0").body().trim().lines()
        assertEquals(3, lines.size)
        assertContains(lines[0], "\"cursor\":3")
        assertContains(get("/v1/meta").body(), "\"log_dropped\":2")
    }

    @Test
    fun `json escapes control characters`() {
        val s = Json.obj { field("v", "a\"b\\c\n\u0001 ") }
        assertEquals("{\"v\":\"a\\\"b\\\\c\\n\\u0001\\u2028\"}", s)
    }

    @Test
    fun `bridge file is private and removed only by its owner`() {
        val dir = Files.createTempDirectory("bwrp-test").resolve(".bwrp")
        val file = BridgeFile(dir)
        file.write(server.url, token, "abcd1234", "test")
        val perms = Files.getPosixFilePermissions(file.path)
        assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms)
        assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE), Files.getPosixFilePermissions(dir))
        file.remove("other")
        assertTrue(Files.exists(file.path))
        file.remove("abcd1234")
        assertFalse(Files.exists(file.path))
    }
}
