package bwrp.bridge

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Instant
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

private class FakeSink(private val log: TrafficLog) : ActionSink {
    val scope = mutableSetOf("https://app.example.com/")
    val sent = mutableListOf<SendRequest>()
    val repeater = mutableListOf<Pair<SendRequest, String>>()
    var collaborator = true

    override fun inScope(url: String) = scope.any { url.startsWith(it) }

    override fun send(request: SendRequest): WireItem {
        sent += request
        val seq = log.recordOwn(request.host, request.port, request.secure, request.method, request.path, request.raw, "HTTP/1.1 200 OK\r\n\r\nhi".toByteArray(), 200, "TEXT")
        return log.item(seq)!!
    }

    override fun toRepeater(request: SendRequest, name: String) {
        repeater += request to name
    }

    override fun issues() = listOf("""{"key":"k1","name":"XSS"}""", """{"key":"k2","name":"SQLi"}""")
    override fun wsAfter(afterId: Long, limit: Int, inlineMax: Int) = listOf("""{"id":"w:${afterId + 1}"}""")
    override fun wsRaw(id: Int, offset: Int, length: Int) = if (id == 7) "payload".toByteArray().copyOfRange(offset, minOf(7, offset + length)) else null

    override fun collaboratorPayload(customData: String?): String {
        if (customData == "too-long-and-dashed") throw IllegalArgumentException("Length of custom data must not exceed 16 alphanumeric characters.")
        if (!collaborator) throw ActionError(501, "NOT_AVAILABLE", "Burp Collaborator needs Burp Suite Professional")
        return """{"payload":"abc.oastify.com","id":"abc","custom_data":${if (customData == null) "null" else "\"$customData\""}}"""
    }

    override fun collaboratorHealth() = """{"server":"oastify.com","polling_host":"polling.oastify.com","polling_resolves":false,"detail":"java.net.UnknownHostException: polling.oastify.com"}"""

    override fun collaboratorInteractions(payloadId: String?) = listOf("""{"id":"${payloadId ?: "all"}","type":"dns"}""")
}

private class FakeApprover(var answer: Decision) : Approver {
    val asked = mutableListOf<String>()
    override fun approve(request: SendRequest): Decision {
        asked += request.url
        return answer
    }
}

private fun req(host: String = "app.example.com", port: Int = 443, path: String = "/api/x", body: String = "") =
    SendRequest(host, port, true, null, "POST $path HTTP/1.1\r\nHost: $host\r\nContent-Length: ${body.length}\r\n\r\n$body".toByteArray())

class SendGateTest {
    private val log = TrafficLog("abcd1234", clock = { Instant.parse("2026-12-15T10:00:00Z") })
    private val sink = FakeSink(log)
    private val approver = FakeApprover(Decision.ALLOW_ONCE)
    private val gate = SendGate(sink, approver)

    @Test
    fun `out of scope is refused before anyone is asked`() {
        val e = assertFailsWith<ActionError> { gate.send(req(host = "other.example.com")) }
        assertEquals("OUT_OF_SCOPE", e.code)
        assertTrue(approver.asked.isEmpty())
        assertTrue(sink.sent.isEmpty())
    }

    @Test
    fun `refusals map to codes and send nothing`() {
        for ((answer, code) in listOf(Decision.DENY to "DENIED", Decision.TIMEOUT to "APPROVAL_TIMEOUT", Decision.NO_UI to "NO_UI")) {
            approver.answer = answer
            assertEquals(code, assertFailsWith<ActionError> { gate.send(req()) }.code)
        }
        assertTrue(sink.sent.isEmpty())
    }

    @Test
    fun `allow once asks every time`() {
        gate.send(req())
        gate.send(req())
        assertEquals(2, approver.asked.size)
        assertEquals(2, sink.sent.size)
    }

    @Test
    fun `allow host stops asking for that host and port only`() {
        sink.scope += "https://app.example.com:8443/"
        approver.answer = Decision.ALLOW_HOST
        gate.send(req())
        approver.answer = Decision.DENY
        gate.send(req(path = "/other"))
        assertEquals(1, approver.asked.size)
        assertFailsWith<ActionError> { gate.send(req(port = 8443)) }
        assertEquals(setOf("app.example.com:443"), gate.allowedHosts())
    }

    @Test
    fun `request line parsing`() {
        val r = req(path = "/a/b?c=1")
        assertEquals("POST", r.method)
        assertEquals("/a/b?c=1", r.path)
        assertEquals("https://app.example.com/a/b?c=1", r.url)
        assertEquals("https://app.example.com:8443/x", req(port = 8443, path = "/x").url)
        assertEquals("/", SendRequest("h", 80, false, null, "garbage".toByteArray()).path)
    }

    @Test
    fun `own sends are tagged bwrp and a matching extension entry is re-tagged, not duplicated`() {
        val bytes = "GET / HTTP/1.1\r\n\r\n".toByteArray()
        log.onRequest(5, "extension", "app.example.com", 443, true, "GET", "/", bytes)
        val seq = log.recordOwn("app.example.com", 443, true, "GET", "/", bytes, "HTTP/1.1 204 No Content\r\n\r\n".toByteArray(), 204, null)
        assertEquals(1L, seq)
        val item = log.item(seq)!!
        assertEquals("bwrp", item.source)
        assertEquals(204, item.status)
        assertEquals(1, log.after(0, 10).size)
    }

    @Test
    fun `dialog preview says when it shows part of the request`() {
        assertEquals("abc", SwingApprover.preview("abc".toByteArray()))
        assertContains(SwingApprover.preview(ByteArray(7000) { 'a'.code.toByte() }), "shows 6000 of 7000 characters; all are sent")
    }
}

class ActionRoutesTest {
    private val token = "t".repeat(64)
    private val log = TrafficLog("abcd1234")
    private val sink = FakeSink(log)
    private val approver = FakeApprover(Decision.ALLOW_ONCE)
    private lateinit var server: BridgeServer
    private val http = HttpClient.newHttpClient()

    private val emptySource = object : HistorySource {
        override fun meta() = BridgeMeta("abcd1234", "test", "p", "p", 0, 0, 0)
        override fun proxyAfter(afterId: Long, limit: Int) = emptyList<WireItem>()
        override fun logAfter(afterSeq: Long, limit: Int) = log.after(afterSeq, limit)
        override fun item(id: String) = null
    }

    @BeforeTest
    fun start() {
        server = BridgeServer(emptySource, token, 0, sink, SendGate(sink, approver))
        server.start()
    }

    @AfterTest
    fun stop() = server.stop()

    private fun call(method: String, path: String, body: ByteArray = ByteArray(0)): HttpResponse<String> =
        http.send(
            HttpRequest.newBuilder(URI.create(server.url + path)).header("Authorization", "Bearer $token")
                .method(method, if (body.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body)).build(),
            HttpResponse.BodyHandlers.ofString(),
        )

    @Test
    fun `send passes the raw bytes through unchanged and returns the logged item`() {
        val raw = "POST /api/x HTTP/1.1\r\nHost: app.example.com\r\nX-Weird:  spaces \r\n\r\n\u0000binaryÿ".toByteArray(Charsets.ISO_8859_1)
        val r = call("POST", "/v1/send?host=app.example.com&port=443&secure=true&mode=h2", raw)
        assertEquals(200, r.statusCode())
        assertContains(r.body(), "\"source\":\"bwrp\"")
        assertContains(r.body(), "\"status\":200")
        assertTrue(sink.sent.single().raw.contentEquals(raw))
        assertEquals(true, sink.sent.single().http2)
    }

    @Test
    fun `send refusals come back as 403 with a code`() {
        val r = call("POST", "/v1/send?host=evil.example.com&port=443&secure=true", "GET / HTTP/1.1\r\n\r\n".toByteArray())
        assertEquals(403, r.statusCode())
        assertContains(r.body(), "\"code\":\"OUT_OF_SCOPE\"")
        approver.answer = Decision.DENY
        assertContains(call("POST", "/v1/send?host=app.example.com&port=443&secure=true", "GET / HTTP/1.1\r\n\r\n".toByteArray()).body(), "\"code\":\"DENIED\"")
        assertTrue(sink.sent.isEmpty())
    }

    @Test
    fun `send validates its input`() {
        assertEquals(400, call("POST", "/v1/send?host=app.example.com&port=443&secure=true").statusCode())
        assertEquals(400, call("POST", "/v1/send?port=443", "GET / HTTP/1.1\r\n\r\n".toByteArray()).statusCode())
        assertEquals(400, call("POST", "/v1/send?host=app.example.com&port=443&mode=h3", "GET / HTTP/1.1\r\n\r\n".toByteArray()).statusCode())
        assertEquals(405, call("PUT", "/v1/send").statusCode())
    }

    @Test
    fun `repeater opens a named tab without sending`() {
        assertEquals(200, call("POST", "/v1/repeater?host=app.example.com&port=443&secure=true&name=replay", "GET / HTTP/1.1\r\n\r\n".toByteArray()).statusCode())
        assertEquals("replay", sink.repeater.single().second)
        assertTrue(sink.sent.isEmpty())
        assertTrue(approver.asked.isEmpty())
    }

    @Test
    fun `issues, websocket and collaborator routes`() {
        assertEquals(2, call("GET", "/v1/issues").body().trim().lines().size)
        assertContains(call("GET", "/v1/ws?after=41").body(), "\"id\":\"w:42\"")
        assertEquals("load", call("GET", "/v1/ws/7/raw?offset=3&length=10").body())
        assertEquals(404, call("GET", "/v1/ws/8/raw").statusCode())
        assertContains(call("POST", "/v1/collaborator/payload?custom_data=probe1").body(), "\"custom_data\":\"probe1\"")
        assertContains(call("GET", "/v1/collaborator/interactions?payload_id=abc").body(), "\"id\":\"abc\"")
        assertContains(call("GET", "/v1/collaborator/health").body(), "\"polling_resolves\":false")
        val bad = call("POST", "/v1/collaborator/payload?custom_data=too-long-and-dashed")
        assertEquals(400, bad.statusCode())
        assertContains(bad.body(), "\"code\":\"BAD_ARGUMENT\"")
        sink.collaborator = false
        val r = call("POST", "/v1/collaborator/payload")
        assertEquals(501, r.statusCode())
        assertContains(r.body(), "NOT_AVAILABLE")
    }

    @Test
    fun `actions need the token too`() {
        val r = http.send(HttpRequest.newBuilder(URI.create(server.url + "/v1/send?host=app.example.com&port=443")).POST(HttpRequest.BodyPublishers.ofString("GET / HTTP/1.1\r\n\r\n")).build(), HttpResponse.BodyHandlers.ofString())
        assertEquals(401, r.statusCode())
        assertTrue(sink.sent.isEmpty())
        assertNull(sink.sent.firstOrNull())
    }
}
