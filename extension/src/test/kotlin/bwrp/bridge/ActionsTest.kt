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

    val excluded = mutableListOf<String>()
    var options = """{"target":{"scope":{"advanced_mode":false,"include":[{"enabled":true,"prefix":"https://app.example.com/"}],"exclude":[]}}}"""
    val imported = mutableListOf<Pair<Boolean, String>>()

    override fun inScope(url: String) = scope.any { url.startsWith(it) } && excluded.none { url.startsWith(it) }
    override fun includeInScope(url: String) { scope += url }
    override fun excludeFromScope(url: String) { excluded += url }
    override fun exportOptions(user: Boolean, paths: List<String>) = if (user) "{}" else options
    override fun importOptions(user: Boolean, json: String) {
        if (json.contains("\"broken\"")) throw IllegalStateException("Invalid JSON for setting broken")
        imported += user to json
    }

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

private class FakeApprover(var answer: Decision) : Approver, ChangeApprover {
    val asked = mutableListOf<String>()
    override fun approve(request: SendRequest): Decision {
        asked += request.url
        return answer
    }

    override fun approveChange(change: SettingsChange): Decision {
        asked += "${change.target}: ${change.detail}"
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
    fun `allow all stops asking for every in-scope host but scope still holds`() {
        sink.scope += "https://api.example.com/"
        approver.answer = Decision.ALLOW_ALL
        gate.send(req())
        approver.answer = Decision.DENY
        gate.send(req(host = "api.example.com"))
        assertEquals(1, approver.asked.size)
        assertTrue(gate.allowsAll())
        assertEquals("OUT_OF_SCOPE", assertFailsWith<ActionError> { gate.send(req(host = "other.example.com")) }.code)
    }

    @Test
    fun `approval off skips the dialog, logs and records each request`() {
        val logged = mutableListOf<String>()
        val activity = ActivityLog()
        var cfg = AgentConfig(alwaysSend = true)
        val auto = SendGate(sink, approver, { cfg }, activity, { logged += it })
        auto.send(req())
        assertTrue(approver.asked.isEmpty())
        assertContains(logged.single(), "POST https://app.example.com/api/x")
        assertEquals("200 (approval off)", activity.snapshot().single().result)
        cfg = AgentConfig()
        auto.send(req())
        assertEquals(1, approver.asked.size)
        assertEquals("200 (approved)", activity.snapshot().first().result)
    }

    @Test
    fun `auto-approved targets skip the dialog only for matching in-scope hosts`() {
        sink.scope += "https://api.example.com/"
        sink.scope += "https://example.com/"
        val activity = ActivityLog()
        val auto = SendGate(sink, approver, { AgentConfig(autoTargets = listOf("*.example.com")) }, activity)
        auto.send(req(host = "api.example.com"))
        assertTrue(approver.asked.isEmpty())
        auto.send(req(host = "example.com"))
        assertEquals(1, approver.asked.size)
        assertEquals("OUT_OF_SCOPE", assertFailsWith<ActionError> { auto.send(req(host = "x.other.com")) }.code)
        assertEquals(listOf("OUT_OF_SCOPE", "200 (approved)", "200 (auto-approved target)"), activity.snapshot().map { it.result })
    }

    @Test
    fun `revoke forgets session answers`() {
        approver.answer = Decision.ALLOW_ALL
        gate.send(req())
        gate.revoke()
        approver.answer = Decision.DENY
        assertEquals("DENIED", assertFailsWith<ActionError> { gate.send(req()) }.code)
        assertTrue(!gate.allowsAll())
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
        server = BridgeServer(emptySource, token, 0, sink, SendGate(sink, approver), SettingsGate(sink, approver))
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
    fun `settings export, scope check and changes`() {
        val cfg = call("GET", "/v1/config?kind=project&paths=target.scope")
        assertEquals(200, cfg.statusCode())
        assertContains(cfg.body(), "\"advanced_mode\":false")
        assertEquals(400, call("GET", "/v1/config?paths=target..scope").statusCode())
        assertEquals(400, call("GET", "/v1/config?kind=team").statusCode())
        val check = call("POST", "/v1/scope/check", "https://app.example.com/a\nhttps://evil.example.com/\n".toByteArray())
        assertEquals("[true,false]", check.body())
        val inc = call("POST", "/v1/scope/include?url=https%3A%2F%2Fevil.example.com%2F")
        assertEquals("{\"ok\":true,\"in_scope\":true}", inc.body())
        val set = call("POST", "/v1/config?kind=user", """{"display":{"x":1}}""".toByteArray())
        assertEquals(200, set.statusCode())
        assertEquals(true to """{"display":{"x":1}}""", sink.imported.single())
        val forbidden = call("POST", "/v1/config?kind=user", """{"extender":{}}""".toByteArray())
        assertEquals(403, forbidden.statusCode())
        assertContains(forbidden.body(), "FORBIDDEN_SETTING")
        approver.answer = Decision.DENY
        assertContains(call("POST", "/v1/scope/exclude?url=https%3A%2F%2Fapp.example.com%2F").body(), "\"code\":\"DENIED\"")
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

class SettingsGateTest {
    @Test
    fun `config tools off refuses every change and records it`() {
        val log = TrafficLog("abcd1234")
        val sink = FakeSink(log)
        val approver = FakeApprover(Decision.ALLOW_ONCE)
        val activity = ActivityLog()
        val off = SettingsGate(sink, approver, { AgentConfig(configTools = false) }, activity)
        assertEquals("NOT_AVAILABLE", assertFailsWith<ActionError> { off.scope(true, "https://x.example.com/") }.code)
        assertEquals("NOT_AVAILABLE", assertFailsWith<ActionError> { off.importOptions(false, "{}") }.code)
        assertTrue(approver.asked.isEmpty())
        assertEquals(listOf("settings (project)", "scope include"), activity.snapshot().map { it.action })
        assertTrue(activity.snapshot().all { it.result == "NOT_AVAILABLE" })
    }

    private val log = TrafficLog("abcd1234")
    private val sink = FakeSink(log)
    private val approver = FakeApprover(Decision.ALLOW_ONCE)
    private val gate = SettingsGate(sink, approver)

    @Test
    fun `settings that load code are refused before anyone is asked`() {
        for (json in listOf("""{"user_options":{"extender":{"extensions":[]}}}""", """{"bambda":{"x":1}}""", """{"misc":{"BApps" : []}}""")) {
            assertEquals("FORBIDDEN_SETTING", assertFailsWith<ActionError> { gate.importOptions(true, json) }.code, json)
        }
        assertTrue(approver.asked.isEmpty())
        assertTrue(sink.imported.isEmpty())
    }

    @Test
    fun `a change is applied only after approval and refusals map to codes`() {
        gate.importOptions(false, """{"proxy":{"intercept_client_requests":{"do_intercept":false}}}""")
        assertEquals(1, sink.imported.size)
        assertContains(approver.asked.single(), "project: ")
        for ((answer, code) in listOf(Decision.DENY to "DENIED", Decision.TIMEOUT to "APPROVAL_TIMEOUT", Decision.NO_UI to "NO_UI")) {
            approver.answer = answer
            assertEquals(code, assertFailsWith<ActionError> { gate.importOptions(true, "{}") }.code)
        }
        assertEquals(1, sink.imported.size)
    }

    @Test
    fun `input that is not a JSON object, and settings Burp rejects, are errors`() {
        assertEquals("BAD_ARGUMENT", assertFailsWith<ActionError> { gate.importOptions(false, "[1]") }.code)
        assertEquals("BAD_CONFIG", assertFailsWith<ActionError> { gate.importOptions(false, """{"broken":1}""") }.code)
    }

    @Test
    fun `scope changes need approval and an http URL`() {
        gate.scope(true, "https://api.example.com/")
        assertTrue(sink.inScope("https://api.example.com/v1"))
        gate.scope(false, "https://api.example.com/admin")
        assertTrue(!sink.inScope("https://api.example.com/admin/x"))
        assertEquals(2, approver.asked.size)
        assertEquals("BAD_ARGUMENT", assertFailsWith<ActionError> { gate.scope(true, "javascript:alert(1)") }.code)
        approver.answer = Decision.DENY
        assertEquals("DENIED", assertFailsWith<ActionError> { gate.scope(true, "https://x.example.com/") }.code)
        assertTrue(!sink.inScope("https://x.example.com/"))
    }

    @Test
    fun `apply all for the session, or the always-allow setting, stop the dialogs`() {
        approver.answer = Decision.ALLOW_ALL
        gate.importOptions(false, "{}")
        approver.answer = Decision.DENY
        gate.scope(true, "https://api.example.com/")
        assertEquals(1, approver.asked.size)
        assertTrue(gate.allowsAll())
        assertEquals("FORBIDDEN_SETTING", assertFailsWith<ActionError> { gate.importOptions(true, """{"extender":{}}""") }.code)

        val logged = mutableListOf<String>()
        val auto = SettingsGate(sink, FakeApprover(Decision.DENY), { AgentConfig(configTools = true, alwaysSettings = true) }, null, { logged += it })
        auto.scope(true, "https://b.example.com/")
        assertContains(logged.single(), "add to Burp's target scope: https://b.example.com/")
    }
}
