package bwrp.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.collaborator.CollaboratorClient
import burp.api.montoya.collaborator.Interaction
import burp.api.montoya.collaborator.InteractionFilter
import burp.api.montoya.collaborator.SecretKey
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.proxy.ProxyWebSocketHistoryFilter
import burp.api.montoya.proxy.ProxyWebSocketMessage
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.websocket.Direction
import java.net.InetAddress
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import burp.api.montoya.core.ByteArray as BurpBytes

/** Stable key for a Scanner issue (Montoya gives issues no id). */
fun issueKey(issue: AuditIssue): String {
    val material = listOf(issue.name(), issue.baseUrl(), issue.detail() ?: "", issue.severity().name, issue.definition().typeIndex().toString()).joinToString("\u0000")
    return MessageDigest.getInstance("SHA-256").digest(material.toByteArray()).joinToString("") { "%02x".format(it) }.take(16)
}

class MontoyaActions(
    private val api: MontoyaApi,
    private val log: TrafficLog,
) : ActionSink {
    private val b64 = Base64.getEncoder()

    override fun inScope(url: String): Boolean = api.scope().isInScope(url)

    override fun includeInScope(url: String) = api.scope().includeInScope(url)

    override fun excludeFromScope(url: String) = api.scope().excludeFromScope(url)

    override fun exportOptions(user: Boolean, paths: List<String>): String {
        val p = paths.toTypedArray()
        return try {
            if (user) api.burpSuite().exportUserOptionsAsJson(*p) else api.burpSuite().exportProjectOptionsAsJson(*p)
        } catch (e: RuntimeException) {
            throw ActionError(400, "BAD_ARGUMENT", "Burp cannot export ${paths.ifEmpty { listOf("all") }.joinToString()}: ${e.message ?: e}")
        }
    }

    override fun importOptions(user: Boolean, json: String) =
        if (user) api.burpSuite().importUserOptionsFromJson(json) else api.burpSuite().importProjectOptionsFromJson(json)

    override fun send(request: SendRequest): WireItem {
        val service = HttpService.httpService(request.host, request.port, request.secure)
        val req = HttpRequest.httpRequest(service, BurpBytes.byteArray(*request.raw))
        val mode = when (request.http2) {
            null -> HttpMode.AUTO
            true -> HttpMode.HTTP_2
            false -> HttpMode.HTTP_1
        }
        val (rr, taggedSeq) = log.ownSend { api.http().sendRequest(req, mode) }
        val response = if (rr.hasResponse()) rr.response() else null
        val respBytes = response?.toByteArray()?.bytes
        val status = response?.statusCode()?.toInt()
        val mime = response?.mimeType()?.name
        val seq = if (taggedSeq != null) {
            log.complete(taggedSeq, respBytes, status, mime)
            taggedSeq
        } else {
            log.recordOwn(request.host, request.port, request.secure, request.method, request.path, request.raw, respBytes, status, mime)
        }
        return log.item(seq) ?: throw ActionError(500, "INTERNAL", "sent, but the traffic log lost entry $seq")
    }

    override fun toRepeater(request: SendRequest, name: String) {
        val service = HttpService.httpService(request.host, request.port, request.secure)
        api.repeater().sendToRepeater(HttpRequest.httpRequest(service, BurpBytes.byteArray(*request.raw)), name)
    }

    override fun issues(): List<String> = api.siteMap().issues().map { issue ->
        val key = issueKey(issue)
        val service = issue.httpService()
        val evidence = issue.requestResponses().mapIndexed { n, rr ->
            Json.obj {
                field("id", "i:$key.$n")
                field("req_len", rr.request()?.toByteArray()?.length())
                field("resp_len", if (rr.hasResponse()) rr.response().toByteArray().length() else null)
            }
        }
        Json.obj {
            field("key", key)
            field("name", issue.name())
            field("severity", issue.severity().name.lowercase())
            field("confidence", issue.confidence().name.lowercase())
            field("base_url", issue.baseUrl())
            field("host", service?.host())
            field("port", service?.port())
            field("secure", service?.secure() ?: false)
            field("detail", issue.detail())
            field("remediation", issue.remediation())
            field("background", issue.definition().background())
            field("type_index", issue.definition().typeIndex())
            raw("evidence", evidence.joinToString(",", "[", "]"))
            field("collaborator_interactions", issue.collaboratorInteractions().size)
        }
    }

    override fun wsAfter(afterId: Long, limit: Int, inlineMax: Int): List<String> =
        api.proxy().webSocketHistory(ProxyWebSocketHistoryFilter { it.id() > afterId })
            .sortedBy { it.id() }
            .take(limit)
            .map { wsJson(it, inlineMax) }

    override fun wsRaw(id: Int, offset: Int, length: Int): ByteArray? {
        val m = api.proxy().webSocketHistory(ProxyWebSocketHistoryFilter { it.id() == id }).firstOrNull() ?: return null
        val p = m.payload()
        val from = offset.coerceIn(0, p.length())
        val to = (from.toLong() + length).coerceAtMost(p.length().toLong()).toInt()
        return if (from == to) ByteArray(0) else p.subArray(from, to).bytes
    }

    private fun wsJson(m: ProxyWebSocketMessage, inlineMax: Int): String {
        val payload = m.payload()
        val edited = m.editedPayload()
        val upgrade = m.upgradeRequest()
        val service = upgrade.httpService()
        val deferred = payload.length() > inlineMax
        return Json.obj {
            field("id", "w:${m.id()}")
            field("cursor", m.id())
            field("time", m.time().toInstant().toString())
            field("ws_id", m.webSocketId())
            field("direction", if (m.direction() == Direction.CLIENT_TO_SERVER) "client_to_server" else "server_to_client")
            field("host", service.host())
            field("port", service.port())
            field("secure", service.secure())
            field("path", upgrade.path())
            field("listener_port", m.listenerPort())
            field("edited", edited != null && !edited.bytes.contentEquals(payload.bytes))
            field("payload_len", payload.length())
            field("payload_deferred", deferred)
            field("payload_b64", if (deferred) null else b64.encodeToString(payload.bytes))
        }
    }

    private val collaborator: CollaboratorClient by lazy {
        if (api.burpSuite().version().edition() == BurpSuiteEdition.COMMUNITY_EDITION) {
            throw ActionError(501, "NOT_AVAILABLE", "Burp Collaborator needs Burp Suite Professional")
        }
        // The secret key lives in the Burp project, so interactions survive extension reloads.
        val data = api.persistence().extensionData()
        val saved = data.getString(COLLAB_KEY)
        if (saved != null) {
            api.collaborator().restoreClient(SecretKey.secretKey(saved))
        } else {
            api.collaborator().createClient().also { data.setString(COLLAB_KEY, it.secretKey.toString()) }
        }
    }

    override fun collaboratorPayload(customData: String?): String {
        if (!customData.isNullOrEmpty() && !CUSTOM_DATA.matches(customData)) {
            throw ActionError(400, "BAD_ARGUMENT", "Collaborator custom data must be 1-16 letters or digits")
        }
        val p = if (customData.isNullOrEmpty()) collaborator.generatePayload() else collaborator.generatePayload(customData)
        return Json.obj {
            field("payload", p.toString())
            field("id", p.id().toString())
            field("server", collaborator.server().address())
            field("custom_data", customData)
        }
    }

    override fun collaboratorInteractions(payloadId: String?): List<String> {
        val list = if (payloadId.isNullOrEmpty()) collaborator.allInteractions else collaborator.getInteractions(InteractionFilter.interactionIdFilter(payloadId))
        return list.map(::interactionJson)
    }

    override fun collaboratorHealth(): String {
        val server = collaborator.server()
        // Montoya does not expose the polling location. The public server (and the default
        // private setup) polls at "polling.<server>"; a literal-IP server cannot be checked here.
        val pollingHost = if (server.isLiteralAddress) null else "polling.${server.address()}"
        val result = pollingHost?.let { runCatching { InetAddress.getAllByName(it) } }
        return Json.obj {
            field("server", server.address())
            field("polling_host", pollingHost)
            if (result == null) raw("polling_resolves", "null") else field("polling_resolves", result.isSuccess)
            field("detail", result?.exceptionOrNull()?.toString())
        }
    }

    private fun interactionJson(i: Interaction): String = Json.obj {
        field("id", i.id().toString())
        field("type", i.type().name.lowercase())
        field("time", i.timeStamp().toInstant().toString())
        field("client_ip", i.clientIp().hostAddress)
        field("client_port", i.clientPort())
        field("custom_data", i.customData().orElse(null))
        raw("dns", i.dnsDetails().map { d ->
            Json.obj {
                field("query_type", d.queryType().name)
                field("query_b64", b64.encodeToString(d.query().bytes))
            }
        }.orElse("null"))
        raw("http", i.httpDetails().map { h ->
            val rr = h.requestResponse()
            Json.obj {
                field("protocol", h.protocol().name)
                field("request_b64", rr.request()?.let { b64.encodeToString(it.toByteArray().bytes) })
                field("response_b64", if (rr.hasResponse()) b64.encodeToString(rr.response().toByteArray().bytes) else null)
            }
        }.orElse("null"))
        raw("smtp", i.smtpDetails().map { s ->
            Json.obj {
                field("protocol", s.protocol().name)
                field("conversation", s.conversation())
            }
        }.orElse("null"))
    }

    companion object {
        private const val COLLAB_KEY = "bwrp.collaborator.secret"
        private val CUSTOM_DATA = Regex("^[A-Za-z0-9]{1,16}$")

        fun evidenceItem(issue: AuditIssue, key: String, n: Int): WireItem? {
            val rr = issue.requestResponses().getOrNull(n) ?: return null
            val req = rr.request() ?: return null
            val service = rr.httpService() ?: req.httpService()
            val resp = if (rr.hasResponse()) rr.response() else null
            return WireItem(
                id = "i:$key.$n",
                cursor = n.toLong(),
                source = "issue",
                time = rr.timingData().map { it.timeRequestSent().toInstant().toString() }.orElse(Instant.EPOCH.toString()),
                host = service.host(),
                port = service.port(),
                secure = service.secure(),
                method = req.method(),
                path = req.path(),
                status = resp?.statusCode()?.toInt(),
                mime = resp?.mimeType()?.name,
                edited = false,
                complete = resp != null,
                request = MontoyaMessage(req.toByteArray(), req.bodyOffset()),
                response = resp?.let { MontoyaMessage(it.toByteArray(), it.bodyOffset()) },
                notes = null,
            )
        }
    }
}
