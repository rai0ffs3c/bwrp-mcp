package bwrp.bridge

import java.util.concurrent.ConcurrentHashMap

/** A request an agent asks Burp to send (or open in Repeater). Bytes are sent exactly as given. */
class SendRequest(
    val host: String,
    val port: Int,
    val secure: Boolean,
    /** null = let Burp negotiate (HttpMode.AUTO); true = HTTP/2; false = HTTP/1.1. */
    val http2: Boolean?,
    val raw: ByteArray,
) {
    /** Request target taken from the start line ("GET /x HTTP/1.1" -> "/x"); "/" if unparsable. */
    val path: String
        get() {
            val end = raw.indexOfFirst { it == '\r'.code.toByte() || it == '\n'.code.toByte() }.let { if (it < 0) raw.size else it }
            val parts = String(raw, 0, end, Charsets.ISO_8859_1).split(' ')
            return parts.getOrNull(1)?.takeIf { it.startsWith("/") } ?: "/"
        }

    val method: String
        get() = String(raw, 0, raw.indexOfFirst { it == ' '.code.toByte() }.coerceAtLeast(0), Charsets.ISO_8859_1)

    val url: String
        get() {
            val defaultPort = if (secure) 443 else 80
            return (if (secure) "https://" else "http://") + host + (if (port == defaultPort) "" else ":$port") + path
        }
}

enum class Decision { ALLOW_ONCE, ALLOW_HOST, DENY, TIMEOUT, NO_UI }

/** Asks the human in front of Burp. Production: a Swing dialog; tests: a fake. */
fun interface Approver {
    fun approve(request: SendRequest): Decision
}

/** An action refused before anything left Burp. `status` is the HTTP status the bridge replies with. */
class ActionError(val status: Int, val code: String, message: String) : Exception(message)

/** The Montoya side of everything that acts, not just reads. */
interface ActionSink {
    fun inScope(url: String): Boolean

    /** Sends through Burp's HTTP stack; returns the recorded traffic-log item. */
    fun send(request: SendRequest): WireItem

    fun toRepeater(request: SendRequest, name: String)

    /** One JSON object per Scanner issue. */
    fun issues(): List<String>

    /** One JSON object per proxy WebSocket message with id > [afterId]. */
    fun wsAfter(afterId: Long, limit: Int, inlineMax: Int): List<String>

    fun wsRaw(id: Int, offset: Int, length: Int): ByteArray?

    /** JSON {payload, id, server}. Throws ActionError(501) without Collaborator (Community edition). */
    fun collaboratorPayload(customData: String?): String

    /** JSON objects, one per interaction; all of them, or those for one payload id. */
    fun collaboratorInteractions(payloadId: String?): List<String>

    /**
     * JSON {server, polling_host, polling_resolves, detail}: whether Burp's JVM can resolve the
     * Collaborator polling host. When it cannot, Burp returns no interactions without an error.
     */
    fun collaboratorHealth(): String
}

/**
 * The only way an agent's request leaves Burp. In order:
 *  1. the target URL must be in Burp's target scope (Target > Scope), else OUT_OF_SCOPE;
 *  2. unless its host was allowed for this session, a human approves it in Burp;
 *  3. it is sent and recorded in the traffic log as source "bwrp".
 * The session allowlist lives in memory and is cleared when the extension unloads.
 */
class SendGate(private val sink: ActionSink, private val approver: Approver) {
    private val allowedHosts = ConcurrentHashMap.newKeySet<String>()

    fun send(request: SendRequest): WireItem {
        if (request.host.isBlank() || request.port !in 1..65535) {
            throw ActionError(400, "BAD_REQUEST", "host and port 1-65535 are required")
        }
        if (!sink.inScope(request.url)) {
            throw ActionError(403, "OUT_OF_SCOPE", "${request.url} is not in Burp's target scope; add it under Target > Scope first")
        }
        val hostKey = "${request.host.lowercase()}:${request.port}"
        if (hostKey !in allowedHosts) {
            when (approver.approve(request)) {
                Decision.ALLOW_ONCE -> Unit
                Decision.ALLOW_HOST -> allowedHosts += hostKey
                Decision.DENY -> throw ActionError(403, "DENIED", "the request was denied in Burp")
                Decision.TIMEOUT -> throw ActionError(403, "APPROVAL_TIMEOUT", "nobody approved the request in Burp in time")
                Decision.NO_UI -> throw ActionError(403, "NO_UI", "Burp runs without a UI, so the request cannot be approved")
            }
        }
        return sink.send(request)
    }

    fun allowedHosts(): Set<String> = allowedHosts.toSet()
}
