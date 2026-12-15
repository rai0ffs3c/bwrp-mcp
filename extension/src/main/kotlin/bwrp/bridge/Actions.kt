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

/**
 * The human's answer. ALLOW_HOST allows one host:port for the session; ALLOW_ALL allows every
 * later request (or every later settings change) until the extension unloads.
 */
enum class Decision { ALLOW_ONCE, ALLOW_HOST, ALLOW_ALL, DENY, TIMEOUT, NO_UI }

/** Asks the human in front of Burp. Production: a Swing dialog; tests: a fake. */
fun interface Approver {
    fun approve(request: SendRequest): Decision
}

/** A change to Burp's settings an agent asks for, shown to the human before anything changes. */
class SettingsChange(
    /** "project", "user" or "scope". */
    val target: String,
    /** One line: what changes. */
    val summary: String,
    /** The JSON fragment to import, or the URL to include or exclude. */
    val detail: String,
)

/** Asks the human to approve a settings change. ALLOW_HOST is not offered; treat it as once. */
fun interface ChangeApprover {
    fun approveChange(change: SettingsChange): Decision
}

/** An action refused before anything left Burp. `status` is the HTTP status the bridge replies with. */
class ActionError(val status: Int, val code: String, message: String) : Exception(message)

/** The Montoya side of everything that acts, not just reads. */
interface ActionSink {
    fun inScope(url: String): Boolean

    fun includeInScope(url: String)

    fun excludeFromScope(url: String)

    /** Burp's settings as JSON: all of them, or only [paths] (dot-separated, e.g. "target.scope"). */
    fun exportOptions(user: Boolean, paths: List<String>): String

    /** Merges a JSON fragment into Burp's project or user settings. */
    fun importOptions(user: Boolean, json: String)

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
 *  2. a human approves it in Burp, unless approval is off, its host is an auto-approved
 *     target, or the human allowed its host (or everything) for this session;
 *  3. it is sent and recorded in the traffic log as source "bwrp".
 * The session allowlist lives in memory and is cleared when the extension unloads or by [revoke].
 */
class SendGate(
    private val sink: ActionSink,
    private val approver: Approver,
    /** The Bwrp MCP tab's settings, read on each send. */
    private val config: () -> AgentConfig = { AgentConfig() },
    private val activity: ActivityLog? = null,
    private val log: (String) -> Unit = {},
) {
    private val allowedHosts = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var allowAll = false

    fun send(request: SendRequest): WireItem {
        val what = "${request.method} ${request.url}"
        try {
            if (request.host.isBlank() || request.port !in 1..65535) {
                throw ActionError(400, "BAD_REQUEST", "host and port 1-65535 are required")
            }
            if (!sink.inScope(request.url)) {
                throw ActionError(403, "OUT_OF_SCOPE", "${request.url} is not in Burp's target scope; add it under Target > Scope first")
            }
            val how = approval(request)
            if (how != "approved") log("$EXTENSION_NAME: sent without a dialog ($how): $what")
            val item = sink.send(request)
            activity?.record("send", what, "${item.status ?: "no response"} ($how)")
            return item
        } catch (e: ActionError) {
            activity?.record("send", what, e.code)
            throw e
        }
    }

    /** How the request was allowed: "approved" after a dialog, or why no dialog was shown. */
    private fun approval(request: SendRequest): String {
        val cfg = config()
        val hostKey = "${request.host.lowercase()}:${request.port}"
        return when {
            cfg.alwaysSend -> "approval off"
            Agent.matchesTarget(cfg.autoTargets, request.host, request.port) -> "auto-approved target"
            allowAll -> "all allowed this session"
            hostKey in allowedHosts -> "host allowed this session"
            else -> when (approver.approve(request)) {
                Decision.ALLOW_ONCE -> "approved"
                Decision.ALLOW_HOST -> "approved".also { allowedHosts += hostKey }
                Decision.ALLOW_ALL -> "approved".also { allowAll = true }
                Decision.DENY -> throw ActionError(403, "DENIED", "the request was denied in Burp")
                Decision.TIMEOUT -> throw ActionError(403, "APPROVAL_TIMEOUT", "nobody approved the request in Burp in time")
                Decision.NO_UI -> throw ActionError(403, "NO_UI", "Burp runs without a UI, so the request cannot be approved")
            }
        }
    }

    fun allowedHosts(): Set<String> = allowedHosts.toSet()

    fun allowsAll(): Boolean = allowAll

    /** Forgets this session's "allow host" and "allow all" answers. */
    fun revoke() {
        allowedHosts.clear()
        allowAll = false
    }
}

/**
 * The only way an agent changes Burp's settings or target scope. In order:
 *  1. settings that load code into Burp (extensions, Bambdas) are refused: FORBIDDEN_SETTING;
 *  2. unless always-allow is on, a human approves the exact change in Burp;
 *  3. Burp applies it.
 * Changing the scope changes what [SendGate] lets through, so it is approved like a setting.
 */
class SettingsGate(
    private val sink: ActionSink,
    private val approver: ChangeApprover,
    /** The Bwrp MCP tab's settings, read on each change. */
    private val config: () -> AgentConfig = { AgentConfig(configTools = true) },
    private val activity: ActivityLog? = null,
    private val log: (String) -> Unit = {},
) {
    @Volatile private var allowAll = false

    fun importOptions(user: Boolean, json: String) = recorded("settings (${if (user) "user" else "project"})", json.trim().replace(Regex("\\s+"), " ").take(200)) {
        val trimmed = json.trim()
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            throw ActionError(400, "BAD_ARGUMENT", "settings must be a JSON object, as Burp exports them")
        }
        FORBIDDEN.find(trimmed)?.let {
            throw ActionError(403, "FORBIDDEN_SETTING", "agents may not change ${it.groupValues[1]} settings: they load code into Burp")
        }
        val target = if (user) "user" else "project"
        decide(SettingsChange(target, "change Burp's $target settings", trimmed))
        try {
            sink.importOptions(user, trimmed)
        } catch (e: RuntimeException) {
            throw ActionError(400, "BAD_CONFIG", "Burp refused the settings: ${e.message ?: e}")
        }
    }

    fun scope(include: Boolean, url: String) = recorded(if (include) "scope include" else "scope exclude", url) {
        if (!HTTP_URL.matches(url)) throw ActionError(400, "BAD_ARGUMENT", "scope changes take an http(s) URL")
        decide(SettingsChange("scope", if (include) "add to Burp's target scope" else "exclude from Burp's target scope", url))
        if (include) sink.includeInScope(url) else sink.excludeFromScope(url)
    }

    fun allowsAll(): Boolean = allowAll

    /** Forgets this session's "apply all" answer. */
    fun revoke() {
        allowAll = false
    }

    private var how = ""

    private fun recorded(action: String, target: String, change: () -> Unit) {
        try {
            if (!config().configTools) {
                throw ActionError(403, "NOT_AVAILABLE", "changing Burp's settings and scope is turned off: the human can enable it in Burp's Bwrp MCP tab (\"Enable tools that can edit your config\")")
            }
            synchronized(this) {
                change()
                activity?.record(action, target, "applied ($how)")
            }
        } catch (e: ActionError) {
            activity?.record(action, target, e.code)
            throw e
        }
    }

    private fun decide(change: SettingsChange) {
        if (allowAll || config().alwaysSettings) {
            how = if (allowAll) "all allowed this session" else "approval off"
            log("$EXTENSION_NAME: applied without a dialog ($how): ${change.summary}: ${change.detail.take(300)}")
            return
        }
        how = "approved"
        when (approver.approveChange(change)) {
            Decision.ALLOW_ONCE, Decision.ALLOW_HOST -> Unit
            Decision.ALLOW_ALL -> allowAll = true
            Decision.DENY -> throw ActionError(403, "DENIED", "the change was denied in Burp")
            Decision.TIMEOUT -> throw ActionError(403, "APPROVAL_TIMEOUT", "nobody approved the change in Burp in time")
            Decision.NO_UI -> throw ActionError(403, "NO_UI", "Burp runs without a UI, so the change cannot be approved")
        }
    }

    companion object {
        /** Keys of settings that install or run code: extensions (BApps, jars) and Bambdas. */
        val FORBIDDEN = Regex("\"(extender|extensions|bapps?|bambdas?)\"\\s*:", RegexOption.IGNORE_CASE)
        private val HTTP_URL = Regex("^https?://[^\\s/?#]+[^\\s]*$", RegexOption.IGNORE_CASE)
    }
}
