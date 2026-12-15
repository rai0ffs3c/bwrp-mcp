package bwrp.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.bambda.BambdaImportResult
import burp.api.montoya.core.Annotations
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.proxy.http.InterceptedRequest
import burp.api.montoya.proxy.http.InterceptedResponse
import burp.api.montoya.proxy.http.ProxyRequestHandler
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction
import burp.api.montoya.proxy.http.ProxyResponseHandler
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction
import burp.api.montoya.ui.settings.SettingsPanelBuilder
import burp.api.montoya.ui.settings.SettingsPanelPersistence
import burp.api.montoya.ui.settings.SettingsPanelSetting
import burp.api.montoya.ui.settings.SettingsPanelWithData

/** The extension's page in Burp's Settings (saved with the project). */
class AgentSettings(api: MontoyaApi) {
    val panel: SettingsPanelWithData = SettingsPanelBuilder.settingsPanel()
        .withPersistence(SettingsPanelPersistence.PROJECT_SETTINGS)
        .withTitle(EXTENSION_NAME)
        .withDescription(
            "Requests from the AI agent are labelled in Proxy history (Notes, highlight and the " +
                "\"Agent (Bwrp MCP)\" column). A request is the agent's when it arrives on one of these " +
                "proxy listener ports: add a listener in Proxy settings that only the agent uses. " +
                "Nothing is added to the agent's requests. Reload the extension after changing ports " +
                "to refresh the column.",
        )
        .withSettings(
            SettingsPanelSetting.stringSetting(PORTS, ""),
            SettingsPanelSetting.listSetting(HIGHLIGHT, COLOURS, "Cyan"),
        )
        .withKeywords("bwrp", "Bwrp MCP", "agent", "mcp")
        .build()

    init {
        api.userInterface().registerSettingsPanel(panel)
    }

    fun current(): AgentConfig = AgentConfig(
        ports = Agent.parsePorts(runCatching { panel.getString(PORTS) }.getOrNull()),
        highlight = runCatching { panel.getString(HIGHLIGHT) }.getOrNull() ?: "Cyan",
    )

    companion object {
        const val PORTS = "Agent listener ports (comma separated)"
        const val HIGHLIGHT = "Highlight agent requests"
        val COLOURS = listOf("None", "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Pink", "Magenta", "Gray")
    }
}

/**
 * Labels the agent's requests as they pass Burp's proxy; never changes a request or response,
 * and leaves interception as the user set it. The note and highlight are applied when the
 * request arrives, and again when it is sent and when its response arrives, so a later handler
 * or an edit in the interceptor does not drop them.
 */
class AgentProxyHandler(private val config: () -> AgentConfig) : ProxyRequestHandler, ProxyResponseHandler {
    /** Proxy message ids of the agent's requests, for the later stages and history reads. */
    private val ids = object : LinkedHashMap<Int, Boolean>(64, 0.75f, false) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Boolean>?) = size > MAX_TRACKED
    }

    fun isMarked(messageId: Int): Boolean = synchronized(ids) { ids.containsKey(messageId) }

    val marked: Int get() = synchronized(ids) { ids.size }

    override fun handleRequestReceived(request: InterceptedRequest): ProxyRequestReceivedAction {
        val cfg = config()
        if (!Agent.isAgentPort(cfg, Agent.portOf(request.listenerInterface()))) return ProxyRequestReceivedAction.continueWith(request)
        synchronized(ids) { ids[request.messageId()] = true }
        return ProxyRequestReceivedAction.continueWith(request, annotate(request.annotations(), cfg))
    }

    override fun handleRequestToBeSent(request: InterceptedRequest): ProxyRequestToBeSentAction {
        if (!isMarked(request.messageId())) return ProxyRequestToBeSentAction.continueWith(request)
        return ProxyRequestToBeSentAction.continueWith(request, annotate(request.annotations(), config()))
    }

    override fun handleResponseReceived(response: InterceptedResponse): ProxyResponseReceivedAction {
        if (!isMarked(response.messageId())) return ProxyResponseReceivedAction.continueWith(response)
        return ProxyResponseReceivedAction.continueWith(response, annotate(response.annotations(), config()))
    }

    override fun handleResponseToBeSent(response: InterceptedResponse): ProxyResponseToBeSentAction =
        ProxyResponseToBeSentAction.continueWith(response)

    /** Adds our note once, above any note already there, and the highlight unless one is set. */
    private fun annotate(a: Annotations, cfg: AgentConfig): Annotations {
        val notes = a.notes()?.takeIf { it.isNotEmpty() }
        if (!Agent.hasNote(notes)) a.setNotes(Agent.noteWith(notes))
        val colour = colour(cfg.highlight)
        if (colour != null && (!a.hasHighlightColor() || a.highlightColor() == HighlightColor.NONE)) a.setHighlightColor(colour)
        return a
    }

    private fun colour(name: String): HighlightColor? =
        HighlightColor.entries.firstOrNull { it != HighlightColor.NONE && it.displayName().equals(name, ignoreCase = true) }

    companion object {
        const val MAX_TRACKED = 50_000
    }
}

/** Adds the "Agent (Bwrp MCP)" custom column to Proxy history; returns a line for the extension output. */
fun importAgentColumn(api: MontoyaApi, ports: Set<Int>): String {
    val result = runCatching { api.bambda().importBambda(Agent.columnBambda(ports)) }
    return result.fold(
        { r ->
            if (r.status() == BambdaImportResult.Status.LOADED_WITHOUT_ERRORS) "Agent column ready (ports: ${ports.ifEmpty { "none" }})"
            else "Agent column not added: ${r.status()} ${r.importErrors().joinToString("; ")}"
        },
        { e -> "Agent column not added: ${e.message}" },
    )
}
