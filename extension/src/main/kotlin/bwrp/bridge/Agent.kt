package bwrp.bridge

/**
 * What marks proxy traffic as the agent's: arriving on one of [ports], Burp proxy listeners
 * that only the agent's browser or HTTP client uses. Nothing is added to the agent's requests.
 * [highlight] is a Burp highlight colour name, or "None".
 */
class AgentConfig(
    val ports: Set<Int> = emptySet(),
    val highlight: String = "Cyan",
)

/**
 * Recognises and labels the agent's proxy traffic. A marked request gets the note "agent",
 * which Burp shows in Proxy history's Notes column and the "Agent (Bwrp MCP)" custom column reads.
 */
object Agent {
    const val NOTE = "agent"
    /** The note earlier builds wrote; still recognised. */
    const val OLD_NOTE = "bwrp-agent"
    const val LABEL = "agent"

    /** Ports from free text such as "8081, 8082"; anything else is ignored. */
    fun parsePorts(text: String?): Set<Int> =
        (text ?: "").split(',', ' ', ';', '\n', '\t')
            .mapNotNull { it.trim().toIntOrNull()?.takeIf { p -> p in 1..65535 } }
            .toSortedSet()

    /** The port of a listener interface such as "127.0.0.1:8081" or "[::1]:8081". */
    fun portOf(listenerInterface: String?): Int? =
        listenerInterface?.substringAfterLast(':')?.toIntOrNull()

    fun isAgentPort(cfg: AgentConfig, listenerPort: Int?): Boolean =
        listenerPort != null && listenerPort in cfg.ports

    /** Our note goes first; a note already on the request is kept below it. */
    fun noteWith(existing: String?): String =
        if (existing.isNullOrEmpty()) NOTE else NOTE + "\n" + existing

    /** True when the note's first line is ours (a user note that merely starts with "agent" is not). */
    fun hasNote(notes: String?): Boolean {
        val first = notes?.lineSequence()?.firstOrNull()?.trim() ?: return false
        return first == NOTE || first.startsWith(OLD_NOTE)
    }

    /** A history item is the agent's when it carries our note or came in on an agent port. */
    fun ofHistory(cfg: AgentConfig, notes: String?, listenerPort: Int?): Boolean =
        hasNote(notes) || isAgentPort(cfg, listenerPort)

    /**
     * A Burp custom-column Bambda for Proxy history: "agent" for items with our note or that
     * came in on one of [ports]. Ports are fixed when the column is imported.
     */
    fun columnBambda(ports: Set<Int>): String {
        val portTest = if (ports.isEmpty()) "false" else ports.joinToString(" || ") { "p == $it" }
        return """
            |id: 5f04658d-7fbc-4620-8222-5d2256fcfdd3
            |name: Agent (Bwrp MCP)
            |function: CUSTOM_COLUMN
            |location: PROXY_HTTP_HISTORY
            |source: |+
            |  /**
            |  * Marks requests the AI agent sent through Burp's proxy. Written by the Bwrp MCP extension.
            |  **/
            |  var n = requestResponse.annotations().notes();
            |  if (n != null) {
            |    var first = n.lines().findFirst().orElse("").trim();
            |    if (first.equals("$NOTE") || first.startsWith("$OLD_NOTE")) return "$LABEL";
            |  }
            |  var p = requestResponse.listenerPort();
            |  return ($portTest) ? "$LABEL" : "";
            |""".trimMargin()
    }
}
