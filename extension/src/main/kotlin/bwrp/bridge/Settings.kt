package bwrp.bridge

import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList

/** Where settings are kept: the Burp project in production, a map in tests. */
interface KeyValue {
    fun getString(key: String): String?
    fun setString(key: String, value: String)
    fun getBoolean(key: String): Boolean?
    fun setBoolean(key: String, value: Boolean)
}

class MapKeyValue : KeyValue {
    private val m = HashMap<String, Any>()
    override fun getString(key: String) = m[key] as String?
    override fun setString(key: String, value: String) { m[key] = value }
    override fun getBoolean(key: String) = m[key] as Boolean?
    override fun setBoolean(key: String, value: Boolean) { m[key] = value }
}

/**
 * Everything the Bwrp MCP tab controls, saved with the Burp project. Reads are a snapshot
 * ([current]); every change is saved at once and tells the listeners.
 */
class BwrpSettings(private val store: KeyValue) {
    private val listeners = CopyOnWriteArrayList<(AgentConfig) -> Unit>()
    @Volatile private var snapshot: AgentConfig = load()

    fun current(): AgentConfig = snapshot

    /** True once values were written by this tab (or migrated from the old Settings page). */
    val initialised: Boolean get() = store.getBoolean(INITIALISED) == true

    fun onChange(listener: (AgentConfig) -> Unit) {
        listeners += listener
    }

    fun setEnabled(v: Boolean) = save { store.setBoolean(ENABLED, v) }
    fun setConfigTools(v: Boolean) = save { store.setBoolean(CONFIG_TOOLS, v) }
    fun setApproveRequests(v: Boolean) = save { store.setBoolean(APPROVE_REQUESTS, v) }
    fun setApproveChanges(v: Boolean) = save { store.setBoolean(APPROVE_CHANGES, v) }
    fun setPorts(text: String) = save { store.setString(PORTS, Agent.parsePorts(text).joinToString(", ")) }
    fun setHighlight(name: String) = save { store.setString(HIGHLIGHT, name) }

    /** Adds a target pattern; returns the normalised pattern, or throws IllegalArgumentException. */
    fun addTarget(pattern: String): String {
        val p = Agent.normaliseTarget(pattern) ?: throw IllegalArgumentException("not a host, host:port or *.domain: $pattern")
        val now = snapshot.autoTargets
        if (p !in now) save { store.setString(TARGETS, (now + p).joinToString("\n")) }
        return p
    }

    fun removeTargets(patterns: Collection<String>) = save { store.setString(TARGETS, (snapshot.autoTargets - patterns.toSet()).joinToString("\n")) }

    private fun save(write: () -> Unit) {
        write()
        store.setBoolean(INITIALISED, true)
        snapshot = load()
        listeners.forEach { it(snapshot) }
    }

    private fun load() = AgentConfig(
        ports = Agent.parsePorts(store.getString(PORTS)),
        highlight = store.getString(HIGHLIGHT) ?: "Cyan",
        alwaysSend = store.getBoolean(APPROVE_REQUESTS) == false,
        alwaysSettings = store.getBoolean(APPROVE_CHANGES) == false,
        enabled = store.getBoolean(ENABLED) ?: true,
        configTools = store.getBoolean(CONFIG_TOOLS) ?: false,
        autoTargets = (store.getString(TARGETS) ?: "").lines().map { it.trim() }.filter { it.isNotEmpty() },
    )

    companion object {
        const val ENABLED = "bwrp.enabled"
        const val CONFIG_TOOLS = "bwrp.config_tools"
        const val APPROVE_REQUESTS = "bwrp.approve_requests"
        const val APPROVE_CHANGES = "bwrp.approve_changes"
        const val PORTS = "bwrp.agent_ports"
        const val HIGHLIGHT = "bwrp.highlight"
        const val TARGETS = "bwrp.auto_targets"
        const val INITIALISED = "bwrp.settings_v2"
        val COLOURS = listOf("None", "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Pink", "Magenta", "Gray")
    }
}

/** One thing the agent did, or tried to do, through the bridge. */
class Activity(val time: Instant, val action: String, val target: String, val result: String)

/** The newest agent actions, for the tab; kept in memory only. */
class ActivityLog(private val max: Int = 500, private val clock: () -> Instant = Instant::now) {
    private val entries = ArrayDeque<Activity>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    fun record(action: String, target: String, result: String) {
        synchronized(entries) {
            entries.addFirst(Activity(clock(), action, target, result))
            while (entries.size > max) entries.removeLast()
        }
        listeners.forEach { it() }
    }

    /** Newest first. */
    fun snapshot(): List<Activity> = synchronized(entries) { entries.toList() }

    fun clear() {
        synchronized(entries) { entries.clear() }
        listeners.forEach { it() }
    }

    fun onChange(listener: () -> Unit) {
        listeners += listener
    }
}
