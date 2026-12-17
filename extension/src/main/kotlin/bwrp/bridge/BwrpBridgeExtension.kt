package bwrp.bridge

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import java.security.SecureRandom
import java.util.HexFormat

/** The name Burp shows for the extension, in its output and in Settings. */
const val EXTENSION_NAME = "Bwrp MCP"

/** Shown in the Bwrp MCP tab; keep in step with build.gradle.kts and BappManifest.bmf. */
const val EXTENSION_VERSION = "0.5.0"

/**
 * Burp entry point. Starts the localhost bridge on a random free port (or BWRP_BRIDGE_PORT),
 * writes ~/.bwrp/bridge.json, and records non-proxy traffic. Unloading stops everything.
 */
class BwrpBridgeExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        api.extension().setName(EXTENSION_NAME)
        val random = SecureRandom()
        val instanceId = HexFormat.of().formatHex(ByteArray(4).also(random::nextBytes))
        val token = HexFormat.of().formatHex(ByteArray(32).also(random::nextBytes))
        val port = System.getenv("BWRP_BRIDGE_PORT")?.toIntOrNull() ?: 0
        val out = api.logging()::logToOutput

        val log = TrafficLog(instanceId)
        val httpRegistration = api.http().registerHttpHandler(log)
        val settings = BwrpSettings(ProjectKeyValue(api.persistence().extensionData()))
        migrateSettingsPage(api, settings)
        // Headless Burp has no settings page: BWRP_AGENT_PORTS seeds the agent listener ports
        // of a project that has none yet (the end-to-end test uses it). The tab still wins.
        System.getenv("BWRP_AGENT_PORTS")?.let { if (settings.current().ports.isEmpty() && Agent.parsePorts(it).isNotEmpty()) settings.setPorts(it) }
        val agentHandler = AgentProxyHandler(settings::current)
        val proxyRegistration = api.proxy().registerRequestHandler(agentHandler)
        val proxyResponseRegistration = api.proxy().registerResponseHandler(agentHandler)
        val source = MontoyaSource(api, log, instanceId, settings::current, agentHandler)
        val actions = MontoyaActions(api, log)
        val activity = ActivityLog()
        val approver = SwingApprover({ api.userInterface().swingUtils().suiteFrame() })
        val gate = SendGate(actions, approver, settings::current, activity, out)
        val settingsGate = SettingsGate(actions, approver, settings::current, activity, out)
        val server = BridgeServer(source, token, port, actions, gate, settingsGate, { api.logging().logToError(it) }, { settings.current().enabled })
        server.start()

        val file = BridgeFile()
        val version = versionString(api)
        file.write(server.url, token, instanceId, version)
        out("$EXTENSION_NAME $instanceId listening on ${server.url}; token in ${file.path}")
        source.agentColumn = importAgentColumn(api, settings.current().ports)
        out(source.agentColumn)

        val tab = BwrpTab(
            settings, gate, settingsGate, activity,
            BridgeInfo(server.url, instanceId, file.path.toString(), EXTENSION_VERSION, server::lastCall),
        ) { ports ->
            importAgentColumn(api, ports).also {
                source.agentColumn = it
                out(it)
            }
        }
        api.userInterface().applyThemeToComponent(tab.component)
        val tabRegistration = api.userInterface().registerSuiteTab(EXTENSION_NAME, tab.component)

        api.extension().registerUnloadingHandler {
            tab.stop()
            tabRegistration.deregister()
            server.stop()
            httpRegistration.deregister()
            proxyRegistration.deregister()
            proxyResponseRegistration.deregister()
            file.remove(instanceId)
            out("$EXTENSION_NAME $instanceId stopped")
        }
    }
}
