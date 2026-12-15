package bwrp.bridge

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import java.security.SecureRandom
import java.util.HexFormat

/** The name Burp shows for the extension, in its output and in Settings. */
const val EXTENSION_NAME = "Bwrp MCP"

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
        val settings = AgentSettings(api)
        val agentHandler = AgentProxyHandler(settings::current)
        val proxyRegistration = api.proxy().registerRequestHandler(agentHandler)
        val proxyResponseRegistration = api.proxy().registerResponseHandler(agentHandler)
        val source = MontoyaSource(api, log, instanceId, settings::current, agentHandler)
        val actions = MontoyaActions(api, log)
        val gate = SendGate(actions, SwingApprover({ api.userInterface().swingUtils().suiteFrame() }))
        val server = BridgeServer(source, token, port, actions, gate) { api.logging().logToError(it) }
        server.start()

        val file = BridgeFile()
        val version = versionString(api)
        file.write(server.url, token, instanceId, version)
        out("$EXTENSION_NAME $instanceId listening on ${server.url}; token in ${file.path}")
        source.agentColumn = importAgentColumn(api, settings.current().ports)
        out(source.agentColumn)

        api.extension().registerUnloadingHandler {
            server.stop()
            httpRegistration.deregister()
            proxyRegistration.deregister()
            proxyResponseRegistration.deregister()
            file.remove(instanceId)
            out("$EXTENSION_NAME $instanceId stopped")
        }
    }
}
