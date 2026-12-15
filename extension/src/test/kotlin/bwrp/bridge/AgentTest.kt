package bwrp.bridge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AgentTest {
    private val cfg = AgentConfig(ports = setOf(8081))

    @Test
    fun parsesPortsAndListenerInterfaces() {
        assertEquals(setOf(8081, 8082), Agent.parsePorts(" 8082, 8081;junk 0 70000"))
        assertEquals(emptySet(), Agent.parsePorts(null))
        assertEquals(8081, Agent.portOf("127.0.0.1:8081"))
        assertEquals(8081, Agent.portOf("[::1]:8081"))
        assertNull(Agent.portOf(null))
    }

    @Test
    fun onlyAgentListenerPortsCount() {
        assertTrue(Agent.isAgentPort(cfg, 8081))
        assertFalse(Agent.isAgentPort(cfg, 8080))
        assertFalse(Agent.isAgentPort(cfg, null))
        assertFalse(Agent.isAgentPort(AgentConfig(), 8081), "no ports set: nothing is the agent's")
    }

    @Test
    fun notesKeepUserNotes() {
        assertEquals("agent", Agent.noteWith(null))
        assertEquals("agent\nuser note", Agent.noteWith("user note"))
        assertTrue(Agent.hasNote("agent\nuser note"))
        assertTrue(Agent.hasNote("agent\n"), "Burp may add a trailing newline")
        assertTrue(Agent.hasNote("bwrp-agent"), "notes from earlier builds still count")
        assertTrue(Agent.hasNote("bwrp-agent: older label"))
        assertFalse(Agent.hasNote("agents to check later"), "a user note starting with the word is not ours")
        assertFalse(Agent.hasNote("user note\nagent"))
        assertFalse(Agent.hasNote(null))
    }

    @Test
    fun historyUsesNoteOrPort() {
        assertTrue(Agent.ofHistory(cfg, "agent", 8080))
        assertTrue(Agent.ofHistory(cfg, null, 8081))
        assertFalse(Agent.ofHistory(cfg, "mine", 8080))
    }

    @Test
    fun columnBambdaEmbedsPorts() {
        val y = Agent.columnBambda(setOf(8081, 9090))
        assertTrue(y.contains("function: CUSTOM_COLUMN"))
        assertTrue(y.contains("location: PROXY_HTTP_HISTORY"))
        assertTrue(y.contains("first.equals(\"agent\") || first.startsWith(\"bwrp-agent\")"))
        assertTrue(y.contains("return (p == 8081 || p == 9090)"))
        assertTrue(Agent.columnBambda(emptySet()).contains("return (false)"))
    }
}
