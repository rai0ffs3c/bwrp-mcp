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

class TabSettingsTest {
    @Test
    fun `target patterns normalise and match like Burp MCP's`() {
        assertEquals("example.com", Agent.normaliseTarget(" https://Example.com/ "))
        assertEquals("localhost:8080", Agent.normaliseTarget("localhost:8080"))
        assertEquals("*.api.com", Agent.normaliseTarget("*.api.com"))
        for (bad in listOf("", "a b", "*.", "example.com:0", "example.com:70000", "ex*ample.com", "https://x.com/path")) {
            kotlin.test.assertNull(Agent.normaliseTarget(bad), bad)
        }
        val ps = listOf("example.com", "localhost:8080", "*.api.com")
        kotlin.test.assertTrue(Agent.matchesTarget(ps, "EXAMPLE.com", 443))
        kotlin.test.assertTrue(Agent.matchesTarget(ps, "localhost", 8080))
        kotlin.test.assertFalse(Agent.matchesTarget(ps, "localhost", 8081))
        kotlin.test.assertTrue(Agent.matchesTarget(ps, "v1.api.com", 443))
        kotlin.test.assertFalse(Agent.matchesTarget(ps, "api.com", 443))
        kotlin.test.assertFalse(Agent.matchesTarget(ps, "api.com.evil.test", 443))
        kotlin.test.assertFalse(Agent.matchesTarget(ps, "sub.example.com", 443))
    }

    @Test
    fun `settings save at once, default safely and tell listeners`() {
        val kv = MapKeyValue()
        val s = BwrpSettings(kv)
        val d = s.current()
        kotlin.test.assertTrue(d.enabled)
        kotlin.test.assertFalse(d.configTools)
        kotlin.test.assertFalse(d.alwaysSend)
        kotlin.test.assertFalse(d.alwaysSettings)
        kotlin.test.assertFalse(s.initialised)
        var seen: AgentConfig? = null
        s.onChange { seen = it }
        s.setApproveRequests(false)
        s.setPorts("8081, x, 8082")
        s.addTarget("*.Example.com")
        s.addTarget("*.example.com")
        kotlin.test.assertFailsWith<IllegalArgumentException> { s.addTarget("not a host") }
        val again = BwrpSettings(kv).current()
        kotlin.test.assertTrue(again.alwaysSend)
        assertEquals(setOf(8081, 8082), again.ports)
        assertEquals(listOf("*.example.com"), again.autoTargets)
        assertEquals(listOf("*.example.com"), seen!!.autoTargets)
        kotlin.test.assertTrue(BwrpSettings(kv).initialised)
        s.removeTargets(listOf("*.example.com"))
        assertEquals(emptyList(), s.current().autoTargets)
    }

    @Test
    fun `activity keeps the newest entries first, up to its limit`() {
        val a = ActivityLog(max = 2)
        a.record("send", "GET /1", "200")
        a.record("send", "GET /2", "200")
        a.record("send", "GET /3", "DENIED")
        assertEquals(listOf("GET /3", "GET /2"), a.snapshot().map { it.target })
        a.clear()
        kotlin.test.assertTrue(a.snapshot().isEmpty())
        assertEquals("59s", BwrpTab.ago(java.time.Instant.parse("2026-12-15T10:00:00Z"), java.time.Instant.parse("2026-12-15T10:00:59Z")))
        assertEquals("1h 1m", BwrpTab.ago(java.time.Instant.parse("2026-12-15T10:00:00Z"), java.time.Instant.parse("2026-12-15T11:01:30Z")))
    }
}
