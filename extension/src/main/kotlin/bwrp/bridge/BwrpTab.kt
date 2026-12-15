package bwrp.bridge

import java.awt.BasicStroke
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Cursor
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import java.awt.RenderingHints
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.DefaultListModel
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JList
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSplitPane
import javax.swing.JTable
import javax.swing.JTextField
import javax.swing.ListSelectionModel
import javax.swing.SwingUtilities
import javax.swing.Timer
import javax.swing.table.AbstractTableModel

/** What the tab shows about the bridge. */
class BridgeInfo(val url: String, val instanceId: String, val tokenFile: String, val version: String, val lastCall: () -> Instant?)

/**
 * The Bwrp MCP suite tab: on the left what the agent did; on the right the extension's
 * settings, laid out like Burp's own MCP tab. Every control saves at once.
 */
class BwrpTab(
    private val settings: BwrpSettings,
    private val sendGate: SendGate,
    private val settingsGate: SettingsGate,
    private val activity: ActivityLog,
    private val bridge: BridgeInfo,
    /** Called after the agent ports change, to refresh Proxy history's agent column; returns a status line. */
    private val onPortsApplied: (Set<Int>) -> String,
) {
    private val sessionLabel = small("")
    private val lastCallLabel = JLabel()
    private val refresher = Timer(1000) { refresh() }

    init {
        refresh() // fill the labels before the sections measure them
    }

    val component: JComponent = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left(), JScrollPane(right()).apply {
        border = BorderFactory.createEmptyBorder()
        verticalScrollBar.unitIncrement = 16
    }).apply {
        resizeWeight = 0.45
        border = BorderFactory.createEmptyBorder()
    }

    init {
        refresher.start()
    }

    fun stop() = refresher.stop()

    private fun refresh() {
        val parts = buildList {
            if (sendGate.allowsAll()) add("all requests allowed")
            sendGate.allowedHosts().sorted().takeIf { it.isNotEmpty() }?.let { add("hosts allowed: ${it.joinToString(", ")}") }
            if (settingsGate.allowsAll()) add("all settings changes allowed")
        }
        sessionLabel.text = "This session: " + parts.ifEmpty { listOf("nothing allowed beyond the settings above") }.joinToString("; ")
        lastCallLabel.text = bridge.lastCall()?.let { "${ago(it)} ago" } ?: "never (no MCP server connected since Burp started)"
    }

    // ---- left: what the agent did ----------------------------------------------------------

    private fun left(): JComponent {
        val model = ActivityModel()
        activity.onChange { SwingUtilities.invokeLater { model.reload() } }
        val table = JTable(model).apply {
            fillsViewportHeight = true
            autoResizeMode = JTable.AUTO_RESIZE_ALL_COLUMNS
            columnModel.getColumn(0).preferredWidth = 70
            columnModel.getColumn(1).preferredWidth = 110
            columnModel.getColumn(2).preferredWidth = 380
            columnModel.getColumn(3).preferredWidth = 200
        }
        val activityPanel = section("Agent Activity") {
            add(small("Requests the agent sent and settings it changed through Bwrp MCP, newest first (this session)."))
            add(Box.createVerticalStrut(8))
            add(JScrollPane(table).apply { preferredSize = Dimension(600, 320); alignmentX = Component.LEFT_ALIGNMENT })
            add(Box.createVerticalStrut(8))
            add(buttons(secondary("Clear") { activity.clear() }))
        }
        return JPanel(BorderLayout()).apply {
            border = BorderFactory.createEmptyBorder(6, 6, 6, 6)
            add(activityPanel, BorderLayout.CENTER)
        }
    }

    private inner class ActivityModel : AbstractTableModel() {
        private var rows = activity.snapshot()
        private val time = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault())

        fun reload() {
            rows = activity.snapshot()
            fireTableDataChanged()
        }

        override fun getRowCount() = rows.size
        override fun getColumnCount() = 4
        override fun getColumnName(column: Int) = listOf("Time", "Action", "Target", "Result")[column]
        override fun getValueAt(row: Int, column: Int): Any = rows[row].let {
            when (column) {
                0 -> time.format(it.time)
                1 -> it.action
                2 -> it.target
                else -> it.result
            }
        }
    }

    // ---- right: settings sections -------------------------------------------------------------

    private fun right(): JComponent = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createEmptyBorder(6, 6, 6, 6)
        add(serverSection())
        add(Box.createVerticalStrut(18))
        add(targetsSection())
        add(Box.createVerticalStrut(18))
        add(agentSection())
        add(Box.createVerticalStrut(18))
        add(bridgeSection())
        add(Box.createVerticalStrut(18))
        add(installSection())
        add(Box.createVerticalGlue())
    }

    private fun serverSection(): JComponent {
        val cfg = settings.current()
        return section("Server Configuration") {
            add(row(JLabel("Enabled"), Box.createHorizontalStrut(18), ToggleSwitch(cfg.enabled) { settings.setEnabled(it) }))
            add(small("Off: the MCP server gets BRIDGE_DOWN and can neither read nor act."))
            add(Box.createVerticalStrut(14))
            add(check("Enable tools that can edit your config", cfg.configTools) { settings.setConfigTools(it) })
            add(warning("WARNING: lets the agent change Burp's target scope and settings (never extensions or Bambdas)"))
            add(Box.createVerticalStrut(10))
            add(check("Require approval for HTTP requests", !cfg.alwaysSend) { settings.setApproveRequests(it) })
            add(indented(small("Requests go only to targets in Target > Scope, approved or not.")))
            add(Box.createVerticalStrut(10))
            add(check("Require approval for config and scope changes", !cfg.alwaysSettings) { settings.setApproveChanges(it) })
            add(Box.createVerticalStrut(10))
            add(check("Filter config credentials", true, enabled = false) {})
            add(indented(small("Always on: passwords, tokens and keys in exported settings reach the agent as \"<redacted>\".")))
            add(Box.createVerticalStrut(14))
            add(sessionLabel)
            add(Box.createVerticalStrut(6))
            add(buttons(secondary("Revoke session approvals") {
                sendGate.revoke()
                settingsGate.revoke()
                refresh()
            }))
        }
    }

    private fun targetsSection(): JComponent {
        val model = DefaultListModel<String>().apply { settings.current().autoTargets.forEach(::addElement) }
        val list = JList(model).apply { selectionMode = ListSelectionModel.MULTIPLE_INTERVAL_SELECTION; visibleRowCount = 8 }
        fun reload() {
            model.clear()
            settings.current().autoTargets.forEach(model::addElement)
        }
        return section("Auto-Approved HTTP Targets") {
            add(JLabel("Specify domains and hosts the agent can send to without approval."))
            add(small("Examples: example.com, localhost:8080, *.api.com. Targets must still be in Target > Scope."))
            add(Box.createVerticalStrut(10))
            add(JScrollPane(list).apply { preferredSize = Dimension(500, 170); alignmentX = Component.LEFT_ALIGNMENT })
            add(Box.createVerticalStrut(10))
            add(buttons(
                primary("Add") {
                    val text = JOptionPane.showInputDialog(list, "Host, host:port or *.domain", "Add auto-approved target", JOptionPane.PLAIN_MESSAGE)
                    if (!text.isNullOrBlank()) {
                        try {
                            settings.addTarget(text)
                            reload()
                        } catch (e: IllegalArgumentException) {
                            JOptionPane.showMessageDialog(list, e.message, "Not added", JOptionPane.WARNING_MESSAGE)
                        }
                    }
                },
                secondary("Remove") {
                    settings.removeTargets(list.selectedValuesList)
                    reload()
                },
                secondary("Clear All") {
                    settings.removeTargets(settings.current().autoTargets)
                    reload()
                },
            ))
        }
    }

    private fun agentSection(): JComponent {
        val cfg = settings.current()
        val ports = JTextField(cfg.ports.joinToString(", "), 20)
        val colour = JComboBox(BwrpSettings.COLOURS.toTypedArray()).apply { selectedItem = cfg.highlight }
        val status = small("")
        return section("Agent Traffic") {
            add(small("Requests arriving on these proxy listener ports are the agent's: Burp labels them in Proxy history."))
            add(small("Add a listener that only the agent uses under Proxy > Proxy settings."))
            add(Box.createVerticalStrut(10))
            add(form("Agent listener ports:" to ports, "Highlight:" to colour))
            add(Box.createVerticalStrut(10))
            add(buttons(primary("Apply") {
                settings.setPorts(ports.text)
                settings.setHighlight(colour.selectedItem as String)
                ports.text = settings.current().ports.joinToString(", ")
                status.text = onPortsApplied(settings.current().ports)
            }))
            add(status)
        }
    }

    private fun bridgeSection(): JComponent = section("Bridge") {
        add(form(
            "Bridge URL:" to readOnly(bridge.url),
            "Instance:" to readOnly("${bridge.instanceId} (extension ${bridge.version})"),
            "Token file:" to readOnly(bridge.tokenFile),
            "Last MCP call:" to lastCallLabel,
        ))
        add(Box.createVerticalStrut(6))
        add(small("Loopback only, a new port and token on each start; the MCP server finds them in the token file."))
    }

    private fun installSection(): JComponent = section("Installation") {
        add(small("Register the Bwrp MCP server with Claude Code (after npm install -g bwrp-mcp-${bridge.version}.tgz):"))
        add(Box.createVerticalStrut(8))
        add(buttons(
            primary("Copy Claude Code command") { copy("claude mcp add bwrp -- bwrp-mcp") },
            primary("Copy bridge URL") { copy(bridge.url) },
        ))
    }

    // ---- building blocks ----------------------------------------------------------------------

    /** A panel as wide as its column and exactly as tall as its content, also after the content changes. */
    private class Snug : JPanel() {
        override fun getMaximumSize() = Dimension(Int.MAX_VALUE, preferredSize.height)
    }

    private fun section(title: String, body: JPanel.() -> Unit): JComponent = Snug().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        alignmentX = Component.LEFT_ALIGNMENT
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Color(0, 0, 0, 40)),
            BorderFactory.createEmptyBorder(14, 14, 14, 14),
        )
        add(JLabel(title).apply { font = font.deriveFont(Font.BOLD, font.size2D + 1f) })
        add(Box.createVerticalStrut(12))
        body()
    }

    private fun check(text: String, selected: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) =
        JCheckBox(text, selected).apply {
            isEnabled = enabled
            alignmentX = Component.LEFT_ALIGNMENT
            addActionListener { onChange(isSelected) }
        }

    private fun small(text: String) = JLabel(text).apply {
        font = font.deriveFont(font.size2D - 1f)
        alignmentX = Component.LEFT_ALIGNMENT
    }

    private fun warning(text: String) = indented(small(text).apply { font = font.deriveFont(Font.BOLD) })

    private fun indented(c: JComponent) = c.apply { border = BorderFactory.createEmptyBorder(0, 22, 0, 0) }

    private fun row(vararg cs: Component) = Snug().apply {
        layout = FlowLayout(FlowLayout.LEFT, 0, 0)
        alignmentX = Component.LEFT_ALIGNMENT
        isOpaque = false
        cs.forEach { add(it) }
    }

    private fun buttons(vararg bs: JButton) = Snug().apply {
        layout = FlowLayout(FlowLayout.LEFT, 0, 0)
        alignmentX = Component.LEFT_ALIGNMENT
        isOpaque = false
        bs.forEachIndexed { i, b ->
            if (i > 0) add(Box.createHorizontalStrut(8))
            add(b)
        }
    }

    private fun form(vararg rows: Pair<String, JComponent>) = Snug().apply {
        layout = GridBagLayout()
        alignmentX = Component.LEFT_ALIGNMENT
        isOpaque = false
        rows.forEachIndexed { y, (label, field) ->
            add(JLabel(label), GridBagConstraints().apply { gridx = 0; gridy = y; anchor = GridBagConstraints.WEST; insets = Insets(4, 0, 4, 12) })
            add(field, GridBagConstraints().apply { gridx = 1; gridy = y; weightx = 1.0; fill = GridBagConstraints.HORIZONTAL; insets = Insets(4, 0, 4, 0) })
        }
    }

    private fun readOnly(text: String) = JTextField(text).apply { isEditable = false }

    private fun primary(text: String, action: () -> Unit) = JButton(text).apply {
        background = ORANGE
        foreground = Color.WHITE
        isOpaque = true
        isBorderPainted = false
        font = font.deriveFont(Font.BOLD)
        margin = Insets(8, 18, 8, 18)
        addActionListener { action() }
    }

    private fun secondary(text: String, action: () -> Unit) = JButton(text).apply {
        foreground = ORANGE
        font = font.deriveFont(Font.BOLD)
        margin = Insets(8, 18, 8, 18)
        addActionListener { action() }
    }

    private fun copy(text: String) = Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)

    companion object {
        val ORANGE = Color(0xE3, 0x6A, 0x2E)

        fun ago(t: Instant, now: Instant = Instant.now()): String {
            val s = Duration.between(t, now).seconds.coerceAtLeast(0)
            return when {
                s < 60 -> "${s}s"
                s < 3600 -> "${s / 60}m"
                else -> "${s / 3600}h ${s % 3600 / 60}m"
            }
        }
    }
}

/** An on/off switch like the one in Burp's MCP tab. */
class ToggleSwitch(initial: Boolean, private val onChange: (Boolean) -> Unit) : JComponent() {
    var on: Boolean = initial
        private set

    init {
        preferredSize = Dimension(44, 24)
        maximumSize = preferredSize
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        isFocusable = true
        addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                on = !on
                repaint()
                onChange(on)
            }
        })
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val w = width - 1
        val h = height - 1
        g2.color = if (on) BwrpTab.ORANGE else Color(0x9A, 0x9A, 0x9A)
        g2.fillRoundRect(0, 0, w, h, h, h)
        g2.color = Color.WHITE
        val d = h - 6
        g2.fillOval(if (on) w - d - 3 else 3, 3, d, d)
        g2.stroke = BasicStroke(1f)
        g2.dispose()
    }
}
