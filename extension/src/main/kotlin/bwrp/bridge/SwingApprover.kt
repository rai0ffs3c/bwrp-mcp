package bwrp.bridge

import java.awt.Font
import java.awt.Frame
import java.awt.GraphicsEnvironment
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JScrollPane
import javax.swing.JTextArea
import javax.swing.SwingUtilities
import javax.swing.Timer

/**
 * Shows each agent request, and each settings change, in a modal Burp dialog. Requests: Allow
 * once / Allow host for this session / Allow all for this session / Deny. Changes: Apply once /
 * Apply all for this session / Deny. No answer within [timeoutMs] counts as a refusal. One
 * dialog at a time.
 */
class SwingApprover(
    private val parent: () -> Frame?,
    private val timeoutMs: Int = 120_000,
) : Approver, ChangeApprover {
    private val lock = Any()

    override fun approve(request: SendRequest): Decision {
        val options = arrayOf("Allow once", "Allow ${request.host}:${request.port} for this session", "Allow all requests for this session", "Deny")
        val (answer, timedOut) = ask(
            "bwrp: approve request",
            "<html>An MCP agent (Bwrp MCP) asks Burp to send this request to<br><b>${escape(request.url)}</b></html>",
            preview(request.raw),
            options,
        ) ?: return Decision.NO_UI
        return when (answer) {
            options[0] -> Decision.ALLOW_ONCE
            options[1] -> Decision.ALLOW_HOST
            options[2] -> Decision.ALLOW_ALL
            else -> if (timedOut) Decision.TIMEOUT else Decision.DENY
        }
    }

    override fun approveChange(change: SettingsChange): Decision {
        val options = arrayOf("Apply once", "Apply all changes for this session", "Deny")
        val note = if (change.target == "scope") "<br>Targets in scope can receive the agent's requests (each still needs approval unless you allow all)." else ""
        val (answer, timedOut) = ask(
            "bwrp: approve settings change",
            "<html>An MCP agent (Bwrp MCP) asks to <b>${escape(change.summary)}</b>:$note</html>",
            change.detail.take(PREVIEW_CHARS),
            options,
        ) ?: return Decision.NO_UI
        return when (answer) {
            options[0] -> Decision.ALLOW_ONCE
            options[1] -> Decision.ALLOW_ALL
            else -> if (timedOut) Decision.TIMEOUT else Decision.DENY
        }
    }

    /** The chosen option and whether the dialog timed out; null without a UI. */
    private fun ask(title: String, html: String, text: String, options: Array<String>): Pair<Any?, Boolean>? {
        if (GraphicsEnvironment.isHeadless()) return null
        synchronized(lock) {
            val result = AtomicReference<Pair<Any?, Boolean>>(null to false)
            SwingUtilities.invokeAndWait {
                val preview = JTextArea(text, 18, 90).apply {
                    isEditable = false
                    font = Font(Font.MONOSPACED, Font.PLAIN, 12)
                    caretPosition = 0
                }
                val message = arrayOf<Any>(JLabel(html), JScrollPane(preview))
                val deny = options.last()
                val pane = JOptionPane(message, JOptionPane.WARNING_MESSAGE, JOptionPane.DEFAULT_OPTION, null, options, deny)
                val dialog = pane.createDialog(parent(), title)
                val timedOut = AtomicBoolean(false)
                val timer = Timer(timeoutMs) {
                    timedOut.set(true)
                    dialog.dispose()
                }.apply { isRepeats = false }
                timer.start()
                dialog.isVisible = true // modal: returns when answered, closed or timed out
                timer.stop()
                result.set(pane.value to timedOut.get())
            }
            return result.get()
        }
    }

    companion object {
        private const val PREVIEW_CHARS = 6_000

        fun preview(raw: ByteArray): String {
            val text = String(raw, Charsets.ISO_8859_1)
            return if (text.length <= PREVIEW_CHARS) text else text.take(PREVIEW_CHARS) + "\n\n[dialog preview shows ${PREVIEW_CHARS} of ${text.length} characters; all are sent]"
        }

        private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    }
}
