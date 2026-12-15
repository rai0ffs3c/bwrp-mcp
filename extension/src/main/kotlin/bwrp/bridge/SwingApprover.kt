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
 * Shows each agent request in a modal Burp dialog: Allow once / Allow host for this session /
 * Deny. No answer within [timeoutMs] counts as a refusal. Requests are approved one at a time.
 */
class SwingApprover(
    private val parent: () -> Frame?,
    private val timeoutMs: Int = 120_000,
) : Approver {
    private val lock = Any()

    override fun approve(request: SendRequest): Decision {
        if (GraphicsEnvironment.isHeadless()) return Decision.NO_UI
        synchronized(lock) {
            val result = AtomicReference(Decision.DENY)
            SwingUtilities.invokeAndWait {
                val preview = JTextArea(preview(request.raw), 18, 90).apply {
                    isEditable = false
                    font = Font(Font.MONOSPACED, Font.PLAIN, 12)
                    caretPosition = 0
                }
                val hostLabel = "Allow ${request.host}:${request.port} for this session"
                val options = arrayOf("Allow once", hostLabel, "Deny")
                val message = arrayOf<Any>(
                    JLabel("<html>An MCP agent (Bwrp MCP) asks Burp to send this request to<br><b>${escape(request.url)}</b></html>"),
                    JScrollPane(preview),
                )
                val pane = JOptionPane(message, JOptionPane.WARNING_MESSAGE, JOptionPane.DEFAULT_OPTION, null, options, "Deny")
                val dialog = pane.createDialog(parent(), "bwrp: approve request")
                val timedOut = AtomicBoolean(false)
                val timer = Timer(timeoutMs) {
                    timedOut.set(true)
                    dialog.dispose()
                }.apply { isRepeats = false }
                timer.start()
                dialog.isVisible = true // modal: returns when answered, closed or timed out
                timer.stop()
                result.set(
                    when (pane.value) {
                        options[0] -> Decision.ALLOW_ONCE
                        options[1] -> Decision.ALLOW_HOST
                        else -> if (timedOut.get()) Decision.TIMEOUT else Decision.DENY
                    },
                )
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
