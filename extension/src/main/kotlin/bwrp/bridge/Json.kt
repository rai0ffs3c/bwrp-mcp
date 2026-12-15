package bwrp.bridge

/** Minimal JSON writer: the bridge only emits JSON, so no parser or library is needed. */
object Json {
    class Obj internal constructor(private val sb: StringBuilder) {
        private var first = true

        private fun key(name: String) {
            if (!first) sb.append(',')
            first = false
            string(sb, name)
            sb.append(':')
        }

        fun field(name: String, value: String?) {
            key(name)
            if (value == null) sb.append("null") else string(sb, value)
        }

        fun field(name: String, value: Number?) {
            key(name)
            sb.append(value?.toString() ?: "null")
        }

        fun field(name: String, value: Boolean) {
            key(name)
            sb.append(value)
        }

        /** A value that is already valid JSON (object, array, or the literal null). */
        fun raw(name: String, json: String) {
            key(name)
            sb.append(json)
        }
    }

    fun obj(build: Obj.() -> Unit): String {
        val sb = StringBuilder("{")
        Obj(sb).build()
        return sb.append('}').toString()
    }

    fun string(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c < ' ' || c == ' ' || c == ' ') {
                    sb.append("\\u").append(String.format("%04x", c.code))
                } else {
                    sb.append(c)
                }
            }
        }
        sb.append('"')
    }

    fun error(code: String, message: String): String = obj {
        field("ok", false)
        field("code", code)
        field("message", message)
    }
}
