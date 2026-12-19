package br.preguicadox.dns

import java.util.Locale

/**
 * The single question of a standard DNS query: the lowercase name, the query type and the
 * offset just past the question (the bytes before it are header plus question).
 *
 * Only ordinary requests are accepted. Responses, non-standard opcodes, compression pointers,
 * multiple questions, non-IN classes and malformed or oversized names return null, so the
 * caller drops them instead of forwarding them.
 */
data class DnsQuestion(val domain: String, val type: Int, val endOffset: Int) {
    companion object {
        const val HEADER_SIZE = 12
        private const val CLASS_IN = 1

        // A wire-format name is at most 255 bytes, including the length bytes and the root byte.
        private const val MAX_NAME_END = HEADER_SIZE + 255

        fun parse(packet: ByteArray): DnsQuestion? {
            if (packet.size < HEADER_SIZE + 5) return null
            // QR (bit 7) and opcode (bits 6..3) must be zero: only standard queries.
            if ((packet[2].toInt() and 0xF8) != 0) return null
            // Exactly one question.
            if (packet.u16(4) != 1) return null

            val limit = minOf(packet.size, MAX_NAME_END)
            var pos = HEADER_SIZE
            val labels = ArrayList<String>()
            while (pos < packet.size) {
                val length = packet.u8(pos++)
                if (length == 0) {
                    // Root reached: the name must have labels, and type and class must follow.
                    if (labels.isEmpty() || pos > MAX_NAME_END || pos + 4 > packet.size) return null
                    if (packet.u16(pos + 2) != CLASS_IN) return null
                    val name = labels.joinToString(".").lowercase(Locale.ROOT)
                    return DnsQuestion(name, packet.u16(pos), pos + 4)
                }
                if (length > 63 || pos + length > limit) return null
                val label = StringBuilder(length)
                repeat(length) {
                    val c = packet.u8(pos++).toChar()
                    if (!isNameChar(c)) return null
                    label.append(c)
                }
                labels.add(label.toString())
            }
            return null
        }
    }
}

internal fun ByteArray.u8(i: Int): Int = this[i].toInt() and 0xFF

internal fun ByteArray.u16(i: Int): Int = (u8(i) shl 8) or u8(i + 1)
