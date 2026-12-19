package br.preguicadox.dns

/** Parser for ordinary, uncompressed, single-question DNS requests. */
data class DnsQuestion(val domain: String, val type: Int, val endOffset: Int) {
    companion object {
        fun parse(packet: ByteArray): DnsQuestion? {
            if (packet.size < 17) return null
            fun u8(i: Int) = packet[i].toInt() and 255
            fun u16(i: Int) = (u8(i) shl 8) or u8(i + 1)
            if ((u8(2) and 0xf8) != 0 || u16(4) != 1) return null
            var pos = 12
            val labels = mutableListOf<String>()
            while (pos < packet.size) {
                val length = u8(pos++)
                if (length == 0) {
                    if (labels.isEmpty() || pos + 4 > packet.size || pos > 267) return null
                    if (u16(pos + 2) != 1) return null
                    return DnsQuestion(labels.joinToString(".").lowercase(java.util.Locale.ROOT), u16(pos), pos + 4)
                }
                if (length > 63 || pos + length > packet.size || pos + length > 267) return null
                val label = StringBuilder(length)
                repeat(length) {
                    val c = u8(pos++).toChar()
                    if (c !in 'a'..'z' && c !in 'A'..'Z' && c !in '0'..'9' && c != '-' && c != '_') return null
                    label.append(c)
                }
                labels.add(label.toString())
            }
            return null
        }
    }
}
