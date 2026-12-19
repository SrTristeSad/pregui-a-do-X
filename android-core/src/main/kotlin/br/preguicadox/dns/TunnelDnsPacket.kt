package br.preguicadox.dns

/** UDP datagram sent to a virtual DNS address on the TUN interface. */
class TunnelDnsPacket private constructor(
    private val source: ByteArray,
    private val destination: ByteArray,
    private val port: Int,
    val query: ByteArray,
) {
    fun reply(message: ByteArray, mtu: Int): ByteArray? {
        val ipv6 = source.size == 16
        val header = if (ipv6) 40 else 20
        val maxSize = mtu - header - 8
        val dns = if (message.size <= maxSize) message else {
            val question = DnsQuestion.parse(query) ?: return null
            if (question.endOffset > maxSize) return null
            DnsResponse.unavailable(query, question).apply {
                this[2] = (u8(2) or 2).toByte() // TC
                this[3] = 0x80.toByte() // NOERROR, recursion available
            }
        }

        val udpSize = dns.size + 8
        val packet = ByteArray(header + udpSize)
        if (ipv6) {
            packet[0] = 0x60
            packet.put16(4, udpSize)
            packet[6] = 17
            packet[7] = 64
            destination.copyInto(packet, 8)
            source.copyInto(packet, 24)
        } else {
            packet[0] = 0x45
            packet.put16(2, packet.size)
            packet.put16(6, 0x4000) // Don't fragment.
            packet[8] = 64
            packet[9] = 17
            destination.copyInto(packet, 12)
            source.copyInto(packet, 16)
            packet.put16(10, checksum(packet, 0, header))
        }

        packet.put16(header, 53)
        packet.put16(header + 2, port)
        packet.put16(header + 4, udpSize)
        dns.copyInto(packet, header + 8)
        val sum = checksum(packet, header, udpSize, words(source) + words(destination) + udpSize + 17)
        packet.put16(header + 6, if (sum == 0) 0xffff else sum)
        return packet
    }

    companion object {
        fun parse(buffer: ByteArray, size: Int, dns4: ByteArray, dns6: ByteArray): TunnelDnsPacket? {
            if (size !in 28..buffer.size) return null
            val version = buffer.u8(0) ushr 4
            val header: Int
            val source: ByteArray
            val destination: ByteArray
            when (version) {
                4 -> {
                    header = (buffer.u8(0) and 15) * 4
                    if (header < 20 || size < header + 8 || buffer.u16(2) != size ||
                        buffer.u8(9) != 17 || buffer.u16(6) and 0x3fff != 0
                    ) return null
                    source = buffer.copyOfRange(12, 16)
                    destination = buffer.copyOfRange(16, 20)
                    if (!destination.contentEquals(dns4)) return null
                }
                6 -> {
                    header = 40
                    if (size < header + 8 || buffer.u16(4) != size - header ||
                        buffer.u8(6) != 17
                    ) return null
                    source = buffer.copyOfRange(8, 24)
                    destination = buffer.copyOfRange(24, 40)
                    if (!destination.contentEquals(dns6)) return null
                }
                else -> return null
            }
            val port = buffer.u16(header)
            if (port == 0 || buffer.u16(header + 2) != 53 || buffer.u16(header + 4) != size - header) return null
            return TunnelDnsPacket(source, destination, port, buffer.copyOfRange(header + 8, size))
        }
    }
}

private fun ByteArray.put16(offset: Int, value: Int) {
    this[offset] = (value ushr 8).toByte()
    this[offset + 1] = value.toByte()
}

private fun words(bytes: ByteArray): Int = (bytes.indices step 2).sumOf { bytes.u16(it) }

private fun checksum(bytes: ByteArray, start: Int, size: Int, seed: Int = 0): Int {
    var sum = seed
    val end = start + size
    var offset = start
    while (offset + 1 < end) {
        sum += bytes.u16(offset)
        offset += 2
    }
    if (offset < end) sum += bytes.u8(offset) shl 8
    while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
    return sum xor 0xffff
}
