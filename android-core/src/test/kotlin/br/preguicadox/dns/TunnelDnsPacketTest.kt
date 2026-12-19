package br.preguicadox.dns

import java.net.InetAddress
import java.nio.ByteBuffer

fun registerTunnelTests() {
    val dns4 = InetAddress.getByName("192.0.2.2").address
    val dns6 = InetAddress.getByName("fd42:7078::2").address
    val query = dnsQuery(123, "ads.example.com")
    val ipv4 = udpQuery(InetAddress.getByName("192.0.2.1").address, dns4, query)
    val ipv6 = udpQuery(InetAddress.getByName("fd42:7078::1").address, dns6, query)

    TestRunner.test("tunnel: returns IPv4 DNS replies to the client port with valid checksums") {
        val packet = checkNotNull(TunnelDnsPacket.parse(ipv4, ipv4.size, dns4, dns6))
        val message = fakeReply(query)
        val reply = checkNotNull(packet.reply(message, 4096))
        expectEquals(reply.size, reply.u16(2))
        expectEquals(listOf(192, 0, 2, 2), (12..15).map(reply::u8))
        expectEquals(listOf(192, 0, 2, 1), (16..19).map(reply::u8))
        expectEquals(53, reply.u16(20))
        expectEquals(53000, reply.u16(22))
        expectEquals(0xffff, foldedSum(reply.copyOf(20)))
        val udp = reply.copyOfRange(20, reply.size)
        val pseudoHeader = reply.copyOfRange(12, 20) + byteArrayOf(0, 17, 0, udp.size.toByte())
        expectEquals(0xffff, foldedSum(pseudoHeader + udp))
        expect(message.contentEquals(udp.copyOfRange(8, udp.size)), "DNS message preserved")
    }

    TestRunner.test("tunnel: IPv6 UDP replies use the virtual resolver source and a valid checksum") {
        val packet = checkNotNull(TunnelDnsPacket.parse(ipv6, ipv6.size, dns4, dns6))
        val reply = checkNotNull(packet.reply(fakeReply(query), 4096))
        expectEquals(6, reply.u8(0) ushr 4)
        expectEquals(53000, reply.u16(42))
        expect(dns6.contentEquals(reply.copyOfRange(8, 24)), "IPv6 source address")
        val udp = reply.copyOfRange(40, reply.size)
        expectEquals(udp.size, reply.u16(4))
        val pseudoHeader = reply.copyOfRange(8, 40) +
            ByteBuffer.allocate(8).putInt(udp.size).putInt(17).array()
        expectEquals(0xffff, foldedSum(pseudoHeader + udp))
    }

    TestRunner.test("tunnel: drops fragments, truncated packets and unrelated destinations") {
        val fragment = ipv4.copyOf().apply { this[6] = 0x20 }
        val other = ipv4.copyOf().apply { this[19] = 7 }
        val badLength = ipv6.copyOf().apply { this[45] = 7 }
        expectEquals(null, TunnelDnsPacket.parse(fragment, fragment.size, dns4, dns6))
        expectEquals(null, TunnelDnsPacket.parse(other, other.size, dns4, dns6))
        expectEquals(null, TunnelDnsPacket.parse(badLength, badLength.size, dns4, dns6))
        for (length in 0 until ipv4.size) {
            expectEquals(null, TunnelDnsPacket.parse(ipv4, length, dns4, dns6))
        }
    }

    TestRunner.test("tunnel: oversized responses return a short DNS truncated response") {
        val packet = checkNotNull(TunnelDnsPacket.parse(ipv6, ipv6.size, dns4, dns6))
        val reply = checkNotNull(packet.reply(ByteArray(5000), 4096))
        val message = reply.copyOfRange(48, reply.size)
        expectEquals(query.size, message.size)
        expectEquals(123, message.u16(0))
        expectEquals(2, message.u8(2) and 2)
    }
}

private fun udpQuery(source: ByteArray, destination: ByteArray, dns: ByteArray): ByteArray {
    val ipv6 = source.size == 16
    val header = if (ipv6) 40 else 20
    return ByteBuffer.allocate(header + 8 + dns.size).apply {
        if (ipv6) {
            put(0, 0x60)
            putShort(4, (dns.size + 8).toShort())
            put(6, 17)
            position(8)
        } else {
            put(0, 0x45)
            putShort(2, capacity().toShort())
            put(9, 17)
            position(12)
        }
        put(source)
        put(destination)
        position(header)
        putShort(53000.toShort())
        putShort(53)
        putShort((dns.size + 8).toShort())
        putShort(0)
        put(dns)
    }.array()
}

private fun foldedSum(bytes: ByteArray): Int {
    var sum = 0
    for (offset in bytes.indices step 2) {
        sum += bytes.u8(offset) * 256 + if (offset + 1 < bytes.size) bytes.u8(offset + 1) else 0
        sum = (sum and 65535) + (sum ushr 16)
    }
    return sum
}
