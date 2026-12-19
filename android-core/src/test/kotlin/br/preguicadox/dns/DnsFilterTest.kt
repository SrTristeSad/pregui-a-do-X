package br.preguicadox.dns

import java.io.IOException

private class CountingUpstream(private val reply: (ByteArray) -> ByteArray) : DnsUpstream {
    var calls = 0
    override fun resolve(query: ByteArray): ByteArray {
        calls++
        return reply(query)
    }
}

private fun filterWith(blockedName: String?, upstream: DnsUpstream): DnsFilter {
    val domains = DomainFilter()
    if (blockedName != null) domains.add(blockedName)
    return DnsFilter(domains, upstream)
}

fun registerDnsTests() {
    // --- DnsQuestion.parse -------------------------------------------------------------

    TestRunner.test("parse: reads the lowercase name, type and end offset") {
        val q = DnsQuestion.parse(dnsQuery(1, "Ads.Example.ORG", type = 28))
        expect(q != null, "valid query must parse")
        expectEquals("ads.example.org", q!!.domain)
        expectEquals(28, q.type, "AAAA type")
        expectEquals(dnsQuery(1, "Ads.Example.ORG", type = 28).size, q.endOffset, "question ends at packet end")
    }

    TestRunner.test("parse: rejects responses, other opcodes and multiple questions") {
        val response = dnsQuery(1, "a.example.org").also { it[2] = (it[2].toInt() or 0x80).toByte() }
        expect(DnsQuestion.parse(response) == null, "QR=1 must be rejected")
        val update = dnsQuery(1, "a.example.org").also { it[2] = (it[2].toInt() or 0x28).toByte() }
        expect(DnsQuestion.parse(update) == null, "non-query opcode must be rejected")
        val twoQuestions = dnsQuery(1, "a.example.org").also { it[5] = 2 }
        expect(DnsQuestion.parse(twoQuestions) == null, "QDCOUNT=2 must be rejected")
    }

    TestRunner.test("parse: rejects compression pointers, non-IN classes and root-only names") {
        val pointer = dnsQuery(1, "a.example.org").also { it[12] = 0xC0.toByte() }
        expect(DnsQuestion.parse(pointer) == null, "compression pointer must be rejected")
        expect(DnsQuestion.parse(dnsQuery(1, "a.example.org", qclass = 3)) == null, "CH class must be rejected")
        val root = ByteArray(17).also { it[5] = 1 }
        expect(DnsQuestion.parse(root) == null, "root name must be rejected")
    }

    TestRunner.test("parse: rejects labels over 63 bytes, names over 255 bytes and bad characters") {
        val longLabel = "a".repeat(64) + ".example.org"
        expect(DnsQuestion.parse(dnsQuery(1, longLabel)) == null, "64-byte label must be rejected")
        val longName = (1..6).joinToString(".") { "a".repeat(50) } // 6*51 bytes is above 255
        expect(DnsQuestion.parse(dnsQuery(1, longName)) == null, "name over 255 bytes must be rejected")
        expect(DnsQuestion.parse(dnsQuery(1, "bad!name.example.org")) == null, "'!' must be rejected")
    }

    TestRunner.test("parse: rejects truncated packets without throwing") {
        val full = dnsQuery(1, "a.example.org")
        for (cut in 0 until full.size) {
            expect(DnsQuestion.parse(full.copyOf(cut)) == null, "truncated at $cut must be rejected")
        }
    }

    // --- DnsFilter ---------------------------------------------------------------------

    TestRunner.test("filter: blocked name gets NXDOMAIN and the upstream is not contacted") {
        val upstream = CountingUpstream { fakeReply(it) }
        val query = dnsQuery(0xBEEF, "ads.example.org")
        val reply = filterWith("example.org", upstream).resolve(query)!!
        expectEquals(3, rcodeOf(reply), "NXDOMAIN")
        expectEquals(0, upstream.calls, "upstream calls")
        expectEquals(0xBE, reply[0].toInt() and 0xFF, "transaction ID high byte")
        expectEquals(0xEF, reply[1].toInt() and 0xFF, "transaction ID low byte")
        expect((reply[2].toInt() and 0x80) != 0, "QR must be set")
        expectEquals(0, reply.u16(6), "no answers")
        expectEquals(0, reply.u16(10), "no additional records")
        expect(reply.size == query.size, "question echoed unchanged")
    }

    TestRunner.test("filter: EDNS additional records are dropped from locally built replies") {
        val base = dnsQuery(9, "ads.example.org")
        // Append an OPT record (root name, type 41) and raise ARCOUNT to 1.
        val opt = byteArrayOf(0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0)
        val query = base + opt
        query[11] = 1
        val reply = filterWith("example.org", CountingUpstream { fakeReply(it) }).resolve(query)!!
        expectEquals(base.size, reply.size, "reply stops after the question")
        expectEquals(0, reply.u16(10), "ARCOUNT cleared")
    }

    TestRunner.test("filter: allowed name is forwarded and the upstream reply is returned as is") {
        val upstream = CountingUpstream { fakeReply(it) }
        val query = dnsQuery(42, "news.example.net")
        val reply = filterWith("example.org", upstream).resolve(query)!!
        expectEquals(1, upstream.calls, "upstream calls")
        expectEquals(fakeReply(query).toList(), reply.toList(), "reply bytes")
    }

    TestRunner.test("filter: upstream exception becomes SERVFAIL") {
        val upstream = DnsUpstream { throw IOException("timeout") }
        val reply = filterWith(null, upstream).resolve(dnsQuery(5, "news.example.net"))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: non-IO upstream failure also becomes SERVFAIL and does not escape") {
        val upstream = DnsUpstream { throw IllegalStateException("bug in transport") }
        val reply = filterWith(null, upstream).resolve(dnsQuery(5, "news.example.net"))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: reply with a different transaction ID is rejected") {
        val upstream = CountingUpstream { fakeReply(it).also { r -> r[0] = (r[0] + 1).toByte() } }
        val reply = filterWith(null, upstream).resolve(dnsQuery(7, "news.example.net"))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: reply without the QR bit is rejected") {
        val upstream = CountingUpstream { it.copyOf() }
        val reply = filterWith(null, upstream).resolve(dnsQuery(7, "news.example.net"))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: reply to a different question is rejected (spoofing guard)") {
        val upstream = CountingUpstream { fakeReply(dnsQuery(7, "evil.example.net")) }
        val reply = filterWith(null, upstream).resolve(dnsQuery(7, "news.example.net"))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: reply to a different query type is rejected") {
        val upstream = CountingUpstream { fakeReply(dnsQuery(7, "news.example.net", type = 28)) }
        val reply = filterWith(null, upstream).resolve(dnsQuery(7, "news.example.net", type = 1))!!
        expectEquals(2, rcodeOf(reply), "SERVFAIL")
    }

    TestRunner.test("filter: reply with the same name in another letter case is accepted") {
        val query = dnsQuery(8, "news.example.net")
        val upper = dnsQuery(8, "NEWS.EXAMPLE.NET")
        val upstream = CountingUpstream { fakeReply(upper) }
        val reply = filterWith(null, upstream).resolve(query)!!
        expectEquals(fakeReply(upper).toList(), reply.toList(), "reply returned")
    }

    TestRunner.test("filter: malformed query is dropped without contacting the upstream") {
        val upstream = CountingUpstream { fakeReply(it) }
        val filter = filterWith(null, upstream)
        expect(filter.resolve(ByteArray(5)) == null, "short packet must be dropped")
        expect(filter.resolve(dnsQuery(1, "a.example.org").also { it[2] = (it[2].toInt() or 0x80).toByte() }) == null,
            "response packet must be dropped")
        expectEquals(0, upstream.calls, "upstream calls")
    }
}
