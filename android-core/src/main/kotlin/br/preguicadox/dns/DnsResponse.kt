package br.preguicadox.dns

/** Builds the replies the filter sends itself, and checks upstream replies before they are trusted. */
object DnsResponse {
    private const val RCODE_SERVFAIL = 2
    private const val RCODE_NXDOMAIN = 3

    /** NXDOMAIN for blocked domains. */
    fun blocked(query: ByteArray, question: DnsQuestion): ByteArray =
        reply(query, question, RCODE_NXDOMAIN)

    /** SERVFAIL when the upstream resolver is unavailable or its reply is not valid. */
    fun unavailable(query: ByteArray, question: DnsQuestion): ByteArray =
        reply(query, question, RCODE_SERVFAIL)

    /**
     * True when [response] answers [query]: same transaction ID, QR bit set, one question that
     * matches the query. Names are compared without ASCII case, as DNS requires; type and class
     * must match exactly.
     */
    fun matchesQuery(query: ByteArray, question: DnsQuestion, response: ByteArray): Boolean {
        val end = question.endOffset
        if (response.size < end) return false
        if (response[0] != query[0] || response[1] != query[1]) return false
        if ((response[2].toInt() and 0x80) == 0) return false
        if (response.u16(4) != 1) return false

        val typeOffset = end - 4
        for (i in DnsQuestion.HEADER_SIZE until typeOffset) {
            if (asciiLower(query[i]) != asciiLower(response[i])) return false
        }
        return query.copyOfRange(typeOffset, end).contentEquals(response.copyOfRange(typeOffset, end))
    }

    private fun reply(query: ByteArray, question: DnsQuestion, rcode: Int): ByteArray {
        // Keep the header and the question; drop any additional records (for example EDNS).
        val response = query.copyOf(question.endOffset)
        // QR=1, opcode 0, AA and TC clear, recursion-desired copied from the query.
        response[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
        // RA=1 (recursion available), no AD claim, the requested rcode.
        response[3] = (0x80 or rcode).toByte()
        response[4] = 0
        response[5] = 1
        // No answer, authority or additional records.
        for (i in 6..11) response[i] = 0
        return response
    }

    private fun asciiLower(b: Byte): Int {
        val v = b.toInt() and 0xFF
        return if (v in 'A'.code..'Z'.code) v + 32 else v
    }
}
