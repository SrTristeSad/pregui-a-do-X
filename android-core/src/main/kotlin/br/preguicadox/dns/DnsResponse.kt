package br.preguicadox.dns

object DnsResponse {
    /** NXDOMAIN for blocked domains. */
    fun blocked(query: ByteArray): ByteArray? = error(query, 3)

    /** SERVFAIL when the upstream resolver is unavailable. */
    fun unavailable(query: ByteArray): ByteArray? = error(query, 2)

    private fun error(query: ByteArray, rcode: Int): ByteArray? {
        val question = DnsQuestion.parse(query) ?: return null
        val response = query.copyOf(question.endOffset)
        // Preserve transaction ID, question and recursion desired.
        response[2] = (0x80 or (query[2].toInt() and 1)).toByte()
        // Recursion available; no authenticated-data claim.
        response[3] = (0x80 or rcode).toByte()
        response[4] = 0
        response[5] = 1
        // No answers, authority records or additional records.
        for (i in 6..11) response[i] = 0
        return response
    }
}
