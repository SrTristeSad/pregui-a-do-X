package br.preguicadox.dns

fun interface DomainPolicy {
    fun isBlocked(domain: String): Boolean
}

fun interface DnsUpstream {
    /** Returns a DNS wire-format response, or throws when the transport fails. */
    fun resolve(query: ByteArray): ByteArray
}

class DnsFilter(private val policy: DomainPolicy, private val upstream: DnsUpstream) {
    /**
     * Returns the reply to [query], or null when the packet is not a standard single-question
     * query and must be dropped.
     */
    fun resolve(query: ByteArray): ByteArray? {
        val question = DnsQuestion.parse(query) ?: return null
        if (policy.isBlocked(question.domain)) return DnsResponse.blocked(query, question)

        val response = try {
            upstream.resolve(query)
        } catch (e: Exception) {
            // Any upstream failure becomes SERVFAIL, so one bad reply cannot stop the packet loop.
            return DnsResponse.unavailable(query, question)
        }
        return if (DnsResponse.matchesQuery(query, question, response)) {
            response
        } else {
            DnsResponse.unavailable(query, question)
        }
    }
}
