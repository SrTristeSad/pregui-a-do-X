package br.preguicadox.dns

fun interface DomainPolicy {
    fun isBlocked(domain: String): Boolean
}

fun interface DnsUpstream {
    /** Returns a DNS wire-format response or throws IOException. */
    fun resolve(query: ByteArray): ByteArray
}

class DnsFilter(private val policy: DomainPolicy, private val upstream: DnsUpstream) {
    fun resolve(query: ByteArray): ByteArray? {
        val question = DnsQuestion.parse(query) ?: return null
        if (policy.isBlocked(question.domain)) return DnsResponse.blocked(query)
        return try {
            val response = upstream.resolve(query)
            if (response.size < 12 || response[0] != query[0] ||
                response[1] != query[1] || (response[2].toInt() and 128) == 0) {
                DnsResponse.unavailable(query)
            } else response
        } catch (e: java.io.IOException) {
            DnsResponse.unavailable(query)
        }
    }
}
