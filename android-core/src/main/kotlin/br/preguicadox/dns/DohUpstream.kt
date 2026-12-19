package br.preguicadox.dns

import java.io.IOException
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** HTTPS transport. Requires a network path outside the intercepted DNS route. */
class DohUpstream(endpoint: String) : DnsUpstream {
    private val url = URL(endpoint)
    init {
        require(url.protocol == "https" && url.userInfo == null && url.ref == null)
    }

    override fun resolve(query: ByteArray): ByteArray {
        if (query.size !in 12..65535) throw IOException("Invalid DNS query size")
        val connection = url.openConnection(java.net.Proxy.NO_PROXY) as HttpsURLConnection
        try {
            connection.connectTimeout = 5000
            connection.readTimeout = 5000
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/dns-message")
            connection.setRequestProperty("Accept", "application/dns-message")
            connection.setFixedLengthStreamingMode(query.size)
            connection.outputStream.use { it.write(query) }
            if (connection.responseCode != 200) throw IOException("DoH request failed")
            if (!connection.contentType.orEmpty().substringBefore(';').trim().equals("application/dns-message", true)) {
                throw IOException("Unexpected DoH content type")
            }
            return connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (output.size() + count > 65535) throw IOException("DNS response too large")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
        } finally {
            connection.disconnect()
        }
    }
}
