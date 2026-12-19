package br.preguicadox.dns

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Proxy
import java.net.URI
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * DNS over HTTPS (RFC 8484, POST with application/dns-message).
 *
 * On Android the app must be excluded from its own VPN (VpnService.Builder.addDisallowedApplication),
 * otherwise these HTTPS requests re-enter the tunnel and loop back into the filter.
 */
class DohUpstream(endpoint: String) : DnsUpstream {
    private val url: URL = URI.create(endpoint).toURL()

    init {
        require(url.protocol == "https" && url.host.isNotEmpty() && url.userInfo == null && url.ref == null) {
            "DoH endpoint must be an https URL without credentials or fragment"
        }
    }

    override fun resolve(query: ByteArray): ByteArray {
        if (query.size !in 12..MAX_MESSAGE) throw IOException("Invalid DNS query size")
        val connection = url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        try {
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/dns-message")
            connection.setRequestProperty("Accept", "application/dns-message")
            connection.setFixedLengthStreamingMode(query.size)
            connection.outputStream.use { it.write(query) }

            if (connection.responseCode != 200) throw IOException("DoH request failed")
            val mediaType = connection.contentType.orEmpty().substringBefore(';').trim()
            if (!mediaType.equals("application/dns-message", ignoreCase = true)) {
                throw IOException("Unexpected DoH content type")
            }
            return connection.inputStream.use { readBounded(it) }
        } finally {
            connection.disconnect()
        }
    }

    private fun readBounded(input: java.io.InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (output.size() + count > MAX_MESSAGE) throw IOException("DNS response too large")
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private companion object {
        const val TIMEOUT_MS = 5000
        const val MAX_MESSAGE = 65535
    }
}
