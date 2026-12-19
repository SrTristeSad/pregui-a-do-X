package br.preguicadox.dns

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * DNS over TLS (RFC 7858): one length-prefixed query per TLS connection.
 *
 * [address] is the resolver's IP, taken from a trusted list so no lookup is needed. [hostname]
 * is used for SNI and certificate verification. [protect] must call VpnService.protect on the
 * socket before it connects, so the connection bypasses the tunnel. [port] defaults to 853.
 */
class DotUpstream(
    private val address: InetAddress,
    private val hostname: String,
    private val protect: (Socket) -> Boolean,
    private val port: Int = 853,
) : DnsUpstream {
    init {
        require(hostname.isNotEmpty()) { "hostname is required for TLS verification" }
        require(port in 1..65535) { "invalid port $port" }
    }

    override fun resolve(query: ByteArray): ByteArray {
        if (query.size !in 12..65535) throw IOException("Invalid query size")
        Socket().use { raw ->
            if (!protect(raw)) throw IOException("Cannot protect resolver socket")
            raw.soTimeout = TIMEOUT_MS
            raw.connect(InetSocketAddress(address, port), TIMEOUT_MS)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket(raw, hostname, port, true) as SSLSocket).use { tls ->
                tls.soTimeout = TIMEOUT_MS
                tls.sslParameters = tls.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                tls.startHandshake()

                DataOutputStream(tls.outputStream).apply {
                    writeShort(query.size)
                    write(query)
                    flush()
                }

                val input = DataInputStream(tls.inputStream)
                val size = input.readUnsignedShort()
                if (size < 12) throw IOException("Invalid DNS response")
                return ByteArray(size).also { input.readFully(it) }
            }
        }
    }

    private companion object {
        const val TIMEOUT_MS = 5000
    }
}
