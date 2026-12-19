package br.preguicadox.dns

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Bootstrap address must be a trusted resolver IP, outside the intercepted route. */
class DotUpstream(
    private val address: java.net.InetAddress,
    private val hostname: String,
    private val protect: (Socket) -> Boolean
) : DnsUpstream {
    override fun resolve(query: ByteArray): ByteArray {
        if (query.size !in 12..65535) throw IOException("Invalid query size")
        Socket().use { raw ->
            if (!protect(raw)) throw IOException("Cannot protect resolver socket")
            raw.soTimeout = 5000
            raw.connect(InetSocketAddress(address, 853), 5000)
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket(raw, hostname, 853, true) as SSLSocket).use { tls ->
                tls.soTimeout = 5000
                tls.sslParameters = tls.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                tls.startHandshake()
                val output = DataOutputStream(tls.outputStream)
                output.writeShort(query.size)
                output.write(query)
                output.flush()
                val input = DataInputStream(tls.inputStream)
                val size = input.readUnsignedShort()
                if (size < 12) throw IOException("Invalid DNS response")
                return ByteArray(size).also { input.readFully(it) }
            }
        }
    }
}
