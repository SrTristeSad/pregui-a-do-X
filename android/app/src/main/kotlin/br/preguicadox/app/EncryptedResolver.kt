package br.preguicadox.app

import br.preguicadox.dns.DnsUpstream
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

internal class EncryptedResolver : DnsUpstream, AutoCloseable {
    private val mediaType = "application/dns-message".toMediaType()
    private val addresses = listOf("9.9.9.9", "2620:fe::fe", "149.112.112.112", "2620:fe::9")
        .map { InetAddress.getByName(it) }
    private val client = OkHttpClient.Builder()
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                if (hostname != "dns.quad9.net") throw UnknownHostException(hostname)
                return addresses
            }
        })
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .connectTimeout(2, TimeUnit.SECONDS)
        .callTimeout(8, TimeUnit.SECONDS)
        .build()

    override fun resolve(query: ByteArray): ByteArray {
        val request = Request.Builder().url("https://dns.quad9.net/dns-query")
            .header("Accept", mediaType.toString())
            .post(query.toRequestBody(mediaType))
            .build()
        client.newCall(request).execute().use { response ->
            val body = response.body ?: throw IOException("DoH sem resposta")
            val type = body.contentType()
            if (response.code != 200 || type?.type != "application" || type.subtype != "dns-message") {
                throw IOException("Resposta DoH inválida")
            }
            val source = body.source()
            if (source.request(65_536)) throw IOException("Resposta DNS excedeu o limite")
            return source.readByteArray()
        }
    }

    override fun close() {
        client.dispatcher.cancelAll()
        client.connectionPool.evictAll()
    }
}
