package br.preguicadox.dns

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import kotlin.concurrent.thread

/*
 * These tests talk to local TLS servers. scripts/test-kotlin.sh creates a self-signed
 * certificate for "localhost" and passes its path in -Ddnstest.keystore; the same certificate is
 * trusted through -Djavax.net.ssl.trustStore.
 */

private const val STORE_PASSWORD = "changeit"

private fun serverSslContext(): SSLContext {
    val path = System.getProperty("dnstest.keystore")
        ?: throw AssertionError("set -Ddnstest.keystore (run through scripts/test-kotlin.sh)")
    val keyStore = KeyStore.getInstance("PKCS12")
    FileInputStream(path).use { keyStore.load(it, STORE_PASSWORD.toCharArray()) }
    val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
    keys.init(keyStore, STORE_PASSWORD.toCharArray())
    return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
}

fun registerTransportTests() {
    TestRunner.test("DoH: POSTs the query over HTTPS and returns the reply") {
        val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.httpsConfigurator = HttpsConfigurator(serverSslContext())
        server.createContext("/dns-query") { exchange ->
            val body = exchange.requestBody.readBytes()
            val contentType = exchange.requestHeaders.getFirst("Content-Type")
            val ok = exchange.requestMethod == "POST" && contentType == "application/dns-message"
            val reply = if (ok) fakeReply(body) else ByteArray(0)
            exchange.responseHeaders.add("Content-Type", "application/dns-message")
            exchange.sendResponseHeaders(if (ok) 200 else 400, reply.size.toLong())
            exchange.responseBody.use { it.write(reply) }
        }
        server.start()
        try {
            val upstream = DohUpstream("https://localhost:${server.address.port}/dns-query")
            val query = dnsQuery(0x2222, "doh.example.org")
            expectEquals(fakeReply(query).toList(), upstream.resolve(query).toList(), "DoH reply")
        } finally {
            server.stop(0)
        }
    }

    TestRunner.test("DoH: non-200 status is an IOException, so the filter answers SERVFAIL") {
        val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.httpsConfigurator = HttpsConfigurator(serverSslContext())
        server.createContext("/") { exchange ->
            exchange.sendResponseHeaders(500, -1)
            exchange.close()
        }
        server.start()
        try {
            val upstream = DohUpstream("https://localhost:${server.address.port}/dns-query")
            val failure = runCatching { upstream.resolve(dnsQuery(1, "a.example.org")) }.exceptionOrNull()
            expect(failure is IOException, "expected IOException, got $failure")
        } finally {
            server.stop(0)
        }
    }

    TestRunner.test("DoH: wrong content type is rejected") {
        val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.httpsConfigurator = HttpsConfigurator(serverSslContext())
        server.createContext("/") { exchange ->
            val body = "<html></html>".toByteArray()
            exchange.responseHeaders.add("Content-Type", "text/html")
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            val upstream = DohUpstream("https://localhost:${server.address.port}/dns-query")
            val failure = runCatching { upstream.resolve(dnsQuery(1, "a.example.org")) }.exceptionOrNull()
            expect(failure is IOException, "expected IOException, got $failure")
        } finally {
            server.stop(0)
        }
    }

    TestRunner.test("DoH: http:// endpoints and URLs with credentials are refused at construction") {
        expect(runCatching { DohUpstream("http://localhost/dns-query") }.isFailure, "http must be refused")
        expect(runCatching { DohUpstream("https://user:pw@localhost/dns-query") }.isFailure, "credentials must be refused")
    }

    TestRunner.test("DoT: sends a length-prefixed query over TLS and reads the reply") {
        val server = serverSslContext().serverSocketFactory
            .createServerSocket(0, 5, InetAddress.getLoopbackAddress()) as SSLServerSocket
        val worker = thread(isDaemon = true) {
            server.accept().use { socket: Socket ->
                val input = DataInputStream(socket.inputStream)
                val query = ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
                val reply = fakeReply(query)
                DataOutputStream(socket.outputStream).apply {
                    writeShort(reply.size)
                    write(reply)
                    flush()
                }
            }
        }
        try {
            val upstream = DotUpstream(
                address = InetAddress.getLoopbackAddress(),
                hostname = "localhost",
                protect = { true },
                port = server.localPort,
            )
            val query = dnsQuery(0x3333, "dot.example.org")
            expectEquals(fakeReply(query).toList(), upstream.resolve(query).toList(), "DoT reply")
        } finally {
            worker.join(5000)
            server.close()
        }
    }

    TestRunner.test("DoT: a socket that cannot be protected is never connected") {
        val upstream = DotUpstream(
            address = InetAddress.getLoopbackAddress(),
            hostname = "localhost",
            protect = { false },
            port = 9,
        )
        val failure = runCatching { upstream.resolve(dnsQuery(1, "a.example.org")) }.exceptionOrNull()
        expect(failure is IOException && failure.message == "Cannot protect resolver socket",
            "expected the protect failure before any connect, got $failure")
    }
}
