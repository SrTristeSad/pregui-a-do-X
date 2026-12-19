package br.preguicadox.dns

import java.io.ByteArrayOutputStream

/**
 * A small test harness with no third-party dependencies, so the suite builds with kotlinc alone
 * (see scripts/test-kotlin.sh). Each test is a named block; a failing block is reported and the
 * rest still run.
 */
object TestRunner {
    private val tests = mutableListOf<Pair<String, () -> Unit>>()

    fun test(name: String, body: () -> Unit) {
        tests += name to body
    }

    /** Runs every registered test and returns the number that failed. */
    fun runAll(): Int {
        var failed = 0
        for ((name, body) in tests) {
            try {
                body()
                println("PASS  $name")
            } catch (e: Throwable) {
                failed++
                println("FAIL  $name\n      ${e.javaClass.simpleName}: ${e.message}")
            }
        }
        println("${tests.size - failed}/${tests.size} tests passed")
        return failed
    }
}

fun expect(condition: Boolean, message: String) {
    if (!condition) throw AssertionError(message)
}

fun <T> expectEquals(expected: T, actual: T, message: String = "") {
    if (expected != actual) {
        throw AssertionError("${if (message.isEmpty()) "" else "$message: "}expected <$expected> but was <$actual>")
    }
}

/**
 * Builds a standard query: one IN question for [name], recursion desired, no other records.
 * The name must not end with a dot.
 */
fun dnsQuery(id: Int, name: String, type: Int = 1, qclass: Int = 1): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(id ushr 8)
    out.write(id and 0xFF)
    out.write(0x01) // QR=0, opcode 0, RD=1
    out.write(0x00)
    out.write(0x00)
    out.write(0x01) // QDCOUNT = 1
    repeat(6) { out.write(0) } // ANCOUNT, NSCOUNT, ARCOUNT
    for (label in name.split('.')) {
        out.write(label.length)
        out.write(label.toByteArray(Charsets.US_ASCII))
    }
    out.write(0)
    out.write(type ushr 8)
    out.write(type and 0xFF)
    out.write(qclass ushr 8)
    out.write(qclass and 0xFF)
    return out.toByteArray()
}

/** A plausible upstream reply: the query with QR set and RA set. */
fun fakeReply(query: ByteArray): ByteArray = query.copyOf().also {
    it[2] = (it[2].toInt() or 0x80).toByte()
    it[3] = (it[3].toInt() or 0x80).toByte()
}

/** The RCODE field of a reply. */
fun rcodeOf(reply: ByteArray): Int = reply[3].toInt() and 0x0F
