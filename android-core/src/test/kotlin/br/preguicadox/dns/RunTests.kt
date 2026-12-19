package br.preguicadox.dns

import kotlin.system.exitProcess

fun main() {
    registerDomainFilterTests()
    registerDnsTests()
    registerTransportTests()
    registerTunnelTests()
    if (TestRunner.runAll() > 0) exitProcess(1)
}
