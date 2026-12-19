package br.preguicadox.dns

import java.io.File

fun registerDomainFilterTests() {
    TestRunner.test("domain filter: block, exception and subdomain rules") {
        val f = DomainFilter()
        expect(f.import("||ads.example.org^"), "ABP rule should be accepted")
        expect(f.import("@@||safe.ads.example.org^"), "ABP exception should be accepted")
        expect(!f.import("||example.org^\$script"), "rule with options must be rejected")
        expectEquals(Verdict.BLOCKED, f.check("a.ads.example.org"))
        expectEquals(Verdict.EXCEPTION, f.check("x.safe.ads.example.org"))
        expectEquals(Verdict.ALLOWED, f.check("notads.example.org"))
    }

    TestRunner.test("domain filter: a blocked domain is reported through DomainPolicy") {
        val f = DomainFilter()
        f.import("0.0.0.0 tracker.example.org")
        expect(f.isBlocked("TRACKER.example.org."), "policy should block case and trailing-dot variants")
        expect(!f.isBlocked("example.org"), "parent domain must not be blocked")
    }

    TestRunner.test("domain filter: IP addresses and junk hosts lines are not rules") {
        val f = DomainFilter()
        expect(!f.import("1.2.3.4"), "bare IP must not become a rule")
        expect(!f.import("0.0.0.0 0.0.0.0"), "0.0.0.0 0.0.0.0 must not become a rule")
        expect(!f.import("! Title: list header"), "ABP comment must be ignored")
        expect(f.import("0.0.0.0 inline.example.org # note"), "hosts trailing comment must be stripped")
        expectEquals(Verdict.BLOCKED, f.check("inline.example.org"))
    }

    TestRunner.test("domain filter: shared conformance table gives the Lua engine's answers") {
        // Run from the repository root, as scripts/test-kotlin.sh does.
        val table = File("tests/rules_conformance.txt")
        expect(table.exists(), "tests/rules_conformance.txt not found; run from the repository root")
        val pattern = Regex("""^(\w+) \| (.*?) \| (\S+)$""")
        val f = DomainFilter()
        var cases = 0
        for (line in table.readLines(Charsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) continue
            val match = pattern.matchEntire(line) ?: throw AssertionError("malformed row: $line")
            val (action, input, expected) = match.destructured
            val actual = when (action) {
                "import" -> f.import(input).toString()
                "check" -> f.check(input).name.lowercase()
                else -> throw AssertionError("unknown action in row: $line")
            }
            expectEquals(expected, actual, "row '$line'")
            cases++
        }
        expect(cases > 0, "conformance table has no cases")
    }
}
