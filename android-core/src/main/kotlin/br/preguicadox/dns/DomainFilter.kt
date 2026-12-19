package br.preguicadox.dns

import java.util.Locale

/** Result of a domain lookup. The names match the reasons returned by engine/domain_filter.lua. */
enum class Verdict { BLOCKED, ALLOWED, EXCEPTION, INVALID }

/**
 * Domain rules with the same semantics as engine/domain_filter.lua. Both implementations run
 * tests/rules_conformance.txt, so a rule that works in one works in the other.
 */
class DomainFilter : DomainPolicy {
    private val blocked = HashSet<String>()
    private val allowed = HashSet<String>()

    /** Adds a rule. Returns false when [domain] is not a valid name or its last label is numeric. */
    fun add(domain: String, exception: Boolean = false): Boolean {
        val name = normalizeDomain(domain) ?: return false
        if (name.substringAfterLast('.').all { it in '0'..'9' }) return false
        (if (exception) allowed else blocked).add(name)
        return true
    }

    /** Parses one list line (ABP, hosts or plain domain). Returns true when a rule was added. */
    fun import(rawLine: String): Boolean {
        var line = rawLine.luaTrim()
        if (line.isEmpty() || line[0] == '!' || line[0] == '#') return false
        line = HOSTS_COMMENT.replace(line, "").luaTrim()

        val exception = line.startsWith("@@")
        if (exception) line = line.substring(2)

        val domain = ABP_RULE.matchEntire(line)?.groupValues?.get(1)
            ?: if (exception) null else hostsOrPlainDomain(line)
        if (domain == null || !domain.contains('.')) return false
        return add(domain, exception)
    }

    private fun hostsOrPlainDomain(line: String): String? =
        HOSTS_RULE.matchEntire(line)?.groupValues?.get(1) ?: PLAIN_RULE.matchEntire(line)?.value

    /** Looks up a query name. An exception on the name or on any parent wins over every block rule. */
    fun check(domain: String): Verdict {
        val name = normalizeDomain(domain) ?: return Verdict.INVALID
        var hit = false
        var suffix: String? = name
        while (suffix != null) {
            if (suffix in allowed) return Verdict.EXCEPTION
            if (suffix in blocked) hit = true
            val dot = suffix.indexOf('.')
            suffix = if (dot < 0) null else suffix.substring(dot + 1)
        }
        return if (hit) Verdict.BLOCKED else Verdict.ALLOWED
    }

    override fun isBlocked(domain: String): Boolean = check(domain) == Verdict.BLOCKED

    private companion object {
        val ABP_RULE = Regex("""\|\|([A-Za-z0-9._-]+)\^""")
        val HOSTS_RULE = Regex("""(?:0\.0\.0\.0|127\.0\.0\.1)\s+([A-Za-z0-9._-]+)""")
        val PLAIN_RULE = Regex("""[A-Za-z0-9._-]+""")
        val HOSTS_COMMENT = Regex("""\s+#.*""")
    }
}

/** Same whitespace set as Lua's %s: space, \t, \n, \v, \f, \r. */
private fun String.luaTrim(): String = trim { it == ' ' || it in '\t'..'\r' }

/**
 * Lowercase ASCII DNS name without the trailing dot, or null when it is not valid.
 * Characters are checked before lowercasing: U+212A KELVIN SIGN lowercases to ASCII 'k',
 * so folding first would let "trac\u212Aer" match a rule for "tracker".
 */
internal fun normalizeDomain(raw: String): String? {
    if (raw.isEmpty() || raw.length > 254) return null
    if (raw.any { !isNameChar(it) && it != '.' }) return null
    val s = raw.lowercase(Locale.ROOT).removeSuffix(".")
    if (s.isEmpty() || s.length > 253) return null
    if (s.startsWith('.') || s.endsWith('.') || s.contains("..")) return null
    val badLabel = s.split('.').any { it.length > 63 || it.startsWith('-') || it.endsWith('-') }
    return if (badLabel) null else s
}

/** Letters, digits, '-' and '_' (underscore appears in real DNS queries such as _dmarc). */
internal fun isNameChar(c: Char): Boolean =
    c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '-' || c == '_'
