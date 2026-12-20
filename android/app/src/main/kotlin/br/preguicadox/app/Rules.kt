package br.preguicadox.app

import android.content.Context
import android.content.SharedPreferences
import br.preguicadox.dns.DomainFilter
import br.preguicadox.dns.DomainPolicy

internal const val PREFS = "protecao_dns"
internal const val RULES_KEY = "rules"
internal const val MAX_RULES_LENGTH = 120_000
internal const val PROTECTION_STATUS_KEY = "protection_status"
internal const val PROTECTION_ERROR_KEY = "protection_error"
internal const val PROTECTION_BLOCKED_KEY = "protection_blocked"
internal const val PROTECTION_STATE_ACTION = "br.preguicadox.app.PROTECTION_STATE"

internal fun Context.protectionStatus(): String =
    getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PROTECTION_STATUS_KEY, "off") ?: "off"
internal fun SharedPreferences.protectionStatus(): String =
    getString(PROTECTION_STATUS_KEY, "off") ?: "off"

/** Uses the Kotlin implementation of the shared Lua/Kotlin rule semantics on Android. */
internal class Rules(context: Context, custom: String) : DomainPolicy {
    private val filter = DomainFilter()
    val accepted: Int

    init {
        context.assets.open("default_rules.txt").bufferedReader().useLines { lines ->
            lines.forEach(filter::import)
        }
        accepted = custom.lineSequence().count(filter::import)
    }

    @Synchronized
    override fun isBlocked(domain: String): Boolean = filter.isBlocked(domain)
}
