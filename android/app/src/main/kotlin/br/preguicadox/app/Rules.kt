package br.preguicadox.app

import android.content.Context
import br.preguicadox.dns.DomainPolicy
import org.luaj.vm2.LuaValue
import org.luaj.vm2.lib.jse.JsePlatform

internal const val PREFS = "protecao_dns"
internal const val RULES_KEY = "rules"
internal const val MAX_RULES_LENGTH = 120_000

/** Only the bundled script is executed. User-supplied lines are passed as strings. */
internal class Rules(context: Context, custom: String) : DomainPolicy {
    private val filter: LuaValue
    private val check: LuaValue
    val accepted: Int

    init {
        val lua = JsePlatform.standardGlobals()
        val module = context.assets.open("domain_filter.lua").use {
            lua.load(it, "@domain_filter.lua", "t", lua).call()
        }
        filter = module.get("new").call()
        val add = filter.get("import")
        check = filter.get("check")
        context.assets.open("default_rules.txt").bufferedReader().useLines { lines ->
            lines.forEach { add.call(filter, LuaValue.valueOf(it)) }
        }
        accepted = custom.lineSequence().count { add.call(filter, LuaValue.valueOf(it)).toboolean() }
    }

    @Synchronized
    override fun isBlocked(domain: String): Boolean = check.call(filter, LuaValue.valueOf(domain)).toboolean()
}
