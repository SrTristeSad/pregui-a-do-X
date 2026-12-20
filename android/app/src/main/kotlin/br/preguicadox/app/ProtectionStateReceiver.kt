package br.preguicadox.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Refreshes the main process' SharedPreferences cache from the isolated VPN process. */
class ProtectionStateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != PROTECTION_STATE_ACTION) return
        val edit = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(PROTECTION_STATUS_KEY, intent.getStringExtra(PROTECTION_STATUS_KEY) ?: "off")
            .putLong(PROTECTION_BLOCKED_KEY, intent.getLongExtra(PROTECTION_BLOCKED_KEY, 0))
        if (intent.hasExtra(PROTECTION_ERROR_KEY)) {
            val error = intent.getStringExtra(PROTECTION_ERROR_KEY)
            if (error == null) edit.remove(PROTECTION_ERROR_KEY) else edit.putString(PROTECTION_ERROR_KEY, error)
        }
        edit.apply()
    }
}
