package br.preguicadox.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "preguicadox/protection")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "state" -> result.success(mapOf(
                        "status" to prefs.protectionStatus(),
                        "blocked" to prefs.getLong(PROTECTION_BLOCKED_KEY, 0),
                        "error" to prefs.getString(PROTECTION_ERROR_KEY, null),
                    ))
                    "start" -> {
                        requestProtection()
                        result.success(null)
                    }
                    "stop" -> {
                        startService(Intent(this, ProtectionService::class.java).setAction(ProtectionService.STOP))
                        result.success(null)
                    }
                    "rules" -> result.success(prefs.getString(RULES_KEY, ""))
                    "saveRules" -> {
                        val rules = call.arguments as? String
                        if (rules == null || rules.length > MAX_RULES_LENGTH) {
                            result.error("length", "Use até 120 mil caracteres.", null)
                        } else if (prefs.protectionStatus() != "off") {
                            result.error("active", "Desative a proteção para salvar suas regras.", null)
                        } else {
                            val accepted = Rules(this, rules).accepted
                            prefs.edit().putString(RULES_KEY, rules).apply()
                            result.success(accepted)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    override fun onPostResume() {
        super.onPostResume()
        if (intent.getBooleanExtra(FROM_TILE, false)) {
            intent.removeExtra(FROM_TILE)
            requestProtection()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    private fun requestProtection() {
        val permission = VpnService.prepare(this)
        if (permission == null) startProtection()
        else @Suppress("DEPRECATION") startActivityForResult(permission, VPN_REQUEST)
    }

    @Deprecated("FlutterActivity uses Activity callbacks")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) startProtection()
    }

    private fun startProtection() {
        startForegroundService(Intent(this, ProtectionService::class.java).setAction(ProtectionService.START))
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !getPreferences(MODE_PRIVATE).getBoolean("asked_notifications", false)
        ) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked_notifications", true).apply()
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 18)
        }
    }

    companion object {
        const val FROM_TILE = "from_tile"
        private const val VPN_REQUEST = 17
    }
}
