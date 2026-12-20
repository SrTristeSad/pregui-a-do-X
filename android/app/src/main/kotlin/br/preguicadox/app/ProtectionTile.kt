package br.preguicadox.app

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class ProtectionTile : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val status = protectionStatus()
        qsTile?.apply {
            state = when (status) {
                "on" -> Tile.STATE_ACTIVE
                "starting" -> Tile.STATE_UNAVAILABLE
                else -> Tile.STATE_INACTIVE
            }
            if (Build.VERSION.SDK_INT >= 29) subtitle = when (state) {
                Tile.STATE_ACTIVE -> "Ativa"
                Tile.STATE_UNAVAILABLE -> "Iniciando"
                else -> "Desativada"
            }
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        when (protectionStatus()) {
            "on", "starting" -> {
                startService(Intent(this, ProtectionService::class.java).setAction(ProtectionService.STOP))
            }
            else -> {
                if (VpnService.prepare(this) == null) {
                    startForegroundService(Intent(this, ProtectionService::class.java).setAction(ProtectionService.START))
                } else {
                    unlockAndRun {
                        val open = Intent(this, MainActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            .putExtra(MainActivity.FROM_TILE, true)
                        if (Build.VERSION.SDK_INT >= 34) {
                            startActivityAndCollapse(PendingIntent.getActivity(this, 3, open,
                                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
                        } else {
                            @Suppress("DEPRECATION")
                            startActivityAndCollapse(open)
                        }
                    }
                }
            }
        }
    }
}
