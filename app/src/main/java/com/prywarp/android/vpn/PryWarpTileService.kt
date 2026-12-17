package com.prywarp.android.vpn

import android.annotation.SuppressLint
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.prywarp.android.MainActivity
import com.prywarp.android.PryWarpApp
import com.prywarp.android.data.TunnelStatus

class PryWarpTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val repo = PryWarpApp.instance.repository
        val status = repo.runtime.value.status
        if (status == TunnelStatus.CONNECTED || status == TunnelStatus.CONNECTING) {
            PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_STOP)
        } else {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                val launch = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        this, 0, launch, android.app.PendingIntent.FLAG_IMMUTABLE
                    )
                    startActivityAndCollapse(pi)
                } else {
                    startActivityAndCollapseLegacy(launch)
                }
            } else {
                PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_START)
            }
        }
        refreshTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun startActivityAndCollapseLegacy(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val repo = PryWarpApp.instance.repository
        val rt = repo.runtime.value
        val routeAll = repo.settings.value.routeAllSites
        tile.label = "PryWarp"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (rt.status) {
                TunnelStatus.CONNECTED -> when {
                    rt.activeProfile == "ai_dns" -> "AI DNS"
                    routeAll -> "Все сайты"
                    else -> "Избранные"
                }
                TunnelStatus.CONNECTING -> if (rt.reconnecting) "Ожидание сети" else "Подключение..."
                TunnelStatus.ERROR -> "Ошибка"
                TunnelStatus.STOPPED -> "Выключен"
            }
        }
        tile.state = when (rt.status) {
            TunnelStatus.CONNECTED, TunnelStatus.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
