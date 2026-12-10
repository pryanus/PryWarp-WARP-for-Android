package com.prywarp.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import com.prywarp.android.MainActivity
import com.prywarp.android.PryWarpApp
import com.prywarp.android.R
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.MihomoConfigBuilder
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.data.WarpRegistrar
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import prywarpcore.PlatformBridge
import prywarpcore.Prywarpcore
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

class PryWarpVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private var startJob: Job? = null
    private var monitorJob: Job? = null
    private var tunOwnedByCore = false
    private var currentPfd: ParcelFileDescriptor? = null

    private val profileIndex = AtomicInteger(0)
    private val endpointOffset = AtomicInteger(0)
    private val uidPackageCache = LinkedHashMap<Int, String>(64, 0.75f, true)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastNetworkHandle: Long = -1L
    private var netRecoveryJob: Job? = null

    private val repo by lazy { PryWarpApp.instance.repository }
    private val connectivityManager by lazy {
        getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel(userRequested = true)
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (repo.runtime.value.status == TunnelStatus.CONNECTED ||
                    repo.runtime.value.status == TunnelStatus.CONNECTING
                ) {
                    launchStartTunnel(rotateProfile = false, debounceMs = 300L)
                }
                return START_STICKY
            }
            ACTION_ROTATE -> {
                profileIndex.incrementAndGet()
                endpointOffset.addAndGet(2)
                launchStartTunnel(rotateProfile = true)
                return START_STICKY
            }
            ACTION_TOGGLE_MODE -> {
                repo.updateSettings { it.copy(routeAllSites = !it.routeAllSites) }
                if (repo.runtime.value.status == TunnelStatus.CONNECTED) {
                    launchStartTunnel(rotateProfile = false)
                }
                return START_STICKY
            }
            else -> {
                launchStartTunnel(rotateProfile = false)
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        repo.appendLog("VPN отозван системой")
        stopTunnel(userRequested = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkWatcher()
        stopTunnelInternal()
        scope.cancel()
        super.onDestroy()
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val prev = lastNetworkHandle
                lastNetworkHandle = handle
                if (prev == -1L || prev == handle) return
                if (!Prywarpcore.isRunning()) return

                // Underlying network switched (Wi-Fi <-> 4G/LTE or signal recovered): flush stale UDP sockets
                repo.appendLog("Смена сети (Wi-Fi / мобильная) — обновляем маршрут WARP...")
                runCatching { Prywarpcore.onNetworkChanged() }
                netRecoveryJob?.cancel()
                netRecoveryJob = scope.launch {
                    delay(1_500)
                    if (!Prywarpcore.isRunning()) return@launch
                    val trace = probeWarpTrace()
                    if (trace == null) {
                        repo.appendLog("После смены сети узел не ответил — переподключаем WARP...")
                        endpointOffset.addAndGet(1)
                        launchStartTunnel(rotateProfile = false)
                    } else {
                        repo.updateRuntime {
                            it.copy(
                                latencyMs = trace.latencyMs,
                                warpColo = trace.colo.ifBlank { it.warpColo },
                                activeEndpoint = trace.node.ifBlank { it.activeEndpoint },
                            )
                        }
                    }
                }
            }
        }
        runCatching {
            connectivityManager.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        netRecoveryJob?.cancel()
        netRecoveryJob = null
        networkCallback?.let { cb ->
            runCatching { connectivityManager.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        lastNetworkHandle = -1L
    }

    private fun launchStartTunnel(rotateProfile: Boolean, debounceMs: Long = 0L) {
        startJob?.cancel()
        monitorJob?.cancel()

        startForegroundCompat(buildNotification("Подключение WARP...", false))

        startJob = scope.launch {
            if (debounceMs > 0L) delay(debounceMs)
            tunnelMutex.withLock {
                try {
                repo.updateRuntime {
                    it.copy(
                        status = TunnelStatus.CONNECTING,
                        statusDetail = "Шаг 2/3: Поднимаем локальный TUN и AmneziaWG...",
                        errorMessage = "",
                    )
                }
                updateQuickTile()

                // 1. Ensure we have an anonymous Cloudflare WARP WireGuard account
                var account = repo.loadWarpAccount()
                if (account == null) {
                    repo.appendLog("Регистрация бесплатного ключа Cloudflare WARP...")
                    val regResult = WarpRegistrar.registerAccount()
                    account = regResult.getOrElse { err ->
                        val msg = "Не удалось получить ключ WARP: ${err.message ?: "нет сети"}"
                        repo.appendLog(msg)
                        repo.updateRuntime {
                            it.copy(status = TunnelStatus.ERROR, errorMessage = msg)
                        }
                        updateQuickTile()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        return@withLock
                    }
                    repo.saveWarpAccount(account)
                    repo.appendLog("Ключ WARP зарегистрирован (${account.ip4})")
                }

                // 2. Pick AmneziaWG 1.5 profile (auto supports failover across hybrid -> stun -> dns -> bigjunk)
                val settings = repo.settings.value
                val candidateProfiles = if (settings.awgProfile == AwgProfile.AUTO) {
                    val order = AwgProfile.rotationOrder
                    val startIdx = Math.floorMod(profileIndex.get(), order.size)
                    List(order.size) { i -> order[(startIdx + i) % order.size] }
                } else {
                    listOf(settings.awgProfile)
                }

                var connectedTrace: TraceResult? = null
                var chosenProfile = candidateProfiles.first()

                for ((attempt, profile) in candidateProfiles.withIndex()) {
                    if (!isActive) return@withLock
                    chosenProfile = profile
                    if (attempt > 0) {
                        repo.appendLog("Переключение на профиль AmneziaWG: ${profile.key}...")
                    } else if (rotateProfile) {
                        repo.appendLog("Сброс туннеля -> профиль ${profile.key}")
                    }

                    stopTunnelInternal()

                    val pfd = establishTun(1280, false, settings.appModes)
                        ?: throw IllegalStateException("Android не выдал VPN-интерфейс (проверьте разрешение VPN)")

                    // Transfer sole FD ownership to mihomo sing-tun so Android fdsan never double-closes
                    val rawFd = pfd.detachFd()
                    currentPfd = null
                    tunOwnedByCore = true

                    val yaml = MihomoConfigBuilder.buildYaml(
                        account = account,
                        settings = settings,
                        domainDb = repo.domainDb,
                        tunFd = rawFd,
                        activeProfile = profile,
                        endpointOffset = endpointOffset.get() + attempt,
                    )

                    val homeDir = File(filesDir, "mihomo").apply { mkdirs() }.absolutePath
                    repo.updateRuntime {
                        it.copy(statusDetail = "Шаг 2/3: Профиль ${profile.title.substringBefore(" (")} (${attempt + 1}/${candidateProfiles.size})...")
                    }
                    Prywarpcore.start(homeDir, yaml, createPlatformBridge())
                    repo.appendLog("Ядро AmneziaWG (${profile.key}) запущено")

                    // Wait briefly for initial handshake & url-test, then verify via 2-step trace probe
                    delay(600)
                    repo.updateRuntime {
                        it.copy(statusDetail = "Шаг 3/3: Проверяем отклик узлов WARP (${profile.key})...")
                    }
                    val trace = probeWarpTrace()
                    if (trace != null) {
                        connectedTrace = trace
                        break
                    } else if (attempt < candidateProfiles.lastIndex) {
                        repo.appendLog("Профиль ${profile.key} не ответил, пробуем следующий...")
                    }
                }

                if (!isActive) return@withLock

                val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                val activeNodeFromCore = statusJson?.optString("node", "")?.removePrefix("WARP-").orEmpty()
                val activeNode = connectedTrace?.node?.ifBlank { activeNodeFromCore } ?: activeNodeFromCore
                val nodeDelay = statusJson?.optInt("delay", 0)?.takeIf { it > 0 }
                val finalLatency = connectedTrace?.latencyMs ?: nodeDelay

                if (connectedTrace != null) {
                    repo.appendLog(
                        "WARP активен: ${connectedTrace.colo.ifBlank { "CF" }} · ${chosenProfile.key} · ${connectedTrace.latencyMs} мс"
                    )
                } else {
                    repo.appendLog(
                        "Туннель поднят (${chosenProfile.key}), ожидание ответа узла..."
                    )
                }

                repo.updateRuntime {
                    it.copy(
                        status = TunnelStatus.CONNECTED,
                        activeProfile = chosenProfile.key,
                        activeEndpoint = activeNode,
                        latencyMs = finalLatency,
                        warpColo = connectedTrace?.colo.orEmpty(),
                        warpIp = connectedTrace?.ip.orEmpty(),
                        errorMessage = "",
                    )
                }
                updateQuickTile()

                val notifText = buildStatusSubtitle(
                    colo = connectedTrace?.colo.orEmpty(),
                    profile = chosenProfile.key,
                    latencyMs = finalLatency,
                    routeAll = settings.routeAllSites,
                )
                startForegroundCompat(buildNotification(notifText, true))

                registerNetworkWatcher()
                startHealthMonitor(chosenProfile)
                } catch (ce: kotlinx.coroutines.CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    val msg = t.message ?: "Ошибка запуска туннеля"
                    repo.appendLog("Ошибка: $msg")
                    stopTunnelInternal()
                    repo.updateRuntime {
                        it.copy(status = TunnelStatus.ERROR, errorMessage = msg)
                    }
                    updateQuickTile()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun startHealthMonitor(activeProfile: AwgProfile) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var failStreak = 0
            while (isActive && Prywarpcore.isRunning()) {
                delay(if (failStreak == 0) 35_000L else 4_000L)
                val trace = probeWarpTrace()
                val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                val node = statusJson?.optString("node", "")?.removePrefix("WARP-").orEmpty()
                if (trace != null) {
                    failStreak = 0
                    repo.updateRuntime {
                        it.copy(
                            status = TunnelStatus.CONNECTED,
                            activeEndpoint = node.ifBlank { it.activeEndpoint },
                            latencyMs = trace.latencyMs,
                            warpColo = trace.colo.ifBlank { it.warpColo },
                            warpIp = trace.ip.ifBlank { it.warpIp },
                            errorMessage = "",
                        )
                    }
                    val subtitle = buildStatusSubtitle(
                        colo = trace.colo,
                        profile = activeProfile.key,
                        latencyMs = trace.latencyMs,
                        routeAll = repo.settings.value.routeAllSites,
                    )
                    updateNotification(subtitle, true)
                } else {
                    failStreak++
                    if (failStreak == 1) {
                        // Gentle flush on first miss, re-check in 4s before rotating
                        runCatching { Prywarpcore.onNetworkChanged() }
                    } else if (failStreak >= 2) {
                        repo.appendLog("Узел WARP не отвечает — автоподбор рабочего узла...")
                        if (repo.settings.value.awgProfile == AwgProfile.AUTO) {
                            profileIndex.incrementAndGet()
                        }
                        endpointOffset.addAndGet(2)
                        launchStartTunnel(rotateProfile = true)
                        return@launch
                    }
                }
            }
        }
    }

    private fun establishTun(
        mtu: Int,
        ipv6Enabled: Boolean,
        appModes: Map<String, AppRouteMode>,
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("PryWarp")
            .setMtu(mtu.coerceIn(1280, 1420))
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")

        if (ipv6Enabled) {
            try {
                builder.addAddress("fdfe:dcba:9876::1", 126)
                builder.addRoute("::", 0)
            } catch (_: Throwable) {
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Always exclude PryWarp itself so Mihomo sockets bypass TUN at OS level
        runCatching { builder.addDisallowedApplication(packageName) }

        // Exclude apps explicitly marked BYPASS_VPN (banks, games, etc.)
        for ((pkg, mode) in appModes) {
            if (mode == AppRouteMode.BYPASS_VPN) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        return builder.establish()
    }

    private fun createPlatformBridge(): PlatformBridge = object : PlatformBridge {
        override fun protect(fd: Long): Boolean = this@PryWarpVpnService.protect(fd.toInt())

        override fun findPackageName(
            protocol: Long,
            srcIP: String?,
            srcPort: Long,
            dstIP: String?,
            dstPort: Long,
        ): String {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return ""
            if (srcIP.isNullOrBlank() || dstIP.isNullOrBlank()) return ""
            return try {
                val local = InetSocketAddress(InetAddress.getByName(srcIP), srcPort.toInt())
                val remote = InetSocketAddress(InetAddress.getByName(dstIP), dstPort.toInt())
                val uid = connectivityManager.getConnectionOwnerUid(protocol.toInt(), local, remote)
                if (uid <= 0) return ""
                synchronized(uidPackageCache) {
                    uidPackageCache[uid]?.let { return it }
                }
                val pkgs = packageManager.getPackagesForUid(uid)
                val pkg = pkgs?.firstOrNull().orEmpty()
                if (pkg.isNotEmpty()) {
                    synchronized(uidPackageCache) {
                        if (uidPackageCache.size > 128) {
                            val firstKey = uidPackageCache.keys.firstOrNull()
                            if (firstKey != null) uidPackageCache.remove(firstKey)
                        }
                        uidPackageCache[uid] = pkg
                    }
                }
                pkg
            } catch (_: Throwable) {
                ""
            }
        }

        override fun onLog(level: String?, message: String?) {
            val lvl = level.orEmpty()
            val msg = message.orEmpty()
            if (msg.isBlank()) return
            // Ignore routine third-party app background traffic failures (e.g. analytics SDKs over DIRECT)
            if (msg.contains("dial DIRECT", ignoreCase = true) ||
                msg.contains("dns resolve failed", ignoreCase = true) ||
                msg.contains("couldn't find ip", ignoreCase = true)
            ) {
                return
            }
            if (lvl == "error") {
                repo.appendLog("[$lvl] $msg")
            }
        }
    }

    private data class TraceResult(val colo: String, val ip: String, val warp: String, val latencyMs: Int, val node: String)

    private fun probeWarpTrace(): TraceResult? {
        return try {
            val raw = Prywarpcore.probeWarpTraceJson(4500L)
            val j = JSONObject(raw)
            if (!j.optBoolean("ok", false)) return null
            TraceResult(
                colo = j.optString("colo", ""),
                ip = j.optString("ip", ""),
                warp = j.optString("warp", ""),
                latencyMs = j.optInt("latency", 0).coerceAtLeast(1),
                node = j.optString("node", "").removePrefix("WARP-"),
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun stopTunnel(userRequested: Boolean) {
        startJob?.cancel()
        monitorJob?.cancel()
        unregisterNetworkWatcher()
        scope.launch {
            tunnelMutex.withLock {
                stopTunnelInternal()
                if (userRequested) {
                    repo.appendLog("Туннель WARP остановлен")
                }
                repo.updateRuntime {
                    it.copy(
                        status = TunnelStatus.STOPPED,
                        latencyMs = null,
                        errorMessage = "",
                    )
                }
                updateQuickTile()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun stopTunnelInternal() {
        runCatching { Prywarpcore.stop() }
        tunOwnedByCore = false
        runCatching { currentPfd?.close() }
        currentPfd = null
    }

    private fun buildStatusSubtitle(colo: String, profile: String, latencyMs: Int?, routeAll: Boolean): String {
        val modeLabel = if (routeAll) "Все сайты" else "Избранные"
        val parts = buildList {
            if (colo.isNotBlank()) add(colo)
            add("AWG $profile")
            if (latencyMs != null) add("$latencyMs мс")
            add(modeLabel)
        }
        return parts.joinToString(" · ")
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Туннель PryWarp",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Статус активного локального туннеля Cloudflare WARP"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String, active: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, PryWarpVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val toggleModeIntent = PendingIntent.getService(
            this,
            3,
            Intent(this, PryWarpVpnService::class.java).setAction(ACTION_TOGGLE_MODE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val routeAll = repo.settings.value.routeAllSites
        val switchLabel = if (routeAll) "К избранным" else "Ко всем сайтам"

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_glasses)
            .setContentTitle(if (active) "PryWarp активен" else "PryWarp")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, switchLabel, toggleModeIntent)
            .addAction(0, "Выключить", stopIntent)

        return builder.build()
    }

    private fun updateNotification(text: String, active: Boolean) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text, active))
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun updateQuickTile() {
        runCatching {
            TileService.requestListeningState(this, ComponentName(this, PryWarpTileService::class.java))
        }
    }

    companion object {
        const val ACTION_START = "com.prywarp.android.START"
        const val ACTION_STOP = "com.prywarp.android.STOP"
        const val ACTION_RELOAD = "com.prywarp.android.RELOAD"
        const val ACTION_ROTATE = "com.prywarp.android.ROTATE"
        const val ACTION_TOGGLE_MODE = "com.prywarp.android.TOGGLE_MODE"

        private const val CHANNEL_ID = "prywarp_tunnel_channel"
        private const val NOTIF_ID = 10880

        fun sendAction(context: Context, action: String) {
            val intent = Intent(context, PryWarpVpnService::class.java).setAction(action)
            if (action == ACTION_STOP) {
                context.startService(intent)
            } else {
                context.startForegroundService(intent)
            }
        }
    }
}
