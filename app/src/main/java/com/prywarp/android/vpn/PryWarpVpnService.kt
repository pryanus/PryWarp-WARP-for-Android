package com.prywarp.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import com.prywarp.android.MainActivity
import com.prywarp.android.PryWarpApp
import com.prywarp.android.R
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.MasqueAccount
import com.prywarp.android.data.MihomoConfigBuilder
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.data.WarpRegistrar
import kotlinx.coroutines.CancellationException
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
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PryWarpVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private var startJob: Job? = null
    private var monitorJob: Job? = null
    private var wakeRecoveryJob: Job? = null
    private var tunOwnedByCore = false
    private var currentPfd: ParcelFileDescriptor? = null

    private val profileIndex = AtomicInteger(0)
    private val endpointOffset = AtomicInteger(0)
    private val uidPackageCache = LinkedHashMap<Int, String>(64, 0.75f, true)
    private val quarantinedEndpoints = ConcurrentHashMap<String, Long>()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var powerReceiver: BroadcastReceiver? = null

    @Volatile
    private var lastNetworkHandle: Long = -1L
    @Volatile
    private var lastPhysicalDns: List<String> = emptyList()
    @Volatile
    private var stopRequested: Boolean = false
    @Volatile
    private var masqueFallbackSinceMs: Long = 0L
    @Volatile
    private var screenOffSinceMs: Long = 0L
    @Volatile
    private var lastWakeCheckMs: Long = 0L
    private var netRecoveryJob: Job? = null

    private val repo by lazy { PryWarpApp.instance.repository }
    private val connectivityManager by lazy {
        getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }
    private val powerManager by lazy {
        getSystemService(Context.POWER_SERVICE) as PowerManager
    }
    private val largeIconOn by lazy {
        runCatching { BitmapFactory.decodeResource(resources, R.drawable.ic_prywarp_on) }.getOrNull()
    }
    private val largeIconOff by lazy {
        runCatching { BitmapFactory.decodeResource(resources, R.drawable.ic_prywarp_off) }.getOrNull()
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        registerPowerReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                repo.setWantConnected(false)
                stopTunnel(userRequested = true)
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (repo.runtime.value.status == TunnelStatus.CONNECTED ||
                    repo.runtime.value.status == TunnelStatus.CONNECTING
                ) {
                    launchStartTunnel(rotateProfile = false, debounceMs = 300L, silentBackground = false)
                }
                return START_STICKY
            }
            ACTION_ROTATE -> {
                repo.setWantConnected(true)
                quarantineCurrentEndpoint("ручной сброс узла")
                profileIndex.incrementAndGet()
                endpointOffset.addAndGet(1)
                launchStartTunnel(rotateProfile = true, silentBackground = false)
                return START_STICKY
            }
            ACTION_TOGGLE_MODE -> {
                repo.updateSettings { it.copy(routeAllSites = !it.routeAllSites) }
                if (repo.runtime.value.status == TunnelStatus.CONNECTED) {
                    launchStartTunnel(rotateProfile = false, silentBackground = false)
                }
                return START_STICKY
            }
            ACTION_WAKE_CHECK -> {
                if (Prywarpcore.isRunning() && !stopRequested && !transitioning.get()) {
                    triggerWakeRecovery("возврат в приложение", forceCheck = true)
                } else if (repo.isWantConnected() && !transitioning.get() && !stopRequested) {
                    launchStartTunnel(rotateProfile = false, silentBackground = false)
                }
                return START_STICKY
            }
            else -> {
                repo.setWantConnected(true)
                launchStartTunnel(rotateProfile = false, silentBackground = false)
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        repo.setWantConnected(false)
        repo.appendLog("VPN отозван системой")
        stopTunnel(userRequested = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        transitioning.set(false)
        stopRequested = true
        runCatching { Prywarpcore.cancelProbe() }
        unregisterPowerReceiver()
        unregisterNetworkWatcher()
        stopTunnelInternal()
        scope.cancel()
        super.onDestroy()
    }

    private fun isScreenInteractive(): Boolean =
        runCatching { powerManager.isInteractive }.getOrDefault(true)

    private fun registerPowerReceiver() {
        if (powerReceiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenOffSinceMs = System.currentTimeMillis()
                    }
                    Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                        val sleptMs = if (screenOffSinceMs > 0L) System.currentTimeMillis() - screenOffSinceMs else 0L
                        screenOffSinceMs = 0L
                        if (sleptMs >= 20_000L) {
                            triggerWakeRecovery("пробуждение экрана (${sleptMs / 1000}с)", forceCheck = false)
                        }
                    }
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !powerManager.isDeviceIdleMode) {
                            triggerWakeRecovery("выход из Doze-сна", forceCheck = true)
                        }
                    }
                }
            }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(receiver, filter)
            }
            powerReceiver = receiver
        }
    }

    private fun unregisterPowerReceiver() {
        wakeRecoveryJob?.cancel()
        wakeRecoveryJob = null
        powerReceiver?.let { r ->
            runCatching { unregisterReceiver(r) }
        }
        powerReceiver = null
    }

    private fun triggerWakeRecovery(reason: String, forceCheck: Boolean) {
        if (stopRequested || transitioning.get() || !Prywarpcore.isRunning()) return
        val now = System.currentTimeMillis()
        if (!forceCheck && (now - lastWakeCheckMs) < 12_000L) return
        lastWakeCheckMs = now

        wakeRecoveryJob?.cancel()
        wakeRecoveryJob = scope.launch {
            if (stopRequested || transitioning.get() || !Prywarpcore.isRunning()) return@launch
            // Flush any OS sockets that became stale while radio/CPU slept during Doze
            runCatching { Prywarpcore.onNetworkChanged() }
            delay(350L)
            if (stopRequested || transitioning.get() || !Prywarpcore.isRunning()) return@launch

            val trace = probeWarpQuality(timeoutMs = 5_000L, speedBytes = SPEED_SAMPLE_LIGHT_BYTES)
            if (stopRequested || transitioning.get()) return@launch

            val curProfileKey = repo.runtime.value.activeProfile
            val curNode = trace?.node?.ifBlank { repo.runtime.value.activeEndpoint } ?: repo.runtime.value.activeEndpoint

            if (trace == null || trace.grade == 0) {
                repo.appendLog("После сна ($reason) узел не ответил — быстро переподключаем WARP...")
                quarantineEndpoint(curNode, "обрыв после сна")
                endpointOffset.addAndGet(1)
                launchStartTunnel(rotateProfile = false, silentBackground = true)
            } else if (trace.grade < 2 &&
                repo.settings.value.awgProfile == AwgProfile.AUTO &&
                curProfileKey != AwgProfile.MASQUE_H2.key
            ) {
                val spd = trace.speedMbps?.let { String.format(Locale.US, "%.1f Мбит/с", it) } ?: "низкая"
                repo.appendLog("После сна скорость просела ($spd) — подбираем быстрый узел...")
                quarantineEndpoint(curNode, "низкая скорость после сна")
                endpointOffset.addAndGet(1)
                profileIndex.incrementAndGet()
                launchStartTunnel(rotateProfile = true, silentBackground = true)
            } else {
                repo.updateRuntime {
                    it.copy(
                        status = TunnelStatus.CONNECTED,
                        statusDetail = "",
                        latencyMs = trace.latencyMs,
                        speedMbps = trace.speedMbps ?: it.speedMbps,
                        warpColo = trace.colo.ifBlank { it.warpColo },
                        warpIp = trace.ip.ifBlank { it.warpIp },
                        activeEndpoint = curNode.ifBlank { it.activeEndpoint },
                        errorMessage = "",
                    )
                }
                val subtitle = buildStatusSubtitle(
                    colo = trace.colo.ifBlank { repo.runtime.value.warpColo },
                    profile = curProfileKey.ifBlank { "turbo" },
                    latencyMs = trace.latencyMs,
                    speedMbps = trace.speedMbps,
                    routeAll = repo.settings.value.routeAllSites,
                )
                updateNotification(subtitle, true)
            }
        }
    }

    private fun pruneAndGetQuarantine(): Set<String> {
        val now = System.currentTimeMillis()
        quarantinedEndpoints.entries.removeIf { it.value <= now }
        // Always leave at least 6 active endpoints in the 24-endpoint pool
        if (MihomoConfigBuilder.AWG_ENDPOINTS.size - quarantinedEndpoints.size < 6 && quarantinedEndpoints.isNotEmpty()) {
            val newest = quarantinedEndpoints.maxByOrNull { it.value }
            quarantinedEndpoints.clear()
            if (newest != null) quarantinedEndpoints[newest.key] = newest.value
        }
        return quarantinedEndpoints.keys.toSet()
    }

    private fun quarantineEndpoint(endpoint: String, reason: String) {
        val clean = endpoint.removePrefix("WARP-").removePrefix("WARP-H2-").trim()
        if (clean.isBlank() || !clean.contains(":")) return
        quarantinedEndpoints[clean] = System.currentTimeMillis() + QUARANTINE_MS
        pruneAndGetQuarantine()
        repo.appendLog("Узел $clean в карантине на 10 мин ($reason)")
    }

    private fun quarantineCurrentEndpoint(reason: String) {
        val cur = repo.runtime.value.activeEndpoint
        if (cur.isNotBlank()) {
            quarantineEndpoint(cur, reason)
        }
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prevDns = lastPhysicalDns
                val freshDns = extractIpv4Dns(network)
                if (freshDns.isNotEmpty()) {
                    lastPhysicalDns = freshDns
                }
                val handle = network.networkHandle
                val prev = lastNetworkHandle
                lastNetworkHandle = handle
                if (prev == -1L || prev == handle) return
                if (!Prywarpcore.isRunning() || stopRequested) return

                val dnsChanged = freshDns.isNotEmpty() && freshDns != prevDns
                repo.appendLog("Смена сети (Wi-Fi / мобильная) — обновляем маршрут WARP...")
                runCatching { Prywarpcore.onNetworkChanged() }
                netRecoveryJob?.cancel()
                netRecoveryJob = scope.launch {
                    delay(1_200)
                    if (!Prywarpcore.isRunning() || stopRequested) return@launch
                    val trace = probeWarpQuality(timeoutMs = 5_000L, speedBytes = 0)
                    if (trace == null || trace.grade == 0) {
                        repo.appendLog("После смены сети узел не ответил — переподключаем WARP...")
                        endpointOffset.addAndGet(1)
                        launchStartTunnel(rotateProfile = false, silentBackground = true)
                    } else if (dnsChanged) {
                        // Refresh Mihomo config with new physical network's DNS (make-before-break, zero leak)
                        repo.appendLog("Обновляем системный DNS под новую сеть...")
                        launchStartTunnel(rotateProfile = false, silentBackground = true)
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

    private fun extractIpv4Dns(network: Network?): List<String> {
        if (network == null) return emptyList()
        return runCatching {
            val lp = connectivityManager.getLinkProperties(network) ?: return emptyList()
            lp.dnsServers
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .filter { ip -> !ip.startsWith("127.") && !ip.startsWith("198.18.") && !ip.startsWith("0.") }
                .distinct()
        }.getOrDefault(emptyList())
    }

    private fun discoverSystemDnsServers(): List<String> {
        val found = LinkedHashSet<String>()
        runCatching {
            @Suppress("DEPRECATION")
            val networks = connectivityManager.allNetworks
            for (net in networks) {
                val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    found.addAll(extractIpv4Dns(net))
                }
            }
        }
        if (found.isEmpty()) {
            found.addAll(lastPhysicalDns)
        }
        return found.take(3)
    }

    private fun startCoreWithProfile(
        account: com.prywarp.android.data.WarpAccount,
        masqueAccount: MasqueAccount?,
        settings: com.prywarp.android.data.PryWarpSettings,
        profile: AwgProfile,
        offset: Int,
    ) {
        synchronized(uidPackageCache) { uidPackageCache.clear() }
        val systemDns = discoverSystemDnsServers()
        // Zero-leak Make-Before-Break VPN handover:
        // Establish the new TUN atomically BEFORE stopping the previous Mihomo core so there is
        // never a gap without VPN protection during node rotation or profile switching.
        // Capture IPv6 (::/0) on TUN to prevent IPv6 leaks on dual-stack Wi-Fi / LTE carriers.
        val pfd = establishTun(MihomoConfigBuilder.LOCAL_TUN_MTU, true, settings.appModes)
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
            endpointOffset = offset,
            quarantinedEndpoints = pruneAndGetQuarantine(),
            masqueAccount = masqueAccount,
            systemDnsServers = systemDns,
        )

        val homeDir = File(filesDir, "mihomo").apply { mkdirs() }.absolutePath
        try {
            Prywarpcore.start(homeDir, yaml, createPlatformBridge())
        } catch (t: Throwable) {
            // Avoid leaking rawFd if Mihomo failed before taking ownership of it
            runCatching { ParcelFileDescriptor.adoptFd(rawFd).close() }
            tunOwnedByCore = false
            throw t
        }
    }

    private fun launchStartTunnel(
        rotateProfile: Boolean,
        debounceMs: Long = 0L,
        silentBackground: Boolean = false,
    ) {
        stopRequested = false
        runCatching { Prywarpcore.cancelProbe() }
        wakeRecoveryJob?.cancel()
        startJob?.cancel()
        monitorJob?.cancel()
        transitioning.set(true)

        if (!silentBackground) {
            startForegroundCompat(buildNotification("Подбираем быстрый узел WARP...", false))
        }

        startJob = scope.launch {
            try {
                if (debounceMs > 0L) delay(debounceMs)
                if (stopRequested || !isActive) return@launch

                tunnelMutex.withLock {
                    if (stopRequested || !isActive) return@withLock
                    try {
                        if (!silentBackground) {
                            repo.updateRuntime {
                                it.copy(
                                    status = TunnelStatus.CONNECTING,
                                    statusDetail = "Шаг 2/3: Поднимаем локальный TUN и выбираем быстрый узел...",
                                    errorMessage = "",
                                )
                            }
                            updateQuickTile()
                        }

                        // 1. Ensure WireGuard WARP account exists
                        var account = repo.loadWarpAccount()
                        if (account == null) {
                            repo.appendLog("Регистрация бесплатного ключа Cloudflare WARP...")
                            val regResult = WarpRegistrar.registerAccount()
                            account = regResult.getOrElse { err ->
                                val msg = "Не удалось получить ключ WARP: ${err.message ?: "нет сети"}"
                                repo.appendLog(msg)
                                repo.updateRuntime {
                                    it.copy(status = TunnelStatus.ERROR, statusDetail = "", errorMessage = msg)
                                }
                                updateQuickTile()
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                stopSelf()
                                return@withLock
                            }
                            repo.saveWarpAccount(account)
                            repo.appendLog("Ключ WARP зарегистрирован (${account.ip4})")
                            // Give Cloudflare Anycast edge ~1.5s to propagate newly registered WireGuard key
                            delay(1_500)
                        }

                        if (stopRequested || !isActive) return@withLock

                        // 2. Build candidate profile order:
                        // In AUTO: TURBO -> DNS -> HYBRID -> BIGJUNK -> MASQUE_H2 (Plan B TCP:443!)
                        val settings = repo.settings.value
                        val candidateProfiles = if (settings.awgProfile == AwgProfile.AUTO) {
                            val order = AwgProfile.rotationOrder
                            val startIdx = Math.floorMod(profileIndex.get(), order.size)
                            List(order.size) { i -> order[(startIdx + i) % order.size] } + AwgProfile.MASQUE_H2
                        } else {
                            listOf(settings.awgProfile)
                        }

                        var bestGradeATrace: TraceResult? = null
                        var bestGradeAProfile: AwgProfile? = null
                        var bestFallbackTrace: TraceResult? = null
                        var bestFallbackProfile: AwgProfile? = null
                        var bestFallbackOffset = endpointOffset.get()
                        var cachedMasque: MasqueAccount? = repo.loadMasqueAccount()

                        for ((attempt, profile) in candidateProfiles.withIndex()) {
                            if (stopRequested || !isActive) return@withLock

                            if (profile.isMasque) {
                                if (cachedMasque == null) {
                                    if (!silentBackground) {
                                        repo.updateRuntime {
                                            it.copy(statusDetail = "Резерв: Регистрируем ключ HTTP/2 (TCP:443)...")
                                        }
                                    }
                                    val mqRes = WarpRegistrar.registerMasqueAccount()
                                    cachedMasque = mqRes.getOrNull()
                                    if (cachedMasque != null) {
                                        repo.saveMasqueAccount(cachedMasque)
                                    } else {
                                        repo.appendLog("Резервный HTTP/2 недоступен: ${mqRes.exceptionOrNull()?.message ?: "ошибка"}")
                                        continue
                                    }
                                }
                            }

                            val shortLabel = profile.title.substringBefore(" (")
                            val curOffset = endpointOffset.get() + attempt
                            if (!silentBackground) {
                                repo.updateRuntime {
                                    it.copy(statusDetail = "Подбор: $shortLabel (${attempt + 1}/${candidateProfiles.size})...")
                                }
                            }
                            if (attempt > 0) {
                                repo.appendLog("Проверяем профиль: ${profile.key}...")
                            } else if (rotateProfile) {
                                repo.appendLog("Переключение на профиль ${profile.key}...")
                            }

                            startCoreWithProfile(
                                account = account,
                                masqueAccount = cachedMasque,
                                settings = settings,
                                profile = profile,
                                offset = curOffset,
                            )

                            // Single clean peer starts immediately with zero url-test wait or roaming clash
                            delay(200)
                            if (stopRequested || !isActive) return@withLock

                            if (!silentBackground) {
                                repo.updateRuntime {
                                    it.copy(statusDetail = "Проверка медиа и скорости: $shortLabel...")
                                }
                            }

                            // 5-way check: trace + YouTube + thumbnails + Telegram + 512KB real speed test!
                            val trace = probeWarpQuality(timeoutMs = 6_000L, speedBytes = SPEED_SAMPLE_START_BYTES)
                            if (stopRequested || !isActive) return@withLock

                            if (trace != null && trace.grade >= 2) {
                                // Grade A: YouTube + thumbnails + Telegram ALL green + EU exit + speed >= 4 Mbps!
                                bestGradeATrace = trace
                                bestGradeAProfile = profile
                                break
                            } else if (trace != null && trace.grade == 1) {
                                // Grade B (partial or slow): keep fastest one as fallback ONLY if no Grade A exists
                                val spdTxt = trace.speedMbps?.let { String.format(Locale.US, "%.1f Мбит/с", it) } ?: "0"
                                val reason = buildString {
                                    if (trace.colo.isNotBlank()) append("colo=${trace.colo} ")
                                    append("yt=${trace.ytOk} img=${trace.ytMediaOk} tg=${trace.tgOk} spd=$spdTxt")
                                }
                                repo.appendLog("Профиль ${profile.key} слабоват ($reason) — ищем быстрее...")
                                val isBetterFallback = bestFallbackTrace == null ||
                                    ((trace.speedMbps ?: 0.0) > (bestFallbackTrace.speedMbps ?: 0.0) + 1.0) ||
                                    ((trace.speedMbps ?: 0.0) == (bestFallbackTrace.speedMbps ?: 0.0) &&
                                        trace.latencyMs < bestFallbackTrace.latencyMs)
                                if (isBetterFallback) {
                                    bestFallbackTrace = trace
                                    bestFallbackProfile = profile
                                    bestFallbackOffset = curOffset
                                }
                                if (candidateProfiles.size == 1) break
                            } else {
                                val stJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                                val badNode = stJson?.optString("node", "")?.removePrefix("WARP-").orEmpty()
                                if (badNode.isNotBlank() && !profile.isMasque) {
                                    quarantineEndpoint(badNode, "нет ответа медиа")
                                }
                                if (attempt < candidateProfiles.lastIndex) {
                                    repo.appendLog("Профиль ${profile.key} не прошёл проверку, пробуем следующий...")
                                }
                            }
                        }

                        if (stopRequested || !isActive) return@withLock

                        var chosenProfile = bestGradeAProfile ?: bestFallbackProfile ?: candidateProfiles.first()
                        var connectedTrace = bestGradeATrace ?: bestFallbackTrace

                        // If we didn't get Grade A on the last attempted profile but have a better Grade B fallback earlier, restore it cleanly
                        if (bestGradeAProfile == null && bestFallbackProfile != null && bestFallbackProfile != candidateProfiles.last()) {
                            repo.appendLog("Сеть загружена — включаем лучший доступный профиль (${bestFallbackProfile.key})")
                            startCoreWithProfile(
                                account = account,
                                masqueAccount = cachedMasque,
                                settings = settings,
                                profile = bestFallbackProfile,
                                offset = bestFallbackOffset,
                            )
                            delay(800)
                            chosenProfile = bestFallbackProfile
                            connectedTrace = probeWarpQuality(timeoutMs = 4_500L, speedBytes = 0) ?: bestFallbackTrace
                        }

                        if (stopRequested || !isActive) return@withLock

                        // If ALL profiles (including Plan B) completely failed, don't fake CONNECTED!
                        if (connectedTrace == null && candidateProfiles.size > 1) {
                            val errMsg = "Узлы WARP не ответили на проверку — проверьте интернет и попробуйте снова"
                            repo.appendLog(errMsg)
                            stopTunnelInternal()
                            repo.updateRuntime {
                                it.copy(status = TunnelStatus.ERROR, statusDetail = "", errorMessage = errMsg)
                            }
                            updateQuickTile()
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            return@withLock
                        }

                        masqueFallbackSinceMs = if (chosenProfile.isMasque) System.currentTimeMillis() else 0L

                        val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                        val activeNodeFromCore = statusJson?.optString("node", "")
                            ?.removePrefix("WARP-H2-")
                            ?.removePrefix("WARP-")
                            .orEmpty()
                        val activeNode = connectedTrace?.node?.ifBlank { activeNodeFromCore } ?: activeNodeFromCore
                        val nodeDelay = statusJson?.optInt("delay", 0)?.takeIf { it > 0 }
                        val finalLatency = connectedTrace?.latencyMs ?: nodeDelay
                        val finalSpeed = connectedTrace?.speedMbps

                        if (connectedTrace != null) {
                            val gradeTag = if (connectedTrace.grade >= 2) "OK · BBR" else "резерв"
                            val spdLog = finalSpeed?.let { String.format(Locale.US, " · %.1f Мбит/с", it) }.orEmpty()
                            repo.appendLog(
                                "WARP активен [$gradeTag]: ${connectedTrace.colo.ifBlank { "CF" }} · ${chosenProfile.key} · ${connectedTrace.latencyMs} мс$spdLog"
                            )
                        } else {
                            repo.appendLog("Туннель поднят (${chosenProfile.key})")
                        }

                        repo.updateRuntime {
                            it.copy(
                                status = TunnelStatus.CONNECTED,
                                statusDetail = "",
                                activeProfile = chosenProfile.key,
                                activeEndpoint = activeNode,
                                latencyMs = finalLatency,
                                speedMbps = finalSpeed,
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
                            speedMbps = finalSpeed,
                            routeAll = settings.routeAllSites,
                        )
                        startForegroundCompat(buildNotification(notifText, true))

                        registerNetworkWatcher()
                        startHealthMonitor(chosenProfile)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (t: Throwable) {
                        if (stopRequested) return@withLock
                        val msg = t.message ?: "Ошибка запуска туннеля"
                        repo.appendLog("Ошибка: $msg")
                        stopTunnelInternal()
                        repo.updateRuntime {
                            it.copy(status = TunnelStatus.ERROR, statusDetail = "", errorMessage = msg)
                        }
                        updateQuickTile()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
            } finally {
                transitioning.set(false)
            }
        }
    }

    private fun startHealthMonitor(activeProfile: AwgProfile) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var failStreak = 0
            var degradedStreak = 0
            var activeTick = 0
            var lastSleepCheckMs = System.currentTimeMillis()

            while (isActive && !stopRequested && Prywarpcore.isRunning()) {
                val interactive = isScreenInteractive()
                if (!interactive) {
                    // Battery-safe sleep mode: DO NOT fire 40s HTTPS probes while the screen is off!
                    // Keep the tunnel alive at near-0% CPU; onDeviceWake() verifies immediately when screen turns on.
                    delay(60_000L)
                    if (stopRequested || !Prywarpcore.isRunning()) return@launch
                    val now = System.currentTimeMillis()
                    if (isScreenInteractive() || (now - lastSleepCheckMs) < SLEEP_LIGHT_CHECK_MS) {
                        continue
                    }
                    lastSleepCheckMs = now
                } else {
                    delay(if (failStreak == 0 && degradedStreak == 0) ACTIVE_HEALTH_INTERVAL_MS else 7_000L)
                    if (stopRequested || !Prywarpcore.isRunning()) return@launch
                    if (!isScreenInteractive()) continue
                }

                // In AUTO mode, if we fell back to MASQUE HTTP/2, try recovering back to high-speed AWG after 5 min (while awake)
                if (isScreenInteractive() &&
                    activeProfile.isMasque &&
                    repo.settings.value.awgProfile == AwgProfile.AUTO &&
                    masqueFallbackSinceMs > 0L &&
                    (System.currentTimeMillis() - masqueFallbackSinceMs) >= 300_000L
                ) {
                    repo.appendLog("Пробуем вернуться с резервного HTTP/2 на быстрый AWG...")
                    quarantinedEndpoints.clear()
                    profileIndex.set(0)
                    launchStartTunnel(rotateProfile = false, silentBackground = true)
                    return@launch
                }

                activeTick++
                // Sample lightweight 256KB speed every 3rd active cycle (~3 min) or immediately if recovering from lag
                val shouldCheckSpeed = isScreenInteractive() &&
                    (activeTick % 3 == 0 || degradedStreak > 0 || (repo.runtime.value.latencyMs ?: 0) > 1_200)
                val speedBytes = if (shouldCheckSpeed) SPEED_SAMPLE_LIGHT_BYTES else 0

                val trace = probeWarpQuality(timeoutMs = 5_500L, speedBytes = speedBytes)
                if (stopRequested) return@launch
                val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                val node = statusJson?.optString("node", "")
                    ?.removePrefix("WARP-H2-")
                    ?.removePrefix("WARP-")
                    .orEmpty()

                if (trace != null && trace.grade > 0) {
                    failStreak = 0
                    val slowSpeed = trace.speedMbps != null && trace.speedMbps < MIN_HEALTHY_SPEED_MBPS
                    val isDegraded = trace.grade < 2 || trace.latencyMs > 2_500 || slowSpeed
                    if (isDegraded) {
                        degradedStreak++
                    } else {
                        degradedStreak = 0
                    }

                    repo.updateRuntime {
                        it.copy(
                            status = TunnelStatus.CONNECTED,
                            statusDetail = "",
                            activeEndpoint = node.ifBlank { it.activeEndpoint },
                            latencyMs = trace.latencyMs,
                            speedMbps = trace.speedMbps ?: it.speedMbps,
                            warpColo = trace.colo.ifBlank { it.warpColo },
                            warpIp = trace.ip.ifBlank { it.warpIp },
                            errorMessage = "",
                        )
                    }
                    val subtitle = buildStatusSubtitle(
                        colo = trace.colo,
                        profile = activeProfile.key,
                        latencyMs = trace.latencyMs,
                        speedMbps = trace.speedMbps ?: repo.runtime.value.speedMbps,
                        routeAll = repo.settings.value.routeAllSites,
                    )
                    updateNotification(subtitle, true)

                    // If speed/media stays degraded for 2 consecutive checks while active, quarantine & rotate!
                    if (degradedStreak >= 2 &&
                        repo.settings.value.awgProfile == AwgProfile.AUTO &&
                        !activeProfile.isMasque
                    ) {
                        val spdInfo = trace.speedMbps?.let { String.format(Locale.US, ", %.1f Мбит/с", it) }.orEmpty()
                        repo.appendLog("Узел просел (${trace.colo}, ${trace.latencyMs} мс$spdInfo) — переключаемся на более быстрый...")
                        quarantineEndpoint(node.ifBlank { trace.node }, "просадка скорости/медиа")
                        endpointOffset.addAndGet(1)
                        profileIndex.incrementAndGet()
                        launchStartTunnel(rotateProfile = true, silentBackground = true)
                        return@launch
                    }
                } else {
                    failStreak++
                    if (failStreak == 1) {
                        // Gentle socket flush on first transient miss, re-check in 7s
                        runCatching { Prywarpcore.onNetworkChanged() }
                    } else if (failStreak >= 2) {
                        repo.appendLog("Узел WARP перестал отвечать — автоподбор рабочего узла...")
                        quarantineEndpoint(node, "обрыв связи")
                        if (repo.settings.value.awgProfile == AwgProfile.AUTO) {
                            profileIndex.incrementAndGet()
                        }
                        endpointOffset.addAndGet(1)
                        launchStartTunnel(rotateProfile = true, silentBackground = true)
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
            .setMtu(mtu.coerceIn(1280, 9000))
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")

        if (ipv6Enabled) {
            try {
                builder.addAddress("fdfe:dcba:9876::1", 126)
                builder.addRoute("::", 0)
                builder.addDnsServer("fdfe:dcba:9876::2")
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
                val appModes = repo.settings.value.appModes
                val pkg = pkgs?.firstOrNull { appModes[it] == AppRouteMode.FORCE_WARP }
                    ?: pkgs?.firstOrNull().orEmpty()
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

    private data class TraceResult(
        val colo: String,
        val ip: String,
        val warp: String,
        val latencyMs: Int,
        val speedMbps: Double?,
        val node: String,
        val grade: Int,
        val ytOk: Boolean,
        val ytMediaOk: Boolean,
        val tgOk: Boolean,
    )

    private fun probeWarpQuality(timeoutMs: Long = 5_500L, speedBytes: Int = 0): TraceResult? {
        return try {
            val raw = Prywarpcore.probeWarpQualityJson(timeoutMs, speedBytes.toLong())
            val j = JSONObject(raw)
            val grade = j.optInt("grade", if (j.optBoolean("ok", false)) 1 else 0)
            if (grade <= 0) return null
            val rawSpeed = j.optDouble("speedMbps", 0.0)
            TraceResult(
                colo = j.optString("colo", ""),
                ip = j.optString("ip", ""),
                warp = j.optString("warp", ""),
                latencyMs = j.optInt("latency", 0).coerceAtLeast(1),
                speedMbps = if (speedBytes > 0 && rawSpeed > 0.0) rawSpeed else null,
                node = j.optString("node", "").removePrefix("WARP-H2-").removePrefix("WARP-"),
                grade = grade,
                ytOk = j.optBoolean("ytOk", false),
                ytMediaOk = j.optBoolean("ytMediaOk", false),
                tgOk = j.optBoolean("tgOk", false),
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun stopTunnel(userRequested: Boolean) {
        // Instant non-blocking cancellation so UI button NEVER hangs even if a probe was mid-flight!
        stopRequested = true
        transitioning.set(false)
        runCatching { Prywarpcore.cancelProbe() }
        wakeRecoveryJob?.cancel()
        startJob?.cancel()
        monitorJob?.cancel()
        unregisterNetworkWatcher()

        if (userRequested) {
            repo.appendLog("Туннель WARP остановлен")
        }
        repo.updateRuntime {
            it.copy(
                status = TunnelStatus.STOPPED,
                statusDetail = "",
                latencyMs = null,
                speedMbps = null,
                errorMessage = "",
            )
        }
        updateQuickTile()

        scope.launch {
            runCatching { stopTunnelInternal() }
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf() }
        }
    }

    private fun stopTunnelInternal() {
        runCatching { Prywarpcore.stop() }
        tunOwnedByCore = false
        runCatching { currentPfd?.close() }
        currentPfd = null
    }

    private fun buildStatusSubtitle(
        colo: String,
        profile: String,
        latencyMs: Int?,
        speedMbps: Double?,
        routeAll: Boolean,
    ): String {
        val modeLabel = if (routeAll) "Все сайты" else "Избранные"
        val profLabel = if (profile == "masque_h2") "HTTP/2" else "AWG $profile"
        val parts = buildList {
            if (colo.isNotBlank()) add(colo)
            add(profLabel)
            if (latencyMs != null) add("$latencyMs мс")
            if (speedMbps != null && speedMbps >= 1.0) add("${speedMbps.toInt()} Мбит/с")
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
        val modeActionTitle = if (repo.settings.value.routeAllSites) "Только избранные" else "Ко всем сайтам"

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_glasses)
            .setColor(if (active) 0xFF3FB950.toInt() else 0xFF8B949E.toInt())
            .setContentTitle(if (active) "PryWarp активен" else "PryWarp подключается")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(openIntent)
            .addAction(0, modeActionTitle, toggleModeIntent)
            .addAction(0, "Выключить", stopIntent)

        val large = if (active) largeIconOn else largeIconOff
        if (large != null) {
            builder.setLargeIcon(large)
        }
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
            TileService.requestListeningState(
                this,
                ComponentName(this, PryWarpTileService::class.java),
            )
        }
    }

    companion object {
        const val ACTION_START = "com.prywarp.android.ACTION_START"
        const val ACTION_STOP = "com.prywarp.android.ACTION_STOP"
        const val ACTION_RELOAD = "com.prywarp.android.ACTION_RELOAD"
        const val ACTION_ROTATE = "com.prywarp.android.ACTION_ROTATE"
        const val ACTION_TOGGLE_MODE = "com.prywarp.android.ACTION_TOGGLE_MODE"
        const val ACTION_WAKE_CHECK = "com.prywarp.android.ACTION_WAKE_CHECK"
        private const val CHANNEL_ID = "prywarp_vpn_channel"
        private const val NOTIF_ID = 7071
        private const val QUARANTINE_MS = 10L * 60L * 1000L
        private const val ACTIVE_HEALTH_INTERVAL_MS = 60_000L
        private const val SLEEP_LIGHT_CHECK_MS = 15L * 60L * 1000L
        private const val SPEED_SAMPLE_START_BYTES = 524_288   // 512 KB on connect/rotate
        private const val SPEED_SAMPLE_LIGHT_BYTES = 262_144   // 256 KB on periodic speed check
        private const val MIN_HEALTHY_SPEED_MBPS = 3.0

        private val transitioning = AtomicBoolean(false)

        fun isTransitioning(): Boolean = transitioning.get()

        fun sendAction(context: Context, action: String) {
            val intent = Intent(context, PryWarpVpnService::class.java).setAction(action)
            if (action == ACTION_STOP) {
                runCatching { context.startService(intent) }
            } else {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }
}
